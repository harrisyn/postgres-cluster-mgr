"""Our own rules in a pg_hba.conf that is somebody else's.

A cluster the setup built has a pg_hba.conf of ours, written whole. One
that was adopted keeps its own: every rule in it stays, in its order. What
this control plane needs goes in one marked block at the top, and only that
block is ever changed.

That is safe because of what the block may hold: rules for a login that only
this control plane uses (`ha_logical`), each for named databases from one
address. PostgreSQL takes the first rule that matches, so no other login is
ever decided by the block. It is at the top so that a "reject" further down
does not come first.

It is allowed once the operator said so (`Cluster.setup["access"]`).
"""
from __future__ import annotations

import shlex
from datetime import datetime, timezone

from . import perf
from . import provision as pv
from . import security
from . import transport as t
from .config import Cluster, Node

BEGIN = "# >>> ha-control: rules managed by the console, do not edit"
END = "# <<< ha-control"


def allowed(cluster: Cluster) -> bool:
    return bool(cluster.setup.get("access"))


def block(cluster: Cluster) -> str:
    rules = security.copy_rules(cluster) or ["# (no rules needed yet)"]
    return "\n".join([BEGIN, *rules, END, ""])


# $1 is the file, stdin the block. The file is written in place: it keeps its
# owner and mode, and one that is mounted into a container can't be replaced.
_EDIT = f"""set -eu
f=$1; new="$(mktemp)"; trap 'rm -f "$new"' EXIT
b=$(grep -cxF {shlex.quote(BEGIN)} "$f" || true); e=$(grep -cxF {shlex.quote(END)} "$f" || true)
if [ "$b" != "$e" ] || [ "$b" -gt 1 ]; then
  echo "the ha-control block in $f was edited by hand; put its first and last line back, or remove it" >&2; exit 9
fi
cat > "$new"
awk -v b={shlex.quote(BEGIN)} -v e={shlex.quote(END)} '$0==b{{skip=1}} !skip{{print}} $0==e{{skip=0}}' "$f" >> "$new"
if cmp -s "$new" "$f"; then echo same; exit 0; fi
cp -p "$f" "$2"
cat "$new" > "$f" || {{ cat "$2" > "$f"; exit 9; }}
echo changed
"""


def script(node: Node) -> str:
    """Put the block (stdin) in this node's pg_hba.conf and reload. If
    PostgreSQL can't read the result, the old file is put back."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    root = 'docker exec -i -u 0 "$c"' if node.is_service else "env"
    bad = "echo 'SELECT count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL' | run_sql"
    return pv._script(  # noqa: SLF001
        *perf._local_psql(node, "postgres"),  # noqa: SLF001
        "f=$(echo 'SHOW hba_file' | run_sql)",
        f'bak="$f.ha-control-{stamp}.bak"',
        f'if [ "$({bad})" != 0 ]; then echo "$f already has a line PostgreSQL '
        'cannot read; correct that first" >&2; exit 8; fi',
        f'did=$({root} sh -c {shlex.quote(_EDIT)} sh "$f" "$bak")',
        '[ "$did" = changed ] || { echo "already in place"; exit 0; }',
        f'if [ "$({bad})" != 0 ]; then',
        f"  {root} sh -c 'cat \"$2\" > \"$1\"' sh \"$f\" \"$bak\" </dev/null",
        '  echo "PostgreSQL could not read the new rules, so the old file is back" >&2; exit 8',
        "fi",
        "echo 'SELECT pg_reload_conf()' | run_sql >/dev/null",
        'echo "in place; the file as it was is kept as $bak"')


def present(node: Node) -> bool | None:
    """Is the block in this node's file? None when it can't be told."""
    root = 'docker exec -i -u 0 "$c"' if node.is_service else "env"
    look = pv._script(  # noqa: SLF001
        *perf._local_psql(node, "postgres"),  # noqa: SLF001
        "f=$(echo 'SHOW hba_file' | run_sql)",
        f'n=$({root} grep -cxF {shlex.quote(BEGIN)} "$f" </dev/null) || [ "$n" = 0 ]',
        'echo "blocks=$n"')
    try:
        out = t.ssh_exec(node.host, look, user=node.ssh_user,
                         key=t._key_for(node), timeout=30).out  # noqa: SLF001
    except t.SSHError:
        return None
    last = out.strip().rpartition("blocks=")[2]
    return last != "0" if last.isdigit() else None


def sync(cluster: Cluster, node: Node) -> str:
    """Bring the block on one server in line with the topology."""
    out = t.ssh_exec(node.host, script(node), user=node.ssh_user,
                     key=t._key_for(node), timeout=60, input=block(cluster)).out  # noqa: SLF001
    return out.splitlines()[-1] if out else "done"
