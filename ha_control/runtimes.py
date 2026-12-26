"""How PostgreSQL really runs on a server: on the host, or in Docker.

A node says so itself (`runtime` and `service`), and everything that
goes over SSH - logs, settings, fencing - depends on it. When a server
with several containers was added, that could not be told apart and the
node was left as a plain host, where "run this as the postgres user"
then fails.

`find` settles it with proof rather than a guess: the database is asked
over SQL which instance it is (its system identifier and the second it
started), and then each PostgreSQL on the server is asked the same. Two
instances cannot share both. Read-only.
"""
from __future__ import annotations

import shlex
import threading
import time

from . import transport as t
from . import validate as v
from .config import Cluster, Node

IDENTITY_SQL = ("SELECT s.system_identifier || ' ' || "
                "extract(epoch FROM pg_postmaster_start_time())::bigint "
                "FROM pg_control_system() s")

TTL = 600
_LOCK = threading.Lock()
_SEEN: dict = {}


def _script(port: int) -> str:
    return "\n".join([
        "set -u",
        "if command -v pg_lsclusters >/dev/null 2>&1 && pg_lsclusters -h | "
        f"awk '{{print $3}}' | grep -qx {v.port(port)}; then echo host; exit 0; fi",
        "command -v docker >/dev/null 2>&1 || exit 0",
        "docker ps --format '{{.ID}}|{{.Names}}|"
        "{{.Label \"com.docker.swarm.service.name\"}}' 2>/dev/null | head -60 | "
        "while IFS='|' read -r id name svc; do",
        '  docker top "$id" 2>/dev/null | grep -qi postgres || continue',
        "  ans=$(timeout 8 docker exec -u postgres \"$id\" sh -c "
        "'exec psql -X -At -U \"${POSTGRES_USER:-postgres}\" -d postgres -c \"$1\"' "
        f"sh {shlex.quote(IDENTITY_SQL)} </dev/null 2>/dev/null) || continue",
        '  echo "c|$name|$svc|$ans"',
        "done",
    ])


def find(node: Node, timeout: int = 40) -> dict | None:
    """`{"runtime", "service"}` when the node runs in Docker and is not
    recorded so; None when it is right already, or cannot be told."""
    if node.is_service:
        return None
    want = t.try_query(node.dsn(), IDENTITY_SQL, timeout=8)
    if want is None or not want.rows:
        return None
    try:
        out = t.ssh_exec(node.host, _script(node.port), user=node.ssh_user,
                         key=t._key_for(node), timeout=timeout,  # noqa: SLF001
                         check=False).out
    except t.SSHError:
        return None
    for line in out.splitlines():
        parts = line.strip().split("|")
        if parts == ["host"]:
            return None
        if len(parts) == 4 and parts[0] == "c" and parts[3] == want.rows[0][0]:
            try:
                name = v.service(parts[2] or parts[1])
            except v.ValidationError:
                return None
            return {"runtime": "swarm" if parts[2] else "container", "service": name}
    return None


def words(found: dict) -> str:
    kind = "Swarm service" if found["runtime"] == "swarm" else "container"
    return f"the {kind} {found['service']}"


def record(node: Node, found: dict) -> str:
    """Save it, and use it from here on in this run too."""
    from . import store as store_mod

    def change(c: Cluster) -> None:
        n = c.node(node.name)
        n.runtime, n.service = found["runtime"], found["service"]
    st = store_mod.get_store()
    if st is not None:
        st.mutate(change)
    node.runtime, node.service = found["runtime"], found["service"]
    with _LOCK:
        _SEEN.pop(_key(node), None)
    return f"{node.name} is recorded as {words(found)}"


def _key(node: Node) -> tuple:
    return (node.name, node.host, node.port)


def known(nodes: list[Node]) -> dict[str, dict]:
    """What the last look found, per node, without waiting for a new one.

    The status page asks this every time it is read, so the looking
    itself happens in the background.
    """
    now = time.time()
    out, due = {}, []
    with _LOCK:
        for n in nodes:
            if n.is_service:
                continue
            at, found = _SEEN.get(_key(n), (0.0, None))
            if found:
                out[n.name] = found
            if now - at > TTL:
                _SEEN[_key(n)] = (now, found)       # one look at a time
                due.append(n)

    def look() -> None:
        for n in due:
            try:
                found = find(n)
            except Exception:  # noqa: BLE001 - a hint, never an error
                found = None
            with _LOCK:
                _SEEN[_key(n)] = (time.time(), found)
    if due:
        threading.Thread(target=look, daemon=True, name="runtimes").start()
    return out
