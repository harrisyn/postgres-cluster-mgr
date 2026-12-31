"""Performance: what the databases spend their time on, and what to do.

Everything is read with the control plane's monitoring login, in
read-only sessions with a time limit, from the statistics PostgreSQL
already keeps. No application table is ever read.

Query tracking
    `pg_stat_statements` ships with PostgreSQL but has to be loaded at
    start-up. `plan_enable` turns it on: load the library on every node
    (replicas first, the primary last, one restart each), create the
    extension, and create two small helper functions (schema
    `ha_control`) that let the monitoring login read what an advisor
    needs - how many distinct values a column has, how far a sequence
    has got - without letting it read any data. Utility statements are
    not tracked, because `ALTER ROLE ... PASSWORD '...'` is one.

Privacy
    Statements are shown with their values removed (`sqltext.scrub`),
    the running ones included, and only statements that read or write
    rows are shown at all.

Changes
    A recommendation is applied by its id. The browser never sends SQL:
    the finding is worked out again from the live database, and the
    change is made only if it still holds. Creating and dropping
    indexes needs the table's owner, so changes run as the superuser:
    over SQL when the saved login is one, otherwise as the local
    `postgres` user over SSH.

    The text of an application's statement is never run or explained by
    the control plane. Planning a statement runs some of its functions,
    so doing that as a superuser would hand any application login a way
    up.
"""
from __future__ import annotations

import json
import shlex
import subprocess
import threading
import time

from . import advisor
from . import history
from . import issues
from . import provision as pv
from . import runtimes
from . import serverstatus
from . import sqltext
from . import transport as t
from . import validate as v
from .config import Cluster, Node

EXT = "pg_stat_statements"
HELPER = "ha_control"
QUERY_LIMIT = 200
QUERY_SHOWN = 50
TEXT_LIMIT = 6000


class PerfError(RuntimeError):
    """A performance operation cannot go ahead."""


class Unfinished(RuntimeError):
    """One step did not work, and the ones after it do not need it. The
    run carries on, and says at the end that something is left."""


# ---------------------------------------------------------------------------
# Connections
# ---------------------------------------------------------------------------

def _conn_value(value: str) -> str:
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def _dsn(node: Node, db: str = "postgres", admin: bool = False,
         read_only: bool = True, limit: int = 20) -> str:
    """The node's DSN for any database name, with limits on the session."""
    base = node.admin_dsn() if admin else node.dsn()
    base = base.replace("dbname=postgres", f"dbname={_conn_value(db)}")
    if read_only:
        base += (f" options='-c statement_timeout={limit * 1000} "
                 "-c lock_timeout=2000 -c default_transaction_read_only=on "
                 "-c search_path=pg_catalog'")
    return base


def _rows(node: Node, sql: str, db: str = "postgres", limit: int = 20) -> list[dict]:
    """A SELECT as typed rows (json does the typing)."""
    res = t.query(_dsn(node, db, limit=limit),
                  f"SELECT coalesce(json_agg(x), '[]') FROM ({sql}) x",
                  timeout=limit + 10)
    return json.loads(res.scalar() or "[]")


def _is_super(node: Node, admin: bool) -> bool:
    r = t.try_query(_dsn(node, admin=admin),
                    "SELECT rolsuper FROM pg_roles WHERE rolname = current_user",
                    timeout=10)
    return bool(r is not None and r.rows and r.rows[0][0] == "t")


# The port inside a container, which the image's own variables do not say.
_IN_PORT = ('PGPORT=$(sed -n 4p "${PGDATA:-/var/lib/postgresql/data}/postmaster.pid" 2>/dev/null); '
            'export PGPORT="${PGPORT:-5432}"; ')

# POSTGRES_USER is what the container was started with. On a replica the
# roles come from the primary, so that one may be an ordinary role there,
# or not exist: ask the server for one that is a superuser.
_IN_USER = (
    'U="${POSTGRES_USER:-postgres}"; for u in "$U" postgres; do '
    's=$(psql -X -w -At -U "$u" -d postgres -c "SELECT rolname FROM pg_catalog.pg_roles '
    "WHERE rolsuper AND rolcanlogin ORDER BY rolname <> current_user, "
    "rolname <> 'postgres', oid LIMIT 1\" 2>/dev/null) || continue; "
    '[ -z "$s" ] || { U=$s; break; }; done; ')


def _local_psql(node: Node, db: str) -> list[str]:
    """Shell lines that define `run_sql` (stdin) as the local superuser."""
    target = shlex.quote(f"dbname={_conn_value(db)}")
    if node.is_service:
        inner = shlex.quote(_IN_PORT + _IN_USER + 'exec psql -X -q -At '
                            '-v ON_ERROR_STOP=1 -U "$U" -d "$1" -f -')
        return [f"c=$({node.container_query()})",
                '[ -n "$c" ] || { echo "the container is not running" >&2; exit 7; }',
                f"run_sql() {{ docker exec -i -u postgres \"$c\" sh -c {inner} sh {target}; }}"]
    return [f"run_sql() {{ runuser -u postgres -- psql -X -q -At "
            f"-v ON_ERROR_STOP=1 -p {v.port(node.port)} -d {target} -f -; }}"]


def run_super(node: Node, db: str, sql: str, timeout: int = 60) -> str:
    """Run our own SQL as a superuser, each statement on its own (an index
    cannot be built concurrently inside a transaction)."""
    sql = "SET search_path = pg_catalog;\n" + sql
    for admin in ([False, True] if node.admin_user else [False]):
        if _is_super(node, admin):
            cmd = ["psql", "-w", _dsn(node, db, admin=admin, read_only=False),
                   "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-f", "-"]
            try:
                p = subprocess.run(cmd, input=sql, capture_output=True, text=True,
                                   timeout=timeout)
            except subprocess.TimeoutExpired as exc:
                raise t.SQLError(f"timed out after {timeout}s") from exc
            if p.returncode:
                raise t.SQLError(t.error_text(p.stderr or p.stdout or "failed"))
            return p.stdout.strip()
    script = pv._script(*_local_psql(node, db), "run_sql")  # noqa: SLF001
    return t.ssh_exec(node.host, script, user=node.ssh_user, key=t._key_for(node),  # noqa: SLF001
                      timeout=timeout, input=sql).out


def own_settings_file(node: Node) -> str:
    """Give postgresql.auto.conf back to PostgreSQL's own user.

    Edited as root, or restored from a copy, it can end up belonging to
    root. PostgreSQL then can not save a setting any more. Only the
    owner changes, to that of the data directory.
    """
    fix = ('f="$d/postgresql.auto.conf"; [ -f "$f" ] && [ ! -L "$f" ] || exit 0; '
           '[ "$(stat -c %u "$f")" = "$(stat -c %u "$d")" ] && exit 0; '
           'chown --reference="$d" "$f" && echo fixed')
    head = _local_psql(node, "postgres")
    ask = "d=$(echo 'SHOW data_directory' | run_sql 2>/dev/null)"
    if node.is_service:
        lines = [*head, ask, f'docker exec -u root "$c" sh -c {shlex.quote("d=$1; " + fix)} '
                 'sh "$d"']
    else:
        lines = [*head, ask, fix]
    return t.ssh_exec(node.host, pv._script(*lines), user=node.ssh_user,  # noqa: SLF001
                      key=t._key_for(node), timeout=30).out.strip()  # noqa: SLF001


def _sql_super(node: Node) -> bool:
    return any(_is_super(node, a) for a in
               ([False, True] if node.admin_user else [False]))


def runtime_steps(nodes: list[Node]) -> list[pv.Step]:
    """First steps of a plan that works on these servers: correct a node
    that turns out to run in Docker, so the steps after it reach it."""
    out = []
    for n in nodes:
        found = runtimes.find(n)
        if found:
            out.append(pv.Step(
                f"find PostgreSQL on {n.name}",
                f"it runs in {runtimes.words(found)}, which was not recorded; "
                "save that here (nothing on the server changes)",
                local=lambda n=n, f=found: runtimes.record(n, f)))
    return out


def _ssh_ok(node: Node) -> bool:
    try:
        return t.ssh_reachable(node.host, user=node.ssh_user, key=t._key_for(node))  # noqa: SLF001
    except t.SSHError:
        return False


# ---------------------------------------------------------------------------
# Is query tracking on?
# ---------------------------------------------------------------------------

DATABASES_SQL = ("SELECT datname AS name, pg_database_size(oid) AS bytes "
                 "FROM pg_database WHERE datallowconn AND NOT datistemplate "
                 "ORDER BY pg_database_size(oid) DESC")

NODE_STATE_SQL = f"""
SELECT current_setting('server_version_num')::int AS version,
       pg_is_in_recovery() AS replica,
       current_setting('shared_preload_libraries') AS preload,
       (SELECT source FROM pg_settings WHERE name = 'shared_preload_libraries') AS source,
       current_setting('{EXT}.track_utility', true) AS utility,
       EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = '{EXT}') AS available,
       (SELECT n.nspname FROM pg_extension e JOIN pg_namespace n
          ON n.oid = e.extnamespace WHERE e.extname = '{EXT}') AS schema"""


def databases(primary: Node) -> list[dict]:
    """The databases that hold data (`postgres` only when it is alone)."""
    rows = _rows(primary, DATABASES_SQL)
    apps = [r for r in rows if r["name"] != "postgres"]
    return apps or rows


def _libraries(setting: str) -> list[str]:
    return [x.strip().strip('"') for x in (setting or "").split(",") if x.strip()]


def _helper_ready(node: Node, db: str) -> bool:
    r = t.try_query(_dsn(node, db), (
        f"SELECT has_function_privilege(p.oid, 'EXECUTE') FROM pg_proc p "
        f"JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = '{HELPER}' "
        "AND p.proname IN ('column_stats', 'sequence_usage') "
        f"AND has_schema_privilege(n.oid, 'USAGE')"), timeout=15)
    return bool(r is not None and len(r.rows) == 2
                and all(x[0] == "t" for x in r.rows))


def tracking(cluster: Cluster) -> dict:
    """Per node: is the library loaded; per database: is the helper there."""
    primary = cluster.primary_node
    nodes, problems = [], []
    schema = None
    for n in cluster.nodes:
        if n.name in (cluster.fenced or []):
            continue
        row = {"name": n.name, "primary": n.name == primary.name,
               "reachable": True}
        try:
            st = _rows(n, NODE_STATE_SQL, limit=8)[0]
        except (t.SQLError, IndexError) as exc:
            nodes.append(row | {"reachable": False, "error": str(exc)[:200]})
            continue
        row |= {"loaded": EXT in _libraries(st["preload"]),
                "available": st["available"], "preload": st["preload"],
                "fixed": st["source"] == "command line",
                "utility": st["utility"],
                "version": st["version"]}
        if n.name == primary.name:
            schema = st["schema"]
        nodes.append(row)
    dbs = []
    up = next((x for x in nodes if x["primary"]), None)
    if up and up["reachable"]:
        dbs = [d | {"ready": _helper_ready(primary, d["name"])}
               for d in databases(primary)]
    else:
        problems.append(f"{primary.name} does not answer")
    alive = [x for x in nodes if x["reachable"]]
    loaded = [x for x in alive if x["loaded"]]
    if not alive or problems:
        state = "unknown"
    elif up["loaded"] and schema and dbs and all(d["ready"] for d in dbs):
        state = "on" if len(loaded) == len(alive) else "partial"
    elif up["loaded"]:
        state = "finish"        # no restart needed any more
    else:
        state = "off"
    return {"state": state, "schema": schema, "nodes": nodes, "databases": dbs,
            # These still record statements that can hold a password.
            "unfinished": [x["name"] for x in loaded if x["utility"] == "on"],
            "problems": problems}


# ---------------------------------------------------------------------------
# Turning it on
# ---------------------------------------------------------------------------

def _helper_sql(readers: list[str]) -> str:
    grants = "\n".join(
        f"GRANT USAGE ON SCHEMA {HELPER} TO {advisor.q(r)};\n"
        f"GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA {HELPER} TO {advisor.q(r)};"
        for r in readers)
    return f"""
DO $do$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_namespace n JOIN pg_roles r ON r.oid = n.nspowner
             WHERE n.nspname = '{HELPER}' AND NOT r.rolsuper) THEN
    RAISE EXCEPTION 'the schema {HELPER} belongs to someone else; rename it first';
  END IF;
END $do$;
CREATE SCHEMA IF NOT EXISTS {HELPER};
REVOKE ALL ON SCHEMA {HELPER} FROM PUBLIC;
COMMENT ON SCHEMA {HELPER} IS 'HA Control: helpers for index advice. They return statistics, never data.';
CREATE OR REPLACE FUNCTION {HELPER}.column_stats()
RETURNS TABLE (relid oid, attname name, n_distinct real, null_frac real, avg_width int)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
  SELECT s.starelid, a.attname, s.stadistinct, s.stanullfrac, s.stawidth
  FROM pg_catalog.pg_statistic s
  JOIN pg_catalog.pg_attribute a ON a.attrelid = s.starelid AND a.attnum = s.staattnum
  JOIN pg_catalog.pg_class c ON c.oid = s.starelid
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE NOT s.stainherit AND NOT a.attisdropped
    AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
$fn$;
CREATE OR REPLACE FUNCTION {HELPER}.sequence_usage()
RETURNS TABLE (nspname name, relname name, attname name, typname name,
               last_value bigint, max_value bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
  SELECT n.nspname, c.relname, a.attname, ty.typname,
         pg_catalog.pg_sequence_last_value(s.seqrelid::regclass),
         LEAST(s.seqmax, CASE ty.typname WHEN 'int2' THEN 32767
               WHEN 'int4' THEN 2147483647 ELSE s.seqmax END)
  FROM pg_catalog.pg_sequence s
  JOIN pg_catalog.pg_depend d ON d.objid = s.seqrelid AND d.classid = 'pg_class'::regclass
       AND d.refclassid = 'pg_class'::regclass AND d.deptype IN ('a', 'i')
  JOIN pg_catalog.pg_attribute a ON a.attrelid = d.refobjid AND a.attnum = d.refobjsubid
  JOIN pg_catalog.pg_type ty ON ty.oid = a.atttypid
  JOIN pg_catalog.pg_class c ON c.oid = d.refobjid
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
$fn$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA {HELPER} FROM PUBLIC;
{grants}
"""


def _alter_system(settings: dict[str, str | list[str]]) -> str:
    """ALTER SYSTEM statements. A list setting has to be given as separate
    literals: one quoted 'a,b' would be read as a single library name."""
    out = []
    for k, val in settings.items():
        if not all(c.isalnum() or c in "_." for c in k):
            raise PerfError(f"refusing to set {k!r}")
        items = val if isinstance(val, list) else [val]
        out.append(f"ALTER SYSTEM SET {k} = " + ", ".join(
            "'" + x.replace("'", "''") + "'" for x in items) + ";")
    return "\n".join(out) + "\n"


def configure_script(node: Node, restart: bool) -> str:
    """Apply ALTER SYSTEM (stdin) and restart or reload that one cluster.

    postgresql.auto.conf is copied first. If PostgreSQL does not come
    back, the copy is put back and it is started again as it was.
    """
    if node.is_service:
        svc = v.service(node.service or "")
        head = [*_local_psql(node, "postgres"),
                "d=$(echo 'SHOW data_directory' | run_sql)",
                'docker exec -u postgres "$c" cp -p "$d/postgresql.auto.conf" '
                '"$d/postgresql.auto.conf.ha-control.bak"',
                "run_sql"]
        if not restart:
            return pv._script(*head, "echo 'SELECT pg_reload_conf()' | run_sql >/dev/null",  # noqa: SLF001
                              "echo reloaded")
        ready = ('ok=; for i in $(seq 1 60); do docker exec -u postgres "$c" sh -c '
                 + shlex.quote(_IN_PORT + "exec pg_isready -q") + " && "
                 "{ ok=1; break; }; sleep 1; done")
        if node.runtime_kind == "swarm":
            return pv._script(  # noqa: SLF001
                *head, f"docker service update --force --detach=false {svc} >/dev/null",
                f"c=$({node.container_query()})", ready,
                '[ -n "$ok" ] || { echo "PostgreSQL did not come back; see '
                f'docker service logs {svc}" >&2; exit 5; }}', "echo restarted")
        return pv._script(  # noqa: SLF001
            *head, 'docker restart -t 60 "$c" >/dev/null || true', ready,
            'if [ -z "$ok" ]; then',
            '  tmp=$(mktemp); docker cp -a "$c:$d/postgresql.auto.conf.ha-control.bak" "$tmp"',
            '  docker stop -t 30 "$c" >/dev/null || true',
            '  docker cp -a "$tmp" "$c:$d/postgresql.auto.conf"; rm -f "$tmp"',
            '  docker start "$c" >/dev/null',
            '  echo "PostgreSQL did not start with the new settings; the old ones '
            'are back" >&2; exit 5',
            "fi", "echo restarted")
    from .replication import _locate
    head = [*_locate(node.port), *_local_psql(node, "postgres"),
            'cp -p "$data/postgresql.auto.conf" "$data/postgresql.auto.conf.ha-control.bak"',
            "run_sql"]
    if not restart:
        return pv._script(*head, "echo 'SELECT pg_reload_conf()' | run_sql >/dev/null",  # noqa: SLF001
                          "echo reloaded")
    return pv._script(  # noqa: SLF001
        *head,
        "bounce() {",
        '  if [ -d /run/systemd/system ]; then systemctl restart "postgresql@$ver-$name"',
        '  else pg_ctlcluster "$ver" "$name" restart -m fast; fi',
        f"  runuser -u postgres -- pg_isready -q -t 60 -p {v.port(node.port)}",
        "}",
        "if ! out=$(bounce 2>&1); then",
        '  cp -p "$data/postgresql.auto.conf.ha-control.bak" "$data/postgresql.auto.conf"',
        "  bounce >/dev/null 2>&1 || true",
        '  echo "PostgreSQL did not start with the new settings; the old ones are '
        'back. $(echo "$out" | grep -m1 FATAL || true)" >&2; exit 5',
        "fi", 'echo "restarted $ver/$name"')


def _wait_up(cluster: Cluster, node: Node, wait: int = 90) -> str:
    deadline = time.time() + wait
    primary = cluster.primary_node
    while True:
        r = t.try_query(_dsn(node), "SELECT pg_is_in_recovery()", timeout=8)
        if r is not None and r.rows:
            if node.name == primary.name:
                return f"{node.name} accepts writes again"
            s = t.try_query(primary.dsn(), (
                "SELECT 1 FROM pg_stat_replication WHERE state = 'streaming' AND "
                f"application_name = '{v.node_name(node.name)}'"), timeout=8)
            if s is None or s.rows:
                return f"{node.name} is streaming again"
            total = t.try_query(primary.dsn(), "SELECT count(*) FROM "
                                "pg_stat_replication WHERE state = 'streaming'",
                                timeout=8)
            # A replica built elsewhere can stream under another name.
            if total is not None and int(total.rows[0][0]) >= len(
                    [n for n in cluster.replicas if n.name not in (cluster.fenced or [])]):
                return f"{node.name} is streaming again"
        if time.time() > deadline:
            raise PerfError(f"{node.name} did not come back to normal within {wait}s. "
                            "Nothing else was changed")
        time.sleep(1.5)


def _configure_step(cluster: Cluster, node: Node, name: str, text: str,
                    settings: dict, restart: bool) -> pv.Step:
    def go() -> str:
        out = t.ssh_exec(node.host, configure_script(node, restart),
                         user=node.ssh_user, key=t._key_for(node), timeout=300,  # noqa: SLF001
                         input=_alter_system(settings)).out
        if restart:
            out = _wait_up(cluster, node)
        return out.splitlines()[-1] if out else "done"
    return pv.Step(name, text, local=go, target=node)


def _restart_order(cluster: Cluster) -> list[Node]:
    alive = [n for n in cluster.nodes if n.name not in (cluster.fenced or [])]
    return sorted(alive, key=lambda n: n.name == cluster.primary)


def readers(cluster: Cluster) -> list[str]:
    p = cluster.primary_node
    return list(dict.fromkeys(x for x in (p.superuser, p.admin_user) if x))


def plan_enable(cluster: Cluster) -> pv.Plan:
    st = tracking(cluster)
    if st["problems"]:
        raise PerfError("; ".join(st["problems"]))
    if st["state"] == "on" and not st["unfinished"]:
        raise PerfError("query tracking is already on")
    down = [x["name"] for x in st["nodes"] if not x["reachable"]]
    if down:
        raise PerfError(f"{', '.join(down)} does not answer. Bring every server back "
                        "first, so that they all end up with the same settings")
    primary = cluster.primary_node
    p = pv.Plan(node=primary.name, host=primary.host,
                version=int(cluster.pg_version or 0), role="query tracking")
    by_name = {x["name"]: x for x in st["nodes"]}
    todo = [n for n in _restart_order(cluster) if not by_name[n.name]["loaded"]]
    for n in todo:
        info = by_name[n.name]
        if not info["available"]:
            raise PerfError(
                f"{n.name}'s PostgreSQL does not include {EXT}. On Debian and Ubuntu "
                "it comes with the postgresql package from apt.postgresql.org; "
                "install that first")
        if info["fixed"]:
            raise PerfError(
                f"on {n.name}, shared_preload_libraries is set on the start command "
                "(the container's command line), which wins over anything set from "
                f"here. Add {EXT} to it there, redeploy, and come back")
    no_ssh = [n.name for n in todo if not _ssh_ok(n)]
    if no_ssh:
        raise PerfError(
            f"PostgreSQL has to restart once on {', '.join(no_ssh)}, and this console "
            "cannot reach it over SSH to do that. Connect the server on the "
            "Architecture page first. Or do it by hand: run ALTER SYSTEM SET "
            "shared_preload_libraries = "
            + ", ".join(f"'{x}'" for x in
                        [*_libraries(by_name[no_ssh[0]]["preload"]), EXT])
            + "; as a superuser, restart PostgreSQL there, and come back")
    # A server whose library is loaded by now has the setting on by default.
    private = [n for n in _restart_order(cluster)
               if by_name[n.name].get("utility") != "off"]
    p.steps += runtime_steps([n for n in _restart_order(cluster) if n in todo
                              or (n in private and not _sql_super(n))])
    for n in todo:
        libs = [*_libraries(by_name[n.name]["preload"]), EXT]
        p.steps.append(_configure_step(
            cluster, n, f"load on {n.name}",
            f"load {EXT} on {n.name} and restart PostgreSQL there"
            + (" (a few seconds without the database)" if n.name == primary.name
               else " (it catches up by itself)"),
            {"shared_preload_libraries": libs}, True))
    if any(n.name == primary.name for n in todo):
        p.warnings.append("applications lose their connection for a few seconds when "
                          f"{primary.name} restarts; pick a quiet moment")

    def extension() -> str:
        if st["schema"] is None:
            run_super(primary, "postgres",
                      f"CREATE EXTENSION IF NOT EXISTS {EXT} SCHEMA public;")
        else:
            run_super(primary, "postgres", f"ALTER EXTENSION {EXT} UPDATE;")
        return "ready"

    refused: set[str] = set()

    def hide_passwords(n: Node) -> str:
        # Statements like ALTER ROLE ... PASSWORD must never be recorded.
        sql = _alter_system({f"{EXT}.track_utility": "off"}) + "SELECT pg_reload_conf();\n"
        try:
            try:
                run_super(n, "postgres", sql)
            except (t.SQLError, t.SSHError) as exc:
                if not ("postgresql.auto.conf" in str(exc)
                        and "Permission denied" in str(exc)
                        and own_settings_file(n) == "fixed"):
                    raise
                run_super(n, "postgres", sql)
        except (t.SQLError, t.SSHError) as exc:
            refused.add(n.name)
            raise Unfinished(
                f"this setting could not be saved on {n.name}. Its queries are "
                "recorded and the page works, but a password change made there "
                f"could be recorded too. The server said: {_reason(exc)}") from exc
        return "done"
    if st["state"] != "on":
        p.steps.append(pv.Step(
            "query statistics", f"create {EXT} in the postgres database, where the "
            "counts are read from", local=extension))
    for n in private:
        p.steps.append(pv.Step(
            f"keep passwords out on {n.name}", "leave statements that can hold a "
            "password out of the recording", local=lambda n=n: hide_passwords(n)))
    for d in st["databases"]:
        if d["ready"]:
            continue
        p.steps.append(pv.Step(
            f"read access in {d['name']}",
            f"let {' and '.join(readers(cluster))} read column statistics in "
            f"{d['name']} (counts and widths, never the data itself)",
            local=lambda db=d["name"]: run_super(
                primary, db, _helper_sql(readers(cluster))) or "ready"))

    def verify() -> str:
        time.sleep(1)
        end = time.time() + 20
        while True:     # replicas receive the extension a moment later
            now = tracking(cluster)
            if now["state"] == "on" and not now["unfinished"]:
                return "every server is recording its queries"
            if time.time() > end or (now["state"] == "on"
                                     and set(now["unfinished"]) <= refused):
                if now["state"] == "on":
                    raise Unfinished(
                        "every server is recording its queries, and "
                        f"{', '.join(now['unfinished'])} still has one setting left")
                raise PerfError(f"query tracking is {now['state']}, not on")
            time.sleep(2)
    p.steps.append(pv.Step("verify", "check that every server records its queries",
                           changes=False, local=verify))
    return p


def _reason(exc: Exception) -> str:
    """What went wrong, without the wrapping, and in words where we know."""
    text = " ".join(str(exc).split())
    if "user postgres does not exist" in text:
        return ("there is no postgres user on it, so PostgreSQL probably runs in a "
                "container we could not find")
    if "ALTER SYSTEM is not allowed" in text:
        return ("this server does not accept settings from here (allow_alter_system is "
                f"off). Add -c {EXT}.track_utility=off to PostgreSQL's start command "
                "and redeploy it")
    if "permission denied to set parameter" in text:
        return ("the login we could use there is not an administrator (superuser), and "
                "only one of those may change this")
    return text[:400]


def execute(p: pv.Plan, log=print, progress=None) -> dict:
    """Run a plan whose steps are all local callables.

    `Unfinished` marks its step and carries on; anything else stops the
    run. A run in which nothing worked is a failure, not a warning.
    """
    done, left = [], []
    for i, step in enumerate(p.steps, 1):
        log(f"[{i}/{len(p.steps)}] {step.name}: {step.description}")
        started = time.time()
        if progress:
            progress(step.name, "running", step.description, None)
            # A long step can say how far it is.
            p.say = lambda text, name=step.name: progress(name, "running", text, None)
        try:
            out = step.local()
        except Unfinished as exc:
            left.append(str(exc))
            if progress:
                progress(step.name, "warn", str(exc)[:600],
                         round(time.time() - started, 1))
            continue
        except Exception as exc:
            if progress:
                progress(step.name, "failed", str(exc)[:300],
                         round(time.time() - started, 1))
            raise PerfError(f"stopped at \"{step.name}\": {exc}") from exc
        if progress:
            progress(step.name, "ok", out if isinstance(out, str) else "",
                     round(time.time() - started, 1))
        done.append(step.name)
    if left and not done:
        raise PerfError(left[0])
    return {"status": "ok", "steps": done, "unfinished": left}


# ---------------------------------------------------------------------------
# Query statistics
# ---------------------------------------------------------------------------

_ROWS_ONLY = (r"s.query ~* '^[\s(]*(/\*.*?\*/[\s(]*)*"
              r"(select|insert|update|delete|merge|with|values|table)\M'")


def _statements(node: Node, schema: str, limit: int = QUERY_LIMIT,
                where: str = "") -> list[dict]:
    """The statements a node spent most time on, from its own counters."""
    return _rows(node, f"""
SELECT s.queryid::text AS qid, d.datname AS db, r.rolname AS login,
       left(s.query, {TEXT_LIMIT}) AS query, length(s.query) > {TEXT_LIMIT} AS truncated,
       s.calls, s.total_exec_time AS total_ms, s.rows,
       s.shared_blks_hit AS hit, s.shared_blks_read AS read
FROM {advisor.q(schema)}.{EXT} s
JOIN pg_database d ON d.oid = s.dbid
LEFT JOIN pg_roles r ON r.oid = s.userid
WHERE s.queryid IS NOT NULL AND coalesce(r.rolname, '') NOT IN
      ('ha_monitor', 'ha_admin', 'ha_logical', 'replicator')
  AND s.query !~* '(pg_catalog|information_schema|pg_stat|pg_class|pg_attribute|{HELPER})'
  AND {_ROWS_ONLY} {where}
ORDER BY s.total_exec_time DESC LIMIT {int(limit)}""")


def merge_statements(per_node: dict[str, list[dict]]) -> list[dict]:
    """Add up the same statement across nodes (and logins). A physical
    replica gives a statement the same id, and PgDog sends reads there."""
    out: dict[tuple, dict] = {}
    for node, rows in per_node.items():
        for r in rows:
            m = out.get((r["db"], r["qid"]))
            if m is None:
                m = out[(r["db"], r["qid"])] = {
                    "qid": r["qid"], "db": r["db"], "query": r["query"],
                    "truncated": r["truncated"], "logins": [], "nodes": [],
                    "calls": 0, "total_ms": 0.0, "rows": 0, "hit": 0, "read": 0}
            for k in ("calls", "total_ms", "rows", "hit", "read"):
                m[k] += r[k] or 0
            if r["login"] and r["login"] not in m["logins"]:
                m["logins"].append(r["login"])
            if node not in m["nodes"]:
                m["nodes"].append(node)
    for m in out.values():
        m["mean_ms"] = m["total_ms"] / max(m["calls"], 1)
    return sorted(out.values(), key=lambda m: -m["total_ms"])


def _live_nodes(cluster: Cluster) -> list[Node]:
    return [n for n in cluster.nodes if n.name not in (cluster.fenced or [])]


def statements(cluster: Cluster, schema: str, db: str | None = None) -> tuple[list[dict], list[str]]:
    where = "" if db is None else "AND d.datname = '" + db.replace("'", "''") + "'"
    per, failed = {}, []
    for n in _live_nodes(cluster):
        try:
            per[n.name] = _statements(n, schema, where=where)
        except (t.SQLError, ValueError):
            failed.append(n.name)
    return merge_statements(per), failed


# ---------------------------------------------------------------------------
# The facts about one database
# ---------------------------------------------------------------------------

_USER_NS = ("n.nspname NOT IN ('pg_catalog', 'information_schema', "
            f"'pg_toast', '{HELPER}') AND n.nspname !~ '^pg_(temp|toast_temp)_'")

TABLES_SQL = f"""
SELECT c.oid::bigint AS oid, n.nspname AS schema, c.relname AS name, c.relkind,
       CASE WHEN c.reltuples < 0 THEN NULL ELSE c.reltuples END AS rows,
       c.relispartition AS is_partition,
       pg_total_relation_size(c.oid) AS bytes, pg_relation_size(c.oid) AS heap_bytes,
       pg_indexes_size(c.oid) AS index_bytes,
       coalesce(s.seq_scan, 0) AS seq_scan, coalesce(s.idx_scan, 0) AS idx_scan,
       coalesce(s.n_tup_ins, 0) AS inserts, coalesce(s.n_tup_upd, 0) AS updates,
       coalesce(s.n_tup_del, 0) AS deletes, coalesce(s.n_live_tup, 0) AS live,
       coalesce(s.n_dead_tup, 0) AS dead, coalesce(s.n_mod_since_analyze, 0) AS modified,
       to_char(greatest(s.last_vacuum, s.last_autovacuum), 'YYYY-MM-DD HH24:MI') AS last_vacuum,
       to_char(greatest(s.last_analyze, s.last_autoanalyze), 'YYYY-MM-DD HH24:MI') AS last_analyze,
       CASE WHEN c.relkind IN ('r', 'm') THEN age(c.relfrozenxid)::bigint ELSE 0 END AS xid_age
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
LEFT JOIN pg_stat_all_tables s ON s.relid = c.oid
WHERE c.relkind IN ('r', 'p', 'm') AND {_USER_NS}
ORDER BY pg_total_relation_size(c.oid) DESC LIMIT 2000"""

COLUMNS_SQL = f"""
SELECT a.attrelid::bigint AS oid, a.attname AS name, ty.typname AS type,
       ty.typcategory AS category
FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
JOIN pg_namespace n ON n.oid = c.relnamespace JOIN pg_type ty ON ty.oid = a.atttypid
WHERE a.attnum > 0 AND NOT a.attisdropped AND c.relkind IN ('r', 'p') AND {_USER_NS}
ORDER BY a.attrelid, a.attnum"""

INDEXES_SQL = f"""
SELECT i.indexrelid::bigint AS oid, i.indrelid::bigint AS "table", ic.relname AS name,
       am.amname AS am, i.indisunique AS unique, i.indisprimary AS primary,
       i.indisvalid AS valid, i.indisreplident AS replica_identity,
       i.indpred IS NOT NULL AS partial, i.indexprs IS NOT NULL AS expression,
       EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conindid = i.indexrelid
               AND k.contype IN ('p', 'u', 'x', 'f')) AS constraint,
       EXISTS (SELECT 1 FROM pg_stat_progress_create_index b
               WHERE b.index_relid = i.indexrelid) AS building,
       ARRAY(SELECT a.attname FROM unnest(i.indkey) WITH ORDINALITY k(num, ord)
             JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.num
             WHERE k.ord <= i.indnkeyatts ORDER BY k.ord) AS columns,
       pg_get_expr(i.indpred, i.indrelid) AS predicate,
       (i.indcollation::oid[])::bigint[] AS collations,
       (i.indclass::oid[])::bigint[] AS opclasses, i.indoption::int[] AS options,
       i.indnatts > i.indnkeyatts AS includes,
       pg_relation_size(i.indexrelid) AS bytes, coalesce(s.idx_scan, 0) AS scans,
       pg_get_indexdef(i.indexrelid) AS definition
FROM pg_index i JOIN pg_class ic ON ic.oid = i.indexrelid
JOIN pg_class c ON c.oid = i.indrelid JOIN pg_namespace n ON n.oid = c.relnamespace
JOIN pg_am am ON am.oid = ic.relam
LEFT JOIN pg_stat_all_indexes s ON s.indexrelid = i.indexrelid
WHERE c.relkind IN ('r', 'm') AND {_USER_NS}"""

FKEYS_SQL = f"""
SELECT k.conname AS name, k.conrelid::bigint AS "table", k.confrelid::bigint AS parent,
       ARRAY(SELECT a.attname FROM unnest(k.conkey) WITH ORDINALITY x(num, ord)
             JOIN pg_attribute a ON a.attrelid = k.conrelid AND a.attnum = x.num
             ORDER BY x.ord) AS columns
FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE k.contype = 'f' AND k.conparentid = 0 AND {_USER_NS}"""

SCANS_SQL = ("SELECT indexrelid::bigint AS oid, idx_scan AS scans "
             "FROM pg_stat_user_indexes")
TABLE_READS_SQL = ("SELECT relid::bigint AS oid, seq_scan, coalesce(idx_scan, 0) "
                   "AS idx_scan FROM pg_stat_user_tables")

DB_SQL = """
SELECT pg_database_size(datname) AS bytes, numbackends AS connections,
       xact_commit + xact_rollback AS xacts, blks_hit AS hit, blks_read AS read,
       deadlocks, temp_bytes,
       extract(epoch FROM now() - coalesce(stats_reset, pg_postmaster_start_time()))
         / 86400 AS days
FROM pg_stat_database WHERE datname = current_database()"""

SETTINGS_SQL = """
SELECT name, CASE unit WHEN '8kB' THEN setting::bigint * 8192
                       WHEN 'kB' THEN setting::bigint * 1024
                       WHEN 'MB' THEN setting::bigint * 1048576
                       ELSE setting::bigint END AS value,
       source = 'command line' AS fixed
FROM pg_settings WHERE name IN ('shared_buffers', 'effective_cache_size', 'work_mem',
  'maintenance_work_mem', 'max_connections')"""


def collect(cluster: Cluster, db: str, state: dict,
            past: "Collector | None" = None) -> dict:
    """Everything the advisor needs about one database. Read-only.

    PostgreSQL's counters are totals since they were last reset. `past`,
    our own history, tells what of that is still going on.
    """
    primary = cluster.primary_node
    tables = {r["oid"]: r | {"columns": {}} for r in _rows(primary, TABLES_SQL, db)}
    for c in _rows(primary, COLUMNS_SQL, db):
        if c["oid"] in tables:
            tables[c["oid"]]["columns"][c["name"]] = {"type": c["type"],
                                                      "category": c["category"]}
    indexes: dict[int, list[dict]] = {}
    flat: dict[int, dict] = {}
    for ix in _rows(primary, INDEXES_SQL, db):
        # Extra stored columns make it more than its key; never call such
        # an index a duplicate or a stand-in.
        ix["partial"] = ix["partial"] or ix["includes"]
        indexes.setdefault(ix["table"], []).append(ix)
        flat[ix["oid"]] = ix
    info = _rows(primary, DB_SQL, db)[0]
    days = info["days"]
    missing = []
    for n in _live_nodes(cluster):
        if n.name == primary.name:
            continue
        try:
            for r in _rows(n, SCANS_SQL, db):
                if r["oid"] in flat:
                    flat[r["oid"]]["scans"] += r["scans"] or 0
            for r in _rows(n, TABLE_READS_SQL, db):
                if r["oid"] in tables:
                    tables[r["oid"]]["seq_scan"] += r["seq_scan"] or 0
                    tables[r["oid"]]["idx_scan"] += r["idx_scan"] or 0
            other = _rows(n, DB_SQL, db)[0]
            days = min(days, other["days"])
            info["hit"] += other["hit"]
            info["read"] += other["read"]
        except (t.SQLError, IndexError):
            missing.append(n.name)
    facts = {
        "tables": tables, "indexes": indexes,
        "foreign_keys": _rows(primary, FKEYS_SQL, db), "info": info,
        "stats_days": days, "nodes_missing": missing,
        "queries": [], "column_stats": {}, "sequences": [],
        "cache_hit": (info["hit"] / (info["hit"] + info["read"])
                      if info["hit"] + info["read"] > 1000 else None)}
    if next((d["ready"] for d in state["databases"] if d["name"] == db), False):
        for r in _rows(primary, "SELECT relid::bigint AS oid, attname AS name, n_distinct, "
                       f"null_frac, avg_width FROM {HELPER}.column_stats()", db):
            facts["column_stats"].setdefault(r["oid"], {})[r["name"]] = r
        facts["sequences"] = _rows(
            primary, 'SELECT nspname AS schema, relname AS "table", attname AS column, '
            'typname AS type, last_value AS last, max_value AS "limit" '
            f"FROM {HELPER}.sequence_usage() WHERE last_value IS NOT NULL", db)
    if state["schema"] and state["state"] in ("on", "partial", "finish"):
        facts["queries"], _ = statements(cluster, state["schema"], db)
    if past is not None:
        facts["recent"] = past.recent(db)
        facts["index_seen"] = past.index_seen(db, flat.values())
    return facts


def _memory(cluster: Cluster) -> tuple[int | None, int, bool]:
    """The smallest server's memory, the most clusters on one server, and
    whether any of it is capped by a container."""
    sizes, shares = [], 1
    for n in _live_nodes(cluster):
        if n.is_service:
            return None, 1, True        # a container's limit is not ours to guess
        m = serverstatus.memory_usage(n, deadline=time.monotonic() + 10)
        if not m.get("available") or not m.get("total_kb"):
            return None, 1, False
        sizes.append(int(m["total_kb"]) * 1024)
        shares = max(shares, sum(1 for x in cluster.nodes if x.host == n.host))
    return (min(sizes) if sizes else None), shares, False


def server_findings(cluster: Cluster, cache_hit: float | None) -> list[advisor.Finding]:
    primary = cluster.primary_node
    rows = _rows(primary, SETTINGS_SQL)
    fixed = {r["name"] for r in rows if r["fixed"]}
    memory, shares, _ = _memory(cluster)
    out = advisor.settings({"settings": {r["name"]: r["value"] for r in rows},
                            "cache_hit": cache_hit}, memory, shares)
    # What the start command sets cannot be changed from here.
    return [f for f in out if not fixed & set(f.target["settings"])]


def report(cluster: Cluster, db: str | None, window: str = "all",
           db_history: "Collector | None" = None) -> dict:
    """The Performance page for one database."""
    if cluster.is_empty:
        raise PerfError("there are no servers yet")
    state = tracking(cluster)
    if state["state"] == "unknown":
        raise PerfError("; ".join(state["problems"]) or "no server answers")
    names = [d["name"] for d in state["databases"]]
    if db is None:
        db = names[0]
    if db not in names:
        raise PerfError(f"there is no database named {db!r}")
    facts = collect(cluster, db, state, db_history)
    findings = advisor.advise(db, facts)
    try:
        findings += server_findings(cluster, facts["cache_hit"])
    except (t.SQLError, t.SSHError, KeyError):
        pass
    findings = advisor.order(findings)
    queries = facts["queries"]
    since = None
    if window != "all" and db_history is not None:
        queries, since = db_history.window(db, window)
    total = sum(x["total_ms"] for x in queries)
    problems = issues.group(queries)
    tables = sorted(facts["tables"].values(), key=lambda x: -x["bytes"])[:50]
    info = facts["info"]
    return {
        "db": db, "databases": state["databases"], "tracking": state,
        "window": window, "since": since,
        "summary": {
            "bytes": info["bytes"], "connections": info["connections"],
            "cache_hit": facts["cache_hit"], "deadlocks": info["deadlocks"],
            "days": round(facts["stats_days"], 1),
            "now": sum(f.level == "now" for f in findings),
            "soon": sum(f.level == "soon" for f in findings),
            "ideas": sum(f.level == "idea" for f in findings)},
        "findings": [f.view() for f in findings],
        "queries": [issues.view(x, total) for x in problems[:QUERY_SHOWN]],
        "nodes_missing": facts["nodes_missing"],
        "held": facts.get("held") or [],
        "tables": [{"name": advisor.human(x["schema"], x["name"]),
                    "bytes": x["bytes"], "index_bytes": x["index_bytes"],
                    "rows": x["rows"], "dead": x["dead"],
                    "indexes": len(facts["indexes"].get(x["oid"], [])),
                    "last_vacuum": x["last_vacuum"]} for x in tables]}


# ---------------------------------------------------------------------------
# Applying a recommendation
# ---------------------------------------------------------------------------

def current(cluster: Cluster, db: str,
            past: "Collector | None" = None) -> list[advisor.Finding]:
    """Every recommendation, from the database as it is now."""
    state = tracking(cluster)
    if db not in [d["name"] for d in state["databases"]]:
        raise PerfError(f"there is no database named {db!r}")
    facts = collect(cluster, db, state, past)
    found = advisor.advise(db, facts)
    try:
        found += server_findings(cluster, facts["cache_hit"])
    except (t.SQLError, t.SSHError, KeyError):
        pass
    return found


def find(cluster: Cluster, db: str, fid: str,
         past: "Collector | None" = None) -> advisor.Finding:
    """The recommendation, worked out again from the database as it is now."""
    for f in current(cluster, db, past):
        if f.id == fid:
            if f.action is None:
                raise PerfError("this one is a guide to follow by hand")
            return f
    raise PerfError("this recommendation no longer applies; the page shows the "
                    "current ones")


def confirm_text(cluster: Cluster, f: advisor.Finding) -> str | None:
    want = (f.action or {}).get("confirm")
    return cluster.primary if want == "primary" else want


def _free_bytes(node: Node) -> int | None:
    """Free space where the data directory is (which may be its own disk)."""
    r = t.try_query(_dsn(node), "SHOW data_directory", timeout=10)
    if r is None or not r.rows:
        return None
    path = shlex.quote(r.rows[0][0])
    try:
        if node.is_service:
            cmd = (f"docker exec \"$({node.container_query()})\" df -Pk {path} | tail -1")
        else:
            cmd = f"df -Pk {path} | tail -1"
        out = t.ssh_exec(node.host, cmd, user=node.ssh_user, key=t._key_for(node),  # noqa: SLF001
                         timeout=15).out
        return int(out.split()[3]) * 1024
    except (t.SSHError, IndexError, ValueError):
        return None


def plan_apply(cluster: Cluster, f: advisor.Finding) -> pv.Plan:
    primary = cluster.primary_node
    p = pv.Plan(node=primary.name, host=primary.host,
                version=int(cluster.pg_version or 0), role=f.kind)
    if "index" in f.target:
        schema, name = f.target["index"]

        def space() -> str:
            free = _free_bytes(primary)
            if free is None:
                return "free disk space is unknown; continuing"
            # The build needs room for a sorted copy as well.
            if free < f.target["bytes"] * 3 + 1024 ** 3:
                raise PerfError(f"only {advisor.size(free)} of disk is free on "
                                f"{primary.name}")
            return f"{advisor.size(free)} free"

        def build() -> str:
            try:
                run_super(primary, f.db, "SET lock_timeout = 0;\n" + f.sql[0] + "\n",
                          timeout=12 * 3600)
            except Exception:
                # A failed concurrent build leaves an unusable index behind.
                qn = advisor.full(schema, name).replace("'", "''")
                try:
                    bad = run_super(primary, f.db, (
                        "SELECT 1 FROM pg_index WHERE NOT indisvalid AND "
                        f"indexrelid = to_regclass('{qn}');\n"))
                    if bad.strip() == "1":
                        run_super(primary, f.db, f.undo[0] + "\n", timeout=600)
                except (t.SQLError, t.SSHError):
                    pass
                raise
            return f"{name} is built and in use"
        p.steps += [
            pv.Step("disk space", "check that the index fits", changes=False,
                    local=space),
            pv.Step("build", f.title[0].lower() + f.title[1:]
                    + " in the background; the table stays usable", local=build)]
    elif "drop" in f.target:
        p.steps.append(pv.Step(
            "drop", f"drop {f.target['drop'][1]} without blocking the table",
            local=lambda: run_super(primary, f.db, "SET lock_timeout = '10min';\n"
                                    + f.sql[0] + "\n", timeout=3600) or "dropped"))
    elif "vacuum" in f.target:
        p.steps.append(pv.Step(
            "run", f.sql[0].rstrip(";"),
            local=lambda: run_super(primary, f.db, f.sql[0] + "\n",
                                    timeout=12 * 3600) or "done"))
    elif "settings" in f.target:
        restart = bool(f.action and f.action["restart"])
        nodes = _restart_order(cluster)
        p.steps += runtime_steps(nodes)
        no_ssh = [n.name for n in nodes if not _ssh_ok(n)]
        if no_ssh:
            raise PerfError(f"cannot reach {', '.join(no_ssh)} over SSH to change "
                            "its settings")
        for n in nodes:
            p.steps.append(_configure_step(
                cluster, n, f"{n.name}", "save the new settings"
                + (" and restart PostgreSQL" if restart else " and reload"),
                f.target["settings"], restart))
        if restart:
            p.warnings.append("applications lose their connection for a few seconds "
                              f"when {primary.name} restarts; pick a quiet moment")
    else:
        raise PerfError("there is nothing to run for this one")
    return p


# What can be done several at a time: nothing here restarts a server, and
# "nothing uses it" is left out because it is a judgement, one at a time.
BATCH_KINDS = ("missing-index", "fk-index", "duplicate-index", "invalid-index",
               "bloat", "analyze", "wraparound")
BATCH_MAX = 25


def plan_batch(cluster: Cluster, db: str, ids: list[str], applied=None,
               past: "Collector | None" = None) -> tuple[pv.Plan, str | None]:
    """One plan for several recommendations, and what to type to confirm.

    They run one after the other. Each is worked out again right before
    its turn, because the one before may have made it pointless: of two
    indexes that cover for each other, only the first is dropped.
    """
    ids = list(dict.fromkeys(ids))
    if not 1 <= len(ids) <= BATCH_MAX:
        raise PerfError(f"choose between 1 and {BATCH_MAX}")
    by_id = {f.id: f for f in current(cluster, db, past)}
    gone = [i for i in ids if i not in by_id]
    if gone:
        raise PerfError("some of these no longer apply; check again and choose "
                        "from the current list")
    chosen = [by_id[i] for i in ids]
    if any(f.kind not in BATCH_KINDS or f.action is None for f in chosen):
        raise PerfError("one of these has to be done on its own")
    primary = cluster.primary_node
    p = pv.Plan(node=primary.name, host=primary.host,
                version=int(cluster.pg_version or 0), role="recommendations")

    def one(fid: str) -> str:
        try:
            f = find(cluster, db, fid, past)
        except PerfError:
            return "no longer needed, skipped"
        try:
            said = [s.local() for s in plan_apply(cluster, f).steps]
        except (PerfError, t.SQLError, t.SSHError) as exc:
            raise Unfinished(_reason(exc)) from exc
        if applied:
            applied(f)
        return said[-1] or "done"
    names: set[str] = set()
    for f in chosen:
        name = f.title if f.title not in names else f"{f.title} ({f.id[:4]})"
        names.add(name)
        p.steps.append(pv.Step(name, " ".join(f.sql),
                               local=lambda fid=f.id: one(fid)))
    drops = sum("drop" in f.target for f in chosen)
    builds = sum("index" in f.target for f in chosen)
    if builds:
        p.warnings.append(f"{builds} index{'es are' if builds > 1 else ' is'} built in "
                          "the background, one at a time. Tables stay usable; the "
                          "server is busier until it is done, so a quiet moment is best")
    return p, (f"drop {drops}" if drops else None)


# ---------------------------------------------------------------------------
# What is running now
# ---------------------------------------------------------------------------

LIVE_SQL = """
SELECT a.pid, a.datname AS db, a.usename AS login, a.application_name AS app,
       host(a.client_addr) AS client, a.state, a.wait_event_type AS wait,
       extract(epoch FROM a.backend_start)::text AS started,
       extract(epoch FROM clock_timestamp() - a.query_start) AS seconds,
       extract(epoch FROM clock_timestamp() - a.xact_start) AS open_seconds,
       extract(epoch FROM clock_timestamp() - a.state_change) AS state_seconds,
       pg_blocking_pids(a.pid) AS blocked_by, left(a.query, 4000) AS query
FROM pg_stat_activity a
WHERE a.backend_type = 'client backend' AND a.pid <> pg_backend_pid()
  AND a.application_name IS DISTINCT FROM 'ha-control'"""


def live(cluster: Cluster) -> dict:
    """Open connections on every node: the busy ones in full, the rest counted."""
    running, counts, failed, servers = [], {}, [], []
    for n in _live_nodes(cluster):
        try:
            rows = _rows(n, LIVE_SQL, limit=8)
        except t.SQLError:
            failed.append(n.name)
            continue
        blockers = {b for r in rows for b in r["blocked_by"] or []}
        before = len(running)
        for r in rows:
            key = (r["db"], r["login"], r["app"] or "", n.name)
            counts[key] = counts.get(key, 0) + 1
            if r["state"] in (None, "idle", "disabled") and r["pid"] not in blockers:
                continue
            idle_tx = str(r["state"] or "").startswith("idle in")
            text = r["query"] or ""
            running.append({
                **{k: r[k] for k in ("pid", "db", "login", "app", "client",
                                     "wait", "started", "blocked_by")},
                "node": n.name, "blocks": r["pid"] in blockers,
                "state": "open, doing nothing" if idle_tx else (
                    "waiting for a lock" if r["blocked_by"] else "running"),
                "seconds": round(float((r["open_seconds"] if idle_tx
                                        else r["seconds"]) or 0), 1),
                "query": sqltext.scrub(text, 1500)
                if sqltext.shows_rows_only(text)
                else (sqltext.first_word(text) or "a command").upper() + " …"})
        servers.append({"node": n.name, "primary": n.name == cluster.primary,
                        "busy": len(running) - before, "open": len(rows)})
    running.sort(key=lambda r: (not r["blocks"], -r["seconds"]))
    return {"running": running[:200], "failed": failed, "servers": servers,
            "connections": sorted(
                ({"db": k[0], "login": k[1], "app": k[2], "node": k[3], "count": c}
                 for k, c in counts.items()), key=lambda x: -x["count"])[:50]}


def stop(cluster: Cluster, node_name: str, pid: int, started: str,
         hard: bool = False) -> str:
    """Cancel a query, or close its connection. `started` pins the backend:
    a pid is reused, and the wrong query must never be stopped."""
    node = cluster.node(node_name)
    if not node.can_admin():
        raise PerfError(f"{node_name} has no administration login")
    try:
        pid = int(pid)
        started = repr(float(started)) if float(started) > 0 else ""
    except (TypeError, ValueError):
        raise PerfError("that query is gone") from None
    fn = "pg_terminate_backend" if hard else "pg_cancel_backend"
    r = t.query(_dsn(node, admin=True), (
        f"SELECT {fn}(pid) FROM pg_stat_activity WHERE pid = {pid} AND "
        f"abs(extract(epoch FROM backend_start) - {started}) < 0.001 AND "
        "backend_type = 'client backend'"), timeout=15)
    if not r.rows:
        raise PerfError("that query has already finished")
    return "closed" if hard else "cancelled"


# ---------------------------------------------------------------------------
# History
# ---------------------------------------------------------------------------

WINDOWS = {"1h": 1, "24h": 24, "7d": 24 * 7, "30d": 24 * 30}


_EARLIER = 1000         # statements looked at for the period before
# How much time one point of a graph stands for.
_STEPS = (300, 600, 900, 1800, 3600, 7200, 10800, 21600, 86400)


def _points(rows) -> list[dict]:
    """The average weighs each query the same; `peak` is the worst look
    inside the point, which an average over hours would hide."""
    return [{"at": at, "mean_ms": round(ms / calls, 3), "peak_ms": round(peak, 3),
             "calls": calls, "total_ms": round(ms, 1)} for at, calls, ms, peak in rows]


# "Still runs" means within the last week, which covers a weekly job.
RECENT_DAYS = 7
RECENT_MIN_DAYS = 3


class Collector:
    """Every few minutes, how much each statement ran since the last time.

    PostgreSQL only keeps running totals. The differences, added up per
    hour, answer "what is slow today", which a total since last spring
    cannot.
    """

    def __init__(self, load, db: history.SealedDB | None = None,
                 interval: float = 300.0) -> None:
        self.load = load
        self.db = db or history.perf_db()
        self.interval = interval
        self.error: str | None = None
        self._last: dict[tuple, tuple] = {}
        self._last_db: dict[tuple, tuple] = {}
        self._complete: dict[str, bool] = {}
        self._stop = threading.Event()

    def tick(self, now: float | None = None) -> None:
        now = now or time.time()
        try:
            cluster = self.load()
            if cluster.is_empty:
                return
            primary = cluster.primary_node
            st = _rows(primary, NODE_STATE_SQL, limit=8)[0]
            deltas: dict[tuple, list] = {}
            texts: dict[tuple, str] = {}
            points: dict[str, dict] = {}
            for n in _live_nodes(cluster):
                try:
                    self._databases(n, n.name == primary.name, points, now)
                    if st["schema"]:
                        self._queries(n, st["schema"], deltas, texts)
                except t.SQLError:
                    continue    # a node that is down is the monitor's news
            self._save(now, deltas, texts, points)
            self.error = None
        except Exception as exc:  # noqa: BLE001 - never stop the thread
            self.error = str(exc)[:300]

    def _queries(self, node: Node, schema: str, deltas: dict, texts: dict) -> None:
        rows = _statements(node, schema)
        # A statement missing from a complete earlier look is new, so all
        # its calls count. From a cut-off list, or on the first look,
        # nobody can say: it only sets the baseline.
        seen = self._complete.get(node.name)
        self._complete[node.name] = len(rows) < QUERY_LIMIT
        for r in rows:
            key = (node.name, r["db"], r["login"], r["qid"])
            cur = (r["calls"], r["total_ms"], r["rows"])
            old = self._last.get(key)
            self._last[key] = cur
            if old is None:
                if not seen:
                    continue
                old = (0, 0.0, 0)
            if cur[0] < old[0]:
                old = (0, 0.0, 0)       # the counters were reset
            if cur[0] == old[0]:
                continue
            d = deltas.setdefault((r["qid"], r["db"]), [0, 0.0, 0])
            for i in range(3):
                d[i] += cur[i] - old[i]
            texts[(r["qid"], r["db"])] = sqltext.scrub(r["query"], 4000)

    def _databases(self, node: Node, is_primary: bool, points: dict,
                   now: float) -> None:
        for r in _rows(node, "SELECT datname AS db, xact_commit + xact_rollback AS xacts, "
                       "blks_hit AS hit, blks_read AS read, numbackends AS conns, "
                       "pg_database_size(datid) AS size FROM pg_stat_database "
                       "WHERE datname IS NOT NULL AND datname !~ '^template'"):
            key = (node.name, r["db"])
            cur = (now, r["xacts"], r["hit"], r["read"])
            old = self._last_db.get(key)
            self._last_db[key] = cur
            p = points.setdefault(r["db"], {"xacts": 0.0, "hit": 0, "read": 0,
                                            "conns": 0, "size": 0, "ok": False})
            p["conns"] += r["conns"]
            if is_primary:
                p["size"] = r["size"]
            if old and now > old[0] and cur[1] >= old[1]:
                p["ok"] = True
                p["xacts"] += (cur[1] - old[1]) / (now - old[0])
                p["hit"] += max(0, cur[2] - old[2])
                p["read"] += max(0, cur[3] - old[3])

    def _save(self, now, deltas, texts, points) -> None:
        hour = int(now // 3600)
        per_db: dict[str, list] = {}
        for (_, db), (calls, ms, _) in deltas.items():
            s = per_db.setdefault(db, [0, 0.0])
            s[0] += calls
            s[1] += ms

        def write(c):
            for (qid, db), text in texts.items():
                c.execute("INSERT OR IGNORE INTO query_text VALUES (?, ?, ?)",
                          (qid, db, text))
            for (qid, db), (calls, ms, rows) in deltas.items():
                c.execute("INSERT INTO query_hour VALUES (?, ?, ?, ?, ?, ?) "
                          "ON CONFLICT (hour, qid, db) DO UPDATE SET calls = calls + "
                          "excluded.calls, ms = ms + excluded.ms, rows = rows + "
                          "excluded.rows", (hour, qid, db, calls, ms, rows))
            for db, p in points.items():
                if not p["ok"]:
                    continue
                seen = p["hit"] + p["read"]
                q = per_db.get(db)
                c.execute("INSERT OR REPLACE INTO db_point VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                          (int(now), db, p["xacts"], q[0] if q else None,
                           q[1] if q else None, p["hit"] / seen if seen else None,
                           p["size"], p["conns"]))
            old = now - history.HISTORY_DAYS * 86400
            c.execute("DELETE FROM query_hour WHERE hour < ?", (int(old // 3600),))
            c.execute("DELETE FROM db_point WHERE at < ?", (int(old),))
            c.execute("DELETE FROM query_text WHERE NOT EXISTS (SELECT 1 FROM "
                      "query_hour h WHERE h.qid = query_text.qid AND h.db = query_text.db)")
        self.db.write(write)

    def window(self, db: str, window: str, now: float | None = None):
        """(statements, since when) over the last hour, day, week or month."""
        hours = WINDOWS.get(window)
        if hours is None:
            raise PerfError("choose 1h, 24h, 7d, 30d or all")
        last = int((now or time.time()) // 3600)
        return self._between(db, last - hours + (hours > 1), last)

    def recent(self, db: str, now: float | None = None) -> dict | None:
        """Every statement of the last week: {"days", "queries": {qid:
        (calls, ms, last hour)}}. None when the history is too short, or
        not up to date, to say that a statement no longer runs."""
        now = now or time.time()
        last = int(now // 3600)
        rows = self.db.read(
            "SELECT qid, sum(calls), sum(ms), max(hour) FROM query_hour "
            "WHERE db = ? AND hour > ? GROUP BY qid", (db, last - RECENT_DAYS * 24))
        begun = self.db.read("SELECT min(at), max(at) FROM db_point WHERE db = ?", (db,))[0]
        if not rows or begun[0] is None or now - begun[1] > 2 * 3600 \
                or now - begun[0] < RECENT_MIN_DAYS * 86400:
            return None
        return {"days": min(RECENT_DAYS, int((now - begun[0]) // 86400)),
                "queries": {r[0]: (r[1], r[2], r[3] * 3600) for r in rows}}

    def index_seen(self, db: str, indexes, now: float | None = None) -> dict[int, float]:
        """When each index was first noticed (0: it was there before we
        looked). PostgreSQL does not record when an index was created, and
        one from yesterday has had no chance to be used."""
        now = now or time.time()
        have = dict(self.db.read("SELECT oid, at FROM index_seen WHERE db = ?", (db,)))
        first = not have
        oids = {ix["oid"]: ix["name"] for ix in indexes}
        # Our own are named ha_..., and none is older than this page.
        new = {o: now if not first or n.startswith("ha_") else 0
               for o, n in oids.items() if o not in have}
        gone = [o for o in have if o not in oids]
        if new or gone:
            def write(c):
                c.executemany("INSERT OR REPLACE INTO index_seen VALUES (?, ?, ?)",
                              [(db, o, at) for o, at in new.items()])
                c.executemany("DELETE FROM index_seen WHERE db = ? AND oid = ?",
                              [(db, o) for o in gone])
            self.db.write(write)
        return {o: at for o, at in (have | new).items() if o in oids}

    def _between(self, db: str, first: int, last: int, limit: int = QUERY_LIMIT):
        """(statements, since when) from one hour up to and including another."""
        rows = self.db.read(
            "SELECT h.qid, x.text, sum(h.calls), sum(h.ms), sum(h.rows) FROM query_hour h "
            "JOIN query_text x ON x.qid = h.qid AND x.db = h.db "
            "WHERE h.db = ? AND h.hour BETWEEN ? AND ? GROUP BY h.qid, x.text "
            "ORDER BY sum(h.ms) DESC LIMIT ?", (db, first, last, limit))
        begin = self.db.read("SELECT min(hour) FROM query_hour WHERE db = ? "
                             "AND hour BETWEEN ? AND ?", (db, first, last))[0][0]
        return ([{"qid": r[0], "db": db, "query": r[1], "calls": r[2],
                  "total_ms": r[3], "mean_ms": r[3] / max(r[2], 1), "rows": r[4],
                  "hit": 0, "read": 0} for r in rows],
                begin * 3600 if begin else None)

    def timeline(self, db: str, start: float, end: float, issue: str | None = None,
                 now: float | None = None) -> dict:
        """How long queries took between two moments, and which ones ran.

        The database as a whole is known every few minutes, each query per
        hour, so the list covers the whole hours the period touches.
        `before` is the same length of time just before it.
        """
        now = now or time.time()
        end = min(end, now)
        start = max(start, now - history.HISTORY_DAYS * 86400)
        if end - start < 600:
            raise PerfError("choose at least ten minutes, in the last "
                            f"{history.HISTORY_DAYS} days")
        length = end - start
        first, last = int(start // 3600), int((end - 1) // 3600)
        hours = last - first + 1
        if issue:
            return self._issue_line(db, issue, first, last)
        step = next((x for x in _STEPS if x >= self.interval and length / x <= 300),
                    _STEPS[-1])
        rows = self.db.read(
            "SELECT CAST(at / ? AS INTEGER) * ?, sum(calls), sum(ms), max(ms / calls) "
            "FROM db_point WHERE db = ? AND at >= ? AND at <= ? AND calls > 0 "
            "GROUP BY 1 ORDER BY 1", (step, step, db, int(start), int(end)))
        now_rows, since = self._between(db, first, last)
        found = issues.group(now_rows)
        total = sum(x["total_ms"] for x in now_rows)
        earlier: dict[str, dict] = {}
        whole = False
        begun = self.db.read("SELECT min(hour) FROM query_hour WHERE db = ?", (db,))[0][0]
        # Half a period to compare with would read as a change.
        if begun is not None and begun <= first - hours:
            old_rows = self._between(db, first - hours, first - 1, _EARLIER)[0]
            whole = 0 < len(old_rows) < _EARLIER
            earlier = {x["id"]: x for x in issues.group(old_rows)}
        shown = [issues.view(x, total) for x in found[:QUERY_SHOWN]]
        for x in shown:
            old = earlier.get(x["id"])
            x["before_ms"] = round(old["mean_ms"], 3) if old else None
            x["is_new"] = whole and old is None
        return {"from": start, "to": end, "step": step, "points": _points(rows),
                "queries": shown, "since": since, "hours": [first * 3600, (last + 1) * 3600],
                "oldest": begun * 3600 if begun is not None else None}

    def _issue_line(self, db: str, issue: str, first: int, last: int) -> dict:
        qids = [r[0] for r in self.db.read("SELECT qid, text FROM query_text WHERE db = ?",
                                           (db,)) if issues.id_of(db, r[1]) == issue]
        step = next((x for x in _STEPS if x >= 3600 and
                     (last - first + 1) * 3600 / x <= 300), _STEPS[-1])
        size = step // 3600
        slots: dict[int, list] = {}
        for i in range(0, len(qids), 500):
            part = qids[i:i + 500]
            for hour, calls, ms in self.db.read(
                    "SELECT hour, sum(calls), sum(ms) FROM query_hour WHERE db = ? "
                    f"AND hour BETWEEN ? AND ? AND qid IN ({','.join('?' * len(part))}) "
                    "GROUP BY hour", (db, first, last, *part)):
                s = slots.setdefault(hour // size * step, [0, 0.0, 0.0])
                s[0] += calls
                s[1] += ms
                s[2] = max(s[2], ms / max(calls, 1))
        return {"from": first * 3600, "to": (last + 1) * 3600, "step": step,
                "points": _points([(at, *v) for at, v in sorted(slots.items()) if v[0]])}

    def start(self) -> None:
        def loop() -> None:
            while not self._stop.is_set():
                self.tick()
                self._stop.wait(self.interval)
        threading.Thread(target=loop, daemon=True, name="perf-history").start()

    def stop(self) -> None:
        self._stop.set()
