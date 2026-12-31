"""Read copies of chosen databases, fed by logical replication.

A physical replica copies the whole server and can take over. A read
copy is the other kind: its own PostgreSQL cluster that holds only the
databases you pick, kept current by a subscription to a publication on
the primary. It can be read; it cannot be promoted.

How one is built, and why each piece is the way it is:

- **The copy is installed like a primary** (PGDG packages, a CA
  certificate, TLS 1.2+, scram-sha-256, a hostssl-only pg_hba, its own
  ha_monitor / ha_admin), because it is a standalone cluster.
- **The primary decodes logically**: `wal_level = logical` in a
  drop-in on every physical node, so a promoted replica can serve the
  copy too. Changing it needs a restart, which the plan says and the
  operator has to accept.
- **One role, `ha_logical`**: LOGIN REPLICATION plus `pg_read_all_data`
  (the initial table copy reads every table). It can read, not write,
  and pg_hba lets it in only to the copied databases, only from the
  copies' addresses, only over TLS.
- **The schema** is dumped on the primary as the local postgres user
  and restored on the copy, so the control plane never needs to read
  application data.
- **The subscription** connects with verify-full TLS and a passfile on
  the copy, so the password is in neither the catalog nor a command.

Logical replication carries row changes, not DDL or sequence values:
a schema change on the primary needs a resync of the copy, and the
copy's sequences are not advanced. The copy is for reading.
"""
from __future__ import annotations

import base64
import copy as _copy
import ipaddress
import re
import shlex
import time

from . import pki
from . import provision as pv
from . import secrets as pgpass
from . import security
from . import transport as t
from . import validate as v
from .config import Cluster, LogicalCopy, Node
from .credentials import DB_LIST_SQL

LOGICAL_ROLE = "ha_logical"
PUBLICATION = "ha_all_tables"
LOGICAL_PASSFILE = "/var/lib/postgresql/.ha-control-logical.pgpass"
COPY_COMMENT = "ha-control read copy"


class LogicalError(RuntimeError):
    """A read-copy operation could not be done safely."""


def _b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def sub_name(copy_name: str, db: str) -> str:
    """Subscription and slot name: [a-z0-9_], at most 63."""
    base = re.sub(r"[^a-z0-9_]", "_", f"ha_{copy_name}_{db}".lower())
    return base[:63]


def _as_postgres(node: Node, tool: str, db: str, args: str = "") -> str:
    """Run psql or pg_dump on the node's own cluster as its superuser, on the
    server or in the container PostgreSQL runs in. Reads stdin."""
    db = shlex.quote(v.pg_ident(db, "database"))
    if not node.is_service:
        return (f"runuser -u postgres -- {tool} -p {int(node.port)} -d {db}"
                + (f" {args}" if args else ""))
    from .perf import _IN_PORT
    inner = shlex.quote(_IN_PORT + f'exec {tool} -U "${{POSTGRES_USER:-postgres}}" "$@"')
    return (f'docker exec -i -u postgres "$({node.container_query()})" '
            f"sh -c {inner} sh -d {db}" + (f" {args}" if args else ""))


def _psql_as_postgres(node: Node, db: str = "postgres") -> str:
    """A psql invocation on the node's own cluster, as postgres, reading stdin."""
    if node.is_service:
        return _as_postgres(node, "psql", db, "-X -q -v ON_ERROR_STOP=1 -f -")
    return (f'runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 '
            f'-p {int(node.port)} -d {shlex.quote(v.pg_ident(db, "database"))} -f -')


def _run(node: Node, script: str, stdin: str | None = None, timeout: int = 600) -> str:
    return t.ssh_exec(node.host, script, user=node.ssh_user, key=t._key_for(node),
                      timeout=timeout, input=stdin).stdout


def logical_conninfo(source: Node, db: str, client=None) -> str:
    host = pv.peer_address(source, client) if client is not None else source.host
    return (f"host={host} port={source.port} user={LOGICAL_ROLE} "
            f"dbname={v.pg_ident(db, 'database')} sslmode=verify-full "
            f"sslrootcert={pv.TLS_DIR}/ca.crt passfile={LOGICAL_PASSFILE}")


def _passfile_body(cluster: Cluster, password: str) -> str:
    return "".join(f"{pgpass._escape(h)}:{n.port}:*:{LOGICAL_ROLE}:"
                   f"{pgpass._escape(password)}\n" for n in cluster.nodes
                   for h in dict.fromkeys((n.peer, n.host, n.private_ip)) if h)


# ---------------------------------------------------------------------------
# The steps
# ---------------------------------------------------------------------------

def _wal_level(node: Node) -> str | None:
    r = t.try_query(node.dsn(), "SELECT current_setting('wal_level')")
    return r.rows[0][0] if r is not None and r.rows else None


def _logical_decoding_script(node: Node) -> str:
    """wal_level = logical in a drop-in, then restart that cluster only."""
    from .replication import _locate
    return pv._script(
        *_locate(node.port),
        'f="/etc/postgresql/$ver/$name/conf.d/20-ha-control-logical.conf"',
        'install -d -m 0755 -o postgres -g postgres "/etc/postgresql/$ver/$name/conf.d"',
        "cat > \"$f.tmp\" <<'EOF'",
        "# Managed by ha-control: read copies need logical decoding.",
        "wal_level = logical",
        "EOF",
        'chown postgres:postgres "$f.tmp"; chmod 0640 "$f.tmp"; mv -f "$f.tmp" "$f"',
        'cur=$(runuser -u postgres -- psql -X -At -p "$(pg_conftool -s $ver $name show port)" '
        "-d postgres -c 'SHOW wal_level')",
        'if [ "$cur" != logical ]; then pg_ctlcluster "$ver" "$name" restart; '
        'echo "restarted $ver/$name with wal_level=logical"; '
        'else echo "$ver/$name already decodes logically"; fi',
    )


def _role_bundle(cluster: Cluster, primary: Node):
    """Create ha_logical (once) and keep its password in the pgpass file."""
    password = pgpass.read_entry(primary.host, primary.port, LOGICAL_ROLE)
    fresh = password is None
    if fresh:
        password = pv.new_password()
    sql = f"""SET password_encryption = 'scram-sha-256';
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{LOGICAL_ROLE}') THEN
    CREATE ROLE {LOGICAL_ROLE} LOGIN REPLICATION;
  END IF;
END
$$;
-- Read copies need to read every table they copy, and nothing else.
ALTER ROLE {LOGICAL_ROLE} NOSUPERUSER NOCREATEDB NOCREATEROLE REPLICATION;
GRANT pg_read_all_data TO {LOGICAL_ROLE};
"""
    if fresh:
        sql += pv._password_sql({LOGICAL_ROLE: pv.scram_verifier(password)})
    script = pv._script(_psql_as_postgres(primary))

    def after():
        for n in cluster.nodes:
            pgpass.write_entry(n.host, n.port, LOGICAL_ROLE, password)
    return script, sql, after


def _hba(cluster: Cluster) -> str:
    return security.hba_conf(cluster, cluster.control_cidrs, cluster.app_cidrs,
                             replicator=pv.ROLE_NAMES["replicator"],
                             control_users=[pv.ROLE_NAMES["monitor"],
                                            pv.ROLE_NAMES["admin"]])


def _schema_bundle(primary: Node, target: Node, copy_name: str, db: str):
    """Dump the schema on the primary; restore it into a fresh database."""
    db = v.pg_ident(db, "database")
    dump = _run(primary, pv._script(
        _as_postgres(primary, "pg_dump", db,
                     "--schema-only --no-owner --no-privileges --no-publications "
                     "--no-subscriptions")), timeout=600)
    sub = sub_name(copy_name, db)
    q = shlex.quote
    psql = f'runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 -p {int(target.port)}'
    script = pv._script(
        f"has_sub=$({psql} -At -d postgres -c "
        f"{q(f'SELECT 1 FROM pg_subscription WHERE subname = {chr(39)}{sub}{chr(39)}')})",
        'if [ "$has_sub" = 1 ]; then echo "already subscribed; schema kept"; '
        'cat >/dev/null; exit 0; fi',
        f"exists=$({psql} -At -d postgres -c "
        f"{q(f'SELECT 1 FROM pg_database WHERE datname = {chr(39)}{db}{chr(39)}')})",
        'if [ "$exists" = 1 ]; then',
        f"  mine=$({psql} -At -d postgres -c "
        f"{q(f'SELECT shobj_description(oid, {chr(39)}pg_database{chr(39)}) FROM pg_database WHERE datname = {chr(39)}{db}{chr(39)}')})",
        f'  if [ "$mine" != {q(COPY_COMMENT)} ]; then',
        f"    echo 'refusing: {db} already exists on this server and ha-control did "
        "not create it' >&2; exit 6",
        "  fi",
        f"  {psql} -d postgres -c {q(f'DROP DATABASE {db}')}",
        "fi",
        f"{psql} -d postgres -c {q(f'CREATE DATABASE {db}')}",
        f"{psql} -d postgres -c {q(f'COMMENT ON DATABASE {db} IS {chr(39)}{COPY_COMMENT}{chr(39)}')}",
        f"{psql} -d {db} -f -",
        f"echo \"schema of {db} restored: $({psql} -At -d {db} -c "
        f"{q('SELECT count(*) FROM pg_tables WHERE schemaname NOT IN (' + chr(39) + 'pg_catalog' + chr(39) + ', ' + chr(39) + 'information_schema' + chr(39) + ')')}) tables\"",
    )
    return script, dump


def _publication_sql() -> str:
    return (f"DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_publication WHERE "
            f"pubname = '{PUBLICATION}') THEN CREATE PUBLICATION {PUBLICATION} "
            "FOR ALL TABLES; END IF; END $$;\n")


def _subscribe_bundle(cluster: Cluster, source: Node, target: Node,
                      copy_name: str, db: str):
    password = pgpass.read_entry(source.host, source.port, LOGICAL_ROLE)
    if not password:
        raise LogicalError(f"{LOGICAL_ROLE}'s password is not in the pgpass file")
    sub = sub_name(copy_name, db)
    conninfo = logical_conninfo(source, db, target).replace("'", "")
    # CREATE SUBSCRIPTION cannot run inside a transaction block, so the
    # "only once" check is psql's \if rather than a DO block.
    sql = (f"SELECT count(*) > 0 AS exists FROM pg_subscription WHERE subname = '{sub}' \\gset sub_\n"
           f"\\if :sub_exists\n\\echo already subscribed\n\\else\n"
           f"CREATE SUBSCRIPTION {sub} CONNECTION '{conninfo}' PUBLICATION "
           f"{PUBLICATION} WITH (slot_name = '{sub}', copy_data = true);\n\\endif\n")
    script = pv._script(
        "umask 077",
        "IFS= read -r passfile",
        f'printf %s "$passfile" | base64 -d > {LOGICAL_PASSFILE}.tmp',
        f"chown postgres:postgres {LOGICAL_PASSFILE}.tmp",
        f"chmod 0600 {LOGICAL_PASSFILE}.tmp",
        f"mv -f {LOGICAL_PASSFILE}.tmp {LOGICAL_PASSFILE}",
        "IFS= read -r sql",
        f'printf %s "$sql" | base64 -d | {_psql_as_postgres(target, db)}',
        f"echo 'subscribed {db} to {source.name}'",
    )
    stdin = _b64(_passfile_body(cluster, password)) + "\n" + _b64(sql) + "\n"
    return script, stdin


def _wait_ready(target: Node, copy_name: str, dbs: list[str], wait: int = 3600) -> str:
    deadline = time.time() + wait
    pending: dict[str, int] = {}
    while True:
        pending = {}
        for db in dbs:
            r = t.try_query(target.dsn(db), (
                "SELECT count(*) FILTER (WHERE r.srsubstate <> 'r'), count(*) "
                "FROM pg_subscription s JOIN pg_subscription_rel r ON r.srsubid = s.oid "
                f"WHERE s.subname = '{sub_name(copy_name, db)}'"))
            if r is None or not r.rows:
                pending[db] = -1
            elif int(r.rows[0][0]) > 0:
                pending[db] = int(r.rows[0][0])
        if not pending:
            return f"every table in {', '.join(dbs)} has been copied and is streaming"
        if time.time() > deadline:
            raise LogicalError(f"still copying after {wait}s: {pending}")
        time.sleep(3)


# ---------------------------------------------------------------------------
# Plans
# ---------------------------------------------------------------------------

def _copy_from(cluster: Cluster, data: dict) -> LogicalCopy:
    try:
        name = v.node_name(str(data.get("name") or "").strip())
        host = v.host(str(data.get("host") or "").strip())
        port = v.port(int(data.get("port") or 5432))
        ssh_user = v.unix_user(str(data.get("ssh_user") or
                                   cluster.primary_node.ssh_user))
        dbs = data.get("databases") or []
        if isinstance(dbs, str):
            dbs = [d.strip() for d in dbs.split(",") if d.strip()]
        dbs = [v.pg_ident(str(d), "database") for d in dbs]
    except (v.ValidationError, TypeError, ValueError) as exc:
        raise LogicalError(str(exc) or "the port must be a number") from None
    if not dbs:
        raise LogicalError("choose at least one database to copy")
    if any(n.name == name for n in cluster.nodes) or any(
            lc.name == name for lc in cluster.logical):
        raise LogicalError(f"the name {name!r} is already in use")
    raw = str(data.get("pg_cluster") or "").strip()
    try:
        if raw:
            pg_cluster = v.pg_cluster(raw)
        else:
            taken = {n.pg_cluster for n in cluster.nodes if n.host == host} | {
                lc.pg_cluster for lc in cluster.logical if lc.host == host}
            pg_cluster = "main" if "main" not in taken else re.sub(
                r"[^a-z0-9_]", "_", f"c_{name.lower()}")[:32]
    except v.ValidationError as exc:
        raise LogicalError(str(exc)) from None
    version = int(data.get("version") or cluster.pg_version or 0)
    return LogicalCopy(name=name, host=host, port=port, databases=dbs,
                       pg_cluster=pg_cluster, ssh_user=ssh_user,
                       version=version or None, source=cluster.primary,
                       sslmode=cluster.sslmode, sslrootcert=cluster.ssl_root_cert)


def databases(primary: Node) -> tuple[list[str], bool]:
    """The databases a copy can be made of, and whether the primary said so.

    `Node.databases` is what PgDog routes, which is empty on a cluster that
    was adopted as it is, so the primary is asked what it really holds. The
    saved list only stands in while the primary does not answer. `postgres`
    is left out: every server has its own, so it can't be copied into one.
    """
    r = t.try_query(primary.dsn(), DB_LIST_SQL, timeout=8)
    names = primary.databases if r is None else [row[0] for row in r.rows if row]
    return [d for d in names if d and d != "postgres"], r is not None


def blocked(cluster: Cluster) -> str | None:
    """Why no read copy can be made on this cluster at all, or None."""
    if not cluster.pg_version:
        return ("the cluster's PostgreSQL version is not known; run the setup "
                "first")
    from . import adoption
    if adoption.applies(cluster):
        left = adoption.missing(cluster)
        return (f"finish adopting this cluster first ({', '.join(left)})"
                if left else None)
    if not cluster.control_cidrs:
        return "the control plane's network is not saved; run the setup again"
    if not pki.CA().exists():
        return "there is no cluster CA; run the setup first"
    return None


def _nets(raw) -> list[str]:
    """Who may read a copy: addresses or networks, as typed."""
    items = raw if isinstance(raw, list) else re.split(r"[,\s]+", str(raw or ""))
    out = []
    for x in (str(i).strip() for i in items):
        if not x:
            continue
        try:
            net = ipaddress.ip_network(x, strict=False)
        except ValueError:
            raise LogicalError(f"{x!r} is not an address or a network, like "
                               "10.0.0.8 or 10.0.0.0/24") from None
        if net.prefixlen == 0:
            raise LogicalError(f"{x} matches every address; name who may read")
        out.append(str(net))
    return list(dict.fromkeys(out))


def clients(primary: Node) -> list[str]:
    """The addresses applications use on the primary now, as a suggestion
    for who may read a copy."""
    r = t.try_query(primary.dsn(), (
        "SELECT DISTINCT host(client_addr) FROM pg_stat_activity WHERE "
        "client_addr IS NOT NULL AND backend_type = 'client backend' "
        "AND application_name <> 'ha-control' ORDER BY 1 LIMIT 10"), timeout=8)
    return [row[0] for row in (r.rows if r else []) if row and row[0]]


def _console_nets(target: Node) -> list[str]:
    """Where the copy's server sees this console coming from.

    An adopted cluster never saved that, and it can differ per server. When
    the console is in a container on that very server, its address changes
    with every deploy, so the whole Docker network is let in instead.
    """
    out = _run(target, pv._script(
        'echo "client=${SSH_CONNECTION%% *}"',
        "ip -o addr show 2>/dev/null | awk '{print \"net=\"$2\" \"$4}' || true"), timeout=30)
    client, nets = None, []
    for line in out.splitlines():
        key, _, val = line.strip().partition("=")
        try:
            if key == "client" and val:
                client = ipaddress.ip_address(val)
                client = getattr(client, "ipv4_mapped", None) or client
            elif key == "net" and re.match(r"(docker|br-)", val):
                nets.append(ipaddress.ip_interface(val.split()[1]).network)
        except (ValueError, IndexError):
            continue
    if client is None:
        raise LogicalError(f"could not tell which address {target.host} sees this "
                           "console coming from")
    return [str(next((n for n in nets if client in n), ipaddress.ip_network(client)))]


def _free_script(lc: LogicalCopy) -> str:
    """Refuse a server where the copy would land on a PostgreSQL that is
    already there, or on a port that is taken. Safe to run again."""
    mark = f"/var/lib/ha-control/copy-{lc.version}-{lc.pg_cluster}"
    return pv._script(
        f"[ ! -e {mark} ] || {{ echo 'already ours'; exit 0; }}",
        f"if [ -d /etc/postgresql/{lc.version}/{lc.pg_cluster} ] && "
        f"[ ! -e /etc/postgresql/{lc.version}/{lc.pg_cluster}/conf.d/10-ha-control.conf ]; then",
        f"  echo 'this server already runs a PostgreSQL {lc.version} called "
        f"{lc.pg_cluster}, which is not ours to change. Give the copy another "
        "cluster name' >&2; exit 6",
        "fi",
        f"if ss -Hltn 'sport = :{int(lc.port)}' 2>/dev/null | grep -q . && "
        f"[ ! -d /etc/postgresql/{lc.version}/{lc.pg_cluster} ]; then",
        f"  echo 'port {int(lc.port)} is already in use on this server; choose "
        "another port' >&2; exit 6",
        "fi",
        f"install -d -m 0755 /var/lib/ha-control; touch {mark}",
        "echo free")


def followers(cluster: Cluster) -> dict:
    """What else already follows the primary: whole-server replicas, and
    logical readers this tool did not make. Read-only.

    A login that may not read pg_stat_replication still gets the replicas
    that say they are standbys of this primary, with their state unknown.
    """
    from . import journey, replfind
    live = journey.ask_databases(cluster)
    found = replfind.find(cluster, live)
    ours = {sub_name(lc.name, db) for lc in cluster.logical for db in lc.databases}
    replicas = found["copies"]
    if found["state"] == "unknown":
        replicas = [{"node": n, "state": None}
                    for n in journey.standing_copies(cluster, live)]
    hosts = {n.name: f"{n.host}:{n.port}" for n in cluster.nodes}
    return {"replicas": [r | {"address": hosts.get(r["node"])} for r in replicas],
            "readers": [r for r in found["readers"] if r["slot"] not in ours],
            "replication_error": found["error"]}


def plan_create(cluster: Cluster, data: dict):
    """Check a new read copy and list every step. Changes nothing."""
    from . import adoption
    lc = _copy_from(cluster, data)
    why = blocked(cluster)
    if why:
        raise LogicalError(why)
    if not lc.version or lc.version < int(cluster.pg_version):
        raise LogicalError(f"a read copy runs PostgreSQL {cluster.pg_version} or "
                           "newer (logical replication works across majors)")
    if lc.version not in pv.SUPPORTED_VERSIONS:
        raise LogicalError(f"PostgreSQL {lc.version} is not supported here")
    primary = cluster.primary_node
    known, _ = databases(primary)
    missing = sorted(set(lc.databases) - set(known))
    if missing:
        raise LogicalError(f"{', '.join(missing)} is not one of the primary's "
                           f"databases ({', '.join(known) or 'none listed'})")
    try:
        ok = t.ssh_reachable(lc.host, user=lc.ssh_user, key=t._key_for(lc.as_node()),
                             timeout=8)
    except t.SSHError as exc:
        raise LogicalError(f"cannot reach {lc.host} over SSH: {exc}") from None
    if not ok:
        raise LogicalError(f"cannot reach {lc.host} over SSH as {lc.ssh_user}; "
                           "install the shared public key there first")

    trial = _copy.deepcopy(cluster)
    trial.logical.append(lc)
    try:
        trial.validate()
    except Exception as exc:  # noqa: BLE001 - ConfigError
        raise LogicalError(str(exc)) from None

    target = lc.as_node()
    adopted = adoption.applies(cluster)
    readers = _nets(data.get("app_cidrs")) or list(cluster.app_cidrs)
    # The copy is a standalone cluster: provision it like a primary,
    # in a topology of its own.
    solo = Cluster(primary=lc.name, nodes=[target], pg_version=lc.version,
                   sslmode=cluster.sslmode, ssl_root_cert=cluster.ssl_root_cert,
                   control_cidrs=(list(cluster.control_cidrs)
                                  or _console_nets(target)),
                   app_cidrs=readers)
    try:
        p = pv.plan(solo, lc.name, lc.version, role="primary")
    except pv.ProvisionError as exc:
        raise LogicalError(str(exc)) from None
    p.role = "read copy"
    p.steps.insert(1, pv.Step(
        "room", f"make sure nothing else uses {lc.version}/{lc.pg_cluster} or port "
                f"{lc.port} there", _free_script(lc)))
    i = next(i for i, s in enumerate(p.steps) if s.name == "packages") + 1
    p.steps.insert(i, pv.Step(
        "cluster", f"create cluster {lc.version}/{lc.pg_cluster} on port "
                   f"{lc.port} with data checksums, unless it exists",
        pv._script(
            f"pg_lsclusters -h {lc.version} {lc.pg_cluster} 2>/dev/null | grep -q . || "
            f"pg_createcluster -p {lc.port} {lc.version} {lc.pg_cluster} -- "
            "--data-checksums --auth-local=peer --auth-host=scram-sha-256 >/dev/null",
            f"echo cluster {lc.version}/{lc.pg_cluster} ready")))

    if any(n.host == lc.host for n in cluster.nodes):
        p.warnings.append(f"{lc.name} shares {lc.host} with a node of the cluster; "
                          "it runs as its own cluster, on the same disk")
    p.warnings.append("schema changes (DDL) and sequence values are not "
                      "replicated: after a schema change on the primary, resync "
                      "the copy. It is for reading")

    if adopted and not readers:
        p.warnings.append("nobody is named under 'Who may read it', so only this "
                          "console can connect to the copy")
    if adopted:
        keep = t.try_query(primary.dsn(), "SHOW max_slot_wal_keep_size", timeout=8)
        if keep is not None and str(keep.scalar()) == "-1":
            p.warnings.append(
                f"while the copy is down, {primary.name} keeps every change for it "
                "without a limit (max_slot_wal_keep_size is not set), which fills its "
                "disk in the end. Remove a copy you no longer use")

    level = _wal_level(primary)
    if level != "logical":
        if not data.get("restart_ok"):
            raise LogicalError(
                f"the primary runs wal_level={level or 'unknown'}, and read copies "
                "need logical. Turning it on restarts PostgreSQL on every node "
                "(replicas first, the primary last: a few seconds without "
                "writes). Accept the restart to continue (restart_ok)")
        p.warnings.append("every node is restarted once to turn on logical "
                          "decoding (replicas first, the primary last)")
        for n in [x for x in cluster.nodes if x.name != primary.name] + [primary]:
            if n.service:
                continue
            p.steps.append(pv.Step(
                f"logical decoding: {n.name}",
                f"set wal_level = logical on {n.name} and restart that cluster",
                _logical_decoding_script(n), target=n, timeout=300))

    p.steps.append(pv.Step(
        "logical role", f"create {LOGICAL_ROLE} on {primary.name} (LOGIN "
        "REPLICATION, pg_read_all_data; password generated and sent only as a "
        "SCRAM verifier)",
        local=lambda: _role_bundle(trial, primary), target=primary))
    for n in (sorted(trial.nodes, key=lambda x: x.name != primary.name)
              if adopted else []):
        p.steps.append(_block_step(trial, n))
    for n in trial.nodes:
        if n.service or adopted:
            continue
        p.steps.append(pv.Step(
            f"access: {n.name}",
            f"let {LOGICAL_ROLE} reach {', '.join(lc.databases)} on {n.name} from "
            f"{lc.host} only, over TLS (pg_hba, old file backed up)",
            *pv._hba_reload_script(int(cluster.pg_version), _hba(trial),
                                   n.pg_cluster), target=n))
    for db in lc.databases:
        p.steps.append(pv.Step(
            f"publish {db}", f"publish every table of {db} on {primary.name}",
            pv._script(_psql_as_postgres(primary, db)), _publication_sql(),
            target=primary))
        p.steps.append(pv.Step(
            f"schema {db}", f"dump {db}'s schema on {primary.name} as postgres and "
            f"restore it into a new {db} on {lc.name}",
            local=lambda db=db: _schema_bundle(primary, target, lc.name, db)))
        p.steps.append(pv.Step(
            f"subscribe {db}", f"subscribe {lc.name}'s {db} to {primary.name} over "
            f"verify-full TLS as {LOGICAL_ROLE} (password in a 0600 passfile) and "
            "copy the existing rows",
            local=lambda db=db: _subscribe_bundle(trial, primary, target, lc.name, db)))
    p.steps.append(pv.Step(
        "verify", "wait until every table is copied and streaming",
        changes=False, local=lambda: _wait_ready(target, lc.name, lc.databases)))
    return trial, lc, solo, p


def _block_step(cluster: Cluster, n: Node) -> pv.Step:
    """Bring our block in the server's own pg_hba.conf up to date."""
    from . import accessrules

    def go() -> str:
        try:
            return accessrules.sync(cluster, n)
        except t.SSHError as exc:
            if n.name == cluster.primary:
                raise
            return (f"left as it is ({' '.join(str(exc).split())[:200]}). It only "
                    f"matters if {n.name} becomes the primary")
    return pv.Step(
        f"access: {n.name}",
        f"bring our own block in pg_hba.conf on {n.name} up to date: {LOGICAL_ROLE}, "
        "the copied databases, the copies' addresses, over TLS. Every other rule "
        "stays", local=go)


def execute_create(trial: Cluster, lc: LogicalCopy, solo: Cluster, p: pv.Plan,
                   save, log=print) -> dict:
    save(trial)
    try:
        out = pv.execute(solo, p, log=log)
    except pv.ProvisionError as exc:
        raise LogicalError(f"{exc}. {lc.name} stays in the topology so the "
                           "steps can be run again") from exc
    return out | {"copy": lc.name, "databases": lc.databases}


# ---------------------------------------------------------------------------
# Status, resync, remove
# ---------------------------------------------------------------------------

def find(cluster: Cluster, name: str) -> LogicalCopy:
    for lc in cluster.logical:
        if lc.name == name:
            return lc
    raise LogicalError(f"there is no read copy named {name!r}")


def status(cluster: Cluster) -> list[dict]:
    """Per copy and database: subscribed, running, copied, and how far behind."""
    primary = cluster.primary_node
    out = []
    for lc in cluster.logical:
        target = lc.as_node()
        row = {**lc.view(), "databases": [], "problems": []}
        if lc.source and lc.source != primary.name:
            row["problems"].append(
                f"fed by {lc.source}, which is no longer the primary: resync it")
        for db in lc.databases:
            sub = sub_name(lc.name, db)
            d = {"database": db, "subscription": sub}
            r = t.try_query(target.dsn(db), (
                "SELECT s.subenabled, "
                "EXISTS (SELECT 1 FROM pg_stat_subscription st WHERE st.subid = s.oid "
                "AND st.pid IS NOT NULL AND st.relid IS NULL), "
                "(SELECT count(*) FROM pg_subscription_rel r WHERE r.srsubid = s.oid), "
                "(SELECT count(*) FROM pg_subscription_rel r WHERE r.srsubid = s.oid "
                "AND r.srsubstate <> 'r') "
                f"FROM pg_subscription s WHERE s.subname = '{sub}'"))
            if r is None:
                d["state"] = "unreachable"
            elif not r.rows:
                d["state"] = "not subscribed"
            else:
                enabled, running, tables, pending = r.rows[0]
                d.update(tables=int(tables), copying=int(pending))
                d["state"] = ("disabled" if enabled != "t" else
                              "copying" if int(pending) else
                              "streaming" if running == "t" else "stopped")
            lag = t.try_query(primary.dsn(), (
                "SELECT pg_wal_lsn_diff(pg_current_wal_lsn(), confirmed_flush_lsn)::bigint, "
                f"active FROM pg_replication_slots WHERE slot_name = '{sub}'"))
            if lag is not None and lag.rows and lag.rows[0][0] not in (None, ""):
                d["lag_bytes"] = int(float(lag.rows[0][0]))
            else:
                d["lag_bytes"] = None
            if d["state"] != "streaming":
                row["problems"].append(f"{db}: {d['state']}")
            row["databases"].append(d)
        row["in_sync"] = not row["problems"]
        out.append(row)
    return out


def _counts_script(node: Node, db: str) -> str:
    sql = ("SELECT format('%I.%I', schemaname, tablename) FROM pg_tables WHERE "
           "schemaname NOT IN ('pg_catalog', 'information_schema') ORDER BY 1")
    q = shlex.quote
    psql = _as_postgres(node, "psql", db, "-X -At")
    return pv._script(
        f"for tbl in $({psql} -c {q(sql)}); do",
        f'  echo "$tbl $({psql} -c "SELECT count(*) FROM $tbl" </dev/null)"',
        "done",
    )


def compare_counts(cluster: Cluster, name: str, wait: float = 30.0) -> dict:
    """Exact row counts, table by table, after the copy has caught up.

    Counts run as postgres on each server (the control plane's roles do
    not read application tables). The copy gets `wait` seconds to
    confirm everything the primary had written when counting began, so
    on a busy primary a difference can be writes in flight.
    """
    lc = find(cluster, name)
    primary, target = cluster.primary_node, lc.as_node()
    result = {"copy": lc.name, "databases": []}
    for db in lc.databases:
        snap = t.query(primary.dsn(), "SELECT pg_current_wal_lsn()::text").rows[0][0]
        src = dict(line.rsplit(" ", 1) for line in
                   _run(primary, _counts_script(primary, db)).strip().splitlines() if line)
        sub = sub_name(lc.name, db)
        deadline = time.time() + wait
        while time.time() < deadline:
            r = t.try_query(primary.dsn(), (
                f"SELECT confirmed_flush_lsn >= '{snap}'::pg_lsn FROM "
                f"pg_replication_slots WHERE slot_name = '{sub}'"))
            if r is not None and r.rows and r.rows[0][0] == "t":
                break
            time.sleep(1)
        dst = dict(line.rsplit(" ", 1) for line in
                   _run(target, _counts_script(target, db)).strip().splitlines() if line)
        tables = [{"table": k, "primary": int(src[k]),
                   "copy": int(dst[k]) if k in dst else None,
                   "match": dst.get(k) == src[k]} for k in sorted(src)]
        result["databases"].append({
            "database": db, "tables": tables,
            "match": all(x["match"] for x in tables)})
    result["match"] = all(d["match"] for d in result["databases"])
    return result


def _drop_subscription_sql(sub: str, detach: bool) -> str:
    """Drop a subscription; `detach` first lets go of a slot it cannot reach."""
    lines = [f"SELECT count(*) > 0 AS exists FROM pg_subscription WHERE subname = '{sub}' \\gset sub_",
             "\\if :sub_exists"]
    if detach:
        lines += [f"ALTER SUBSCRIPTION {sub} DISABLE;",
                  f"ALTER SUBSCRIPTION {sub} SET (slot_name = NONE);"]
    lines += [f"DROP SUBSCRIPTION {sub};", "\\endif", ""]
    return "\n".join(lines)


def _truncate_sql() -> str:
    return ("DO $$ DECLARE r record; BEGIN FOR r IN SELECT format('%I.%I', "
            "schemaname, tablename) AS t FROM pg_tables WHERE schemaname NOT IN "
            "('pg_catalog', 'information_schema') LOOP EXECUTE 'TRUNCATE ' || r.t "
            "|| ' CASCADE'; END LOOP; END $$;\n")


def _drop_slot(primary: Node, sub: str) -> str:
    t.try_query(primary.admin_dsn(), (
        f"SELECT pg_drop_replication_slot('{sub}') FROM pg_replication_slots "
        f"WHERE slot_name = '{sub}' AND NOT active"))
    return f"no slot {sub} left on {primary.name}"


def plan_resync(cluster: Cluster, name: str) -> pv.Plan:
    """Point a copy at the current primary and copy its rows afresh.

    Needed after a switch (logical slots stay on the old primary) and
    after a schema change. The copy's tables are emptied and refilled,
    so reads see empty tables while that runs.
    """
    lc = find(cluster, name)
    primary, target = cluster.primary_node, lc.as_node()
    p = pv.Plan(node=lc.name, host=lc.host, version=lc.version or 0,
                role="read copy")
    p.warnings.append(f"{lc.name}'s tables are emptied and copied again; reads "
                      "of the copy see partial data until it is done")
    for db in lc.databases:
        sub = sub_name(lc.name, db)
        p.steps.append(pv.Step(
            f"detach {db}", f"drop {sub} on {lc.name} (letting go of its slot) "
            "and empty the copied tables",
            pv._script(_psql_as_postgres(target, db)),
            _drop_subscription_sql(sub, detach=True) + _truncate_sql()))
        p.steps.append(pv.Step(f"slot {db}", f"remove a leftover slot {sub} on "
                                             f"{primary.name}, if any",
                               local=lambda sub=sub: _drop_slot(primary, sub)))
        p.steps.append(pv.Step(
            f"publish {db}", f"make sure {primary.name} publishes {db}",
            pv._script(_psql_as_postgres(primary, db)), _publication_sql(),
            target=primary))
        p.steps.append(pv.Step(
            f"subscribe {db}", f"subscribe again to {primary.name} and copy the rows",
            local=lambda db=db: _subscribe_bundle(cluster, primary, target, lc.name, db)))
    p.steps.append(pv.Step("verify", "wait until every table is copied and streaming",
                           changes=False,
                           local=lambda: _wait_ready(target, lc.name, lc.databases)))
    return p


def plan_remove(cluster: Cluster, name: str) -> pv.Plan:
    """Stop feeding a copy and forget it. Its data stays on its server."""
    from . import accessrules
    lc = find(cluster, name)
    primary, target = cluster.primary_node, lc.as_node()
    p = pv.Plan(node=lc.name, host=lc.host, version=lc.version or 0,
                role="read copy")
    if not cluster.hardened and accessrules.allowed(cluster):
        rest = _copy.deepcopy(cluster)
        rest.logical = [x for x in rest.logical if x.name != lc.name]
        after = [_block_step(rest, n) for n in rest.nodes]
    else:
        after = []
    p.warnings.append(f"the cluster on {lc.host} and its data are left in place; "
                      f"drop it there (pg_dropcluster) when you no longer need it")
    for db in lc.databases:
        sub = sub_name(lc.name, db)
        p.steps.append(pv.Step(
            f"unsubscribe {db}", f"drop {sub} on {lc.name}",
            pv._script(_psql_as_postgres(target, db) + " || true"),
            _drop_subscription_sql(sub, detach=True)))
        p.steps.append(pv.Step(f"slot {db}", f"drop the slot {sub} on {primary.name} "
                                             "so it stops holding WAL",
                               local=lambda sub=sub: _drop_slot(primary, sub)))
    p.steps += after
    return p


def run(cluster: Cluster, lc: LogicalCopy, p: pv.Plan, log=print) -> dict:
    solo = Cluster(primary=lc.name, nodes=[lc.as_node()], pg_version=lc.version)
    try:
        return pv.execute(solo, p, log=log)
    except pv.ProvisionError as exc:
        raise LogicalError(str(exc)) from exc
