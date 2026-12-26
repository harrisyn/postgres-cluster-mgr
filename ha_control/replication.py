"""Keeping physical replication correct through changes.

Four things live here, each built so it cannot touch the wrong cluster
on a server that runs more than one:

- **fencing**: stop exactly the PostgreSQL cluster that listens on a
  node's port, and set it to manual start, so a reboot cannot bring an
  old primary back as a second writer;
- **repointing**: after a switch, point a replica at the new primary
  with the replicator role over verify-full TLS, its password in a
  0600 passfile (never in `primary_conninfo`), on its own slot;
- **rejoining**: turn an old primary back into a replica - with
  `pg_rewind` when it can, or by setting its data aside and cloning
  afresh - and confirm it streams;
- **the in-sync check**: prove a replica is a copy of this primary
  (same system identifier and timeline), that it streams, and that it
  has replayed everything the primary had written when the check began.

Every script finds its cluster by port through `pg_lsclusters`, so a
node's cluster name, data directory and major version come from the
server itself rather than from a guess.
"""
from __future__ import annotations

import base64
import shlex
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import pki
from . import provision as pv
from . import secrets as pgpass
from . import security
from . import transport as t
from . import validate as v
from .config import Cluster, Node


class ReplicationError(RuntimeError):
    """A replication operation could not be done safely."""


REPLICATOR = pv.ROLE_NAMES["replicator"]
REPL_PASSFILE = pv.REPL_PASSFILE


def _b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def _locate(port: int) -> list[str]:
    """Shell lines that set $ver, $name and $data for the cluster on a port."""
    port = v.port(port)
    return [
        "command -v pg_lsclusters >/dev/null || "
        "{ echo 'pg_lsclusters is missing (postgresql-common)' >&2; exit 7; }",
        f"line=$(pg_lsclusters -h | awk -v p={port} '$3 == p "
        "{print $1\" \"$2\" \"$6; exit}')",
        f'[ -n "$line" ] || {{ echo "no PostgreSQL cluster uses port {port} '
        'on this server" >&2; exit 7; }',
        "set -- $line",
        'ver=$1; name=$2; data=$3',
        'echo "cluster=$ver/$name data=$data"',
    ]


# ---------------------------------------------------------------------------
# Fencing
# ---------------------------------------------------------------------------

def container_fence_script(node: Node) -> str:
    """Stop PostgreSQL that runs in Docker, so it cannot come back.

    A Swarm service is scaled to 0. A plain container first loses its
    restart policy - otherwise Docker (or `restart: always` in Compose)
    would start the old primary again - and is then stopped. Stopping a
    container that is already down is the goal reached, not a failure.
    """
    name = v.service(node.service or "")
    if node.runtime_kind == "swarm":
        return pv._script(
            f"docker service update --replicas 0 {name} >/dev/null",
            f"echo 'scaled the service {name} to 0'")
    return pv._script(
        f"c={name}",
        'if ! docker inspect "$c" >/dev/null 2>&1; then',
        '  echo "there is no container $c; nothing to stop"; exit 0',
        "fi",
        'docker update --restart=no "$c" >/dev/null',
        'docker stop -t 30 "$c" >/dev/null 2>&1 || docker kill "$c" >/dev/null 2>&1 || true',
        'if [ -n "$(docker ps -q --filter "name=^/${c}$")" ]; then',
        '  echo "the container $c is still running" >&2; exit 3',
        "fi",
        'echo "stopped the container $c and turned its restart policy off"')


def fence_script(node: Node) -> str:
    """Stop the cluster on the node's port and keep it from auto-starting.

    `systemctl stop postgresql` would stop every cluster on the server,
    a same-server replica included, so only the one on this port is
    stopped. A server without postgresql-common falls back to the
    service-wide stop, which is all it has.
    """
    if node.is_service:
        return container_fence_script(node)
    port = v.port(node.port)
    return pv._script(
        "if command -v pg_lsclusters >/dev/null; then",
        f"  line=$(pg_lsclusters -h | awk -v p={port} '$3 == p "
        "{print $1\" \"$2; exit}')",
        '  if [ -z "$line" ]; then',
        f'    echo "no cluster uses port {port}; nothing to stop"; exit 0',
        "  fi",
        "  set -- $line",
        # manual: a reboot must not bring an old primary back as a writer.
        '  echo manual > "/etc/postgresql/$1/$2/start.conf"',
        # A crashed primary is already down, and stopping a stopped
        # cluster exits non-zero: that is the goal reached, not a failure.
        '  if pg_ctlcluster "$1" "$2" status >/dev/null 2>&1; then',
        '    pg_ctlcluster "$1" "$2" stop -m fast || '
        'pg_ctlcluster "$1" "$2" stop -m immediate',
        '    echo "stopped $1/$2 and set it to manual start"',
        "  else",
        '    echo "$1/$2 was already stopped; set it to manual start"',
        "  fi",
        "else",
        "  systemctl stop postgresql",
        "  echo 'stopped postgresql'",
        "fi",
    )


# ---------------------------------------------------------------------------
# Repointing a replica at a new primary
# ---------------------------------------------------------------------------

def _auto_conf_edit(settings: dict[str, str], remove: tuple[str, ...] = ()) -> tuple[list[str], str]:
    """Lines that rewrite keys in $data/postgresql.auto.conf, as postgres.

    The new values travel base64-encoded on stdin, so nothing in them
    can change the shape of the command. The edit runs as postgres, so
    the file keeps its owner.
    """
    keys = tuple(settings) + tuple(remove)
    for k in keys:
        if not k.replace("_", "").isalpha() or not k.islower():
            raise ReplicationError(f"refusing to write the setting {k!r}")
    block = "".join(f"{k} = '{str(val).replace(chr(39), chr(39) * 2)}'\n"
                    for k, val in settings.items())
    pattern = "|".join(keys)
    lines = [
        'f="$data/postgresql.auto.conf"',
        'runuser -u postgres -- touch "$f"',
        'cp -p "$f" "$f.ha-control.bak"',
        f"runuser -u postgres -- sed -i -E '/^[[:space:]]*({pattern})"
        "[[:space:]]*=/d' \"$f\"",
        "IFS= read -r block",
        'printf %s "$block" | base64 -d | runuser -u postgres -- tee -a "$f" >/dev/null',
    ]
    return lines, _b64(block)


def _ca_and_passfile_lines() -> list[str]:
    """Install the cluster CA and the replication passfile from stdin."""
    return [
        "umask 077",
        f"install -d -m 0750 -o postgres -g postgres {pv.TLS_DIR}",
        "IFS= read -r ca",
        'if [ -n "$ca" ]; then',
        f'  printf %s "$ca" | base64 -d > {pv.TLS_DIR}/ca.crt.tmp',
        f"  chown postgres:postgres {pv.TLS_DIR}/ca.crt.tmp",
        f"  chmod 0644 {pv.TLS_DIR}/ca.crt.tmp",
        f"  mv -f {pv.TLS_DIR}/ca.crt.tmp {pv.TLS_DIR}/ca.crt",
        "fi",
        "IFS= read -r passfile",
        f'printf %s "$passfile" | base64 -d > {REPL_PASSFILE}.tmp',
        f"chown postgres:postgres {REPL_PASSFILE}.tmp",
        f"chmod 0600 {REPL_PASSFILE}.tmp",
        f"mv -f {REPL_PASSFILE}.tmp {REPL_PASSFILE}",
    ]


def _ca_pem() -> str:
    ca = pki.CA()
    return ca.cert_path.read_text() if ca.exists() else ""


def repoint_script(cluster: Cluster, replica: Node, primary: Node) -> tuple[str, str]:
    """Point a running replica at `primary`, over verify-full TLS.

    `primary_conninfo` and `primary_slot_name` take effect on a reload,
    so the replica keeps serving reads throughout.
    """
    ca = _ca_pem()
    if not ca or cluster.setup.get("tls_only"):
        raise ReplicationError(
            "there is no cluster CA, so the replica could not check the new "
            "primary's certificate. Run the setup (or 'ha-control tls init-ca' "
            "and provision the nodes) before switching")
    settings = {
        "primary_conninfo": pv.replication_conninfo(primary, replica),
        "primary_slot_name": v.slot_name(replica.name),
    }
    edit, block = _auto_conf_edit(settings)
    script = pv._script(
        *_locate(replica.port),
        *_ca_and_passfile_lines(),
        *edit,
        'pg_ctlcluster "$ver" "$name" reload',
        'echo "repointed $ver/$name"',
    )
    stdin = "\n".join([_b64(ca), _b64(pv._repl_passfile(cluster)), block]) + "\n"
    return script, stdin


def ensure_slot(primary: Node, name: str) -> str:
    slot = v.slot_name(name)
    t.execute(primary.admin_dsn(),
              f"SELECT pg_create_physical_replication_slot('{slot}') "
              "WHERE NOT EXISTS (SELECT 1 FROM pg_replication_slots "
              f"WHERE slot_name = '{slot}')")
    return slot


# ---------------------------------------------------------------------------
# Rejoining an old primary
# ---------------------------------------------------------------------------

REJOIN_METHODS = ("rewind", "reclone")


@dataclass
class RejoinPlan:
    node: str
    primary: str
    method: str
    steps: list[pv.Step] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def view(self) -> dict:
        return {"node": self.node, "primary": self.primary,
                "method": self.method, "confirm": self.node,
                "warnings": list(self.warnings),
                "steps": [s.view() | {"description": s.description}
                          for s in self.steps]}


def _rewind_script(cluster: Cluster, primary: Node, node: Node) -> tuple[str, str]:
    source = (pv.replication_conninfo(primary, node)
              .replace(f" application_name={v.node_name(node.name)}", "")
              + " dbname=postgres")
    settings = {
        "primary_conninfo": pv.replication_conninfo(primary, node),
        "primary_slot_name": v.slot_name(node.name),
        # pg_rewind copies the new primary's auto.conf; the read-only
        # flag the switch set on the old primary goes with it, and this
        # makes sure it is off once the node is a replica.
        "default_transaction_read_only": "off",
    }
    edit, block = _auto_conf_edit(settings)
    q = shlex.quote
    script = pv._script(
        *_locate(node.port),
        *_ca_and_passfile_lines(),
        'pg_ctlcluster "$ver" "$name" stop -m fast 2>/dev/null || true',
        'cfg=""',
        '[ "$ver" -ge 15 ] && cfg="--config-file=/etc/postgresql/$ver/$name/postgresql.conf"',
        'runuser -u postgres -- "/usr/lib/postgresql/$ver/bin/pg_rewind" '
        f'-D "$data" --source-server={q(source)} $cfg --progress 2>&1 | tail -5',
        *edit,
        'runuser -u postgres -- touch "$data/standby.signal"',
        'echo "rewound $ver/$name from the new primary"',
    )
    stdin = "\n".join([_b64(_ca_pem()), _b64(pv._repl_passfile(cluster)),
                       block]) + "\n"
    return script, stdin


def _set_aside_script(node: Node) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return pv._script(
        *_locate(node.port),
        'pg_ctlcluster "$ver" "$name" stop -m fast 2>/dev/null || true',
        f'mv "$data" "$data.ha-control-{stamp}"',
        'install -d -m 0700 -o postgres -g postgres "$data"',
        # The marker tells the clone script this directory is its own.
        'touch "/etc/postgresql/$ver/$name/.ha-control-cloning"',
        f'echo "kept the old data at $data.ha-control-{stamp}"',
    )


def _start_script(node: Node) -> str:
    return pv._script(
        *_locate(node.port),
        'echo auto > "/etc/postgresql/$ver/$name/start.conf"',
        "if [ -d /run/systemd/system ]; then",
        '  systemctl enable --quiet "postgresql@$ver-$name"',
        '  systemctl restart "postgresql@$ver-$name"',
        "else",
        '  pg_ctlcluster "$ver" "$name" start',
        "fi",
        'runuser -u postgres -- pg_isready -q -t 60 -p "$(pg_conftool -s $ver $name show port)"',
    )


def _rewind_access(cluster: Cluster, primary: Node, version: int) -> tuple[str, str]:
    """Let the replicator run pg_rewind against the primary.

    The grants and the pg_hba row are part of every provision now; a
    cluster built before that gets them here, before the rewind needs
    them.
    """
    hba = security.hba_conf(cluster, cluster.control_cidrs, cluster.app_cidrs,
                            replicator=REPLICATOR,
                            control_users=[pv.ROLE_NAMES["monitor"],
                                           pv.ROLE_NAMES["admin"]])
    script, hba_stdin = pv._hba_reload_script(version, hba, primary.pg_cluster)
    grants = security.rewind_grants(REPLICATOR)
    script += "\n" + "\n".join([
        "IFS= read -r grants",
        f'port=$(pg_conftool -s {int(version)} {v.pg_cluster(primary.pg_cluster)} show port)',
        'printf %s "$grants" | base64 -d | runuser -u postgres -- psql -X -q '
        '-v ON_ERROR_STOP=1 -p "$port" -d postgres -f -',
    ])
    return script, hba_stdin + _b64(grants + "\n") + "\n"


def plan_rejoin(cluster: Cluster, name: str, method: str = "rewind") -> RejoinPlan:
    """Check that `name` can rejoin as a replica, and list the steps."""
    try:
        node = cluster.node(v.node_name(name))
    except (KeyError, v.ValidationError):
        raise ReplicationError(f"{name!r} is not a configured node") from None
    if method not in REJOIN_METHODS:
        raise ReplicationError(f"method must be one of {', '.join(REJOIN_METHODS)}")
    primary = cluster.primary_node
    if node.name == primary.name:
        raise ReplicationError(f"{node.name} is the primary; switch first, "
                               "then rejoin the old one")
    if node.service:
        raise ReplicationError(f"{node.name} runs in a container; rejoin "
                               "works on Debian-layout hosts")
    if not cluster.pg_version:
        raise ReplicationError("the cluster's PostgreSQL version is not known; "
                               "run the setup first")
    if not cluster.control_cidrs:
        raise ReplicationError("the control plane's network is not saved; run "
                               "the setup again so pg_hba.conf can be rendered")
    if not pgpass.read_entry(primary.host, primary.port, REPLICATOR):
        raise ReplicationError("the replicator's password is not in the pgpass "
                               "file; provision the primary first")
    if not _ca_pem():
        raise ReplicationError("there is no cluster CA, so the rejoined node "
                               "could not check the primary's certificate")
    version = int(cluster.pg_version)

    plan = RejoinPlan(node=node.name, primary=primary.name, method=method)

    st = t.try_query(node.dsn(), "SELECT pg_is_in_recovery()")
    if st is not None and st.rows:
        if st.rows[0][0] == "f":
            raise ReplicationError(
                f"{node.name} is running and accepting writes. A rejoin would "
                "throw those writes away; fence it first (stop it), and make "
                f"sure {primary.name} really is the primary")
        streaming = t.try_query(
            primary.dsn(), "SELECT 1 FROM pg_stat_replication WHERE "
            f"application_name = '{v.node_name(node.name)}' AND state = 'streaming'")
        if streaming is not None and streaming.rows:
            raise ReplicationError(f"{node.name} is already streaming from "
                                   f"{primary.name}; nothing to rejoin")

    if method == "rewind":
        pst = t.try_query(node.dsn(), "SELECT current_setting('wal_log_hints'), "
                                      "current_setting('data_checksums')")
        if pst is not None and pst.rows and list(pst.rows[0]) == ["off", "off"]:
            raise ReplicationError(
                f"{node.name} has neither wal_log_hints nor data checksums, "
                "so pg_rewind cannot work on it; rejoin it with 'reclone'")
        plan.warnings.append(
            "pg_rewind throws away anything the old primary wrote after the "
            "new one was promoted - the switch fenced it first, so normally "
            "that is nothing")
    else:
        plan.warnings.append(
            f"the old data directory on {node.host} is kept beside the new one "
            "(renamed with a timestamp), not deleted; remove it once you are "
            "sure, it takes as much disk as the database")

    slot = v.slot_name(node.name)
    plan.steps.append(pv.Step(
        "rewind access",
        f"make sure {primary.name}'s pg_hba.conf lets the replicator reach the "
        "postgres database from the nodes, and that it may read data files "
        "for pg_rewind (grants are idempotent)",
        local=lambda: _rewind_access(cluster, primary, version), target=primary))
    plan.steps.append(pv.Step("slot", f"create the replication slot {slot} on "
                                      f"{primary.name}",
                              local=lambda: f"slot {ensure_slot(primary, node.name)} "
                                            f"is on {primary.name}"))
    if method == "rewind":
        plan.steps.append(pv.Step(
            "rewind",
            f"stop {node.name} and pg_rewind it from {primary.name} over "
            "verify-full TLS as the replicator, then mark it a standby on its slot",
            local=lambda: _rewind_script(cluster, primary, node), timeout=6 * 3600))
    else:
        plan.steps.append(pv.Step(
            "set aside", f"stop {node.name} and move its data directory aside",
            _set_aside_script(node)))

        def clone():
            body = pv._repl_passfile(cluster)
            return (pv._clone_script(version, node.port, slot,
                                     pv.replication_conninfo(primary, node),
                                     node.pg_cluster),
                    _b64(body) + "\n")
        plan.steps.append(pv.Step(
            "clone", f"fill it with a base backup of {primary.name} over "
                     "verify-full TLS as the replicator",
            local=clone, timeout=6 * 3600))
    plan.steps.append(pv.Step("start", f"start {node.name} as a standby and set "
                                       "it to start on boot again",
                              _start_script(node), timeout=180))
    plan.steps.append(pv.Step(
        "verify", f"wait for {node.name} to stream from {primary.name}",
        changes=False,
        local=lambda: pv._verify_replica(primary, node, version)))
    return plan


def execute_rejoin(cluster: Cluster, plan: RejoinPlan, log=print) -> dict:
    p = pv.Plan(node=plan.node, host=cluster.node(plan.node).host,
                version=int(cluster.pg_version or 0), role="replica",
                steps=plan.steps)
    try:
        out = pv.execute(cluster, p, log=log)
    except pv.ProvisionError as exc:
        raise ReplicationError(str(exc)) from exc
    return out | {"method": plan.method, "primary": plan.primary}


# ---------------------------------------------------------------------------
# In sync?
# ---------------------------------------------------------------------------

def _one(dsn: str, sql: str):
    r = t.try_query(dsn, sql)
    return r.rows[0] if r is not None and r.rows else None


def _dbs(dsn: str) -> set[str] | None:
    r = t.try_query(dsn, "SELECT datname FROM pg_database WHERE datallowconn "
                         "AND NOT datistemplate")
    return {row[0] for row in r.rows} if r is not None else None


def sync_check(cluster: Cluster, wait: float = 10.0) -> dict:
    """Is every replica a complete, current copy of the primary?

    For physical replication, WAL position is the proof: a replica of
    the same cluster (same system identifier) on the same timeline that
    has replayed up to the primary's position holds the same data,
    byte for byte. The check records the primary's position first, then
    gives each replica `wait` seconds to replay up to it.
    """
    primary = cluster.primary_node
    head = _one(primary.dsn(), "SELECT (SELECT system_identifier FROM pg_control_system())::text, "
                               "pg_current_wal_lsn()::text, "
                               "(SELECT timeline_id FROM pg_control_checkpoint())::text, "
                               "pg_is_in_recovery()")
    if head is None:
        raise ReplicationError(f"the primary {primary.name} is not reachable")
    if head[3] == "t":
        raise ReplicationError(f"{primary.name} is in recovery; the configured "
                               "primary is not the real one")
    sysid, target_lsn, timeline = head[0], head[1], head[2]
    primary_dbs = _dbs(primary.dsn()) or set()
    senders = t.try_query(primary.dsn(),
                          "SELECT application_name, state, sync_state "
                          "FROM pg_stat_replication")
    sending = {r[0]: (r[1], r[2]) for r in (senders.rows if senders else [])}
    # A standby that was already there calls itself "walreceiver" or the
    # like. Its own word that it is streaming counts then, as long as the
    # primary has such a stream; same cluster and position are proven below.
    names = {n.name for n in cluster.nodes}
    unnamed = [r for r in (senders.rows if senders else [])
               if r[0] not in names and r[1] == "streaming"]

    out = []
    for n in cluster.replicas:
        row = {"name": n.name, "in_sync": False, "problems": []}
        info = _one(n.dsn(), "SELECT (SELECT system_identifier FROM pg_control_system())::text, "
                             "pg_is_in_recovery(), "
                             "(SELECT received_tli::text FROM pg_stat_wal_receiver), "
                             "(SELECT status FROM pg_stat_wal_receiver)")
        if info is None:
            row["problems"].append("not reachable")
            out.append(row)
            continue
        if info[0] != sysid:
            row["problems"].append("a different cluster (system identifier "
                                   "does not match the primary's)")
        if info[1] != "t":
            row["problems"].append("not in recovery - it is accepting writes")
        if info[2] and info[2] != timeline:
            row["problems"].append(f"on timeline {info[2]}, the primary is on "
                                   f"{timeline}")
        state, sync_state = sending.get(n.name, (None, None))
        if state is None and info[3] == "streaming" and unnamed:
            state = info[3]
            sync_state = unnamed.pop(0)[2] if len(unnamed) == 1 else None
        row["state"] = state or info[3] or "not connected"
        row["sync_state"] = sync_state
        if state != "streaming":
            row["problems"].append("not streaming from the primary")

        deadline = time.time() + wait
        behind = None
        while True:
            replay = _one(n.dsn(), "SELECT pg_last_wal_replay_lsn()::text")
            if replay and replay[0]:
                d = _one(primary.dsn(),
                         f"SELECT pg_wal_lsn_diff('{target_lsn}', '{replay[0]}')::bigint")
                behind = int(float(d[0])) if d else None
            if behind is not None and behind <= 0:
                break
            if time.time() >= deadline:
                break
            time.sleep(0.5)
        row["behind_bytes"] = max(behind, 0) if behind is not None else None
        if behind is None:
            row["problems"].append("its replay position could not be read")
        elif behind > 0:
            row["problems"].append(f"{behind} bytes short of where the primary "
                                   f"was when the check began, after {wait:g}s")

        missing = sorted(primary_dbs - (_dbs(n.dsn()) or set()))
        if missing:
            row["problems"].append(f"missing databases: {', '.join(missing)}")
        row["in_sync"] = not row["problems"]
        out.append(row)
    return {"primary": primary.name, "lsn": target_lsn, "timeline": timeline,
            "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "replicas": out,
            "all_in_sync": bool(out) and all(r["in_sync"] for r in out)}


def settings_script(node: Node, settings: dict[str, str],
                    reload: bool = True) -> tuple[str, str]:
    """Write settings into the auto.conf of the cluster on node.port."""
    edit, block = _auto_conf_edit(settings)
    lines = [*_locate(node.port), *edit]
    if reload:
        lines.append('pg_ctlcluster "$ver" "$name" reload 2>/dev/null || true')
    return pv._script(*lines), block + "\n"


def run_on(node: Node, script: str, stdin: str | None = None,
           timeout: int = 120) -> str:
    res = t.ssh_exec(node.host, script, user=node.ssh_user,
                     key=t._key_for(node), timeout=timeout, input=stdin)
    return res.out


# ---------------------------------------------------------------------------
# Adding a physical replica (another server, or the same one)
# ---------------------------------------------------------------------------

def _default_cluster_name(cluster: Cluster, host: str, name: str) -> str:
    taken = {n.pg_cluster for n in cluster.nodes if n.host == host}
    if "main" not in taken:
        return "main"
    base = "r_" + "".join(c if c.isalnum() else "_" for c in name.lower())
    base = base[:28]
    cand, i = base, 2
    while cand in taken:
        cand, i = f"{base}_{i}", i + 1
    return cand


def new_replica_node(cluster: Cluster, data: dict) -> Node:
    """The node a new replica will be, from a request. Nothing is saved."""
    try:
        name = v.node_name(str(data.get("name") or "").strip())
        host = v.host(str(data.get("host") or "").strip())
        port = v.port(int(data.get("port") or 5432))
    except (v.ValidationError, TypeError, ValueError) as exc:
        raise ReplicationError(str(exc) or "the port must be a number") from None
    if cluster.has_node(name):
        raise ReplicationError(f"a node named {name!r} already exists")
    primary = cluster.primary_node
    raw_cluster = str(data.get("pg_cluster") or "").strip()
    try:
        pg_cluster = (v.pg_cluster(raw_cluster) if raw_cluster
                      else _default_cluster_name(cluster, host, name))
        ssh_user = v.unix_user(str(data.get("ssh_user") or primary.ssh_user))
        # Read from the server by discovery, or typed: how the others
        # reach it (LAN, tailnet or public addresses).
        public_host = (v.host(str(data["public_host"]).strip())
                       if str(data.get("public_host") or "").strip() else None)
        mesh_ip = (v.mesh_ip(str(data["mesh_ip"]).strip())
                   if str(data.get("mesh_ip") or "").strip() else None)
        network = v.network(data.get("network"))
        private_ip = str(data.get("private_ip") or "") or None
        private_net = str(data.get("private_net") or "") or None
    except v.ValidationError as exc:
        raise ReplicationError(str(exc)) from None
    if network == "public" and not public_host:
        raise ReplicationError("it talks to the others over public addresses, "
                               "so give its public address")
    if network == "tailnet" and not mesh_ip:
        raise ReplicationError("it is not on the tailnet yet; join it from the "
                               "Network page, or pick LAN or public")
    same_server = host == primary.host
    roles = ["replica"] if same_server else ["replica", "primary"]
    if "promotable" in data:
        roles = ["replica", "primary"] if data.get("promotable") else ["replica"]
    return Node(name=name, host=host, port=port, ssh_user=ssh_user,
                superuser=primary.superuser, admin_user=primary.admin_user,
                databases=list(primary.databases), allowed_roles=roles,
                pg_cluster=pg_cluster, sslmode=cluster.sslmode,
                sslrootcert=cluster.ssl_root_cert, public_host=public_host,
                mesh_ip=mesh_ip, network=network, private_ip=private_ip,
                private_net=private_net)


def plan_add(cluster: Cluster, data: dict) -> tuple[Cluster, Node, pv.Plan]:
    """Check a new replica and build its plan against a copy of the topology."""
    import copy
    node = new_replica_node(cluster, data)
    if not cluster.pg_version:
        raise ReplicationError(
            "the cluster's PostgreSQL version is not known yet; run the setup "
            "first, so the replica is installed with the same major")
    try:
        reachable = t.ssh_reachable(node.host, user=node.ssh_user,
                                    key=t._key_for(node), timeout=8)
    except t.SSHError as exc:
        raise ReplicationError(f"cannot reach {node.host} over SSH: {exc}") from None
    if not reachable:
        raise ReplicationError(
            f"cannot reach {node.host} over SSH as {node.ssh_user}. Install the "
            "shared public key (Credentials) in that user's authorized_keys "
            "first; everything else is done over SSH")
    trial = copy.deepcopy(cluster)
    trial.nodes.append(node)
    try:
        trial.validate()
    except Exception as exc:  # ConfigError
        raise ReplicationError(str(exc)) from None
    try:
        p = pv.plan(trial, node.name, int(trial.pg_version), role="replica")
    except pv.ProvisionError as exc:
        raise ReplicationError(str(exc)) from None
    if node.host == cluster.primary_node.host and "primary" in node.allowed_roles:
        p.warnings.append(
            f"{node.name} is allowed to become the primary, but it shares the "
            "primary's server, so it cannot take over if that server is lost")
    if (cluster.mesh or {}).get("moved"):
        p.warnings.append(
            f"the cluster uses the private network: {node.name} clones over "
            f"the primary's own address, then run Network > Re-apply to put "
            f"it on the mesh too")
    if trial.pooler is not None and trial.pooler.enabled:
        p.warnings.append("PgDog's configuration is re-applied afterwards, so "
                          "it starts sending reads to the new replica")
    return trial, node, p


def execute_add(trial: Cluster, node: Node, p: pv.Plan, save, log=print) -> dict:
    """Save the node, clone it, then refresh the pooler.

    The node is saved first, so a clone that stops half way can be run
    again from the console; the clone itself refuses to overwrite data
    it did not create.
    """
    save(trial)
    try:
        out = pv.execute(trial, p, log=log)
    except pv.ProvisionError as exc:
        raise ReplicationError(
            f"{exc}. {node.name} stays in the topology so the clone can be "
            "run again; remove it from Servers if it is not wanted") from exc
    out["warnings"] = []
    if trial.pooler is not None and trial.pooler.enabled:
        from . import pgdog
        try:
            pgdog.execute(trial, pgdog.plan_apply(trial), log=log)
            out["pooler"] = "re-applied"
        except Exception as exc:  # noqa: BLE001
            out["warnings"].append(f"PgDog was not re-applied: {exc}")
    return out
