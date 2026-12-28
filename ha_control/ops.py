"""Cluster inspection and the switch operation.

The switch is deliberately written as an explicit sequence of phases
rather than a single call. Each phase checks its own preconditions and
stops the whole operation if they are not met.

The ordering rule that matters: **never promote a new primary while the
old one might still be accepting writes.** That is split brain, and it
is worse than downtime. So the old primary is fenced first, and if we
cannot reach it, we stop.
"""
from __future__ import annotations

import datetime
import json
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import transport as t
from . import replication
from . import validate as v
from .config import Cluster, Node
from .transport import _key_for

# ---------------------------------------------------------------------------
# Inspection
# ---------------------------------------------------------------------------


def _as_bool(v) -> bool | None:
    """Interpret a PostgreSQL boolean.

    libpq/psql render booleans as 't'/'f', but SHOW can return 'on'/'off'
    and a text column can return 'true'/'false'. Handle all of them.
    """
    if v is None:
        return None
    if isinstance(v, bool):
        return v
    s = str(v).strip().lower()
    if s in ("t", "true", "on", "yes", "1"):
        return True
    if s in ("f", "false", "off", "no", "0"):
        return False
    return None


@dataclass
class NodeStatus:
    name: str
    reachable: bool = False
    in_recovery: bool | None = None
    is_primary: bool = False
    version: str | None = None
    lag_bytes: int | None = None
    lag_seconds: float | None = None
    replay_lsn: str | None = None
    wal_position: str | None = None
    databases: list[str] = field(default_factory=list)
    wal_log_hints: str | None = None
    data_checksums: bool | None = None
    read_only: bool | None = None
    error: str | None = None

    @property
    def healthy(self) -> bool:
        return self.reachable and self.in_recovery is not None

    @property
    def writable(self) -> bool:
        """Is this node accepting writes?

        A node that is out of recovery but has
        `default_transaction_read_only = on` is not a primary in any
        useful sense - that is how the old primary is left after a
        switch, and it must not be reported as the primary.
        """
        if self.in_recovery is not False:
            return False
        return self.read_only is not True

    def can_rewind(self) -> tuple[bool, str]:
        """Can this node be demoted and later rewound onto a new primary?

        Without wal_log_hints or data checksums, `pg_rewind` cannot
        find the common divergence point, so demoting this node means
        a full base backup later. The caller needs to know this
        *before* a switch, not after.

        When the node did not answer at all, the answer is "not known"
        rather than "no" - telling an operator to enable
        wal_log_hints on a node we never reached is noise.
        """
        if self.wal_log_hints == "on":
            return True, "wal_log_hints is on - pg_rewind will work"
        if self.data_checksums is True:
            return True, "data checksums are on - pg_rewind will work"
        if self.data_checksums is None:
            return (
                False,
                "it is not known whether this node can be rewound - the "
                "node did not report its wal_log_hints and data_checksums "
                "settings",
            )
        return (
            False,
            "neither wal_log_hints nor data checksums are enabled, so this "
            "node cannot be rewound after a switch - demoting it would "
            "require a full base backup. Enable wal_log_hints on the "
            "primary (needs a restart) before switching roles.",
        )


@dataclass
class ClusterStatus:
    primary: str
    nodes: list[NodeStatus] = field(default_factory=list)
    pooler: dict | None = None
    errors: list[str] = field(default_factory=list)

    def node(self, name: str) -> NodeStatus | None:
        for n in self.nodes:
            if n.name == name:
                return n
        return None


def inspect_node(node: Node, deadline: float | None = None) -> NodeStatus:
    """Collect everything we can learn about a node from PostgreSQL.

    `deadline` is the moment the collection has to be finished by. No
    query is started after it, and a query that is already running is
    given the time that is left - so a database that answers the first
    query and then hangs cannot hold the whole answer up. Without a
    deadline every query gets its usual timeout.
    """
    st = NodeStatus(name=node.name)

    def left(cap: int = 30) -> int:
        """How long the next query may run.

        A query asked to run for longer than the time that is left
        would hold the whole answer up, so it is given what is left -
        and no query is started at all once the deadline has passed.
        """
        if deadline is None:
            return cap
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise t.SQLError("the collection ran out of time")
        return max(1, min(cap, int(remaining)))

    try:
        r = t.query(node.dsn(), "SELECT 1", timeout=left(8))
        st.reachable = True
    except t.SQLError as exc:
        st.error = str(exc)[:300]
        return st

    try:
        # PostgreSQL returns booleans as 't'/'f', not 'true'/'false'.
        st.in_recovery = _as_bool(
            t.scalar(node.dsn(), "SELECT pg_is_in_recovery()", timeout=left())
        )
        st.version = t.scalar(node.dsn(), "SHOW server_version",
                               timeout=left())
        st.wal_log_hints = t.scalar(node.dsn(), "SHOW wal_log_hints",
                                    timeout=left())
        st.data_checksums = _as_bool(
            t.scalar(node.dsn(), "SHOW data_checksums", timeout=left())
        )
        st.read_only = _as_bool(
            t.scalar(node.dsn(), "SHOW default_transaction_read_only",
                     timeout=left())
        )
        st.replay_lsn = t.scalar(node.dsn(),
                                 "SELECT pg_last_wal_replay_lsn()",
                                 timeout=left())
        # Only a primary has one; asking a standby outright writes an
        # ERROR to its log on every refresh.
        st.wal_position = t.scalar(
            node.dsn(), "SELECT CASE WHEN NOT pg_is_in_recovery() "
            "THEN pg_current_wal_lsn() END", timeout=left())
        st.databases = [
            r["datname"]
            for r in t.query(
                node.dsn(),
                "SELECT datname FROM pg_database WHERE datistemplate = false",
                timeout=left(),
            ).dicts()
        ]
    except t.SQLError as exc:
        st.error = str(exc)[:300]
        return st

    st.is_primary = st.in_recovery is False
    return st


def replication_lag_detail(node: Node) -> list[dict]:
    """Ask the primary how far behind each of its replicas is.

    Returns one entry per replica. An empty list means the primary did
    not answer or has no replicas streaming.
    """
    r = t.try_query(
        node.dsn(),
        """
        SELECT application_name,
               pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn) AS lag_bytes,
               EXTRACT(EPOCH FROM now() - reply_time) AS lag_seconds
        FROM pg_stat_replication
        """,
    )
    if r is None:
        return []
    out: list[dict] = []
    for row in r.rows:
        # The columns come from the query, but a row that is shorter
        # than expected must not take the whole status endpoint down.
        if len(row) < 3:
            continue
        try:
            lag_b = int(row[1] or 0)
        except (TypeError, ValueError):
            lag_b = None
        try:
            lag_s = float(row[2] or 0)
        except (TypeError, ValueError):
            lag_s = None
        out.append({
            "application_name": row[0],
            "lag_bytes": lag_b,
            "lag_seconds": lag_s,
        })
    return out


def replication_lag(node: Node) -> tuple[int | None, float | None]:
    """Ask a primary how far behind its replicas are.

    Returns (lag_bytes, lag_seconds) for the furthest-behind replica,
    or (None, None) if the node is not a primary.
    """
    detail = replication_lag_detail(node)
    if not detail:
        return None, None
    worst_b = 0
    worst_s = 0.0
    for row in detail:
        if row["lag_bytes"] is not None:
            worst_b = max(worst_b, row["lag_bytes"])
        if row["lag_seconds"] is not None:
            worst_s = max(worst_s, row["lag_seconds"])
    return worst_b, worst_s


def inspect_cluster(cluster: Cluster) -> ClusterStatus:
    status = ClusterStatus(primary=cluster.primary)
    for node in cluster.nodes:
        ns = inspect_node(node)
        status.nodes.append(ns)

    # The lag comes from whichever node is actually out of recovery.
    # After a switch the configured primary is the old one, and it has
    # no replicas streaming to report on.
    source = None
    for ns in status.nodes:
        if ns.writable:
            source = ns
            break
    if source is None:
        configured = cluster.primary_node
        source = status.node(configured.name) if configured else None
    if source is not None and source.reachable:
        lag_b, lag_s = replication_lag(cluster.node(source.name))
        if lag_b is not None:
            source.lag_bytes = lag_b
            source.lag_seconds = lag_s

    if cluster.pooler and cluster.pooler.enabled:
        status.pooler = inspect_pooler(cluster)
    return status


def inspect_pooler(cluster: Cluster) -> dict:
    """Ask pgdog which backend it thinks is primary.

    pgdog's `SHOW POOLS` output is positional. The columns we care
    about, in order, are:

        pool_id | database | user | host | port | ... | role | ...

    where `role` is `primary` or `replica` - pgdog resolves this itself
    because the backends are configured with `role = "auto"`, so it
    probes each one for `pg_is_in_recovery()`.
    """
    out: dict = {
        "name": cluster.pooler.name,
        "host": cluster.pooler.host,
        "port": cluster.pooler.port,
        "reachable": False,
        "primary": None,
        "pools": [],
        "error": None,
    }

    pools = t.try_query(cluster.pooler.dsn(), "SHOW POOLS")
    if pools is None:
        out["error"] = (
            "could not query the pooler admin database - check the "
            "credentials for the pooler user"
        )
        return out
    out["reachable"] = True

    for row in pools.rows:
        # Positional parse. pgdog does not label the columns in
        # SHOW POOLS, so the indices are fixed by its output format.
        if len(row) < 7:
            continue
        entry = {
            "pool_id": row[0],
            "database": row[1],
            "user": row[2],
            "host": row[3],
            "port": row[4],
            "role": row[6],
        }
        out["pools"].append(entry)
        if str(row[6]).lower() == "primary":
            out["primary"] = f"{row[3]}:{row[4]}"

    return out


# ---------------------------------------------------------------------------
# The switch
# ---------------------------------------------------------------------------


class SwitchBlocked(RuntimeError):
    """The switch cannot proceed. The message says why and what to do."""


@dataclass
class Step:
    name: str
    description: str
    commands: list[str] = field(default_factory=list)
    destructive: bool = False


@dataclass
class SwitchPlan:
    target: str
    current_primary: str
    steps: list[Step]
    warnings: list[str] = field(default_factory=list)

    def render(self) -> str:
        out = [
            f"Switch the primary from {self.current_primary!r} to {self.target!r}",
            "",
        ]
        if self.warnings:
            out.append("WARNINGS")
            for w in self.warnings:
                out.append(f"  ! {w}")
            out.append("")
        out.append("STEPS")
        for i, s in enumerate(self.steps, 1):
            out.append(f"  {i}. {s.name} - {s.description}")
            for c in s.commands:
                out.append(f"       $ {c}")
        return "\n".join(out)


def _ssh_cmd(node: Node, command: str) -> str:
    # The key shown here is the key the command would actually use: the
    # shared key for a node that has been onboarded with it.
    try:
        key = _key_for(node)
    except Exception:  # noqa: BLE001
        key = node.ssh_key
    opts = "-o BatchMode=yes -o StrictHostKeyChecking=accept-new"
    if key:
        opts += f" -i {key}"
    return f"ssh {opts} {node.ssh_user}@{node.host} {command!r}"


def plan_switch(cluster: Cluster, target_name: str) -> SwitchPlan:
    """Work out what switching to `target_name` would involve.

    This performs every read-only check and raises `SwitchBlocked` if
    the switch is not safe. It changes nothing.
    """
    if not cluster.has_node(target_name):
        raise SwitchBlocked(
            f"{target_name!r} is not a configured node "
            f"({[n.name for n in cluster.nodes]})"
        )
    if (cluster.upgrade or {}).get("phase") in ("preparing", "ready", "switching"):
        raise SwitchBlocked(
            f"{cluster.upgrade.get('node')} is being upgraded, and the copy for that is "
            "made from the primary. Finish the upgrade on the Upgrades page, or clean it "
            "up there first")

    target = cluster.node(target_name)
    current = cluster.primary_node

    if target.name == current.name:
        raise SwitchBlocked(
            f"{target.name!r} is already the primary - nothing to switch"
        )

    if not target.can_be("primary"):
        raise SwitchBlocked(
            f"node {target.name!r} is not allowed to be a primary; its "
            f"allowed_roles is {target.allowed_roles}. Edit cluster.yaml to "
            f"add 'primary' to that node's allowed_roles if that is intended."
        )

    plan = SwitchPlan(
        target=target.name, current_primary=current.name, steps=[]
    )

    # --- the admin role must exist on both nodes -----------------------
    for n in (target, current):
        if not n.can_admin():
            raise SwitchBlocked(
                f"node {n.name!r} has no admin_user configured, so the app "
                f"cannot administer it. Add 'admin_user' to that node in "
                f"cluster.yaml (the role needs pg_promote, "
                f"pg_write_all_settings and pg_signal_backend)."
            )

    # --- fencing needs SSH to the old primary -------------------------
    # Without SSH we cannot stop the old primary, so we cannot rule out
    # split brain. This is checked before anything else is considered.
    #
    # The key used here is the node's own - or the shared key, if the
    # node has been onboarded with it. Either way the guard is the
    # same: the app has to be able to fence the old primary, or it
    # stops.
    try:
        reachable = t.ssh_reachable(
            current.host, user=current.ssh_user, key=_key_for(current),
            timeout=8,
        )
    except t.SSHError as exc:
        # The key itself is missing - the node is marked as onboarded,
        # but the shared key is not in the credential store any more.
        # That is a blocked switch, not a server error.
        raise SwitchBlocked(
            f"cannot reach {current.name!r} over SSH: {exc}. The key for it "
            "is missing from the credential store - the node is marked as "
            "onboarded, but the shared key is not there any more. Put the "
            "shared key back, or clear the onboarding marker."
        ) from exc
    if not reachable:
        raise SwitchBlocked(
            f"cannot reach {current.name!r} over SSH at {current.host}. The "
            f"switch has to fence the old primary before promoting the new "
            f"one - otherwise the two could both accept writes. Fix SSH "
            f"access first (check the ssh_key and the firewall on "
            f"{current.host})."
        )

    # --- check the target is a healthy, caught-up replica -------------
    tstat = inspect_node(target)
    if not tstat.reachable:
        raise SwitchBlocked(
            f"the target {target.name!r} is not reachable at {target.address}: "
            f"{tstat.error}"
        )
    if tstat.in_recovery is False:
        raise SwitchBlocked(
            f"the target {target.name!r} is already a primary, so it cannot "
            f"be promoted"
        )

    # --- check the current primary ------------------------------------
    cstat = inspect_node(current)
    if not cstat.reachable:
        # Unreachable is not the same as stopped. It might still be
        # running and accepting writes.
        plan.warnings.append(
            f"the current primary {current.name!r} is not reachable at "
            f"{current.address} ({cstat.error}). It must be fenced before "
            f"promoting, otherwise the cluster could split brain."
        )
    else:
        if cstat.in_recovery is False:
            pass  # it is up and writable - normal before a switch
        else:
            raise SwitchBlocked(
                f"the current primary {current.name!r} is in recovery, so it "
                f"is already not a primary - the configured primary is wrong"
            )

    # --- the reversal problem ------------------------------------------
    ok, why = cstat.can_rewind()
    if not ok:
        plan.warnings.append(
            f"{current.name!r} cannot be rewound after this switch: {why} "
            f"It will need a full base backup to become a replica again."
        )

    # --- lag ------------------------------------------------------------
    # The gate uses the furthest-behind replica, because a switch
    # repoints every other replica at the new primary - a replica that
    # is far behind would lose its place in the topology.
    lag_detail = replication_lag_detail(current)
    worst = None
    for row in lag_detail:
        if row["lag_bytes"] is None:
            continue
        if worst is None or row["lag_bytes"] > worst["lag_bytes"]:
            worst = row
    if worst and worst["lag_bytes"] > cluster.max_lag_bytes:
        who = worst["application_name"] or "a replica"
        raise SwitchBlocked(
            f"{who} is {worst['lag_bytes']} bytes behind the primary, "
            f"above the configured limit of {cluster.max_lag_bytes} bytes. "
            "Wait for it to catch up before switching."
        )
    streaming = {str(r["application_name"]) for r in lag_detail}
    if streaming and target.name not in streaming:
        plan.warnings.append(
            f"{target.name!r} does not appear in pg_stat_replication on "
            f"{current.name!r} under its own name, so its lag could not be "
            "measured. Check that it is streaming from this primary."
        )

    # --- the steps ------------------------------------------------------
    plan.steps = [
        Step(
            "backup",
            "take a pg_dump of every database on the current primary"
            + ("" if current.is_service else
               f", on {current.name} itself as the local postgres user, into "
               f"{NODE_BACKUP_DIR}/<time>-{current.name}/ (0700)"),
            commands=[
                (f"runuser -u postgres -- pg_dump -p {current.port} -Fc -d {db} "
                 f"-f {NODE_BACKUP_DIR}/<time>-{current.name}/{db}.dump"
                 if not current.is_service else
                 f"pg_dump -h {current.host} -p {current.port} -U {current.superuser} "
                 f"-Fc {db} > {cluster.backup_dir}/{db}-{current.name}.dump")
                for db in (current.databases or ["postgres"])
            ],
        ),
        Step(
            "quiesce",
            "block writes on the current primary so nothing is lost",
            commands=[
                f"write default_transaction_read_only = 'on' into "
                f"postgresql.auto.conf on {current.name}   "
                f"(ALTER SYSTEM is superuser-only on PG17, so the file is "
                f"written over SSH)",
                f"SELECT pg_reload_conf();  -- on {current.name}",
            ],
            destructive=True,
        ),
        Step(
            "fence",
            f"stop the PostgreSQL cluster on {current.name}'s port (only that "
            "one, so a same-server replica keeps running) and set it to manual "
            "start, so a reboot cannot bring it back as a second primary",
            commands=[
                _ssh_cmd(
                    current,
                    f"pg_ctlcluster <version> <cluster on port {current.port}> "
                    "stop -m fast; echo manual > start.conf"
                    if not current.is_service
                    else ("docker service update --replicas 0 " + (current.service or "")
                          if current.runtime_kind == "swarm" else
                          f"docker update --restart=no {current.service}; "
                          f"docker stop {current.service}"),
                )
            ],
            destructive=True,
        ),
        Step(
            "catch-up",
            "wait for the target to replay everything the old primary wrote",
            commands=[
                f"SELECT pg_last_wal_replay_lsn() = pg_last_wal_receive_lsn() "
                f"-- on {target.name}",
            ],
        ),
        Step(
            "promote",
            f"promote {target.name} to primary",
            commands=[f"SELECT pg_promote(true, 60);  -- on {target.name}"],
            destructive=True,
        ),
        Step(
            "repoint",
            "give every other replica a slot on the new primary and point it "
            "there as the replicator over verify-full TLS (password in a 0600 "
            "passfile, never in primary_conninfo), then reload",
            commands=[
                f"SELECT pg_create_physical_replication_slot('<replica>_slot')"
                f"  -- on {target.name}",
                f"primary_conninfo = 'host={target.host} port={target.port} "
                "user=replicator sslmode=verify-full ... passfile=...'  "
                "-- each replica",
            ],
            destructive=True,
        ),
        Step(
            "verify",
            "confirm the new primary accepts writes and the old one is read-only",
            commands=[
                "SELECT pg_is_in_recovery();  -- expect false on the new primary",
                "SELECT pg_is_in_recovery();  -- expect true on the old primary",
            ],
        ),
    ]
    return plan


SWITCH_STEPS = ("backup", "quiesce", "fence", "catch-up", "promote",
                "writable", "repoint", "keep read-only")


class _Progress:
    """Reports each step as it starts and ends, with how long it took."""

    def __init__(self, cb=None):
        self.cb = cb
        self.current: str | None = None
        self.t0 = 0.0
        self.marks: dict[str, float] = {}

    def start(self, name: str, detail: str = "") -> None:
        self.current, self.t0 = name, time.monotonic()
        self.marks[name] = self.t0
        if self.cb:
            self.cb(name, "running", detail, None)

    def done(self, detail: str = "", state: str = "ok") -> None:
        if self.current is None:
            return
        took = round(time.monotonic() - self.t0, 2)
        if self.cb:
            self.cb(self.current, state, detail, took)
        self.current = None

    def fail(self, detail: str) -> None:
        self.done(detail, state="failed")


def execute_switch(
    cluster: Cluster,
    target_name: str,
    dry_run: bool = True,
    log=None,
    progress=None,
) -> dict:
    """Perform the switch. `dry_run=True` only prints the plan.

    `progress(step, state, detail, seconds)` is called as each step of
    SWITCH_STEPS starts ("running") and ends ("ok", "failed", "skipped").
    """
    plan = plan_switch(cluster, target_name)
    pg = _Progress(progress)

    if log:
        log(f"switch plan for {target_name}:")
        for line in plan.render().splitlines():
            log(f"  {line}")

    if dry_run:
        return {"status": "dry-run", "plan": plan.render(), "warnings": plan.warnings}

    target = cluster.node(target_name)
    current = cluster.primary_node
    steps_run: list[str] = []
    result: dict = {"status": "ok", "steps": steps_run, "warnings": plan.warnings}
    try:
        return _run_switch(cluster, plan, target, current, steps_run, result, pg)
    except SwitchBlocked as exc:
        pg.fail(str(exc))
        raise


def _run_switch(cluster, plan, target, current, steps_run, result, pg) -> dict:
    # 1. backup ---------------------------------------------------------
    pg.start("backup", f"pg_dump of every database on {current.name}")
    # The dump runs on the app host (not over SSH to the node) so it
    # only needs SQL access, not shell access to the database host.
    # pg_dump writes the file itself (-f): capturing a 48 GB dump
    # through a pipe would fill the app host's memory.
    if not current.is_service:
        steps_run.extend(_backup_on_node(current))
    else:
        Path(cluster.backup_dir).mkdir(parents=True, exist_ok=True)
    for db in ([] if not current.is_service else (current.databases or ["postgres"])):
        out = f"{cluster.backup_dir}/{db}-{current.name}.dump"
        cmd = ["pg_dump", current.admin_dsn(db), "-Fc", "-f", out]
        try:
            proc = subprocess.run(
                cmd, capture_output=True, timeout=1800
            )
        except FileNotFoundError as exc:
            raise SwitchBlocked(
                "pg_dump is not installed on the app host, so the "
                "pre-switch backup cannot be taken. Install "
                "postgresql-client."
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise SwitchBlocked(
                f"the backup of {db} timed out, so the switch was aborted"
            ) from exc
        if proc.returncode != 0:
            raise SwitchBlocked(
                f"the backup of {db} failed "
                f"({proc.stderr.decode(errors='replace')[:300]}), so the "
                f"switch was aborted. Nothing was changed."
            )
        try:
            written = Path(out).stat().st_size
        except OSError:
            written = 0
        if written == 0:
            raise SwitchBlocked(
                f"the backup of {db} produced an empty file ({out}), so the "
                f"switch was aborted. Nothing was changed."
            )
        steps_run.append(f"backup {db} -> {out}")
    pg.done(f"{len(current.databases or [])} database(s) dumped")

    # 2. quiesce + fence the old primary --------------------------------
    pg.start("quiesce", f"make {current.name} read-only")
    quiesced_at = time.monotonic()
    # The read-only flag is written straight into postgresql.auto.conf
    # over SSH, because ALTER SYSTEM is superuser-only on PostgreSQL 17.
    try:
        _write_settings(current, {"default_transaction_read_only": "on"})
        t.execute(current.admin_dsn(), "SELECT pg_reload_conf()")
        steps_run.append("quiesced the old primary (read-only)")
        pg.done("writes are refused from here until the new primary is up")
    except (t.SSHError, t.SQLError) as exc:
        result["warnings"].append(
            f"could not set the old primary read-only ({exc}); it will be "
            f"fenced instead"
        )
        pg.done(f"could not set read-only ({exc}); fencing instead", "skipped")
    pg.start("fence", f"stop {current.name} and set it to manual start")

    try:
        # One fence for every runtime: the Debian cluster on the port, a
        # plain container (restart policy off, then stopped) or a Swarm
        # service (scaled to 0).
        out = replication.run_on(current, replication.fence_script(current))
        for line in out.splitlines()[-2:]:
            steps_run.append(f"  {line}")
        steps_run.append(f"fenced {current.name}")
        pg.done(f"{current.name} is stopped")
    except t.SSHError as exc:
        raise SwitchBlocked(
            f"could not fence the old primary {current.name!r} ({exc}). "
            f"It may still be accepting writes, so promoting now could "
            f"split the cluster. Fix fencing first."
        ) from exc

    # 3. wait for the target to catch up -------------------------------
    pg.start("catch-up", f"wait for {target.name} to replay everything")
    deadline = time.time() + 120
    while time.time() < deadline:
        try:
            received = t.scalar(
                target.dsn(), "SELECT pg_last_wal_receive_lsn()"
            )
            replayed = t.scalar(
                target.dsn(), "SELECT pg_last_wal_replay_lsn()"
            )
            if received and replayed and received == replayed:
                break
        except t.SQLError:
            pass
        time.sleep(2)
    else:
        raise SwitchBlocked(
            f"{target.name!r} did not catch up within 120s. The old primary "
            f"is fenced, so the cluster is read-only right now - the switch "
            f"must be completed or the old primary restarted."
        )
    steps_run.append(f"{target.name} caught up")
    pg.done(f"{target.name} has every change")

    # 4. promote --------------------------------------------------------
    pg.start("promote", f"promote {target.name}")
    try:
        t.execute(target.admin_dsn(), "SELECT pg_promote(true, 60)", timeout=90)
    except t.SQLError as exc:
        raise SwitchBlocked(
            f"promotion of {target.name!r} failed: {exc}. The old primary is "
            f"fenced, so the cluster is currently read-only."
        ) from exc
    steps_run.append(f"promoted {target.name}")
    pg.done()

    # 5. wait for it to leave recovery ---------------------------------
    pg.start("writable", f"wait for {target.name} to accept writes")
    left_recovery = False
    for _ in range(30):
        try:
            if _as_bool(
                t.scalar(target.dsn(), "SELECT pg_is_in_recovery()")
            ) is False:
                left_recovery = True
                break
        except t.SQLError:
            pass
        time.sleep(2)
    if not left_recovery:
        raise SwitchBlocked(
            f"{target.name!r} did not leave recovery within 60s of the "
            "promotion, so the switch was stopped here. The old primary is "
            "fenced, so the cluster is read-only right now - read the "
            "target's PostgreSQL log before doing anything else."
        )
    steps_run.append(f"{target.name} is out of recovery")
    pause = round(time.monotonic() - quiesced_at, 2)
    result["write_pause_seconds"] = pause
    pg.done(f"{target.name} accepts writes; writes were paused for {pause}s")

    # 6. repoint the other replicas -------------------------------------
    others = [o for o in cluster.nodes if o.name not in (target.name, current.name)]
    pg.start("repoint", f"point {len(others)} other replica(s) at {target.name}")
    # Each gets its own slot on the new primary first, so the primary
    # keeps the WAL it needs from the moment it is pointed there.
    for other in cluster.nodes:
        if other.name in (target.name, current.name):
            continue
        try:
            slot = replication.ensure_slot(target, other.name)
            if other.is_service:
                # A containerised replica keeps the old way of being
                # pointed: it has no Debian layout to place a passfile in.
                conninfo = (
                    f"host={target.host} port={target.port} "
                    f"user={other.admin_user or other.superuser} "
                    f"sslmode=require application_name={other.name}"
                )
                t.set_recovery_settings(other, {"primary_conninfo": conninfo,
                                                "primary_slot_name": slot})
                t.execute(other.admin_dsn(), "SELECT pg_reload_conf()")
                result["warnings"].append(
                    f"{other.name} runs in a container, so it was repointed "
                    "with sslmode=require rather than verify-full")
            else:
                replication.run_on(other, *replication.repoint_script(
                    cluster, other, target))
            steps_run.append(f"repointed {other.name} at {target.name} on {slot}")
        except (t.SSHError, t.SQLError, replication.ReplicationError) as exc:
            result["warnings"].append(
                f"could not repoint {other.name} at {target.name}: {exc}"
            )

    pg.done(f"{len(others)} replica(s) repointed" if others else "no other replicas",
            "ok" if others else "skipped")

    # 7. the old primary stays fenced and read-only -------------------
    pg.start("keep read-only", f"leave {current.name} read-only and fenced")
    # The switch does NOT turn the old primary back into a replica.
    # Without wal_log_hints or data checksums it cannot be rewound, so
    # it has to be rebuilt from a base backup. Until that has happened
    # it must stay read-only: a stopped primary that is started again
    # with writes enabled would be a second primary - split brain.
    try:
        _write_settings(current, {"default_transaction_read_only": "on"},
                        reload=False)
        steps_run.append("kept the old primary read-only")
    except (t.SSHError, t.SQLError) as exc:
        result["warnings"].append(
            f"could not keep the old primary read-only ({exc}); it is still "
            "fenced, so it cannot accept writes until it is started again"
        )

    pg.done(f"{current.name} waits to be rejoined")

    # 8. write the new topology to the config --------------------------
    cluster.primary = target.name
    if current.name not in cluster.fenced:
        cluster.fenced.append(current.name)
    cluster.fenced = [f for f in cluster.fenced if f != target.name]
    result["new_primary"] = target.name
    result["old_primary"] = current.name
    result["note"] = (
        f"{current.name} is stopped, set to manual start and read-only. "
        f"Rejoin it as a replica of {target.name} (Replication > Rejoin, or "
        f"'ha-control rejoin {current.name}'): pg_rewind when it can, a fresh "
        "clone when it cannot."
    )
    return result


NODE_BACKUP_DIR = "/var/backups/ha-control"


def _backup_on_node(node: Node) -> list[str]:
    """pg_dump every database on the node itself, as the local postgres user.

    The control plane's roles are least-privilege and cannot read
    application tables, so the dump runs where the data is, over peer
    authentication. No new privilege, and the data never crosses the
    network. Each switch gets its own timestamped directory (0700).
    """
    stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
    out_dir = f"{NODE_BACKUP_DIR}/{stamp}-{v.node_name(node.name)}"
    dbs = [v.pg_ident(d, "database") for d in (node.databases or ["postgres"])]
    lines = ["set -eu", "umask 077",
             f"install -d -m 0700 -o postgres -g postgres {NODE_BACKUP_DIR} {out_dir}"]
    for db in dbs:
        f = f"{out_dir}/{db}.dump"
        lines += [
            f"runuser -u postgres -- pg_dump -p {int(node.port)} -Fc -d {db} -f {f}",
            f"test -s {f}",
            f'echo "{db} $(stat -c %s {f}) bytes"',
        ]
    try:
        res = t.ssh_exec(node.host, "\n".join(lines), user=node.ssh_user,
                         key=_key_for(node), timeout=1800)
    except t.SSHError as exc:
        raise SwitchBlocked(
            f"the backup on {node.name} failed ({str(exc)[:300]}), so the "
            "switch was aborted. Nothing was changed.") from exc
    return [f"backup {line} -> {node.name}:{out_dir}"
            for line in res.stdout.strip().splitlines()]


def _write_settings(node: Node, settings: dict[str, str],
                    reload: bool = True) -> None:
    """Write auto.conf settings on the cluster that owns the node's port."""
    if node.is_service:
        t.set_recovery_settings(node, settings)
        return
    try:
        replication.run_on(node, *replication.settings_script(
            node, settings, reload=reload))
    except replication.ReplicationError as exc:
        raise t.SSHError(str(exc)) from exc


def now_iso() -> str:
    return datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds")
