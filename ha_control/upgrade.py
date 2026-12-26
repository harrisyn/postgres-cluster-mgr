"""Adopt an existing PostgreSQL, and upgrade it side by side.

    ha-control adopt --node db-1                     # what is running, how far behind
    ha-control adopt --node db-1 --maintain --yes    # pin the cluster to that version
    ha-control upgrade --node db-1 --to 18           # the plan
    ha-control upgrade --node db-1 --to 18 --yes     # do it
    ha-control upgrade-rollback --node db-1 --from 16 --yes
    ha-control upgrade-finalize --node db-1 --from 16 --confirm db-1

**Adopting.** The control plane connects to the existing server and
reads its version, data directory, checksums, `wal_log_hints`,
extensions and databases, and compares the version with the current
PostgreSQL releases. *Maintaining* records the major version on the
cluster: every node provisioned afterwards gets that same major, which
streaming replication requires anyway.

**Upgrading** follows the side-by-side path, with Debian's
`pg_upgradecluster` (the tool the PGDG packages ship for exactly this):

1. install the new major's packages next to the old ones (the old
   server keeps running);
2. record what is there - databases, roles, extensions - so it can be
   compared afterwards;
3. `pg_upgradecluster -m upgrade` creates the new cluster on a spare
   port, runs `pg_upgrade` (which checks compatibility before touching
   anything) **in copy mode**, so the old data directory is never
   modified, then moves the new cluster to the original port, moves the
   old one to the spare port and sets it to start manually;
4. re-apply the hardened configuration if the copy lost any of it;
5. verify: the new version answers on the original port, over TLS,
   with the same databases, roles and extensions;
6. analyze the new cluster (`vacuumdb --analyze-in-stages`).

The old cluster is left stopped, intact, on the spare port. **Rollback**
stops the new one, swaps the ports back and starts the old one.
**Finalize** drops the old cluster, after a typed confirmation - only
then is the rollback gone.

`--link` mode is refused: after the new cluster starts, the old one can
no longer be used, which removes the rollback. `--clone` is offered
where the filesystem supports reflinks (XFS, Btrfs): it is as safe as
copy mode and nearly as fast as link mode.

Physical replicas cannot follow a primary on a newer major. A primary
with replicas is only upgraded with `--detach-replicas`; they must then
be rebuilt with add-replica on the new version.
"""
from __future__ import annotations

import shlex
from dataclasses import dataclass, field

from . import provision as pv
from . import transport as t
from . import validate as v
from . import versions
from .config import Cluster, Node

METHODS = ("upgrade", "clone", "dump")


class UpgradeError(RuntimeError):
    """The upgrade cannot go ahead as asked."""


# ---------------------------------------------------------------------------
# Detecting what is there
# ---------------------------------------------------------------------------

DETECT_SQL = (
    "SELECT current_setting('server_version_num') AS version_num, "
    "current_setting('server_version') AS version, "
    "current_setting('data_checksums') AS checksums, "
    "current_setting('wal_log_hints') AS wal_log_hints, "
    "current_setting('ssl') AS ssl, "
    "pg_is_in_recovery() AS in_recovery, "
    "(SELECT string_agg(datname, ',' ORDER BY datname) FROM pg_database "
    " WHERE NOT datistemplate) AS databases, "
    "(SELECT string_agg(extname || ' ' || extversion, ',' ORDER BY extname) "
    " FROM pg_extension) AS extensions, "
    "(SELECT pg_size_pretty(sum(pg_database_size(datname))) FROM pg_database) "
    " AS size"
)


@dataclass
class Detected:
    node: str
    version_num: int
    version: str
    checksums: str
    wal_log_hints: str
    ssl: str
    in_recovery: bool
    databases: list[str]
    extensions: list[str]
    size: str
    assessment: versions.Assessment
    notes: list[str] = field(default_factory=list)

    def view(self) -> dict:
        return {"node": self.node, "version": self.version,
                "major": self.version_num // 10000,
                "checksums": self.checksums,
                "wal_log_hints": self.wal_log_hints, "ssl": self.ssl,
                "in_recovery": self.in_recovery, "databases": self.databases,
                "extensions": self.extensions, "size": self.size,
                "assessment": self.assessment.view(), "notes": self.notes}


def detect(node: Node, refresh: bool = True) -> Detected:
    if refresh:
        versions.refresh()
    try:
        r = t.query(node.admin_dsn(), DETECT_SQL)
    except t.SQLError as exc:
        raise UpgradeError(f"cannot connect to {node.name} at {node.address}: "
                           f"{exc}") from exc
    row = r.dicts()[0]
    num = int(row["version_num"])
    d = Detected(
        node=node.name, version_num=num, version=row["version"],
        checksums=row["checksums"], wal_log_hints=row["wal_log_hints"],
        ssl=row["ssl"], in_recovery=row["in_recovery"] == "t",
        databases=[x for x in (row["databases"] or "").split(",") if x],
        extensions=[x for x in (row["extensions"] or "").split(",") if x],
        size=row["size"] or "?", assessment=versions.assess(num),
    )
    if d.in_recovery:
        d.notes.append(f"{node.name} is a replica; adopt the primary instead")
    if d.ssl != "on":
        d.notes.append("TLS is off; provisioning or the audit will flag it")
    if d.checksums != "on" and d.wal_log_hints != "on":
        d.notes.append("neither checksums nor wal_log_hints is on, so the old "
                       "primary cannot be rewound after a switch")
    return d


def maintain(cluster: Cluster, detected: Detected) -> Cluster:
    """Pin the cluster to the detected major."""
    if detected.in_recovery:
        raise UpgradeError("pin the version from the primary, not a replica")
    cluster.pg_version = detected.version_num // 10000
    return cluster


# ---------------------------------------------------------------------------
# Upgrading
# ---------------------------------------------------------------------------

SNAPSHOT_SQL = (
    "SELECT 'db:' || datname FROM pg_database WHERE NOT datistemplate "
    "UNION ALL SELECT 'role:' || rolname FROM pg_roles "
    "WHERE rolname !~ '^pg_' "
    "UNION ALL SELECT 'ext:' || extname FROM pg_extension "
    "ORDER BY 1"
)


def _q(s) -> str:
    return shlex.quote(str(s))


def _cluster_script(old: int) -> str:
    return pv._script(
        f"pg_lsclusters -h {old} main | grep -q . || "
        f"{{ echo 'no {old}/main cluster on this host' >&2; exit 6; }}",
        f"pg_lsclusters -h {old} main",
        f'data=$(pg_conftool -s {old} main show data_directory)',
        # pg_upgrade in copy mode needs room for a second copy.
        'need=$(du -sk "$data" | cut -f1)',
        'free=$(df -Pk "$(dirname "$data")" | awk \'NR==2 {print $4}\')',
        'echo "data=${need}K free=${free}K"',
        'if [ "$free" -lt $((need + need / 10)) ]; then',
        '  echo "not enough free space for a copy upgrade" >&2; exit 7',
        "fi",
    )


def _snapshot_script(version: int) -> str:
    return pv._script(
        f"port=$(pg_conftool -s {version} main show port)",
        'runuser -u postgres -- psql -X -A -t -q -p "$port" -d postgres '
        f"-c {_q(SNAPSHOT_SQL)}",
    )


def _upgrade_script(old: int, new: int, method: str) -> str:
    m = {"upgrade": "-m upgrade", "clone": "-m upgrade --clone",
         "dump": "-m dump"}[method]
    return pv._script(
        f"pg_lsclusters -h {new} main | grep -q . && "
        f"{{ echo 'a {new}/main cluster already exists; finalize or remove it "
        "first' >&2; exit 8; }} || true",
        f"pg_upgradecluster -v {new} {m} {old} main",
        f"pg_lsclusters {old} main",
        f"pg_lsclusters {new} main",
    )


def _reapply_script(old: int, new: int) -> str:
    """pg_upgradecluster copies the configuration; this makes sure our
    drop-in and pg_hba made it across, and fixes ownership."""
    o, n = f"/etc/postgresql/{old}/main", f"/etc/postgresql/{new}/main"
    return pv._script(
        f"if [ -f {o}/conf.d/10-ha-control.conf ] && "
        f"[ ! -f {n}/conf.d/10-ha-control.conf ]; then",
        f"  install -d -m 0755 -o postgres -g postgres {n}/conf.d",
        f"  install -m 0640 -o postgres -g postgres "
        f"{o}/conf.d/10-ha-control.conf {n}/conf.d/",
        f"  grep -Eq \"^[[:space:]]*include_dir[[:space:]]*=[[:space:]]*'conf.d'\" "
        f"{n}/postgresql.conf || echo \"include_dir = 'conf.d'\" >> {n}/postgresql.conf",
        "  changed=1",
        "fi",
        f"cmp -s {o}/pg_hba.conf {n}/pg_hba.conf || {{ install -m 0640 -o postgres "
        f"-g postgres {o}/pg_hba.conf {n}/pg_hba.conf; changed=1; }}",
        f'[ "${{changed:-0}}" = 1 ] && pg_ctlcluster {new} main restart || true',
        f'echo "new cluster port: $(pg_conftool -s {new} main show port)"',
        f'echo "old cluster port: $(pg_conftool -s {old} main show port) '
        f'(start: $(cat {o}/start.conf | grep -v "^#" | tr -d "[:space:]"))"',
    )


def _analyze_script(new: int) -> str:
    return pv._script(
        f"port=$(pg_conftool -s {new} main show port)",
        'runuser -u postgres -- vacuumdb --all --analyze-in-stages -p "$port" '
        "--quiet",
    )


@dataclass
class UpgradePlan(pv.Plan):
    old: int = 0
    new: int = 0
    method: str = "upgrade"


def plan(cluster: Cluster, node_name: str, to_version: int,
         method: str = "upgrade", detach_replicas: bool = False,
         detected: Detected | None = None) -> UpgradePlan:
    node = cluster.node(v.node_name(node_name))
    if method == "link":
        raise UpgradeError("link mode is refused: once the new cluster starts the "
                           "old one is unusable, so there is no rollback. Use "
                           "'upgrade' (copy) or 'clone'")
    if method not in METHODS:
        raise UpgradeError(f"method must be one of {', '.join(METHODS)}")
    if node.service:
        raise UpgradeError(f"{node.name} runs in a container ({node.service}). Keep "
                           "it as it is for now, and use the Upgrades page afterwards: "
                           "it makes a new container and moves the data")
    if node.pg_cluster != "main":
        raise UpgradeError(
            f"{node.name} is cluster {node.pg_cluster}, and the side-by-side "
            "upgrade works on a server's main cluster. Switch the primary to "
            "a node on its own server's main cluster first, or upgrade by "
            "adding replicas on the new version")
    to_version = int(to_version)
    if to_version not in pv.SUPPORTED_VERSIONS:
        raise UpgradeError(f"PostgreSQL {to_version} is not supported here; "
                           f"choose one of {pv.SUPPORTED_VERSIONS}")
    d = detected or detect(node)
    if d.in_recovery:
        raise UpgradeError(f"{node.name} is a replica. Upgrade the primary, then "
                           "rebuild the replicas on the new version")
    old = d.version_num // 10000
    if to_version <= old:
        raise UpgradeError(f"{node.name} already runs {old}; nothing to upgrade "
                           f"to {to_version}")
    others = [n for n in cluster.nodes if n.name != node.name]
    p = UpgradePlan(node=node.name, host=node.host, version=to_version,
                    role="primary" if node.name == cluster.primary else "standalone",
                    old=old, new=to_version, method=method)
    if others and not detach_replicas:
        raise UpgradeError(
            f"{', '.join(n.name for n in others)} replicate from this cluster "
            f"and cannot follow a {to_version} primary. Re-run with "
            "--detach-replicas, then rebuild them with add-replica on "
            f"{to_version}")
    if others:
        p.warnings.append(
            f"{', '.join(n.name for n in others)} will stop replicating and must "
            f"be rebuilt on {to_version} with add-replica")
    p.warnings.append(
        "writes stop while pg_upgrade runs" + (" (the dump method keeps the old "
        "server up but loses writes made during the dump: pause the pooler)"
        if method == "dump" else f"; copying {d.size} takes a while"
        + (", cloning is near-instant" if method == "clone" else "")))
    exts = [e for e in d.extensions if not e.startswith("plpgsql ")]
    if exts:
        p.warnings.append("extensions installed: " + ", ".join(exts)
                          + f". Each needs a {to_version} package on the host; "
                          "pg_upgrade refuses to start otherwise")

    snap: dict = {}
    p.steps = [
        pv.Step("preflight", f"check {old}/main exists and there is room for a "
                             "second copy of the data", _cluster_script(old),
                changes=False, timeout=120),
        pv.Step("repository", "make sure the PGDG repository is configured",
                pv._repo_script(pv.PGDG_FINGERPRINT), timeout=600),
        pv.Step("packages", f"install postgresql-{to_version} next to {old} "
                            "(no new cluster yet; the old one keeps running)",
                pv._packages_script(to_version, False), timeout=900),
        pv.Step("snapshot", "record the databases, roles and extensions",
                _snapshot_script(old), changes=False, timeout=60),
        pv.Step("upgrade", f"pg_upgradecluster {old} -> {to_version} ({method}); "
                           "the new cluster takes the original port, the old one "
                           "is kept, stopped, on a spare port",
                _upgrade_script(old, to_version, method), timeout=6 * 3600),
        pv.Step("configuration", "make sure the hardened configuration and "
                                 "pg_hba.conf came across",
                _reapply_script(old, to_version), timeout=180),
        pv.Step("verify", f"connect on the original port and check it is "
                          f"{to_version}, over TLS, with the same databases, "
                          "roles and extensions", changes=False,
                local=lambda: _verify(node, to_version, snap)),
        pv.Step("analyze", "rebuild the planner statistics "
                           "(vacuumdb --analyze-in-stages)",
                _analyze_script(to_version), timeout=6 * 3600),
    ]
    p._snapshot = snap  # filled when the snapshot step runs
    return p


def _parse_snapshot(out: str) -> set[str]:
    return {ln.strip() for ln in out.splitlines()
            if ln.strip().startswith(("db:", "role:", "ext:"))}


def _verify(node: Node, version: int, snap: dict) -> str:
    r = t.query(node.admin_dsn(), (
        "SELECT current_setting('server_version_num')::int / 10000 AS major, "
        "(SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()) AS ssl"))
    row = r.dicts()[0]
    if int(row["major"]) != version:
        raise UpgradeError(f"{node.name} answers as {row['major']}, not {version}")
    after = {x[0] for x in t.query(node.admin_dsn(), SNAPSHOT_SQL).rows}
    before = snap.get("before", set())
    missing = before - after
    if missing:
        raise UpgradeError("missing after the upgrade: " + ", ".join(sorted(missing)))
    tls = "over TLS" if row["ssl"] == "t" else "WITHOUT TLS"
    return (f"{node.name} runs {version} {tls}; {len(before)} databases, roles "
            "and extensions all present")


def execute(cluster: Cluster, p: UpgradePlan, log=print) -> dict:
    node = cluster.node(p.node)
    key = t._key_for(node)
    done = []
    for i, step in enumerate(p.steps, 1):
        log(f"[{i}/{len(p.steps)}] {step.name}: {step.description}")
        try:
            if step.local is not None:
                out = step.local()
                if isinstance(out, str):
                    log(f"    {out}")
            if step.script:
                res = t.ssh_exec(node.host, step.script, user=node.ssh_user,
                                 key=key, timeout=step.timeout, input=step.stdin)
                if step.name == "snapshot":
                    p._snapshot["before"] = _parse_snapshot(res.out)
                for line in res.out.splitlines()[-6:]:
                    log(f"    {line}")
        except Exception as exc:  # noqa: BLE001
            upgraded = "upgrade" in done
            raise UpgradeError(
                f"stopped at step {i} ({step.name}): {exc}. Completed: "
                f"{', '.join(done) or 'nothing'}. "
                + ("The old cluster is intact and stopped on a spare port; "
                   f"'ha-control upgrade-rollback --node {p.node} --from {p.old}' "
                   "brings it back." if upgraded else
                   "The old cluster has not been changed.")
            ) from exc
        done.append(step.name)
    cluster.pg_version = p.new
    return {"status": "ok", "node": p.node, "from": p.old, "to": p.new,
            "steps": done,
            "next": (f"check the application, then 'ha-control upgrade-finalize "
                     f"--node {p.node} --from {p.old}' to drop the old cluster")}


def rollback_script(old: int, new: int, old_name: str = "main",
                    new_name: str = "main") -> str:
    """Back to the old cluster: stop the new one, swap the ports, start
    the old one, and make it start on boot again (and the new one not)."""
    old_name, new_name = v.pg_ident(old_name), v.pg_ident(new_name)
    o, n = f"{old} {old_name}", f"{new} {new_name}"
    return pv._script(
        f"pg_lsclusters -h {o} | grep -q . || "
        f"{{ echo 'the old {old}/{old_name} cluster is gone; nothing to roll "
        "back to' >&2; exit 9; }",
        f"newport=$(pg_conftool -s {n} show port)",
        f"oldport=$(pg_conftool -s {o} show port)",
        # A port in conf.d is read later and wins, so it changes there too.
        "set_port() {",
        '  for f in /etc/postgresql/"$1"/"$2"/conf.d/*.conf; do',
        '    if [ -f "$f" ]; then sed -i -E "s/^[[:space:]]*port[[:space:]]*=.*/port = $3/" "$f"; fi',
        "  done",
        '  pg_conftool "$1" "$2" set port "$3"',
        "}",
        f"pg_ctlcluster {n} stop || true",
        f'set_port {n} "$oldport"',
        f'set_port {o} "$newport"',
        f"echo auto > /etc/postgresql/{old}/{old_name}/start.conf",
        f"echo manual > /etc/postgresql/{new}/{new_name}/start.conf",
        "if [ -d /run/systemd/system ]; then systemctl daemon-reload; fi",
        f"pg_ctlcluster {o} start",
        f"pg_lsclusters -h {o}",
        f"pg_lsclusters -h {n}",
    )


def finalize_script(old: int, new: int, old_name: str = "main",
                    new_name: str = "main") -> str:
    """Drop the old cluster - only while the new one is online."""
    old_name, new_name = v.pg_ident(old_name), v.pg_ident(new_name)
    return pv._script(
        f"pg_lsclusters -h {new} {new_name} | awk '{{print $4}}' | grep -qx online || "
        f"{{ echo 'the {new}/{new_name} cluster is not online; refusing to drop "
        "the old one' >&2; exit 10; }",
        f"pg_dropcluster --stop {old} {old_name}",
        f"echo 'dropped {old}/{old_name}'",
    )


def run_simple(cluster: Cluster, node_name: str, script: str, log=print) -> str:
    node = cluster.node(v.node_name(node_name))
    res = t.ssh_exec(node.host, script, user=node.ssh_user, key=t._key_for(node),
                     timeout=600)
    for line in res.out.splitlines():
        log(f"    {line}")
    return res.out
