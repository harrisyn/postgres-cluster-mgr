"""First-run setup: one guided path to a hardened, replicated cluster.

The console's Setup view and `ha-control init` both drive this module.
It asks the questions an operator would otherwise answer by reading the
README, and turns the answers into an ordered list of operations built
from the pieces that already exist - the CA, provisioning, adopt and
upgrade, PgDog:

    new cluster                       existing primary
    -----------                       ----------------
    create the CA (if missing)        create the CA (if missing)
    pin the version                   detect its version and the gap to
                                        the latest release, then either
                                        keep it (pin) or upgrade it side
                                        by side (pg_upgradecluster copy)
    provision the primary             harden the primary (TLS, scram,
                                        pg_hba, least-privilege roles)
    switch the control plane to the least-privilege roles and verify-full
    clone each replica from the primary over verify-full TLS
    the application database and login, then PgDog (optional)

Nothing runs from `build()`; it only plans, and it plans everything up
front so a refusal (an unsupported version, a container node, no SSH
key) shows on the review screen instead of half way through. `run()`
stops at the first failure and says which operations completed. Every
operation checks before it changes, so the setup can be run again
after fixing the cause.
"""
from __future__ import annotations

import copy
import ipaddress
from dataclasses import dataclass, field
from typing import Callable

from . import pgdog
from . import pki
from . import provision as pv
from . import replfind
from . import secrets as pgpass
from . import sshkeys
from . import transport as t
from . import upgrade
from . import validate as v
from . import versions
from .config import Cluster, Pooler, apply_pooler_tls

DEFAULT_POOLER_PORT = 6432


class SetupError(RuntimeError):
    """The answers cannot be turned into a safe plan, or a step failed."""


# ---------------------------------------------------------------------------
# Readiness
# ---------------------------------------------------------------------------

@dataclass
class Check:
    key: str
    label: str
    ok: bool
    detail: str
    blocking: bool = True

    def view(self) -> dict:
        return {"key": self.key, "label": self.label, "ok": self.ok,
                "detail": self.detail, "blocking": self.blocking}


def _store_hint() -> str:
    """Why the topology cannot be saved, in terms the operator can act on.

    The usual cause is not a missing path - the compose sets one - but a
    missing key: without a key the store is ignored on purpose.
    """
    from . import store as st
    why = ("so the setup can record the version, the roles and the TLS "
           "policy it configures")
    if st.store_path() is None:
        return f"set HA_CONTROL_STORE (and HA_CONTROL_STORE_KEY) {why}"
    try:
        has_key = bool(st.store_passphrase())
    except st.StoreError:
        has_key = False
    if not has_key:
        return (f"HA_CONTROL_STORE is set but HA_CONTROL_STORE_KEY (or "
                f"HA_CONTROL_STORE_KEY_FILE) is empty; set a key {why}")
    return f"the node store at {st.store_path()} cannot be opened"


def readiness(cluster: Cluster | None, editable: bool) -> list[Check]:
    """What has to be true before the setup can run."""
    checks: list[Check] = []
    if cluster is None:
        checks.append(Check("topology", "Nodes are defined", False,
                            "the topology could not be loaded"))
        return checks
    checks.append(Check(
        "topology", "Nodes are defined", bool(cluster.nodes),
        f"{len(cluster.nodes)} node(s), primary {cluster.primary}"))
    checks.append(Check(
        "editable", "The topology can be saved", editable,
        "the setup's changes are saved to the topology" if editable else
        _store_hint()))
    try:
        has_shared = sshkeys.get_store().has_shared_key()
    except Exception:  # noqa: BLE001 - shown as missing
        has_shared = False
    checks.append(Check(
        "shared_key", "The control plane has its own SSH key", has_shared,
        "every server is reached with it" if has_shared else
        "none yet: create it here or on the Credentials page; each server "
        "you add is set up to trust it", blocking=False))
    missing = [n.name for n in cluster.nodes if not sshkeys.resolve_key(n)]
    checks.append(Check(
        "ssh", "The control plane has an SSH key for every node", not missing,
        "every node has a key" if not missing else
        f"no stored key for {', '.join(missing)}, so only the system's own SSH "
        "setup would be tried: generate the shared key in Credentials and add "
        "it to each node", blocking=False))
    checks.append(Check(
        "pgpass", "Generated passwords can be saved", pgpass.writable(),
        f"{pgpass.passfile_path()} is writable" if pgpass.writable() else
        f"{pgpass.passfile_path()} is read-only; point HA_CONTROL_PGPASSFILE "
        "at the secrets volume"))
    ca = pki.CA()
    checks.append(Check(
        "ca", "A certificate authority exists", ca.exists(),
        f"{ca.cert_path}" if ca.exists() else
        "none yet; the setup creates one", blocking=False))
    _, source = versions.table()
    checks.append(Check("releases", "Release data", True,
                        f"PostgreSQL release data from {source}",
                        blocking=False))
    return checks


def versions_view() -> dict:
    """The versions the setup can install, newest first."""
    majors = [m for m in versions.supported_majors()
              if m in pv.SUPPORTED_VERSIONS]
    table, source = versions.table()
    rows = []
    for m in sorted(set(majors), reverse=True):
        minor, eol = table.get(m, (None, None))
        rows.append({"major": m, "latest": f"{m}.{minor}" if minor is not None
                     else str(m), "eol": eol})
    return {"versions": rows, "recommended": rows[0]["major"] if rows else None,
            "source": source}


# ---------------------------------------------------------------------------
# The answers
# ---------------------------------------------------------------------------

@dataclass
class PoolerChoice:
    host: str
    port: int = DEFAULT_POOLER_PORT
    image: str = ""
    app_user: str = ""
    app_database: str = ""


@dataclass
class Choices:
    mode: str                       # "new" or "existing"
    control_cidrs: list[str]
    app_cidrs: list[str] = field(default_factory=list)
    version: int | None = None      # new: the version to install
    action: str = "maintain"        # existing: "adopt", "maintain" or "upgrade"
    upgrade_to: int | None = None
    upgrade_method: str = "upgrade"
    replicas: list[str] | None = None   # None: every non-primary node
    pooler: PoolerChoice | None = None


def _cidrs(raw, what: str) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        raw = [x for x in raw.replace(",", " ").split() if x]
    if not isinstance(raw, list):
        raise SetupError(f"{what} must be a list of networks")
    out = []
    for c in raw:
        try:
            net = ipaddress.ip_network(str(c).strip(), strict=False)
        except ValueError:
            raise SetupError(f"{c!r} is not a network (CIDR)") from None
        if net.prefixlen == 0:
            raise SetupError(f"{c} matches every address; name the networks")
        out.append(str(net))
    return out


def _int(raw, what: str) -> int | None:
    if raw in (None, ""):
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        raise SetupError(f"{what} must be a number") from None


def choices_from(data: dict) -> Choices:
    """Parse and validate the answers (from the console or the CLI)."""
    mode = str(data.get("mode") or "").strip()
    if mode not in ("new", "existing"):
        raise SetupError("say whether this is a new cluster or an existing "
                         "primary (mode: new or existing)")
    control = _cidrs(data.get("control_cidrs"), "control_cidrs")
    adopt = mode == "existing" and data.get("action") == "adopt"
    if not control and not adopt:
        raise SetupError("name the network the control plane connects from "
                         "(control_cidrs), e.g. 10.0.0.10/32")
    c = Choices(mode=mode, control_cidrs=control,
                app_cidrs=_cidrs(data.get("app_cidrs"), "app_cidrs"))
    if mode == "new":
        c.version = _int(data.get("version"), "version")
        if c.version is None:
            raise SetupError("choose the PostgreSQL version to install")
    else:
        c.action = str(data.get("action") or "maintain").strip()
        if c.action not in ("adopt", "maintain", "upgrade"):
            raise SetupError("action must be adopt, maintain or upgrade")
        c.upgrade_to = _int(data.get("upgrade_to"), "upgrade_to")
        c.upgrade_method = str(data.get("upgrade_method") or "upgrade").strip()
        if c.upgrade_method not in upgrade.METHODS:
            raise SetupError("upgrade_method must be one of "
                             + ", ".join(upgrade.METHODS))
    reps = data.get("replicas")
    if reps is not None:
        if not isinstance(reps, list):
            raise SetupError("replicas must be a list of node names")
        try:
            c.replicas = [v.node_name(str(r)) for r in reps]
        except v.ValidationError as exc:
            raise SetupError(str(exc)) from None
    pool = data.get("pooler")
    if pool:
        if not isinstance(pool, dict):
            raise SetupError("pooler must be an object")
        try:
            pc = PoolerChoice(
                host=v.host(str(pool.get("host") or "").strip()),
                port=v.port(_int(pool.get("port"), "pooler port")
                            or DEFAULT_POOLER_PORT),
                image=pgdog.check_image(str(pool.get("image") or "").strip()),
                app_user=str(pool.get("app_user") or "").strip(),
                app_database=str(pool.get("app_database") or "").strip(),
            )
            if not pc.app_user or not pc.app_database:
                raise SetupError("the pooler needs an application login and "
                                 "its database (PgDog has no pools without one)")
            v.pg_ident(pc.app_user, "application user")
            v.pg_ident(pc.app_database, "application database")
        except (v.ValidationError, pgdog.PgDogError) as exc:
            raise SetupError(str(exc)) from None
        if pc.app_user in set(pv.ROLE_NAMES.values()) | {"postgres"}:
            raise SetupError(f"{pc.app_user} is reserved for the control plane")
        c.pooler = pc
    return c


# ---------------------------------------------------------------------------
# The plan
# ---------------------------------------------------------------------------

@dataclass
class Op:
    key: str
    title: str
    detail: str
    run: Callable[[Callable[[str], None]], object]
    steps: list[str] = field(default_factory=list)

    def view(self) -> dict:
        return {"key": self.key, "title": self.title, "detail": self.detail,
                "steps": self.steps}


@dataclass
class Setup:
    choices: Choices
    version: int
    ops: list[Op] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    detected: dict | None = None

    def view(self) -> dict:
        return {"mode": self.choices.mode, "version": self.version,
                "ops": [o.view() for o in self.ops],
                "warnings": self.warnings, "detected": self.detected}

    def render(self) -> str:
        out = [f"Set up a PostgreSQL {self.version} cluster "
               f"({'from an existing primary' if self.choices.mode == 'existing' else 'from scratch'})",
               ""]
        if self.warnings:
            out.append("WARNINGS")
            out += [f"  ! {w}" for w in self.warnings]
            out.append("")
        out.append("OPERATIONS")
        for i, o in enumerate(self.ops, 1):
            out.append(f"  {i}. {o.title}")
            out.append(f"     {o.detail}")
        return "\n".join(out)


def _sql_on_primary(cluster: Cluster, sql: str, db: str = "postgres") -> str:
    primary = cluster.primary_node
    res = t.ssh_exec(
        primary.host,
        "set -eu\nrunuser -u postgres -- psql -X -q -A -t -v ON_ERROR_STOP=1 "
        f"-p {int(primary.port)} -d {v.pg_ident(db, 'database')} -f -",
        user=primary.ssh_user, key=t._key_for(primary), input=sql, timeout=120)
    return res.out


def _create_database_sql(db: str) -> str:
    db = v.pg_ident(db, "database")
    return (f"SELECT 'CREATE DATABASE {db}' WHERE NOT EXISTS "
            f"(SELECT 1 FROM pg_database WHERE datname = '{db}')\\gexec\n"
            f"REVOKE ALL ON DATABASE {db} FROM PUBLIC;\n")


def _own_database_sql(db: str, user: str) -> str:
    db = v.pg_ident(db, "database")
    user = v.pg_ident(user, "user")
    return f"ALTER DATABASE {db} OWNER TO {user};\n"


def _least_privilege(cluster: Cluster) -> None:
    """Point the control plane at the provisioned roles and verify-full."""
    for n in cluster.nodes:
        n.superuser = pv.ROLE_NAMES["monitor"]
        n.admin_user = pv.ROLE_NAMES["admin"]
    cluster.setup.pop("adopted", None)
    cluster.setup.pop("tls_only", None)
    cluster.sslmode = "verify-full"
    cluster.ssl_root_cert = str(pki.CA().cert_path)
    for n in cluster.nodes:
        n.sslmode, n.sslrootcert = cluster.sslmode, cluster.ssl_root_cert
    apply_pooler_tls(cluster)


def _keep_pooler_reachable(cluster: Cluster) -> str | None:
    """A PgDog we did not install has no certificate from our CA: keep
    its admin connection on the strongest mode it accepts instead of
    losing it when the cluster moves to verify-full."""
    p = cluster.pooler
    if p is None or pgdog.is_managed(cluster) or p.tls:
        return None
    from . import poolerfind
    try:
        r = poolerfind.negotiate(cluster)
    except Exception:  # noqa: BLE001
        return None
    if r["ok"]:
        p.tls = r["tls"]
        apply_pooler_tls(cluster)
        return f"PgDog {p.host}:{p.port}: {r['message']}"
    return (f"PgDog {p.host}:{p.port} did not answer the admin login "
            f"({r['message']}); reconnect it from the Architecture page")


def _adopt(cluster: Cluster, choices: Choices, persist, d) -> Setup:
    """Take the cluster on as it is: nothing on any server changes.

    The networks are not saved, on purpose: every operation that would
    rewrite pg_hba.conf needs them and refuses without, so an adopted
    cluster's access rules stay the operator's until it is secured.
    """
    if choices.replicas:
        raise SetupError(
            "keeping everything as it is changes no server, so it cannot make "
            f"new standby copies ({', '.join(choices.replicas)}). Leave them "
            "out, or choose to secure the database instead")
    if choices.pooler:
        raise SetupError(
            "keeping everything as it is changes no server, so it cannot "
            "install PgDog. Connect the one you have, or leave it for later")
    if d.in_recovery:
        raise SetupError(f"{d.node} is in recovery (a replica); make the real "
                         "primary the topology's primary first")
    version = d.version_num // 10000

    def adopt(log):
        cluster.pg_version = version
        cluster.control_cidrs, cluster.app_cidrs = [], []
        cluster.setup["adopted"] = True
        persist(cluster)
        return "saved here; no server was touched"
    return Setup(choices=choices, version=version, warnings=list(d.notes),
                 detected=d.view(), ops=[Op(
                     "adopt", "Take on the cluster as it is",
                     f"record that it runs PostgreSQL {version}. No restart, no "
                     "new logins, no change to pg_hba.conf, replication or PgDog",
                     adopt)])


def build(cluster: Cluster, choices: Choices,
          persist: Callable[[Cluster], None],
          detected: upgrade.Detected | None = None,
          detect: Callable = upgrade.detect,
          replication: Callable[[Cluster], dict] | None = None) -> Setup:
    """Turn the answers into operations. Plans only; changes nothing.

    `replication` says what already replicates from the primary
    (`replfind.find`). Copies are only set up where there is none, and
    hardening - which replaces pg_hba.conf and the replicator's password
    - is refused while something this tool did not build depends on them.
    """
    primary = cluster.primary_node
    if choices.action == "adopt":
        try:
            return _adopt(cluster, choices, persist, detected or detect(primary))
        except upgrade.UpgradeError as exc:
            raise SetupError(str(exc)) from None
    in_place: set[str] = set()
    if choices.mode == "existing" and replication:
        found = replication(cluster)
        if not cluster.hardened:
            if found["state"] == "unknown":
                raise SetupError(
                    f"could not tell whether {primary.name} already has "
                    f"replication: {found['error']}. Nothing is changed until "
                    "that is known")
            if found["state"] == "found":
                raise SetupError(
                    f"{primary.name} already has replication: "
                    f"{', '.join(replfind.names(found))}. Securing or upgrading "
                    "it restarts it and replaces its access rules and "
                    "replication login, which would cut that off. Choose 'Keep "
                    "everything as it is'")
        in_place = {c["node"] for c in found["copies"]
                    if c["node"] and c["state"] != "disconnected"}
    others = [n.name for n in cluster.nodes if n.name != primary.name]
    replicas = others if choices.replicas is None else choices.replicas
    for r in replicas:
        if r not in others:
            raise SetupError(f"{r} is not a non-primary node in the topology; "
                             "add it in the Nodes panel first")
    # Only where there is none: a working copy is never built again.
    replicas = [r for r in replicas if r not in in_place]
    ca = pki.CA()
    ca_planned = not ca.exists()
    warnings: list[str] = []
    detected_view = None

    # -- the version ------------------------------------------------------
    if choices.mode == "new":
        version = choices.version
        if version not in pv.SUPPORTED_VERSIONS:
            raise SetupError(f"PostgreSQL {version} is not supported; choose "
                             f"one of {', '.join(map(str, pv.SUPPORTED_VERSIONS))}")
        if cluster.pg_version and cluster.pg_version != version:
            raise SetupError(
                f"the topology is already pinned to PostgreSQL "
                f"{cluster.pg_version}; set up an existing primary instead, or "
                "choose that version")
        if primary.service:
            raise SetupError(f"{primary.name} runs PostgreSQL in a container "
                             f"({primary.service}); a new cluster is installed on "
                             "the host. Use 'existing primary' to adopt it")
    else:
        try:
            d = detected or detect(primary)
        except upgrade.UpgradeError as exc:
            raise SetupError(str(exc)) from None
        if d.in_recovery:
            raise SetupError(f"{primary.name} is in recovery (a replica); make "
                             "the real primary the topology's primary first")
        detected_view = d.view()
        warnings += d.notes
        major = d.version_num // 10000
        a = d.assessment
        if choices.action == "maintain":
            version = major
            if major not in pv.SUPPORTED_VERSIONS and (replicas or not primary.service):
                raise SetupError(
                    f"{primary.name} runs PostgreSQL {major}, which this tool "
                    f"cannot install on new nodes (it installs "
                    f"{', '.join(map(str, pv.SUPPORTED_VERSIONS))})"
                    + ("; it is past end of life, so upgrade it"
                       if not a.supported else "; upgrade it to grow the cluster"))
            if a.majors_behind:
                warnings.append(f"keeping {major}: {a.summary()}")
        else:
            version = choices.upgrade_to or max(
                m for m in pv.SUPPORTED_VERSIONS if m <= a.latest_major)
            try:
                up_plan = upgrade.plan(cluster, primary.name, version,
                                       method=choices.upgrade_method,
                                       detach_replicas=True, detected=d)
            except upgrade.UpgradeError as exc:
                raise SetupError(str(exc)) from None
            warnings += [w for w in up_plan.warnings
                         if "must be rebuilt" not in w]

    # -- dry-run the provisioning plans, so refusals show now -------------
    harden = not primary.service
    if not harden:
        warnings.append(f"{primary.name} runs in a container ({primary.service}); "
                        "it is adopted as it is, without host-level hardening")
        if replicas:
            raise SetupError(
                f"replicas are cloned with the host's PostgreSQL tooling, which "
                f"{primary.name} (a container) does not have. Set it up on the "
                "host, or add replicas with the container's own tooling")
    app_cidrs = list(choices.app_cidrs)
    if choices.pooler:
        net = str(ipaddress.ip_network(choices.pooler.host, strict=False)) \
            if _is_ip(choices.pooler.host) else None
        if net and net not in app_cidrs:
            app_cidrs.append(net)
        elif not net:
            warnings.append(f"the pooler host {choices.pooler.host} is a name; "
                            "add its address to the application networks so "
                            "pg_hba lets it in")
    trial = copy.deepcopy(cluster)
    trial.pg_version = version
    if choices.pooler:
        for n in trial.nodes:
            if choices.pooler.app_database not in n.databases:
                n.databases.append(choices.pooler.app_database)
    trial_plans = []
    for name, role in ([(primary.name, "primary")] if harden else []) + \
            [(r, "replica") for r in replicas]:
        try:
            trial_plans.append(pv.plan(trial, name, version,
                                       choices.control_cidrs, app_cidrs,
                                       role=role))
        except pv.ProvisionError as exc:
            if ca_planned and "no cluster CA" in str(exc):
                continue
            raise SetupError(str(exc)) from None
    if choices.mode == "existing" and choices.pooler and \
            detected_view and choices.pooler.app_database not in \
            detected_view["databases"]:
        warnings.append(f"{choices.pooler.app_database} does not exist on "
                        f"{primary.name}; the setup creates it, owned by "
                        f"{choices.pooler.app_user}")

    s = Setup(choices=choices, version=version, warnings=warnings,
              detected=detected_view)

    # -- the operations ---------------------------------------------------
    if ca_planned:
        s.ops.append(Op("ca", "Create the cluster CA",
                        f"an ECDSA P-256 CA in {ca.root}; its key never leaves "
                        "the control plane", lambda log: ca.init()))

    if choices.mode == "existing" and choices.action == "upgrade":
        def do_upgrade(log, d=d, version=version):
            p = upgrade.plan(cluster, primary.name, version,
                             method=choices.upgrade_method,
                             detach_replicas=True, detected=d)
            result = upgrade.execute(cluster, p, log=log)
            persist(cluster)
            log(f"    next: {result['next']}")
            return result
        s.ops.append(Op(
            "upgrade", f"Upgrade {primary.name} from {d.version_num // 10000} "
                       f"to {version}, side by side",
            f"install {version} next to it, pg_upgradecluster "
            f"({choices.upgrade_method}) onto the original port, keep the old "
            "cluster stopped on a spare port for rollback",
            do_upgrade, steps=[st.description for st in up_plan.steps]))
    else:
        def pin(log, version=version):
            cluster.pg_version = version
            persist(cluster)
            return f"pinned to PostgreSQL {version}"
        s.ops.append(Op("pin", f"Pin the cluster to PostgreSQL {version}",
                        "every node added from now on is installed with it",
                        pin))

    def save_network(log):
        cluster.control_cidrs = list(choices.control_cidrs)
        cluster.app_cidrs = list(app_cidrs)
        persist(cluster)
        return ("saved the networks; later replicas and rejoins render "
                "pg_hba.conf from them")
    s.ops.insert(0, Op("network", "Save the networks that may connect",
                       f"control plane {', '.join(choices.control_cidrs)}"
                       + (f"; applications {', '.join(app_cidrs)}"
                          if app_cidrs else ""),
                       save_network))

    if harden:
        verb = "Provision" if choices.mode == "new" else "Harden"

        def do_primary(log):
            p = pv.plan(cluster, primary.name, version, choices.control_cidrs,
                        app_cidrs, role="primary")
            return pv.execute(cluster, p, log=log)
        steps = trial_plans[0].steps if trial_plans else []
        s.ops.append(Op(
            "primary", f"{verb} {primary.name} as the primary",
            "TLS from the cluster CA, scram-sha-256, a hostssl-only pg_hba, "
            "and the ha_monitor / ha_admin / replicator roles with generated "
            "passwords (sent only as SCRAM verifiers)",
            do_primary, steps=[st.description for st in steps]))

        def do_least(log):
            _least_privilege(cluster)
            note = _keep_pooler_reachable(cluster)
            persist(cluster)
            t.query(cluster.primary_node.dsn(), "SELECT 1")
            if note:
                log(note)
            return ("the control plane now connects as ha_monitor / ha_admin "
                    "with sslmode=verify-full")
        s.ops.append(Op(
            "least-privilege",
            "Switch the control plane to least privilege and verify-full TLS",
            "every node's monitor and admin logins become ha_monitor and "
            "ha_admin, and the control plane checks each server's certificate",
            do_least))

    for r in replicas:
        def do_replica(log, r=r):
            p = pv.plan(cluster, r, version, choices.control_cidrs, app_cidrs,
                        role="replica")
            return pv.execute(cluster, p, log=log)
        rp = next((p for p in trial_plans if p.node == r), None)
        s.ops.append(Op(
            f"replica:{r}", f"Clone {r} from {primary.name}",
            f"install {version}, then pg_basebackup over verify-full TLS as the "
            "replicator, and wait for it to stream",
            do_replica, steps=[st.description for st in rp.steps] if rp else []))

    if choices.pooler:
        pc = choices.pooler

        def do_database(log):
            for n in cluster.nodes:
                if pc.app_database not in n.databases:
                    n.databases.append(pc.app_database)
            if cluster.pooler is None:
                cluster.pooler = Pooler(name="pgdog", host=pc.host, port=pc.port,
                                        managed=True, sslmode=cluster.sslmode,
                                        sslrootcert=cluster.ssl_root_cert)
            else:
                cluster.pooler.host, cluster.pooler.port = pc.host, pc.port
            persist(cluster)
            out = _sql_on_primary(
                cluster, "SELECT count(*) FROM pg_database WHERE datname = "
                f"'{v.pg_ident(pc.app_database, 'database')}';\n")
            created = (out.strip().splitlines() or ["0"])[-1].strip() == "0"
            if created:
                _sql_on_primary(cluster, _create_database_sql(pc.app_database))
            pgdog.add_user(cluster, pc.app_user, pc.app_database)
            if created:
                _sql_on_primary(cluster, _own_database_sql(pc.app_database,
                                                           pc.app_user))
            return (f"{pc.app_user} can connect to {pc.app_database}"
                    + (" and owns it" if created else
                       "; grant it the table privileges it needs"))
        s.ops.append(Op(
            "app", f"Create the application login {pc.app_user}",
            f"on {pc.app_database} (created and owned by it if it does not "
            "exist), with a generated password kept in the credential store",
            do_database))

        def do_pgdog(log):
            p = pgdog.plan_deploy(cluster, pc.image)
            return pgdog.execute(cluster, p, log=log)
        s.ops.append(Op(
            "pgdog", f"Deploy PgDog on {pc.host}:{pc.port}",
            f"{pc.image}, TLS required from clients and verify-full to the "
            "nodes, read/write split across the cluster",
            do_pgdog))
    return s


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def run(setup: Setup, log: Callable[[str], None] = print) -> dict:
    """Run the operations in order; stop at the first failure."""
    done: list[str] = []
    for i, op in enumerate(setup.ops, 1):
        log(f"== {i}/{len(setup.ops)} {op.title}")
        try:
            out = op.run(log)
        except Exception as exc:  # noqa: BLE001
            raise SetupError(
                f"stopped at {i}/{len(setup.ops)} ({op.title}): {exc}. "
                f"Completed: {', '.join(done) or 'nothing'}. Each operation "
                "checks before it changes, so fix the cause and run the setup "
                "again") from exc
        if isinstance(out, str):
            log(f"    {out}")
        done.append(op.title)
    return {"status": "ok", "version": setup.version, "completed": done}
