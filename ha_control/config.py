"""Cluster topology model.

The topology lives in the encrypted node store (`ha_control/store.py`)
once it is configured. `cluster.yaml` is the seed the store is built
from, and it stays the source of truth for anything that does not
configure a store - the CLI, the tests and the mock.

Everything else in the app works from these objects, and `validate()`
refuses to hand back a config that could produce split brain or an
unreachable cluster.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from . import validate as v

DEFAULT_CONFIG_PATH = Path(
    os.environ.get("HA_CONTROL_CONFIG", "/etc/ha-control/cluster.yaml")
)

# Roles a node may hold. A node's `allowed_roles` is the ceiling on
# what the app is permitted to do with it.
ROLE_PRIMARY = "primary"
ROLE_REPLICA = "replica"


# libpq sslmodes the control plane accepts. `disable` and `allow`
# would let a connection carry passwords and WAL in the clear, so they
# are refused outright.
SSLMODES = ("prefer", "require", "verify-ca", "verify-full")
# The modes that check the server's certificate against a CA.
VERIFYING_SSLMODES = ("verify-ca", "verify-full")
DEFAULT_SSLMODE = "prefer"


class ConfigError(ValueError):
    """The configuration is not usable as written."""


@dataclass
class Node:
    name: str
    host: str
    port: int
    ssh_user: str = "root"
    ssh_key: str | None = None
    superuser: str = "postgres"
    databases: list[str] = field(default_factory=list)
    allowed_roles: list[str] = field(default_factory=lambda: [ROLE_REPLICA])
    public_host: str | None = None
    # A swarm service name - these are not host installs, they are
    # containers managed by `docker service`, so the app must talk to
    # the swarm rather than to systemd.
    service: str | None = None
    # The name of the postgres process inside the container.
    process_name: str = "postgres"
    # The role used for administrative operations (promote, ALTER
    # SYSTEM, signal). Monitoring uses `superuser`; administration uses
    # this one. If it is not set, the app refuses to perform any
    # mutating operation on this node.
    admin_user: str | None = None
    # The Debian cluster name (/etc/postgresql/<major>/<pg_cluster>).
    # Two nodes can share a server as long as each has its own port and
    # its own cluster name - a same-server replica is one of these.
    pg_cluster: str = "main"
    # The node's address on the private mesh (Tailscale), once it has
    # joined. Server-to-server traffic - replication, pg_rewind, read
    # copies, PgDog - uses it; the control plane keeps using `host`.
    mesh_ip: str | None = None
    # How the other servers reach this one: "lan" (host), "tailnet"
    # (mesh_ip) or "public" (public_host). None is automatic: the mesh
    # once both ends have joined it, the host otherwise.
    network: str | None = None
    # How PostgreSQL runs: "host" (bare metal or a VM, Debian layout),
    # "container" (a plain Docker container named by `service`) or
    # "swarm" (a Swarm service named by `service`). None: swarm when a
    # service is set, host otherwise - what older topologies meant.
    runtime: str | None = None
    # The node's address on a cloud provider's private network, and which
    # network that is. Two nodes on the same one talk over it.
    private_ip: str | None = None
    private_net: str | None = None
    # The cluster's TLS policy, copied onto each node when the cluster
    # is loaded (see `_apply_tls`). Not part of a node's definition.
    sslmode: str = field(default=DEFAULT_SSLMODE, repr=False, compare=False)
    sslrootcert: str | None = field(default=None, repr=False, compare=False)

    def _tls(self) -> str:
        out = f"sslmode={self.sslmode}"
        if self.sslrootcert:
            out += f" sslrootcert={self.sslrootcert}"
        return out

    @property
    def is_service(self) -> bool:
        """PostgreSQL runs in Docker (a container or a Swarm service)."""
        return self.service is not None

    @property
    def runtime_kind(self) -> str:
        if self.runtime:
            return self.runtime
        return "swarm" if self.service else "host"

    def container_query(self) -> str:
        """A shell snippet printing the running container's name."""
        name = v.service(self.service or "")
        if self.runtime_kind == "swarm":
            return (f"docker ps --filter label=com.docker.swarm.service.name={name} "
                    "--format '{{.Names}}' | head -1")
        return (f"docker ps --filter name=^/{name}$ "
                "--format '{{.Names}}' | head -1")

    @property
    def address(self) -> str:
        return f"{self.host}:{self.port}"

    @property
    def peer(self) -> str:
        """The address other servers use to reach this one."""
        if self.network == "public" and self.public_host:
            return self.public_host
        if self.network == "lan":
            return self.host
        return self.mesh_ip or self.host

    def dsn(self, database: str = "postgres") -> str:
        # libpq keyword/value DSN: no URL-encoding surprises.
        # The password comes from PGPASSFILE - never from the YAML,
        # which is committed and readable.
        return (
            f"host={self.host} port={self.port} dbname={database} "
            f"user={self.superuser} {self._tls()} "
            f"connect_timeout=5 application_name=ha-control"
        )

    def admin_dsn(self, database: str = "postgres") -> str:
        """A DSN using the administrative role."""
        user = self.admin_user or self.superuser
        return (
            f"host={self.host} port={self.port} dbname={database} "
            f"user={user} {self._tls()} "
            f"connect_timeout=5 application_name=ha-control"
        )

    def can_admin(self) -> bool:
        return bool(self.admin_user)

    def can_be(self, role: str) -> bool:
        return role in self.allowed_roles


@dataclass
class LogicalCopy:
    """A read copy of chosen databases, fed by logical replication.

    It is its own PostgreSQL cluster, subscribed to publications on the
    primary. It is never a failover target and never part of the
    physical topology: it accepts writes as far as PostgreSQL is
    concerned, so nothing that looks for "the node that is not in
    recovery" may ever see it. That is why it lives outside `nodes`.
    """
    name: str
    host: str
    port: int = 5432
    databases: list[str] = field(default_factory=list)
    pg_cluster: str = "main"
    ssh_user: str = "root"
    version: int | None = None
    # The node its subscriptions point at. After a switch it is no
    # longer the primary, and the copy needs a resync.
    source: str | None = None
    mesh_ip: str | None = None
    sslmode: str = field(default=DEFAULT_SSLMODE, repr=False, compare=False)
    sslrootcert: str | None = field(default=None, repr=False, compare=False)

    def as_node(self) -> "Node":
        """The copy as a node, for the code that installs and reaches one."""
        return Node(name=self.name, host=self.host, port=self.port,
                    ssh_user=self.ssh_user, superuser="ha_monitor",
                    admin_user="ha_admin", databases=list(self.databases),
                    allowed_roles=[ROLE_REPLICA], pg_cluster=self.pg_cluster,
                    mesh_ip=self.mesh_ip,
                    sslmode=self.sslmode, sslrootcert=self.sslrootcert)

    @property
    def peer(self) -> str:
        return self.mesh_ip or self.host

    def view(self) -> dict:
        return {"name": self.name, "host": self.host, "port": self.port,
                "databases": list(self.databases), "pg_cluster": self.pg_cluster,
                "ssh_user": self.ssh_user, "version": self.version,
                "source": self.source, "mesh_ip": self.mesh_ip}

    @classmethod
    def from_dict(cls, d: dict) -> "LogicalCopy":
        return cls(name=str(d["name"]), host=str(d["host"]),
                   port=int(d.get("port") or 5432),
                   databases=[str(x) for x in d.get("databases") or []],
                   pg_cluster=str(d.get("pg_cluster") or "main"),
                   ssh_user=str(d.get("ssh_user") or "root"),
                   version=int(d["version"]) if d.get("version") else None,
                   source=str(d["source"]) if d.get("source") else None,
                   mesh_ip=str(d["mesh_ip"]) if d.get("mesh_ip") else None)


@dataclass
class Pooler:
    name: str
    host: str
    port: int
    admin_db: str = "pgdog_admin"
    admin_user: str = "pgdog_admin"
    enabled: bool = True
    # True: the control plane installed this PgDog and owns its config
    # files. False: it was connected as it was, and its files are the
    # operator's - nothing may overwrite them. None: an older topology
    # that did not say (see pgdog.is_managed).
    managed: bool | None = None
    # How the control plane talks TLS to PgDog's admin port. None: the
    # cluster's policy (a PgDog we installed has our certificate). A
    # PgDog that was connected as it was usually has no certificate from
    # our CA, so connecting records what it actually supports instead
    # of failing once the cluster moves to verify-full.
    tls: str | None = None
    sslmode: str = field(default=DEFAULT_SSLMODE, repr=False, compare=False)
    sslrootcert: str | None = field(default=None, repr=False, compare=False)

    def dsn(self) -> str:
        tls = f"sslmode={self.sslmode}"
        if self.sslrootcert:
            tls += f" sslrootcert={self.sslrootcert}"
        return (
            f"host={self.host} port={self.port} dbname={self.admin_db} "
            f"user={self.admin_user} {tls} "
            f"connect_timeout=5 application_name=ha-control"
        )


@dataclass
class Cluster:
    primary: str
    nodes: list[Node]
    pooler: Pooler | None = None
    max_lag_bytes: int = 16 * 1024 * 1024
    backup_dir: str = "/var/backups/ha-control"
    ssh_key_override: str | None = None
    # TLS for every connection the control plane makes. A cluster
    # written before this existed has no `tls:` section and keeps
    # `prefer` - encrypted when the server offers it, never verified -
    # and the console flags that. New clusters should use verify-full.
    sslmode: str = DEFAULT_SSLMODE
    ssl_root_cert: str | None = None
    # The PostgreSQL major the cluster runs, once it is known (adopted,
    # provisioned or upgraded). Streaming replicas must run the same
    # major as their primary, so provisioning uses it.
    pg_version: int | None = None
    # Who may connect: the control plane's networks, and the
    # applications' (and the pooler's). The setup saves them, so every
    # later pg_hba.conf - a new replica, a rejoin - is rendered from the
    # same answer instead of asking again.
    control_cidrs: list[str] = field(default_factory=list)
    app_cidrs: list[str] = field(default_factory=list)
    # Read copies of chosen databases (logical replication).
    logical: list[LogicalCopy] = field(default_factory=list)
    # The private mesh (Tailscale): {"tags": [...], "moved": [names]}.
    # "moved" lists the servers whose PostgreSQL already listens on, and
    # is certified for, its mesh address.
    mesh: dict = field(default_factory=dict)
    # Old primaries taken out by a switch or a failover and not yet
    # rejoined. PgDog never routes to them, and the monitor fences one
    # that comes back up writable.
    fenced: list[str] = field(default_factory=list)
    # Automatic failover, off unless turned on:
    # {"enabled": bool, "grace": seconds, "unfenced_ok": bool}
    auto_failover: dict = field(default_factory=dict)
    # Backups with pgBackRest: where to and how often (see backup.py).
    # {"enabled": bool, "type": "s3" | "folder", "path": ..., ...}
    # The keys are in the vault, never here.
    backup: dict = field(default_factory=dict)
    # Servers launched at a cloud provider, and what was made there for
    # them (see cloud.py). The keys to the accounts are in the vault.
    cloud: dict = field(default_factory=dict)
    # Zero-loss replication (see syncrep.py): {"enabled": bool}. Empty
    # until it is first turned on; then the monitor keeps it in line.
    sync: dict = field(default_factory=dict)
    # A major version upgrade under way (see liveup.py): which server, from
    # and to what, how far it is, and what the pieces are called. No secret.
    upgrade: dict = field(default_factory=dict)
    # What the guided setup was told: {"chosen": {"node", "port", "name"}}
    # is the main database when it could not be told apart, and
    # {"adopted": true} a cluster taken on as it is, with nothing changed,
    # and {"tls_only": true} one that got our certificates and nothing else.
    setup: dict = field(default_factory=dict)
    # What the operator calls this cluster. Empty: worked out from the
    # servers' names (`title`). Only ever shown to people.
    name: str = ""

    @property
    def title(self) -> str:
        """The name to show: the one that was set, or the one worked out."""
        return self.name or suggest_name([n.name for n in self.nodes],
                                         self.primary)

    @property
    def hardened(self) -> bool:
        """Built by the setup: our roles, our pg_hba.conf, our certificates.

        verify-full alone does not say so. An adopted cluster can have had
        only its certificates replaced (`fixes.py`), which marks it
        "tls_only"; its access rules and replication are still its own.
        """
        return self.sslmode == "verify-full" and not self.setup.get("tls_only")

    @property
    def is_set_up(self) -> bool:
        """Built (hardened) by the setup, or adopted as it is."""
        return bool(self.pg_version and (self.hardened
                                         or self.setup.get("adopted")))

    def node(self, name: str) -> Node:
        for n in self.nodes:
            if n.name == name:
                return n
        raise KeyError(f"no node named {name!r} in the configuration")

    def has_node(self, name: str) -> bool:
        return any(n.name == name for n in self.nodes)

    @property
    def primary_node(self) -> Node:
        if self.is_empty:
            raise ConfigError("there are no servers yet - add the first one "
                              "in Setup")
        return self.node(self.primary)

    @property
    def replicas(self) -> list[Node]:
        return [n for n in self.nodes if n.name != self.primary]

    def node_for_role(self, role: str) -> list[Node]:
        return [n for n in self.nodes if n.can_be(role)]

    @property
    def is_empty(self) -> bool:
        """A fresh install: no servers yet. Setup adds the first one."""
        return not self.nodes and not self.primary

    def validate(self) -> None:
        if self.is_empty and not self.logical and (
                self.pooler is None or not self.pooler.enabled):
            # Nothing to check yet, and nothing that could split.
            return
        if not self.nodes:
            raise ConfigError("no nodes are configured")

        names = [n.name for n in self.nodes]
        try:
            self.name = v.cluster_title(self.name)
        except v.ValidationError as exc:
            raise ConfigError(str(exc)) from None
        dupes = {n for n in names if names.count(n) > 1}
        if dupes:
            raise ConfigError(f"duplicate node names: {sorted(dupes)}")

        if self.primary not in names:
            raise ConfigError(
                f"primary {self.primary!r} is not one of the configured nodes "
                f"({names})"
            )

        if self.primary in (self.fenced or []):
            raise ConfigError(f"the primary {self.primary!r} cannot also be "
                              "marked fenced")
        # A node removed from the topology is no longer fenced by name.
        self.fenced = [f for f in (self.fenced or []) if f in names]

        primary = self.primary_node
        if not primary.can_be(ROLE_PRIMARY):
            raise ConfigError(
                f"node {primary.name!r} is the configured primary but its "
                f"allowed_roles is {primary.allowed_roles}, which does not "
                f"include {ROLE_PRIMARY!r}"
            )

        if not primary.allowed_roles:
            raise ConfigError(f"node {primary.name!r} has an empty allowed_roles")

        for n in self.nodes:
            _check_node_fields(n)
            if not n.allowed_roles:
                raise ConfigError(f"node {n.name!r} has an empty allowed_roles")
            bad = set(n.allowed_roles) - {ROLE_PRIMARY, ROLE_REPLICA}
            if bad:
                raise ConfigError(
                    f"node {n.name!r} has unknown roles {sorted(bad)}; "
                    f"valid roles are {ROLE_PRIMARY!r} and {ROLE_REPLICA!r}"
                )
            if n.name != self.primary and ROLE_PRIMARY not in n.allowed_roles:
                # A replica that may never be promoted is fine, but it must
                # not claim to be a replica it cannot be.
                pass

        seen: dict[tuple[str, int], str] = {}
        clusters: dict[tuple[str, str], str] = {}
        for n in self.nodes:
            other = seen.get((n.host, n.port))
            if other:
                raise ConfigError(
                    f"{n.name!r} and {other!r} both use {n.host}:{n.port}; two "
                    "nodes on one server need different ports")
            seen[(n.host, n.port)] = n.name
            other = clusters.get((n.host, n.pg_cluster))
            if other and not n.service:
                raise ConfigError(
                    f"{n.name!r} and {other!r} are both cluster "
                    f"{n.pg_cluster!r} on {n.host}; give the second one its "
                    "own cluster name (pg_cluster)")
            if not n.service:
                clusters[(n.host, n.pg_cluster)] = n.name

        names = {n.name for n in self.nodes}
        try:
            for tag in (self.mesh or {}).get("tags") or []:
                v.tailscale_tag(tag)
        except v.ValidationError as exc:
            raise ConfigError(f"mesh: {exc}") from None
        for lc in self.logical:
            try:
                v.node_name(lc.name)
                v.host(lc.host)
                v.port(lc.port)
                v.pg_cluster(lc.pg_cluster)
                v.unix_user(lc.ssh_user)
                if lc.mesh_ip:
                    v.mesh_ip(lc.mesh_ip)
                if not lc.databases:
                    raise v.ValidationError("name at least one database to copy")
                for db in lc.databases:
                    v.pg_ident(db, "database")
            except v.ValidationError as exc:
                raise ConfigError(f"read copy {lc.name!r}: {exc}") from None
            if lc.name in names:
                raise ConfigError(f"{lc.name!r} is used twice; read copies and "
                                  "nodes need different names")
            names.add(lc.name)
            other = seen.get((lc.host, lc.port))
            if other:
                raise ConfigError(f"{lc.name!r} and {other!r} both use "
                                  f"{lc.host}:{lc.port}")
            seen[(lc.host, lc.port)] = lc.name
            other = clusters.get((lc.host, lc.pg_cluster))
            if other:
                raise ConfigError(f"{lc.name!r} and {other!r} are both cluster "
                                  f"{lc.pg_cluster!r} on {lc.host}")
            clusters[(lc.host, lc.pg_cluster)] = lc.name

        for c in self.control_cidrs + self.app_cidrs:
            try:
                v.cidr(c)
            except v.ValidationError as exc:
                raise ConfigError(f"network: {exc}") from None

        if self.pooler is not None and self.pooler.enabled:
            if not self.pooler.host:
                raise ConfigError("the pooler is enabled but has no host")
            try:
                v.host(self.pooler.host)
                v.port(self.pooler.port)
                v.pg_ident(self.pooler.admin_user, "pooler admin user")
                v.pg_ident(self.pooler.admin_db, "pooler admin database")
            except v.ValidationError as exc:
                raise ConfigError(f"pooler {self.pooler.name!r}: {exc}") from None

        if self.sslmode not in SSLMODES:
            raise ConfigError(
                f"sslmode {self.sslmode!r} is not allowed; use one of "
                f"{', '.join(SSLMODES)} (disable and allow send passwords "
                "and data in the clear)"
            )
        if self.ssl_root_cert:
            try:
                v.safe_path(self.ssl_root_cert, "tls root_cert")
            except v.ValidationError as exc:
                raise ConfigError(str(exc)) from None
        if self.sslmode in VERIFYING_SSLMODES and not self.ssl_root_cert:
            raise ConfigError(
                f"sslmode {self.sslmode} checks the server certificate, so "
                "tls.root_cert (or HA_CONTROL_PG_SSLROOTCERT) has to name "
                "the CA certificate to check it against"
            )

        if self.pg_version is not None and not 10 <= int(self.pg_version) <= 99:
            raise ConfigError(f"postgres_version {self.pg_version!r} is not a "
                              "PostgreSQL major version")

        if self.max_lag_bytes <= 0:
            raise ConfigError("max_lag_bytes must be positive")


# Parts of a server's name that say what it does, not whose it is.
_ROLE_WORDS = re.compile(
    r"(db|dbs|database|pg|pgsql|postgres|postgresql|sql|node|server|srv|host|vm|"
    r"primary|main|master|standby|replica|secondary|slave|read|copy)?\d*", re.I)


def suggest_name(names: list[str], primary: str = "") -> str:
    """A name for the cluster, from what its servers have in common.

    Serenity-DB and Serenity-Dedi-2 give "Serenity". Servers that share
    nothing give the primary's name, which is at least recognisable.
    """
    if not names:
        return ""
    split = [re.split(r"[-_.]", n) for n in names]
    common = []
    for parts in zip(*split):
        if len({p.lower() for p in parts}) != 1:
            break
        common.append(parts[0])
    while common and _ROLE_WORDS.fullmatch(common[-1]):
        common.pop()
    word = "-".join(common)
    return word if len(word) >= 3 else f"{primary or names[0]} cluster"


def _check_node_fields(n: "Node") -> None:
    """Every field that reaches a shell, a DSN or SQL, checked.

    These values are interpolated into remote commands run as root and
    into libpq DSNs, so a value outside the allow-list is refused here
    rather than escaped later. See `ha_control/validate.py`.
    """
    try:
        v.node_name(n.name)
        v.host(n.host)
        if n.public_host:
            v.host(n.public_host)
        if n.mesh_ip:
            v.mesh_ip(n.mesh_ip)
        if n.private_ip and v.address_kind(n.private_ip) != "lan":
            raise v.ValidationError(f"{n.private_ip} is not a private address")
        if bool(n.private_ip) != bool(n.private_net):
            raise v.ValidationError("a private address needs its network")
        if n.private_net:
            v.service(n.private_net.replace(":", "."))
        n.network = v.network(n.network)
        n.runtime = v.runtime(n.runtime)
        if n.runtime in ("container", "swarm") and not n.service:
            raise v.ValidationError(
                "it runs in Docker, so it needs the container or service "
                "name (service)")
        if n.runtime == "host" and n.service:
            raise v.ValidationError("it runs on the host, so it has no "
                                    "container or service name")
        if n.network == "public" and not n.public_host:
            raise v.ValidationError("it talks to the others over public "
                                    "addresses, so it needs a public_host")
        if n.network == "tailnet" and not n.mesh_ip:
            raise v.ValidationError("it talks to the others over the tailnet, "
                                    "so it needs its tailnet address (mesh_ip)")
        v.port(n.port)
        v.unix_user(n.ssh_user)
        if n.ssh_key:
            v.safe_path(n.ssh_key, "ssh_key")
        v.pg_ident(n.superuser, "superuser")
        if n.admin_user:
            v.pg_ident(n.admin_user, "admin_user")
        if n.service:
            v.service(n.service)
        v.service(n.process_name)
        for db in n.databases:
            v.pg_ident(db, "database")
        v.pg_cluster(n.pg_cluster)
    except v.ValidationError as exc:
        raise ConfigError(f"node {n.name!r}: {exc}") from None



def _env_int(name: str, default: int) -> int:
    """An integer from the environment, falling back to the YAML value.

    The environment wins, because that is what the compose file and the
    deployment set. A value that is not a number falls back rather than
    taking the process down - a typo in a limit must not make the
    status endpoint fail.
    """
    from . import settings

    raw = settings.raw(name, "").strip()
    if not raw:
        return int(default)
    try:
        return int(float(raw))
    except ValueError:
        return int(default)


def _node_from_dict(d: dict[str, Any]) -> Node:
    allowed = d.get("allowed_roles") or [ROLE_REPLICA]
    if isinstance(allowed, str):
        allowed = [allowed]
    return Node(
        name=d["name"],
        host=d["host"],
        port=int(d.get("port", 5432)),
        ssh_user=d.get("ssh_user", "root"),
        ssh_key=d.get("ssh_key"),
        superuser=d.get("superuser", "postgres"),
        databases=list(d.get("databases") or []),
        allowed_roles=list(allowed),
        public_host=d.get("public_host"),
        service=d.get("service"),
        process_name=d.get("process_name", "postgres"),
        admin_user=d.get("admin_user"),
        pg_cluster=str(d.get("pg_cluster") or "main"),
        mesh_ip=d.get("mesh_ip"),
        network=d.get("network") or None,
        runtime=d.get("runtime") or None,
        private_ip=d.get("private_ip") or None,
        private_net=d.get("private_net") or None,
    )


def _apply_env(cluster: Cluster) -> Cluster:
    """The environment wins over the stored values.

    The deployment sets these, and the console must not be able to
    change them behind the operator's back.
    """
    cluster.max_lag_bytes = _env_int("HA_CONTROL_MAX_LAG_BYTES",
                                     cluster.max_lag_bytes)
    from . import settings

    cluster.backup_dir = (settings.raw("HA_CONTROL_BACKUP_DIR", "").strip()
                          or cluster.backup_dir)
    cluster.ssh_key_override = os.environ.get("HA_CONTROL_SSH_KEY")
    cluster.sslmode = (os.environ.get("HA_CONTROL_PG_SSLMODE", "").strip()
                       or cluster.sslmode)
    cluster.ssl_root_cert = (
        os.environ.get("HA_CONTROL_PG_SSLROOTCERT", "").strip()
        or cluster.ssl_root_cert)
    _apply_tls(cluster)
    return cluster


POOLER_TLS = ("verify-full", "verify-ca", "require", "prefer")


def apply_pooler_tls(cluster: Cluster) -> None:
    """The pooler's admin connection: its own TLS mode, or the cluster's."""
    p = cluster.pooler
    if p is None:
        return
    mode = p.tls if p.tls in POOLER_TLS else cluster.sslmode
    p.sslmode = mode
    p.sslrootcert = cluster.ssl_root_cert if mode in VERIFYING_SSLMODES else None


def _apply_tls(cluster: Cluster) -> None:
    """Copy the cluster's TLS policy onto every connection it builds."""
    for n in cluster.nodes:
        n.sslmode = cluster.sslmode
        n.sslrootcert = cluster.ssl_root_cert
    apply_pooler_tls(cluster)
    for lc in cluster.logical:
        lc.sslmode = cluster.sslmode
        lc.sslrootcert = cluster.ssl_root_cert


def load_yaml(path: str | Path | None = None) -> Cluster:
    """The topology as it is written in a YAML file."""
    p = Path(path) if path else DEFAULT_CONFIG_PATH
    if not p.exists():
        raise ConfigError(f"configuration file not found: {p}")
    raw = yaml.safe_load(p.read_text()) or {}
    if not isinstance(raw, dict):
        raise ConfigError(f"{p} does not contain a mapping")

    nodes = [_node_from_dict(d) for d in raw.get("nodes") or []]
    if "primary" not in raw:
        raise ConfigError(f"{p} does not set 'primary'")

    pooler = None
    if raw.get("pooler"):
        pd = raw["pooler"]
        pooler = Pooler(
            name=pd.get("name", "pooler"),
            host=pd["host"],
            port=int(pd.get("port", 6432)),
            admin_db=pd.get("admin_db", "pgdog_admin"),
            admin_user=pd.get("admin_user", "pgdog_admin"),
            enabled=bool(pd.get("enabled", True)),
            managed=pd.get("managed"),
            tls=pd.get("tls") if pd.get("tls") in POOLER_TLS else None,
        )

    cluster = Cluster(
        primary=raw["primary"],
        nodes=nodes,
        pooler=pooler,
        max_lag_bytes=int(raw.get("max_lag_bytes", 16 * 1024 * 1024)),
        backup_dir=raw.get("backup_dir", "/var/backups/ha-control"),
    )
    if raw.get("postgres_version") is not None:
        cluster.pg_version = int(raw["postgres_version"])
    tls = raw.get("tls") or {}
    if not isinstance(tls, dict):
        raise ConfigError(f"{p}: 'tls' has to be a mapping")
    cluster.sslmode = str(tls.get("sslmode") or DEFAULT_SSLMODE).strip()
    cluster.ssl_root_cert = (str(tls["root_cert"]).strip()
                             if tls.get("root_cert") else None)
    net = raw.get("network") or {}
    if not isinstance(net, dict):
        raise ConfigError(f"{p}: 'network' has to be a mapping")
    cluster.control_cidrs = [str(c) for c in net.get("control_cidrs") or []]
    cluster.app_cidrs = [str(c) for c in net.get("app_cidrs") or []]
    cluster.logical = [LogicalCopy.from_dict(d) for d in raw.get("logical") or []]
    mesh = raw.get("mesh") or {}
    if not isinstance(mesh, dict):
        raise ConfigError(f"{p}: 'mesh' has to be a mapping")
    cluster.mesh = {"tags": [str(x) for x in mesh.get("tags") or []],
                    "moved": [str(x) for x in mesh.get("moved") or []]}
    cluster.fenced = [str(x) for x in raw.get("fenced") or []]
    af = raw.get("auto_failover") or {}
    if not isinstance(af, dict):
        raise ConfigError(f"{p}: 'auto_failover' has to be a mapping")
    cluster.auto_failover = dict(af)
    bk = raw.get("backup") or {}
    if not isinstance(bk, dict):
        raise ConfigError(f"{p}: 'backup' has to be a mapping")
    cluster.backup = dict(bk)
    cl = raw.get("cloud") or {}
    if not isinstance(cl, dict):
        raise ConfigError(f"{p}: 'cloud' has to be a mapping")
    cluster.cloud = dict(cl)
    sy = raw.get("sync") or {}
    if not isinstance(sy, dict):
        raise ConfigError(f"{p}: 'sync' has to be a mapping")
    cluster.sync = dict(sy)
    ug = raw.get("upgrade") or {}
    if not isinstance(ug, dict):
        raise ConfigError(f"{p}: 'upgrade' has to be a mapping")
    cluster.upgrade = dict(ug)
    su = raw.get("setup") or {}
    if not isinstance(su, dict):
        raise ConfigError(f"{p}: 'setup' has to be a mapping")
    cluster.setup = dict(su)
    cluster.name = str(raw.get("name") or "")
    return _apply_env(cluster)


def load(path: str | Path | None = None) -> Cluster:
    """The topology.

    The encrypted store, when one is configured; the YAML file
    otherwise. The store is read from disk every time, so a change made
    by the CLI is picked up by the running app.
    """
    from . import store as store_mod

    store = store_mod.get_store()
    if store is not None:
        try:
            cluster = store.load()
        except store_mod.StoreError as exc:
            raise ConfigError(str(exc)) from exc
        _apply_env(cluster)
        cluster.validate()
        return cluster

    cluster = load_yaml(path)
    cluster.validate()
    return cluster


def dump(cluster: Cluster, path: str | Path) -> Path:
    """Write the topology back out.

    Into the encrypted store when one is configured - that is where the
    topology lives then - and into the YAML file otherwise.
    """
    from . import store as store_mod

    if store_mod.get_store() is not None:
        store_mod.save_cluster(cluster)
        return store_mod.store_path()

    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    doc: dict[str, Any] = {
        "primary": cluster.primary,
        "max_lag_bytes": cluster.max_lag_bytes,
        "backup_dir": cluster.backup_dir,
        "nodes": [],
    }
    for n in sorted(cluster.nodes, key=lambda x: x.name):
        entry: dict[str, Any] = {
            "name": n.name,
            "host": n.host,
            "port": n.port,
            "ssh_user": n.ssh_user,
            "superuser": n.superuser,
            "databases": n.databases,
            "allowed_roles": n.allowed_roles,
        }
        for k in ("ssh_key", "public_host", "service", "process_name",
                  "admin_user", "mesh_ip", "network", "runtime", "private_ip",
                  "private_net"):
            v = getattr(n, k)
            if v:
                entry[k] = v
        if n.pg_cluster != "main":
            entry["pg_cluster"] = n.pg_cluster
        doc["nodes"].append(entry)
    if cluster.name:
        doc["name"] = cluster.name
    if cluster.pg_version:
        doc["postgres_version"] = cluster.pg_version
    if cluster.sslmode != DEFAULT_SSLMODE or cluster.ssl_root_cert:
        doc["tls"] = {"sslmode": cluster.sslmode}
        if cluster.ssl_root_cert:
            doc["tls"]["root_cert"] = cluster.ssl_root_cert
    if cluster.control_cidrs or cluster.app_cidrs:
        doc["network"] = {"control_cidrs": list(cluster.control_cidrs),
                          "app_cidrs": list(cluster.app_cidrs)}
    if cluster.logical:
        doc["logical"] = [lc.view() for lc in cluster.logical]
    if cluster.mesh:
        doc["mesh"] = dict(cluster.mesh)
    if cluster.fenced:
        doc["fenced"] = list(cluster.fenced)
    if cluster.auto_failover:
        doc["auto_failover"] = dict(cluster.auto_failover)
    if cluster.backup:
        doc["backup"] = dict(cluster.backup)
    if cluster.cloud:
        doc["cloud"] = dict(cluster.cloud)
    if cluster.sync:
        doc["sync"] = dict(cluster.sync)
    if cluster.upgrade:
        doc["upgrade"] = dict(cluster.upgrade)
    if cluster.setup:
        doc["setup"] = dict(cluster.setup)
    if cluster.pooler:
        doc["pooler"] = {
            "name": cluster.pooler.name,
            "host": cluster.pooler.host,
            "port": cluster.pooler.port,
            "admin_db": cluster.pooler.admin_db,
            "admin_user": cluster.pooler.admin_user,
            "enabled": cluster.pooler.enabled,
            **({"managed": cluster.pooler.managed}
               if cluster.pooler.managed is not None else {}),
            **({"tls": cluster.pooler.tls} if cluster.pooler.tls else {}),
        }
    p.write_text(yaml.safe_dump(doc, sort_keys=False, default_flow_style=False))
    return p
