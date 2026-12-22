"""Install a chosen PostgreSQL major version on a node, hardened.

    ha-control provision --node db-1 --version 17 --control-cidr 10.0.0.10/32
    ha-control provision --node db-1 --version 17 --control-cidr ... --yes

The node has to be in the topology already (the console's Nodes panel,
or `cluster.yaml`), reachable over SSH as root - the same transport and
key the rest of the control plane uses.

What it does, following the PGDG and autobase playbooks:

1. **preflight** - Debian or Ubuntu, what is installed already.
2. **repository** - the PGDG apt repository, with its signing key
   downloaded over HTTPS *and* checked against a pinned fingerprint
   before apt is allowed to trust it.
3. **packages** - `postgresql-<version>`. On a primary the main cluster
   is created with data checksums (so `pg_rewind` works after a
   switch); on a replica the cluster is cloned from the primary instead
   (see below).
4. **TLS** - the node's certificate and key from the cluster CA,
   written over SSH stdin (never a command line) into a directory only
   postgres can read.
5. **configuration** - a `conf.d` drop-in: `ssl = on` with TLS 1.2+,
   `password_encryption = scram-sha-256`, `wal_log_hints = on`,
   replication settings, connection logging, and `listen_addresses`
   limited to the node's own address.
6. **pg_hba.conf** - only `hostssl` + `scram-sha-256` from the named
   networks; the old file is kept as a timestamped backup.
7. **restart** - and enable the unit.
8. **roles** (primary) - monitor, admin and replicator roles with least
   privilege. Their passwords are generated here, sent to the server
   only as SCRAM verifiers (the server never sees the password), and
   written to the control plane's pgpass file (0600).
9. **verify** - connect with the cluster's TLS policy and check TLS,
   checksums, `wal_log_hints` and the version.

A **replica** gets the same packages, certificate, configuration and
pg_hba.conf, but its data comes from a base backup of the primary: the
primary's pg_hba.conf is refreshed to accept it, a replication slot is
created, `pg_basebackup -R` clones over verify-full TLS as the
replicator (its password in a 0600 passfile on the replica, so it is
never in `primary_conninfo`), and the node is started and checked to be
streaming. An existing cluster on the replica that is not already a
replica is never overwritten.

Every step checks before it changes, so a provision can be re-run.
Nothing runs without `--yes`.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets as _rand
import shlex
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import pki
from . import secrets as pgpass
from . import security
from . import transport as t
from . import validate as v
from .config import Cluster, Node

# Supported majors (14 reached end of life on 2026-11-12; 19 was released
# on 2026-11-19).
SUPPORTED_VERSIONS = (15, 16, 17, 18, 19)

# The PGDG apt repository signing key (key id ACCC4CF8). Downloaded
# over HTTPS, then refused unless its fingerprint is exactly this. Set
# HA_CONTROL_PGDG_FINGERPRINT only if PGDG publishes a new key.
PGDG_KEY_URL = "https://www.postgresql.org/media/keys/ACCC4CF8.asc"
PGDG_FINGERPRINT = "B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8"
PGDG_KEYRING = "/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc"

TLS_DIR = "/etc/postgresql-tls"


def tls_dir(node: Node) -> str:
    """Where a node's server certificate lives on its host.

    The main cluster keeps the original path; a second cluster on the
    same server (a same-server replica) gets its own directory, so the
    two never overwrite each other's key. The CA is the same for both.
    """
    name = v.pg_cluster(node.pg_cluster)
    return TLS_DIR if name == "main" else f"{TLS_DIR}/{name}"


def cluster_label(version: int, node: Node) -> str:
    return f"{int(version)}/{v.pg_cluster(node.pg_cluster)}"

ROLE_NAMES = {"monitor": "ha_monitor", "admin": "ha_admin",
              "replicator": "replicator"}


class ProvisionError(RuntimeError):
    """The node cannot be provisioned as asked."""


# ---------------------------------------------------------------------------
# SCRAM verifiers
# ---------------------------------------------------------------------------

def scram_verifier(password: str, iterations: int = 4096,
                   salt: bytes | None = None) -> str:
    """The SCRAM-SHA-256 verifier PostgreSQL stores for a password.

    `ALTER ROLE ... PASSWORD 'SCRAM-SHA-256$...'` stores it as is, so
    the server - and its logs, and anyone watching the statement - never
    sees the password itself. (RFC 5802 / RFC 7677, as in PostgreSQL's
    scram-common.c.)
    """
    salt = salt or _rand.token_bytes(16)
    salted = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    client_key = hmac.new(salted, b"Client Key", "sha256").digest()
    stored_key = hashlib.sha256(client_key).digest()
    server_key = hmac.new(salted, b"Server Key", "sha256").digest()
    b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731
    return (f"SCRAM-SHA-256${iterations}:{b64(salt)}"
            f"${b64(stored_key)}:{b64(server_key)}")


def new_password() -> str:
    # URL-safe base64: no ':' or '\\', so it needs no escaping anywhere.
    return _rand.token_urlsafe(32)


# ---------------------------------------------------------------------------
# What gets written
# ---------------------------------------------------------------------------

def render_conf(node: Node, version: int) -> str:
    listen = "localhost" if node.host in ("localhost", "127.0.0.1") \
        else f"localhost,{node.host}"
    if node.mesh_ip and node.mesh_ip != node.host:
        listen += f",{node.mesh_ip}"
    if getattr(node, "private_ip", None) and node.private_ip != node.host:
        listen += f",{node.private_ip}"
    # Peers come in over the internet: listen on the public address too
    # when it is bound here. PostgreSQL only warns about an address it
    # cannot bind (behind NAT the traffic arrives on `host` anyway).
    if getattr(node, "network", None) == "public" and node.public_host \
            and node.public_host not in (node.host, node.mesh_ip):
        listen += f",{node.public_host}"
    tls = tls_dir(node)
    return f"""# Managed by ha-control. Changes here are overwritten by
# 'ha-control provision'; put local overrides in a later file.
listen_addresses = '{listen}'
port = {node.port}

# TLS on every connection; nothing older than TLS 1.2.
ssl = on
ssl_cert_file = '{tls}/server.crt'
ssl_key_file = '{tls}/server.key'
ssl_ca_file = '{tls}/ca.crt'
ssl_min_protocol_version = 'TLSv1.2'
ssl_prefer_server_ciphers = on

# Passwords are only ever stored as SCRAM verifiers.
password_encryption = 'scram-sha-256'

# Replication, and what a switch and a rewind need.
wal_level = replica
wal_log_hints = on
max_wal_senders = 10
max_replication_slots = 10
hot_standby = on
hot_standby_feedback = on
wal_keep_size = '1GB'
max_slot_wal_keep_size = '20GB'

# Who connected, from where, and what failed.
log_connections = on
log_disconnections = on
log_line_prefix = '%m [%p] %q%u@%d from %h '
"""


@dataclass
class Step:
    name: str
    description: str
    script: str = ""
    stdin: str | None = None
    timeout: int = 300
    changes: bool = True
    local: object | None = None  # a callable run on the control plane
    on_fail: object | None = None  # undo what a failed step left behind
    target: object | None = None  # run the script on this Node instead

    def view(self) -> dict:
        return {"name": self.name, "description": self.description,
                "changes": self.changes}


@dataclass
class Plan:
    node: str
    host: str
    version: int
    role: str
    steps: list[Step] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def render(self) -> str:
        out = [f"Provision PostgreSQL {self.version} on {self.node} "
               f"({self.host}) as a {self.role}", ""]
        if self.warnings:
            out.append("WARNINGS")
            out += [f"  ! {w}" for w in self.warnings]
            out.append("")
        out.append("STEPS")
        for i, s in enumerate(self.steps, 1):
            out.append(f"  {i}. {s.name} - {s.description}")
        return "\n".join(out)


def _script(*lines: str) -> str:
    return "set -eu\nexport DEBIAN_FRONTEND=noninteractive\n" + "\n".join(lines)


def _preflight_script() -> str:
    return _script(
        ". /etc/os-release",
        'case "$ID" in debian|ubuntu) ;; *) echo "unsupported OS: $ID '
        '(Debian and Ubuntu are supported)" >&2; exit 3;; esac',
        '[ -n "${VERSION_CODENAME:-}" ] || { echo "no VERSION_CODENAME" >&2; exit 3; }',
        'echo "os=$ID codename=$VERSION_CODENAME arch=$(dpkg --print-architecture)"',
        "ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sed 's/^/installed=/' || true",
        "pg_lsclusters -h 2>/dev/null | sed 's/^/cluster=/' || true",
    )


def _installed_guard(version: int, what: str) -> str:
    """Leave the step when the PostgreSQL major is already on the server.

    A server that already runs the database (adopted, or installed by
    hand or by an image) must not need the internet: it may sit behind
    a firewall with no route to apt.postgresql.org, and nothing has to
    be downloaded anyway.
    """
    return (f"if [ -x /usr/lib/postgresql/{int(version)}/bin/postgres ]; then "
            f"echo 'PostgreSQL {int(version)} is already installed: {what}'; "
            "exit 0; fi")


def _repo_script(fingerprint: str, version: int | None = None) -> str:
    q = shlex.quote
    return _script(
        *([_installed_guard(version, "the PGDG repository is not needed")]
          if version else []),
        "apt-get update -q",
        "apt-get install -y -q --no-install-recommends ca-certificates curl gnupg postgresql-common",
        f"install -d -m 0755 {q(os.path.dirname(PGDG_KEYRING))}",
        'tmp=$(mktemp)',
        'trap \'rm -f "$tmp"\' EXIT',
        f"curl -fsSL --proto '=https' --tlsv1.2 {q(PGDG_KEY_URL)} -o \"$tmp\"",
        "fpr=$(gpg --show-keys --with-colons \"$tmp\" 2>/dev/null "
        "| awk -F: '/^fpr:/ {print $10; exit}')",
        f'if [ "$fpr" != {q(fingerprint)} ]; then',
        '  echo "the PGDG signing key fingerprint is $fpr, not the pinned one - refusing to trust it" >&2',
        "  exit 4",
        "fi",
        f'install -m 0644 "$tmp" {q(PGDG_KEYRING)}',
        ". /etc/os-release",
        "cat > /etc/apt/sources.list.d/pgdg.sources <<EOF",
        "Types: deb",
        "URIs: https://apt.postgresql.org/pub/repos/apt",
        "Suites: ${VERSION_CODENAME}-pgdg",
        "Components: main",
        f"Signed-By: {PGDG_KEYRING}",
        "EOF",
        "apt-get update -q",
    )


def _packages_script(version: int, create_cluster: bool) -> str:
    create = "true" if create_cluster else "false"
    return _script(
        "install -d -m 0755 /etc/postgresql-common/createcluster.d",
        # Checksums make pg_rewind possible; scram for anything initdb
        # writes into pg_hba before ours replaces it.
        "cat > /etc/postgresql-common/createcluster.d/50-ha-control.conf <<'EOF'",
        "# Managed by ha-control.",
        f"create_main_cluster = {create}",
        "initdb_options = '--data-checksums --auth-local=peer "
        "--auth-host=scram-sha-256'",
        "EOF",
        f"if [ -x /usr/lib/postgresql/{version}/bin/postgres ]; then",
        f"  echo 'PostgreSQL {version} is already installed; nothing to download'",
        *([f"  if ! pg_lsclusters -h 2>/dev/null | awk '{{print $1}}' | grep -qx {version}; then",
           f"    pg_createcluster --start {version} main",
           "  fi"] if create_cluster else []),
        "else",
        f"  apt-get install -y -q postgresql-{version} postgresql-client-{version}",
        "fi",
        f"test -x /usr/lib/postgresql/{version}/bin/postgres",
        f"echo installed=$(/usr/lib/postgresql/{version}/bin/postgres --version)",
    )


def _write_files_script(files: dict[str, tuple[str, str]],
                        directory: str = TLS_DIR) -> tuple[str, str]:
    """A script that reads a tar-free bundle from stdin and installs it.

    `files` maps a remote path to (mode, content). The bundle is one
    base64 line per file, read in order, so nothing is on the command
    line and nothing is written with looser permissions first.
    """
    lines = ["umask 077",
             f"install -d -m 0750 -o postgres -g postgres {shlex.quote(directory)}"]
    stdin = []
    for path, (mode, content) in files.items():
        q = shlex.quote(path)
        lines += [
            "IFS= read -r line",
            f'printf %s "$line" | base64 -d > {q}.tmp',
            f"chown postgres:postgres {q}.tmp",
            f"chmod {mode} {q}.tmp",
            f"mv -f {q}.tmp {q}",
        ]
        stdin.append(base64.b64encode(content.encode()).decode())
    return _script(*lines), "\n".join(stdin) + "\n"


def _conf_script(version: int, conf: str, hba: str,
                 name: str = "main") -> tuple[str, str]:
    etc = f"/etc/postgresql/{version}/{v.pg_cluster(name)}"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    script = _script(
        f"test -d {etc} || {{ echo 'no cluster at {etc}' >&2; exit 5; }}",
        f"install -d -m 0755 -o postgres -g postgres {etc}/conf.d",
        f"grep -Eq \"^[[:space:]]*include_dir[[:space:]]*=[[:space:]]*'conf.d'\" "
        f"{etc}/postgresql.conf || echo \"include_dir = 'conf.d'\" >> {etc}/postgresql.conf",
        f"[ -f {etc}/pg_hba.conf ] && cp -p {etc}/pg_hba.conf {etc}/pg_hba.conf.{stamp}.bak",
        "IFS= read -r conf",
        "IFS= read -r hba",
        f'printf %s "$conf" | base64 -d > {etc}/conf.d/10-ha-control.conf.tmp',
        f'printf %s "$hba" | base64 -d > {etc}/pg_hba.conf.tmp',
        f"chown postgres:postgres {etc}/conf.d/10-ha-control.conf.tmp {etc}/pg_hba.conf.tmp",
        f"chmod 0640 {etc}/conf.d/10-ha-control.conf.tmp {etc}/pg_hba.conf.tmp",
        f"mv -f {etc}/conf.d/10-ha-control.conf.tmp {etc}/conf.d/10-ha-control.conf",
        f"mv -f {etc}/pg_hba.conf.tmp {etc}/pg_hba.conf",
    )
    stdin = (base64.b64encode(conf.encode()).decode() + "\n"
             + base64.b64encode(hba.encode()).decode() + "\n")
    return script, stdin


def _restart_script(version: int, name: str = "main") -> str:
    name = v.pg_cluster(name)
    unit = f"postgresql@{version}-{name}"
    return _script(
        # A fenced old primary is set to manual start; anything this
        # script starts is meant to run, and to come back after a reboot.
        f"echo auto > /etc/postgresql/{version}/{name}/start.conf",
        "if [ -d /run/systemd/system ]; then",
        f"  systemctl enable --quiet {unit}",
        f"  systemctl restart {unit}",
        "else",
        f"  pg_ctlcluster {version} {name} restart || pg_ctlcluster {version} {name} start",
        "fi",
        f"runuser -u postgres -- pg_isready -q -t 60 -p \"$(pg_conftool -s {version} {name} show port)\"",
    )


def _roles_script(version: int, sql: str, name: str = "main") -> tuple[str, str]:
    return (_script(
        f'port=$(pg_conftool -s {version} {v.pg_cluster(name)} show port)',
        'runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 -p "$port" '
        '-d postgres -f -',
    ), sql)


def _password_sql(verifiers: dict[str, str]) -> str:
    out = []
    for role, verifier in verifiers.items():
        v.pg_ident(role, "role")
        if "'" in verifier:  # base64 and '$:' only, but be sure
            raise ProvisionError("unexpected character in a verifier")
        out.append(f"ALTER ROLE {role} PASSWORD '{verifier}';")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# Planning and running
# ---------------------------------------------------------------------------

def plan(cluster: Cluster, node_name: str, version: int,
         control_cidrs: list[str] | None = None,
         app_cidrs: list[str] | None = None,
         role: str | None = None) -> Plan:
    try:
        node = cluster.node(v.node_name(node_name))
    except KeyError:
        raise ProvisionError(
            f"{node_name!r} is not in the topology - add it in the console's "
            "Nodes panel (or cluster.yaml) first") from None
    try:
        version = int(version)
    except (TypeError, ValueError):
        raise ProvisionError(f"version {version!r} is not a number") from None
    if cluster.pg_version and version != cluster.pg_version:
        raise ProvisionError(
            f"the cluster runs PostgreSQL {cluster.pg_version}; a node on "
            f"{version} could not replicate with it. Provision "
            f"{cluster.pg_version}, or upgrade the primary first "
            "('ha-control upgrade')")
    if version not in SUPPORTED_VERSIONS:
        raise ProvisionError(
            f"PostgreSQL {version} is not supported; choose one of "
            f"{', '.join(map(str, SUPPORTED_VERSIONS))}")
    role = role or ("primary" if node.name == cluster.primary else "replica")
    if role not in ("primary", "replica"):
        raise ProvisionError(f"role {role!r} must be primary or replica")
    if node.service:
        raise ProvisionError(
            f"{node.name} runs PostgreSQL in a container ({node.service}); "
            "provisioning installs it on the host, so it does not apply")

    # The networks the setup saved, unless the caller names others.
    control_cidrs = list(control_cidrs or cluster.control_cidrs)
    app_cidrs = list(app_cidrs if app_cidrs is not None else cluster.app_cidrs)
    if not control_cidrs:
        raise ProvisionError(
            "the control plane's network is not known yet - run the setup "
            "(it saves it), or name it (control_cidrs)")
    try:
        hba = security.hba_conf(cluster, control_cidrs, app_cidrs or [],
                                replicator=ROLE_NAMES["replicator"],
                                control_users=[ROLE_NAMES["monitor"],
                                               ROLE_NAMES["admin"]])
    except v.ValidationError as exc:
        raise ProvisionError(str(exc)) from None

    p = Plan(node=node.name, host=node.host, version=version, role=role)
    ca = pki.CA()
    if not ca.exists():
        raise ProvisionError(
            "there is no cluster CA yet, so the node cannot be given a "
            "certificate. Run 'ha-control tls init-ca' first")
    if role == "primary" and not pgpass.writable():
        raise ProvisionError(
            f"the pgpass file {pgpass.passfile_path()} is not writable, so "
            "the generated role passwords could not be saved. Point "
            "HA_CONTROL_PGPASSFILE at a file in the secrets volume")
    if role == "primary" and (node.superuser != ROLE_NAMES["monitor"]
                              or node.admin_user != ROLE_NAMES["admin"]):
        p.warnings.append(
            f"afterwards, set {node.name}'s superuser to "
            f"{ROLE_NAMES['monitor']} and admin_user to {ROLE_NAMES['admin']} "
            "so the control plane uses the least-privilege roles")
    if cluster.sslmode != "verify-full":
        p.warnings.append(
            f"the control plane still connects with sslmode={cluster.sslmode}; "
            "once every node has its certificate, set tls.sslmode: "
            f"verify-full and tls.root_cert: {ca.cert_path}")

    from . import settings

    fingerprint = settings.raw("HA_CONTROL_PGDG_FINGERPRINT",
                               PGDG_FINGERPRINT).replace(" ", "").upper()

    p.steps.append(Step("preflight", "check the OS and what is installed",
                        _preflight_script(), changes=False, timeout=60))
    p.steps.append(Step("repository",
                        "add the PGDG apt repository, after checking its "
                        f"signing key against {fingerprint[-16:]}",
                        _repo_script(fingerprint, version), timeout=600))
    p.steps.append(Step("packages",
                        f"install postgresql-{version}"
                        + (" and create the main cluster with data checksums"
                           if role == "primary" else
                           " without a cluster (add-replica clones one)"),
                        _packages_script(version, role == "primary"),
                        timeout=900))
    p.steps.append(Step("tls", f"issue {node.name}'s certificate and install "
                               f"it in {tls_dir(node)} (key 0600, owned by postgres)",
                        local=lambda: _tls_bundle(ca, node)))
    if role == "primary":
        script, stdin = _conf_script(version, render_conf(node, version), hba,
                                     node.pg_cluster)
        p.steps.append(Step("configuration",
                            "write conf.d/10-ha-control.conf (TLS 1.2+, "
                            "scram-sha-256, wal_log_hints, replication) and a "
                            "hostssl-only pg_hba.conf (old one backed up)",
                            script, stdin))
        p.steps.append(Step("restart",
                            f"restart postgresql@{version}-{node.pg_cluster}",
                            _restart_script(version, node.pg_cluster),
                            timeout=180))
        p.steps.append(Step("roles",
                            "create ha_monitor, ha_admin and replicator, set "
                            "their passwords as SCRAM verifiers and save them "
                            "to the pgpass file",
                            local=lambda: _roles_bundle(version, cluster, node)))
        p.steps.append(Step("verify", "connect with the cluster's TLS policy and "
                                      "check TLS, checksums and wal_log_hints",
                            changes=False,
                            local=lambda: _verify(node, version)))
    else:
        _replica_steps(p, cluster, node, version, hba)
    return p


# ---------------------------------------------------------------------------
# A replica: cloned from the primary, in the Debian layout
# ---------------------------------------------------------------------------

REPL_PASSFILE = "/var/lib/postgresql/.ha-control-replication.pgpass"


def peer_address(target, client) -> str:
    """The address `client` uses to reach `target`.

    The target's chosen network wins: its public address over the
    internet, its own host on the LAN. Otherwise (and for the tailnet)
    the cloud network both are on, then the mesh when both have joined it, else the servers' own addresses.
    """
    network = getattr(target, "network", None)
    if network == "public" and getattr(target, "public_host", None):
        return target.public_host
    if network == "lan":
        return target.host
    near = getattr(target, "private_net", None)
    if near and not network and near == getattr(client, "private_net", None):
        return target.private_ip
    if getattr(target, "mesh_ip", None) and getattr(client, "mesh_ip", None):
        return target.mesh_ip
    return target.host


def replication_conninfo(primary: Node, replica: Node) -> str:
    """How a replica connects to the primary.

    The replicator role over verify-full TLS against the cluster CA,
    with the password in a passfile on the replica - so neither
    `primary_conninfo` nor a command line ever holds it.
    """
    name = replica.name
    return (f"host={peer_address(primary, replica)} port={primary.port} "
            f"user={ROLE_NAMES['replicator']} sslmode=verify-full "
            f"sslrootcert={TLS_DIR}/ca.crt passfile={REPL_PASSFILE} "
            f"application_name={v.node_name(name)}")


def _clone_script(version: int, port: int, slot: str, conninfo: str,
                  cluster_name: str = "main") -> str:
    """Create the cluster skeleton and fill it with a base backup.

    It never overwrites data it did not create: an existing cluster
    that is not a replica is refused. A clone that failed half way
    leaves a marker, so the next run knows the directory is its own.
    """
    q = shlex.quote
    etc = f"/etc/postgresql/{version}/{cluster_name}"
    data = f"/var/lib/postgresql/{version}/{cluster_name}"
    marker = f"{etc}/.ha-control-cloning"
    return _script(
        "umask 077",
        "IFS= read -r passfile",
        f'printf %s "$passfile" | base64 -d > {REPL_PASSFILE}.tmp',
        f"chown postgres:postgres {REPL_PASSFILE}.tmp",
        f"chmod 0600 {REPL_PASSFILE}.tmp",
        f"mv -f {REPL_PASSFILE}.tmp {REPL_PASSFILE}",
        f"if [ -d {etc} ] && [ ! -f {marker} ]; then",
        f"  if [ -f {data}/standby.signal ]; then",
        "    echo 'already a replica; nothing to clone'; exit 0",
        "  fi",
        f"  if [ -f {data}/PG_VERSION ]; then",
        f"    echo 'refusing: {version}/{cluster_name} already holds a cluster that "
        "is not a replica, and ha-control does not overwrite data. Check it is "
        f"not needed, then pg_dropcluster --stop {version} {cluster_name}' >&2",
        "    exit 6",
        "  fi",
        "fi",
        # A cluster dropped by hand can leave its config directory behind
        # (backups, the drop-in): create the cluster whenever there is no
        # postgresql.conf or no data directory.
        f"if [ ! -f {etc}/postgresql.conf ] || [ ! -d {data} ]; then",
        f"  pg_createcluster -p {int(port)} {version} {cluster_name} >/dev/null",
        "fi",
        f"touch {marker}",
        f"pg_ctlcluster {version} {cluster_name} stop 2>/dev/null || true",
        f"find {data} -mindepth 1 -delete",
        f"runuser -u postgres -- pg_basebackup -d {q(conninfo)} -D {data} "
        f"-Fp -Xs -R -S {q(slot)} --checkpoint=fast",
        f"rm -f {marker}",
        "echo cloned",
    )


def _repl_passfile(cluster: Cluster) -> str:
    pw = pgpass.read_entry(cluster.primary_node.host, cluster.primary_node.port,
                           ROLE_NAMES["replicator"])
    if not pw:
        raise ProvisionError(
            "the replicator's password is not in the pgpass file - provision "
            "the primary first (it creates the role and saves the password)")
    # Both addresses: the servers connect by mesh address once there is one.
    hosts = [(h, n.port) for n in cluster.nodes
             for h in dict.fromkeys((n.peer, n.host, n.private_ip)) if h]
    lines = [f"{pgpass._escape(h)}:{port}:*:{ROLE_NAMES['replicator']}:"
             f"{pgpass._escape(pw)}" for h, port in hosts]
    return "\n".join(lines) + "\n"


def _replica_steps(p: Plan, cluster: Cluster, node: Node, version: int,
                   hba: str) -> None:
    primary = cluster.primary_node
    slot = v.slot_name(node.name)
    conninfo = replication_conninfo(primary, node)
    if primary.name == node.name:
        raise ProvisionError(f"{node.name} is the primary; it cannot be a replica")
    neighbours = [n.name for n in cluster.nodes
                  if n.host == node.host and n.name != node.name]
    if neighbours:
        p.warnings.append(
            f"{node.name} shares {node.host} with {', '.join(neighbours)}: it "
            f"runs as its own cluster ({cluster_label(version, node)}, port "
            f"{node.port}) but on the same disk and the same machine, so it "
            "protects against a broken cluster, not a lost server. Keep a "
            "replica on another server as the failover target")
    if not pgpass.read_entry(primary.host, primary.port, ROLE_NAMES["replicator"]):
        p.warnings.append(
            "the replicator's password is not in the pgpass file yet; "
            "provision the primary before this replica")

    def make_slot() -> str:
        t.execute(primary.admin_dsn(),
                  f"SELECT pg_create_physical_replication_slot('{slot}') "
                  "WHERE NOT EXISTS (SELECT 1 FROM pg_replication_slots "
                  f"WHERE slot_name = '{slot}')")
        return f"slot {slot} is on {primary.name}"

    def clone() -> tuple:
        body = _repl_passfile(cluster)
        return (_clone_script(version, node.port, slot, conninfo,
                              node.pg_cluster),
                base64.b64encode(body.encode()).decode() + "\n",
                lambda: copy_logins(primary, node))

    def drop_slot() -> None:
        try:
            t.execute(primary.admin_dsn(),
                      f"SELECT pg_drop_replication_slot('{slot}') WHERE EXISTS "
                      "(SELECT 1 FROM pg_replication_slots WHERE slot_name = "
                      f"'{slot}' AND NOT active)")
        except t.SQLError:
            pass

    p.steps.append(Step(
        "primary access",
        f"install the same hostssl-only pg_hba.conf on {primary.name}, so it "
        f"accepts replication from {node.host}, and reload (old file backed up)",
        *_hba_reload_script(version, hba, primary.pg_cluster), target=primary))
    p.steps.append(Step("slot", f"create the replication slot {slot} on "
                                f"{primary.name}", local=make_slot))
    p.steps.append(Step(
        "clone",
        f"create {cluster_label(version, node)} and fill it with a base backup of "
        f"{primary.name} over verify-full TLS as {ROLE_NAMES['replicator']} "
        "(password in a 0600 passfile, not in primary_conninfo)",
        local=clone, timeout=6 * 3600, on_fail=drop_slot))
    p.steps.append(Step("configuration",
                        "write the same conf.d drop-in and pg_hba.conf as the "
                        "primary, with this node's address and port",
                        *_conf_script(version, render_conf(node, version), hba,
                                      node.pg_cluster)))
    p.steps.append(Step("restart",
                        f"start postgresql@{version}-{node.pg_cluster} as a standby",
                        _restart_script(version, node.pg_cluster), timeout=180))
    p.steps.append(Step("verify", f"wait for {node.name} to stream from "
                                  f"{primary.name}, then check it over TLS",
                        changes=False,
                        local=lambda: _verify_replica(primary, node, version)))


def copy_logins(primary: Node, node: Node) -> list[str]:
    """A replica holds the primary's roles, so the control plane logs in
    to it with the same passwords: copy the primary's pgpass entries to
    the replica's address. Without this, every check of a new replica
    fails for want of a password."""
    copied = []
    for role in (*ROLE_NAMES.values(), "ha_logical"):
        pw = pgpass.read_entry(primary.host, primary.port, role)
        if pw and not pgpass.read_entry(node.host, node.port, role):
            pgpass.write_entry(node.host, node.port, role, pw)
            copied.append(role)
    pgpass.ensure_env()
    return copied


def _hba_reload_script(version: int, hba: str,
                       name: str = "main") -> tuple[str, str]:
    name = v.pg_cluster(name)
    etc = f"/etc/postgresql/{version}/{name}"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    script = _script(
        f"test -d {etc} || {{ echo 'no cluster at {etc}' >&2; exit 5; }}",
        f"cp -p {etc}/pg_hba.conf {etc}/pg_hba.conf.{stamp}.bak",
        "IFS= read -r hba",
        f'printf %s "$hba" | base64 -d > {etc}/pg_hba.conf.tmp',
        f"chown postgres:postgres {etc}/pg_hba.conf.tmp",
        f"chmod 0640 {etc}/pg_hba.conf.tmp",
        f"mv -f {etc}/pg_hba.conf.tmp {etc}/pg_hba.conf",
        f'port=$(pg_conftool -s {version} {name} show port)',
        'runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 -p "$port" '
        "-d postgres -c 'SELECT pg_reload_conf()'",
    )
    return script, base64.b64encode(hba.encode()).decode() + "\n"


def _verify_replica(primary: Node, node: Node, version: int,
                    wait: int = 180) -> str:
    import time
    deadline = time.time() + wait
    while True:
        r = t.try_query(primary.dsn(),
                        "SELECT state FROM pg_stat_replication WHERE "
                        f"application_name = '{v.node_name(node.name)}'")
        if r is not None and r.rows and r.rows[0][0] == "streaming":
            break
        if time.time() > deadline:
            raise ProvisionError(
                f"{node.name} is not streaming from {primary.name} after "
                f"{wait}s; read /var/log/postgresql/postgresql-{version}-"
                f"{node.pg_cluster}.log "
                f"on {node.host}")
        time.sleep(3)
    probe = Node(name=node.name, host=node.host, port=node.port,
                 superuser=ROLE_NAMES["monitor"],
                 sslmode=node.sslmode, sslrootcert=node.sslrootcert)
    row = t.query(probe.dsn(), (
        "SELECT pg_is_in_recovery() AS rec, "
        "current_setting('server_version_num')::int / 10000 AS major, "
        "(SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()) AS ssl"
    )).dicts()[0]
    problems = []
    if row["rec"] != "t":
        problems.append("it is not in recovery")
    if int(row["major"]) != version:
        problems.append(f"version {row['major']}, expected {version}")
    if row["ssl"] != "t":
        problems.append("the connection is not TLS")
    if problems:
        raise ProvisionError("verification failed: " + "; ".join(problems))
    return f"streaming from {primary.name}, PostgreSQL {version}, TLS"


def _tls_bundle(ca: pki.CA, node: Node) -> tuple[str, str]:
    ca.issue_server(node.name, pki.node_hosts(node))
    crt, key = ca.node_paths(node.name)
    d = tls_dir(node)
    files = {
        f"{d}/server.crt": ("0644", crt.read_text()),
        f"{d}/server.key": ("0600", key.read_text()),
        f"{d}/ca.crt": ("0644", ca.cert_path.read_text()),
    }
    if d != TLS_DIR:
        # Replication connections check the primary against
        # TLS_DIR/ca.crt, whichever cluster makes them.
        files[f"{TLS_DIR}/ca.crt"] = ("0644", ca.cert_path.read_text())
        script, stdin = _write_files_script(files, d)
        return (script.replace("umask 077\n", "umask 077\ninstall -d -m 0750 -o "
                               f"postgres -g postgres {TLS_DIR}\n", 1), stdin)
    return _write_files_script(files, d)


def _roles_bundle(version: int, cluster: Cluster, node: Node) -> tuple[str, str]:
    passwords = {name: new_password() for name in ROLE_NAMES.values()}
    sql = security.roles_sql(**{k: n for k, n in ROLE_NAMES.items()})
    sql += _password_sql({r: scram_verifier(pw) for r, pw in passwords.items()})
    script, stdin = _roles_script(version, sql, node.pg_cluster)

    def after() -> None:
        # Every node gets the same roles through replication, so every
        # node's address gets the entries.
        for n in cluster.nodes:
            for r in (ROLE_NAMES["monitor"], ROLE_NAMES["admin"]):
                pgpass.write_entry(n.host, n.port, r, passwords[r])
            pgpass.write_entry(n.host, n.port, ROLE_NAMES["replicator"],
                               passwords[ROLE_NAMES["replicator"]])
        pgpass.ensure_env()
    return script, stdin, after


def _verify(node: Node, version: int) -> str:
    probe = Node(name=node.name, host=node.host, port=node.port,
                 superuser=ROLE_NAMES["monitor"],
                 sslmode=node.sslmode, sslrootcert=node.sslrootcert)
    r = t.query(probe.dsn(), (
        "SELECT current_setting('server_version_num')::int / 10000 AS major, "
        "current_setting('data_checksums') AS checksums, "
        "current_setting('wal_log_hints') AS hints, "
        "(SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()) AS ssl, "
        "current_setting('password_encryption') AS pwenc"))
    row = r.dicts()[0]
    problems = []
    if int(row["major"]) != version:
        problems.append(f"version {row['major']}, expected {version}")
    notes = []
    if row["checksums"] != "on":
        # wal_log_hints alone is enough for pg_rewind; checksums also
        # catch storage corruption, but turning them on needs the
        # cluster stopped (pg_checksums --enable), so it is only noted.
        notes.append("data checksums are off (the cluster predates this "
                     "provision; pg_checksums --enable can add them offline)")
    if row["hints"] != "on":
        problems.append("wal_log_hints is off")
    if row["ssl"] != "t":
        problems.append("the connection is not TLS")
    if row["pwenc"] != "scram-sha-256":
        problems.append(f"password_encryption is {row['pwenc']}")
    if problems:
        raise ProvisionError("verification failed: " + "; ".join(problems))
    summary = (f"PostgreSQL {row['major']}, TLS, wal_log_hints on, "
               f"scram-sha-256, checksums {row['checksums']}")
    return summary + "".join(f"\n    note: {n}" for n in notes)


def execute(cluster: Cluster, p: Plan, log=print) -> dict:
    """Run a plan. Stops at the first failure and says where."""
    node = cluster.node(p.node)
    key = t._key_for(node)
    done = []
    for i, step in enumerate(p.steps, 1):
        log(f"[{i}/{len(p.steps)}] {step.name}: {step.description}")
        after = None
        script, stdin = step.script, step.stdin
        try:
            if step.local is not None:
                out = step.local()
                if isinstance(out, tuple):
                    script, stdin, *rest = out
                    after = rest[0] if rest else None
                elif isinstance(out, str):
                    log(f"    {out}")
            if script:
                on = step.target or node
                res = t.ssh_exec(on.host, script, user=on.ssh_user,
                                 key=key if on is node else t._key_for(on),
                                 timeout=step.timeout, input=stdin)
                for line in res.out.splitlines()[-5:]:
                    log(f"    {line}")
            if after:
                after()
        except Exception as exc:  # noqa: BLE001
            if step.on_fail is not None:
                step.on_fail()
            raise ProvisionError(
                f"stopped at step {i} ({step.name}): {exc}. Steps "
                f"{', '.join(done) or 'none'} completed; it is safe to fix "
                "the cause and run the provision again"
            ) from exc
        done.append(step.name)
    return {"status": "ok", "node": p.node, "version": p.version,
            "role": p.role, "steps": done}
