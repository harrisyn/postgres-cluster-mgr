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
   switch); on a replica no cluster is created, because add-replica
   clones one from the primary.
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
    return f"""# Managed by ha-control. Changes here are overwritten by
# 'ha-control provision'; put local overrides in a later file.
listen_addresses = '{listen}'
port = {node.port}

# TLS on every connection; nothing older than TLS 1.2.
ssl = on
ssl_cert_file = '{TLS_DIR}/server.crt'
ssl_key_file = '{TLS_DIR}/server.key'
ssl_ca_file = '{TLS_DIR}/ca.crt'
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


def _repo_script(fingerprint: str) -> str:
    q = shlex.quote
    return _script(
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
        f"apt-get install -y -q postgresql-{version} postgresql-client-{version}",
        f"test -x /usr/lib/postgresql/{version}/bin/postgres",
        f"echo installed=$(/usr/lib/postgresql/{version}/bin/postgres --version)",
    )


def _write_files_script(files: dict[str, tuple[str, str]]) -> tuple[str, str]:
    """A script that reads a tar-free bundle from stdin and installs it.

    `files` maps a remote path to (mode, content). The bundle is one
    base64 line per file, read in order, so nothing is on the command
    line and nothing is written with looser permissions first.
    """
    lines = ["umask 077", f"install -d -m 0750 -o postgres -g postgres {TLS_DIR}"]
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


def _conf_script(version: int, conf: str, hba: str) -> tuple[str, str]:
    etc = f"/etc/postgresql/{version}/main"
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


def _restart_script(version: int) -> str:
    unit = f"postgresql@{version}-main"
    return _script(
        "if [ -d /run/systemd/system ]; then",
        f"  systemctl enable --quiet {unit}",
        f"  systemctl restart {unit}",
        "else",
        f"  pg_ctlcluster {version} main restart || pg_ctlcluster {version} main start",
        "fi",
        f"runuser -u postgres -- pg_isready -q -t 60 -p \"$(pg_conftool -s {version} main show port)\"",
    )


def _roles_script(version: int, sql: str) -> tuple[str, str]:
    return (_script(
        f'port=$(pg_conftool -s {version} main show port)',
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
         control_cidrs: list[str], app_cidrs: list[str] | None = None,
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

    fingerprint = os.environ.get("HA_CONTROL_PGDG_FINGERPRINT",
                                 PGDG_FINGERPRINT).replace(" ", "").upper()

    p.steps.append(Step("preflight", "check the OS and what is installed",
                        _preflight_script(), changes=False, timeout=60))
    p.steps.append(Step("repository",
                        "add the PGDG apt repository, after checking its "
                        f"signing key against {fingerprint[-16:]}",
                        _repo_script(fingerprint), timeout=600))
    p.steps.append(Step("packages",
                        f"install postgresql-{version}"
                        + (" and create the main cluster with data checksums"
                           if role == "primary" else
                           " without a cluster (add-replica clones one)"),
                        _packages_script(version, role == "primary"),
                        timeout=900))
    p.steps.append(Step("tls", f"issue {node.name}'s certificate and install "
                               f"it in {TLS_DIR} (key 0600, owned by postgres)",
                        local=lambda: _tls_bundle(ca, node)))
    if role == "primary":
        script, stdin = _conf_script(version, render_conf(node, version), hba)
        p.steps.append(Step("configuration",
                            "write conf.d/10-ha-control.conf (TLS 1.2+, "
                            "scram-sha-256, wal_log_hints, replication) and a "
                            "hostssl-only pg_hba.conf (old one backed up)",
                            script, stdin))
        p.steps.append(Step("restart", f"restart postgresql@{version}-main",
                            _restart_script(version), timeout=180))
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
        p.steps.append(Step("configuration",
                            "deferred: add-replica writes the replica's "
                            "configuration when it clones the primary",
                            changes=False))
    return p


def _tls_bundle(ca: pki.CA, node: Node) -> tuple[str, str]:
    ca.issue_server(node.name, pki.node_hosts(node))
    crt, key = ca.node_paths(node.name)
    return _write_files_script({
        f"{TLS_DIR}/server.crt": ("0644", crt.read_text()),
        f"{TLS_DIR}/server.key": ("0600", key.read_text()),
        f"{TLS_DIR}/ca.crt": ("0644", ca.cert_path.read_text()),
    })


def _roles_bundle(version: int, cluster: Cluster, node: Node) -> tuple[str, str]:
    passwords = {name: new_password() for name in ROLE_NAMES.values()}
    sql = security.roles_sql(**{k: n for k, n in ROLE_NAMES.items()})
    sql += _password_sql({r: scram_verifier(pw) for r, pw in passwords.items()})
    script, stdin = _roles_script(version, sql)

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
                res = t.ssh_exec(node.host, script, user=node.ssh_user, key=key,
                                 timeout=step.timeout, input=stdin)
                for line in res.out.splitlines()[-5:]:
                    log(f"    {line}")
            if after:
                after()
        except Exception as exc:  # noqa: BLE001
            raise ProvisionError(
                f"stopped at step {i} ({step.name}): {exc}. Steps "
                f"{', '.join(done) or 'none'} completed; it is safe to fix "
                "the cause and run the provision again"
            ) from exc
        done.append(step.name)
    return {"status": "ok", "node": p.node, "version": p.version,
            "role": p.role, "steps": done}
