"""PgDog: the pooler in front of the cluster, configured from the topology.

    ha-control pgdog user add --name app --database appdb      # an app login
    ha-control pgdog deploy --image ghcr.io/pgdogdev/pgdog:v0.1.65    # plan
    ha-control pgdog deploy --image ... --yes                          # do it
    ha-control pgdog apply --yes        # re-render after a topology change

What gets deployed on the pooler host:

- `/etc/pgdog/pgdog.toml` - one `[[databases]]` entry per database per
  node, all with `role = "auto"`, so PgDog follows the primary after a
  switch without being reconfigured. TLS both ways: clients must use
  TLS (`tls_client_required`), and PgDog verifies every server's
  certificate against the cluster CA (`tls_verify = "verify_full"`).
- `/etc/pgdog/users.toml` - the application logins (0600). PgDog needs
  their passwords to log in to PostgreSQL on the client's behalf; on
  PostgreSQL they exist only as SCRAM verifiers.
- `/etc/pgdog/tls/` - the pooler's certificate from the cluster CA.
- `pgdog.service` - the official image, pinned to a release tag or a
  digest, run as an unprivileged system user with a read-only root
  filesystem, no capabilities and `no-new-privileges`.

The admin database password is generated here, kept in the credential
store (0600) and in the pgpass file, so `ha-control status` and the
console can read PgDog's view of the cluster.
"""
from __future__ import annotations

import base64
import json
import os
import re
import shlex
from pathlib import Path

from . import pki
from . import provision as pv
from . import secrets as pgpass
from . import sshkeys
from . import transport as t
from . import validate as v
from .config import Cluster, Pooler

CONF_DIR = "/etc/pgdog"
CONTAINER = "pgdog"
DEFAULT_IMAGE_REPO = "ghcr.io/pgdogdev/pgdog"

# A release tag (v1.2.3) or a digest. `main` and `latest` move under
# you, so they are refused.
_IMAGE_RE = re.compile(
    r"^[a-z0-9.-]+(?::[0-9]+)?(?:/[a-z0-9._-]+)+"
    r"(?::v?[0-9]+\.[0-9]+(?:\.[0-9]+)?[A-Za-z0-9._-]*|@sha256:[0-9a-f]{64})$"
)


class PgDogError(RuntimeError):
    """PgDog cannot be configured as asked."""


def _toml_str(s: str) -> str:
    """A TOML basic string. Values are validated first; this is the
    second wall."""
    return json.dumps(str(s))


def check_image(image: str) -> str:
    image = str(image or "").strip()
    if not _IMAGE_RE.fullmatch(image):
        raise PgDogError(
            f"image {image!r} must be pinned to a release tag (…:v0.1.65) or a "
            "digest (…@sha256:…); 'main' and 'latest' change under you")
    return image


# ---------------------------------------------------------------------------
# The credential store: the admin password and the app logins
# ---------------------------------------------------------------------------

class Credentials:
    def __init__(self, directory: Path | None = None):
        self.dir = Path(directory) if directory else sshkeys.secret_dir() / "pgdog"

    def _write(self, name: str, data: str) -> None:
        self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.dir, 0o700)
        p = self.dir / name
        tmp = p.with_name(p.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, data.encode())
        finally:
            os.close(fd)
        os.replace(tmp, p)

    def set_admin_password(self, password: str) -> None:
        """The operator's own admin password: the next deploy uses it."""
        self._write("admin.pass", password)

    def admin_password(self, create: bool = True) -> str | None:
        p = self.dir / "admin.pass"
        if p.is_file():
            return p.read_text().strip()
        if not create:
            return None
        pw = pv.new_password()
        self._write("admin.pass", pw)
        return pw

    def users(self) -> dict[str, dict]:
        p = self.dir / "users.json"
        return json.loads(p.read_text()) if p.is_file() else {}

    def set_user(self, name: str, database: str, password: str) -> None:
        users = self.users()
        users[name] = {"database": database, "password": password}
        self._write("users.json", json.dumps(users, indent=2, sort_keys=True))

    def remove_user(self, name: str) -> bool:
        users = self.users()
        if users.pop(name, None) is None:
            return False
        self._write("users.json", json.dumps(users, indent=2, sort_keys=True))
        return True


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

def _databases(cluster: Cluster) -> list[str]:
    dbs = sorted({d for n in cluster.nodes for d in n.databases})
    if not dbs:
        raise PgDogError("no node lists any databases, so there is nothing to "
                         "pool; add them to the nodes' databases first")
    return dbs


def is_managed(cluster: Cluster) -> bool:
    """Did the control plane install this PgDog (so its files are ours)?

    A PgDog that was connected as it was keeps the operator's own
    pgdog.toml and users.toml: rewriting them would replace their
    settings and logins. Older topologies did not record which kind it
    is; only an install issues the pooler a certificate from the
    control plane's CA, so that tells them apart.
    """
    p = cluster.pooler
    if p is None:
        return False
    if p.managed is not None:
        return bool(p.managed)
    try:
        crt, _key = pki.CA().node_paths(p.name)
    except Exception:  # noqa: BLE001
        return False
    return crt.is_file()


def _pooler(cluster: Cluster) -> Pooler:
    if cluster.pooler is None or not cluster.pooler.enabled:
        raise PgDogError("the topology has no enabled pooler; add a pooler "
                         "section (name, host, port) first")
    v.node_name(cluster.pooler.name)
    v.host(cluster.pooler.host)
    v.port(cluster.pooler.port)
    return cluster.pooler


def render_pgdog_toml(cluster: Cluster, admin_password: str,
                      metrics_port: int | None = None) -> str:
    pooler = _pooler(cluster)
    out = [
        "# Managed by ha-control ('ha-control pgdog apply'). Edits are overwritten.",
        "[general]",
        f"host = {_toml_str(pooler.host)}",
        f"port = {pooler.port}",
        "workers = 2",
        "default_pool_size = 20",
        'pooler_mode = "transaction"',
        'auth_type = "scram"',
        'passthrough_auth = "disabled"',
        "healthcheck_interval = 5_000",
        "healthcheck_timeout = 2_000",
        "ban_timeout = 30_000",
        'load_balancing_strategy = "least_active_connections"',
        'read_write_split = "include_primary"',
        "# Ask each server whether it is the primary. This is off unless a delay",
        '# is set, and without it role = "auto" never finds a primary.',
        "lsn_check_delay = 0",
        "lsn_check_interval = 1_000",
        "# Clients must use TLS; PgDog checks every server's certificate.",
        f'tls_certificate = "{CONF_DIR}/tls/server.crt"',
        f'tls_private_key = "{CONF_DIR}/tls/server.key"',
        "tls_client_required = true",
        'tls_verify = "verify_full"',
        f'tls_server_ca_certificate = "{CONF_DIR}/tls/ca.crt"',
    ]
    if metrics_port:
        v.port(metrics_port)
        # Bound to the pooler's own address, never to every interface.
        out += [f"openmetrics_port = {metrics_port}",
                f"openmetrics_host = {_toml_str(pooler.host)}"]
    out += [
        "",
        "[admin]",
        f"name = {_toml_str(v.pg_ident(pooler.admin_db, 'pooler admin_db'))}",
        f"user = {_toml_str(v.pg_ident(pooler.admin_user, 'pooler admin_user'))}",
        f"password = {_toml_str(admin_password)}",
    ]
    mesh = pooler_on_mesh(cluster)
    for db in _databases(cluster):
        for n in cluster.nodes:
            if db not in n.databases or n.name in (cluster.fenced or []):
                continue
            out += [
                "",
                "[[databases]]",
                f"name = {_toml_str(db)}",
                f"host = {_toml_str(n.peer if mesh else n.host)}",
                f"port = {n.port}",
                f"database_name = {_toml_str(db)}",
                '# PgDog asks each server whether it is in recovery, so it',
                '# follows the primary through a switch on its own.',
                'role = "auto"',
            ]
    return "\n".join(out) + "\n"


def render_users_toml(users: dict[str, dict]) -> str:
    out = ["# Managed by ha-control ('ha-control pgdog user ...'). 0600."]
    for name in sorted(users):
        u = users[name]
        out += ["", "[[users]]",
                f"name = {_toml_str(v.pg_ident(name, 'user'))}",
                f"database = {_toml_str(v.pg_ident(u['database'], 'database'))}",
                f"password = {_toml_str(u['password'])}"]
    return "\n".join(out) + "\n"


def render_unit(image: str, uid_gid: str = "${PGDOG_UID}:${PGDOG_GID}") -> str:
    image = check_image(image)
    return f"""# Managed by ha-control.
[Unit]
Description=PgDog connection pooler (managed by ha-control)
After=docker.service network-online.target
Requires=docker.service

[Service]
EnvironmentFile={CONF_DIR}/pgdog.env
ExecStartPre=-/usr/bin/docker rm -f {CONTAINER}
ExecStartPre=/usr/bin/docker pull {image}
ExecStart=/usr/bin/docker run --rm --name {CONTAINER} \\
  --network host \\
  --user {uid_gid} \\
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=16m \\
  --cap-drop ALL --security-opt no-new-privileges \\
  --pids-limit 512 \\
  -v {CONF_DIR}:{CONF_DIR}:ro \\
  {image} /usr/local/bin/pgdog \\
  --config {CONF_DIR}/pgdog.toml --users {CONF_DIR}/users.toml
ExecStop=/usr/bin/docker stop -t 60 {CONTAINER}
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
"""


# ---------------------------------------------------------------------------
# Deploying
# ---------------------------------------------------------------------------

def pooler_node(cluster: Cluster):
    """The node that shares the pooler's server, if there is one."""
    if cluster.pooler is None:
        return None
    for n in cluster.nodes:
        if cluster.pooler.host in (n.host, n.public_host):
            return n
    return None


def pooler_on_mesh(cluster: Cluster) -> bool:
    """PgDog reaches the databases by mesh address when its server has
    joined the mesh."""
    n = pooler_node(cluster)
    return bool(n is not None and n.mesh_ip)


def _ssh_target(cluster: Cluster) -> tuple[str, str, str | None]:
    """How to reach the pooler host: the SSH user and key of the node
    that shares its address, or root with the override key."""
    pooler = _pooler(cluster)
    for n in cluster.nodes:
        if n.host == pooler.host or n.public_host == pooler.host:
            return n.host, n.ssh_user, t._key_for(n)
    return pooler.host, "root", cluster.ssh_key_override


def _files_script(files: dict[str, tuple[str, str]]) -> tuple[str, str]:
    lines = [
        "set -eu", "umask 077",
        "id -u pgdog >/dev/null 2>&1 || useradd --system --no-create-home "
        "--home-dir /nonexistent --shell /usr/sbin/nologin pgdog",
        f"install -d -m 0750 -o pgdog -g pgdog {CONF_DIR} {CONF_DIR}/tls",
    ]
    stdin = []
    for path, (mode, content) in files.items():
        q = shlex.quote(path)
        lines += ["IFS= read -r line",
                  f'printf %s "$line" | base64 -d > {q}.tmp',
                  f"chown pgdog:pgdog {q}.tmp", f"chmod {mode} {q}.tmp",
                  f"mv -f {q}.tmp {q}"]
        stdin.append(base64.b64encode(content.encode()).decode())
    lines.append(f'printf "PGDOG_UID=%s\\nPGDOG_GID=%s\\n" "$(id -u pgdog)" '
                 f'"$(id -g pgdog)" > {CONF_DIR}/pgdog.env')
    return "\n".join(lines), "\n".join(stdin) + "\n"


def plan_deploy(cluster: Cluster, image: str, creds: Credentials | None = None,
                metrics_port: int | None = None) -> pv.Plan:
    image = check_image(image)
    pooler = _pooler(cluster)
    creds = creds or Credentials()
    users = creds.users()
    if not users:
        raise PgDogError("there are no application logins yet; add one with "
                         "'ha-control pgdog user add' (PgDog creates no pools "
                         "without users)")
    ca = pki.CA()
    if not ca.exists():
        raise PgDogError("there is no cluster CA; run 'ha-control tls init-ca'")
    _databases(cluster)
    if not pgpass.writable():
        raise PgDogError(f"the pgpass file {pgpass.passfile_path()} is not "
                         "writable; point HA_CONTROL_PGPASSFILE at the secrets "
                         "volume")
    p = pv.Plan(node=pooler.name, host=pooler.host, version=0, role="pooler")
    p.steps = [
        pv.Step("preflight", "check docker and systemd on the pooler host",
                "set -eu\ndocker version --format '{{.Server.Version}}'\n"
                "test -d /run/systemd/system", changes=False, timeout=60),
        pv.Step("files", "issue the pooler's certificate and write pgdog.toml "
                         "(0640), users.toml (0600) and the TLS files, owned "
                         "by an unprivileged pgdog user",
                local=lambda: _bundle(cluster, creds, metrics_port, unit=image)),
        pv.Step("service", f"install pgdog.service running {image} (read-only, "
                           "no capabilities) and restart it",
                "set -eu\nsystemctl daemon-reload\nsystemctl enable --quiet "
                "pgdog.service\nsystemctl restart pgdog.service", timeout=600),
        pv.Step("verify", "connect to PgDog's admin database over verify-full "
                          "TLS and check it sees every backend",
                changes=False, local=lambda: verify(cluster)),
    ]
    if cluster.sslmode != "verify-full":
        p.warnings.append(
            f"the control plane connects with sslmode={cluster.sslmode}; the "
            "verify step still uses TLS, but set tls.sslmode: verify-full")
    return p


def _bundle(cluster: Cluster, creds: Credentials, metrics_port: int | None,
            unit: str | None = None):
    pooler = _pooler(cluster)
    ca = pki.CA()
    ca.issue_server(pooler.name, [pooler.host])
    crt, key = ca.node_paths(pooler.name)
    admin_pw = creds.admin_password()
    files = {
        f"{CONF_DIR}/pgdog.toml": ("0640", render_pgdog_toml(cluster, admin_pw,
                                                          metrics_port)),
        f"{CONF_DIR}/users.toml": ("0600", render_users_toml(creds.users())),
        f"{CONF_DIR}/tls/server.crt": ("0644", crt.read_text()),
        f"{CONF_DIR}/tls/server.key": ("0600", key.read_text()),
        f"{CONF_DIR}/tls/ca.crt": ("0644", ca.cert_path.read_text()),
    }
    script, stdin = _files_script(files)
    if unit:
        u = render_unit(unit)
        script += ("\nIFS= read -r line\n"
                   'printf %s "$line" | base64 -d > /etc/systemd/system/pgdog.service.tmp\n'
                   "chmod 0644 /etc/systemd/system/pgdog.service.tmp\n"
                   "mv -f /etc/systemd/system/pgdog.service.tmp "
                   "/etc/systemd/system/pgdog.service")
        stdin += base64.b64encode(u.encode()).decode() + "\n"

    def after():
        pgpass.write_entry(pooler.host, pooler.port, pooler.admin_user, admin_pw)
        pgpass.ensure_env()
    return script, stdin, after


def verify(cluster: Cluster) -> str:
    pooler = _pooler(cluster)
    r = t.query(pooler.dsn(), "SHOW SERVERS")
    hosts = {row.get("host") for row in r.dicts()}
    mesh = pooler_on_mesh(cluster)
    expected = {n.peer if mesh else n.host for n in cluster.nodes
                if n.databases and n.name not in (cluster.fenced or [])}
    missing = expected - hosts
    if r.rows and missing:
        raise PgDogError(f"PgDog has no server connection to {sorted(missing)} yet")
    return f"PgDog answers on {pooler.host}:{pooler.port} over TLS"


def plan_apply(cluster: Cluster, creds: Credentials | None = None,
               metrics_port: int | None = None) -> pv.Plan:
    """Re-render the config and tell PgDog to reload it."""
    pooler = _pooler(cluster)
    if not is_managed(cluster):
        raise PgDogError(
            f"{pooler.name} was connected as it was, not installed by the "
            "control plane, so its pgdog.toml and users.toml are yours and "
            "are never rewritten. Change them on that server, then reload PgDog")
    creds = creds or Credentials()
    p = pv.Plan(node=pooler.name, host=pooler.host, version=0, role="pooler")
    p.steps = [
        pv.Step("files", "re-render pgdog.toml and users.toml from the topology",
                local=lambda: _bundle(cluster, creds, metrics_port)),
        pv.Step("reload", "RELOAD through the admin database (no restart, no "
                          "dropped clients)", changes=True,
                local=lambda: _reload(pooler)),
    ]
    return p


def _reload(pooler: Pooler) -> str:
    t.execute(pooler.dsn(), "RELOAD")
    return "PgDog reloaded its configuration"


def execute(cluster: Cluster, p: pv.Plan, log=print) -> dict:
    """Run a pooler plan over SSH to the pooler host."""
    host, user, key = _ssh_target(cluster)
    done = []
    for i, step in enumerate(p.steps, 1):
        log(f"[{i}/{len(p.steps)}] {step.name}: {step.description}")
        script, stdin, after = step.script, step.stdin, None
        try:
            if step.local is not None:
                out = step.local()
                if isinstance(out, tuple):
                    script, stdin, *rest = out
                    after = rest[0] if rest else None
                elif isinstance(out, str):
                    log(f"    {out}")
            if script:
                res = t.ssh_exec(host, script, user=user, key=key,
                                 timeout=step.timeout, input=stdin)
                for line in res.out.splitlines()[-3:]:
                    log(f"    {line}")
            if after:
                after()
        except Exception as exc:  # noqa: BLE001
            raise PgDogError(
                f"stopped at step {i} ({step.name}): {exc}. Completed: "
                f"{', '.join(done) or 'nothing'}; safe to fix and re-run") from exc
        done.append(step.name)
    return {"status": "ok", "steps": done}


# ---------------------------------------------------------------------------
# Application logins
# ---------------------------------------------------------------------------

def user_sql(name: str, database: str, verifier: str) -> str:
    name = v.pg_ident(name, "user")
    database = v.pg_ident(database, "database")
    if "'" in verifier:
        raise PgDogError("unexpected character in a verifier")
    reserved = set(pv.ROLE_NAMES.values()) | {"postgres"}
    if name in reserved:
        raise PgDogError(f"{name} is reserved for the control plane")
    return f"""DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{name}') THEN
    CREATE ROLE {name} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
  END IF;
END
$$;
ALTER ROLE {name} PASSWORD '{verifier}';
GRANT CONNECT ON DATABASE {database} TO {name};
"""


def add_user(cluster: Cluster, name: str, database: str,
             creds: Credentials | None = None,
             password: str | None = None) -> str:
    """Create (or re-key) an application login on the primary and record
    it for PgDog. Returns the password: the operator's own when given,
    otherwise a generated one, which is shown once."""
    creds = creds or Credentials()
    if database not in _databases(cluster):
        raise PgDogError(f"{database} is not one of the topology's databases")
    password = password or pv.new_password()
    sql = user_sql(name, database, pv.scram_verifier(password))
    primary = cluster.primary_node
    t.ssh_exec(primary.host,
               "set -eu\nrunuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 "
               f"-p {int(primary.port)} -d postgres -f -",
               user=primary.ssh_user, key=t._key_for(primary), input=sql,
               timeout=60)
    creds.set_user(name, database, password)
    return password
