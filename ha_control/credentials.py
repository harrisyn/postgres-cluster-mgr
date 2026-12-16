"""Every credential the control plane holds, and rotating them.

What the console shows is an inventory, never a secret: for each
credential, whether it is stored, a short fingerprint (the first 12 hex
digits of a SHA-256 of the secret, enough to tell two apart and useless
for recovering a 256-bit random password), when it was last set, and
where it is used.

Rotating a database role generates a new password, sets it on the
primary as a SCRAM verifier (replication carries it to every replica),
saves it to the pgpass file, pushes it to the passfiles that the
servers themselves use (replication, read copies), and then proves it
works by connecting with it.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import time
from pathlib import Path

from . import provision as pv
from . import secrets as pgpass
from . import sshkeys
from . import transport as t
from . import validate as v
from .config import Cluster

ROLES = {
    "ha_monitor": "the control plane reads health and replication state",
    "ha_admin": "the control plane promotes, reloads and manages slots",
    "replicator": "replicas stream from the primary and pg_rewind rejoins",
    "ha_logical": "read copies subscribe to the primary's publications",
}


class CredentialError(RuntimeError):
    pass


def fingerprint(secret: str | None) -> str | None:
    if not secret:
        return None
    return hashlib.sha256(secret.encode()).hexdigest()[:12]


def _rotations_path() -> Path:
    return sshkeys.secret_dir() / "rotations.json"


def _rotations() -> dict:
    p = _rotations_path()
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return {}


def record_rotation(key: str) -> None:
    data = _rotations()
    data[key] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    p = _rotations_path()
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, json.dumps(data, indent=2, sort_keys=True).encode())
    finally:
        os.close(fd)
    os.replace(tmp, p)


def inventory(cluster: Cluster) -> dict:
    primary = cluster.primary_node
    rot = _rotations()
    try:
        file_age = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                 time.gmtime(pgpass.passfile_path().stat().st_mtime))
    except OSError:
        file_age = None
    roles = []
    for role, used_for in ROLES.items():
        if role == "ha_logical" and not cluster.logical:
            continue
        pw = pgpass.read_entry(primary.host, primary.port, role)
        on_nodes = [n.name for n in cluster.nodes
                    if pgpass.read_entry(n.host, n.port, role)]
        roles.append({
            "role": role, "used_for": used_for, "stored": bool(pw),
            "fingerprint": fingerprint(pw), "nodes": on_nodes,
            "set_at": rot.get(f"role:{role}") or (file_age if pw else None),
            "rotatable": bool(pw),
        })
    from . import pgdog
    creds = pgdog.Credentials()
    apps = [{"name": name, "database": u.get("database"),
             "fingerprint": fingerprint(u.get("password")),
             "set_at": rot.get(f"app:{name}")}
            for name, u in sorted(creds.users().items())]
    admin = None
    if cluster.pooler is not None:
        admin = pgpass.read_entry(cluster.pooler.host, cluster.pooler.port,
                                  cluster.pooler.admin_user)
    admin = admin or creds.admin_password(create=False)
    return {
        "roles": roles,
        "apps": apps,
        "pooler_admin": {"stored": bool(admin), "fingerprint": fingerprint(admin),
                         "login": cluster.pooler.admin_user if cluster.pooler else None,
                         "set_at": rot.get("pooler:admin")},
        "copies": [{"name": lc.name, "host": lc.host, "port": lc.port,
                    "monitor": bool(pgpass.read_entry(lc.host, lc.port, "ha_monitor"))}
                   for lc in cluster.logical],
        "passfile": str(pgpass.passfile_path()),
    }


def _push_passfile_script(path: str) -> str:
    return pv._script(
        "umask 077",
        "IFS= read -r body",
        f'printf %s "$body" | base64 -d > {path}.tmp',
        f"chown postgres:postgres {path}.tmp",
        f"chmod 0600 {path}.tmp",
        f"mv -f {path}.tmp {path}",
        f"echo 'updated {path}'",
    )


def plan_rotate(cluster: Cluster, role: str) -> pv.Plan:
    """Generate a new password for a control-plane role and roll it out."""
    if role not in ROLES:
        raise CredentialError(f"{role!r} is not a role ha-control manages "
                              f"({', '.join(ROLES)})")
    primary = cluster.primary_node
    if not pgpass.read_entry(primary.host, primary.port, role):
        raise CredentialError(f"{role}'s password is not in the pgpass file, so "
                              "ha-control did not create it; nothing to rotate")
    if not pgpass.writable():
        raise CredentialError(f"the pgpass file {pgpass.passfile_path()} is not "
                              "writable")
    new = pv.new_password()
    verifier = pv.scram_verifier(new)
    p = pv.Plan(node=primary.name, host=primary.host,
                version=int(cluster.pg_version or 0), role="credentials")
    p.warnings.append(
        f"connections that are already open keep working; new ones need the "
        f"new password from the moment it is set. "
        + ("Replicas reconnect on their own within seconds." if role == "replicator"
           else "Read copies reconnect on their own." if role == "ha_logical"
           else "The control plane switches to it in the same step."))

    def set_password():
        sql = pv._password_sql({role: verifier})

        def after():
            for n in cluster.nodes:
                pgpass.write_entry(n.host, n.port, role, new)
            pgpass.ensure_env()
            record_rotation(f"role:{role}")
        return (pv._script(f"runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 "
                           f"-p {int(primary.port)} -d postgres -f -"), sql, after)
    p.steps.append(pv.Step(
        "set", f"set {role}'s new password on {primary.name} as a SCRAM verifier "
               "and save it to the pgpass file", local=set_password, target=primary))

    if role == "replicator":
        for n in cluster.nodes:
            if n.service:
                continue
            p.steps.append(pv.Step(
                f"passfile: {n.name}",
                f"update the replication passfile on {n.name}",
                local=lambda: (_push_passfile_script(pv.REPL_PASSFILE),
                               base64.b64encode(pv._repl_passfile(cluster).encode()
                                                ).decode() + "\n"),
                target=n))
    if role == "ha_logical":
        from . import logical
        for lc in cluster.logical:
            p.steps.append(pv.Step(
                f"passfile: {lc.name}",
                f"update the subscription passfile on the read copy {lc.name}",
                local=lambda: (_push_passfile_script(logical.LOGICAL_PASSFILE),
                               base64.b64encode(logical._passfile_body(cluster, new)
                                                .encode()).decode() + "\n"),
                target=lc.as_node()))

    def verify():
        if role in ("ha_monitor", "ha_admin"):
            dsn = primary.dsn() if role == "ha_monitor" else primary.admin_dsn()
            t.query(dsn, "SELECT 1")
            return f"connected to {primary.name} as {role} with the new password"
        if role == "replicator":
            from .replication import sync_check
            time.sleep(6)
            r = sync_check(cluster, wait=10)
            down = [x["name"] for x in r["replicas"] if x.get("state") != "streaming"]
            if down:
                raise CredentialError(f"not streaming after the rotation: {down}")
            return "every replica is streaming with the new password"
        return "the read copies will reconnect with the new password"
    p.steps.append(pv.Step("verify", "prove the new password works",
                           changes=False, local=verify))
    return p


def rotate(cluster: Cluster, p: pv.Plan, log=print) -> dict:
    try:
        return pv.execute(cluster, p, log=log)
    except pv.ProvisionError as exc:
        raise CredentialError(str(exc)) from exc


def app_login(cluster: Cluster, name: str, database: str,
              password: str | None = None) -> str:
    """Create or re-key an application login. Returns the password, once.

    With `password`, the operator's own is set instead of a generated one."""
    if password:
        password = _check_password(password)
    from . import pgdog
    name = v.pg_ident(name, "login")
    if name in ROLES or name == "postgres":
        raise CredentialError(f"{name} is reserved for the control plane")
    try:
        password = pgdog.add_user(cluster, name, database, password=password)
    except pgdog.PgDogError as exc:
        raise CredentialError(str(exc)) from exc
    record_rotation(f"app:{name}")
    if cluster.pooler is not None and cluster.pooler.enabled \
            and pgdog.is_managed(cluster):
        try:
            pgdog.execute(cluster, pgdog.plan_apply(cluster), log=lambda m: None)
        except Exception as exc:  # noqa: BLE001
            raise CredentialError(
                f"the login is set on the database, but PgDog was not updated: "
                f"{exc}. Run 'ha-control pgdog apply --yes'") from exc
    return password


def remove_app_login(cluster: Cluster, name: str) -> str:
    from . import pgdog
    name = v.pg_ident(name, "login")
    creds = pgdog.Credentials()
    if name not in creds.users():
        raise CredentialError(f"{name} is not an application login ha-control manages")
    primary = cluster.primary_node
    # The CONNECT grants ha-control made go first; anything else the role
    # owns or was granted stays an error, because dropping it would drop
    # the application's data.
    dbs = sorted({creds.users()[name].get("database"), *primary.databases} - {None})
    revokes = "".join(f"EXECUTE 'REVOKE ALL ON DATABASE {v.pg_ident(d, 'database')} "
                      f"FROM {name}'; " for d in dbs)
    sql = (f"DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{name}') "
           f"THEN {revokes}EXECUTE 'DROP ROLE {name}'; END IF; END $$;\n")
    try:
        t.ssh_exec(primary.host,
                   "set -eu\nrunuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 "
                   f"-p {int(primary.port)} -d postgres -f -",
                   user=primary.ssh_user, key=t._key_for(primary), input=sql,
                   timeout=60)
    except t.SSHError as exc:
        raise CredentialError(
            f"could not drop {name} on {primary.name}: {exc}. If it owns tables, "
            "hand them to another role first (REASSIGN OWNED)") from exc
    creds.remove_user(name)
    if cluster.pooler is not None and cluster.pooler.enabled \
            and pgdog.is_managed(cluster):
        try:
            pgdog.execute(cluster, pgdog.plan_apply(cluster), log=lambda m: None)
        except Exception:  # noqa: BLE001
            pass
    return f"{name} is gone from the database and from PgDog"


# ---------------------------------------------------------------------------
# Passwords the operator types in
# ---------------------------------------------------------------------------
#
# A database the control plane did not create already has its logins
# (often just `postgres`). The operator types that login's password
# once; it is tested against the server before anything is kept, then
# saved where libpq reads it (the 0600 pgpass file) and, when the
# encrypted store is configured, a second copy goes to the vault so a
# lost or replaced pgpass file is rebuilt from it at start-up. The
# password is never sent back: the console only ever sees whether one
# is saved, a fingerprint and when it was set.

DB_LIST_SQL = ("SELECT datname FROM pg_database WHERE datallowconn "
               "AND NOT datistemplate ORDER BY 1")

_VAULT_PREFIX = "dblogin:"


def _vault():
    from . import vault
    return vault if vault.available() else None


def _check_password(password: str) -> str:
    if not isinstance(password, str) or not password:
        raise CredentialError("type the password")
    if len(password) > 1024:
        raise CredentialError("that password is longer than 1024 characters")
    if any(ch in password for ch in "\r\n\0"):
        raise CredentialError("a password cannot hold a line break")
    return password


def _login_dsn(node, user: str, database: str = "postgres") -> str:
    return (f"host={node.host} port={node.port} dbname={database} "
            f"user={user} {node._tls()} "
            f"connect_timeout=5 application_name=ha-control")


def _classify(message: str) -> str:
    m = message.lower()
    if "password authentication failed" in m or "no password supplied" in m \
            or "authentication failed" in m:
        return "wrong_password"
    if "role" in m and "does not exist" in m:
        return "no_such_login"
    if "no pg_hba.conf entry" in m:
        return "not_allowed"
    if any(x in m for x in ("could not connect", "connection refused", "timed out",
                            "timeout expired", "could not translate host",
                            "no route to host", "network is unreachable")):
        return "unreachable"
    if "ssl" in m or "certificate" in m:
        return "tls"
    return "other"


PROBLEM_TEXT = {
    "wrong_password": ("The server refused this login and password: the password "
                       "is wrong, or there is no such login on this database."),
    "no_such_login": "There is no login with that name on this database.",
    "not_allowed": ("The server does not accept connections from the control "
                    "plane for this login (pg_hba.conf)."),
    "unreachable": "The control plane could not reach the server right now.",
    "tls": "The server's TLS setup refused the connection.",
    "other": "The server refused the connection.",
}


def _try_password(host: str, port: int, user: str, password: str,
                  dsn: str, sql: str) -> dict:
    """Run one query with a candidate password and say what happened.

    The password is written to a one-off 0600 passfile in a private
    memory directory (never an argument or an environment variable),
    used for one connection and wiped.
    """
    from . import vault
    password = _check_password(password)
    d = vault._private_dir()
    path = os.path.join(d, "pgpass")
    try:
        pgpass.write_entry(host, port, user, password, path=Path(path))
        try:
            r = t.query(dsn, sql, timeout=15, passfile=path)
        except t.SQLError as exc:
            # psql read the password from the passfile, so its message
            # never holds it; it is still cut short for the console.
            msg = "\n".join(ln for ln in str(exc).strip().splitlines()
                            if not ln.startswith("password retrieved from file"))[:500]
            problem = _classify(msg)
            return {"ok": False, "problem": problem,
                    "message": PROBLEM_TEXT[problem], "detail": msg}
        return {"ok": True, "problem": None, "message": "It works.",
                "rows": [row[0] for row in r.rows if row and row[0]]}
    finally:
        try:
            with open(path, "r+b") as fh:
                fh.write(b"\0" * max(os.path.getsize(path), 1))
        except OSError:
            pass
        import shutil
        shutil.rmtree(d, ignore_errors=True)


def test_login(node, user: str, password: str, database: str = "postgres") -> dict:
    """Sign in to a database server as `user` with `password`."""
    user = v.pg_ident(user, "login")
    out = _try_password(node.host, node.port, user, password,
                        _login_dsn(node, user, database), DB_LIST_SQL)
    if out["ok"]:
        out["databases"] = out.pop("rows")
    return out


def save_login(cluster: Cluster, user: str, password: str,
               node_name: str | None = None, save_untested: bool = False) -> dict:
    """Test a password and keep it for every server in the cluster.

    Physical replicas copy the primary's logins, so one login has one
    password on every server: it is saved for each of them. A wrong
    password is never saved. A server that cannot be reached right now
    only blocks the save until the operator says to keep it untested.
    """
    user = v.pg_ident(user, "login")
    password = _check_password(password)
    if node_name:
        node = next((n for n in cluster.nodes if n.name == node_name), None)
        if node is None:
            raise CredentialError(f"there is no server called {node_name}")
    else:
        node = cluster.primary_node
    if not pgpass.writable():
        raise CredentialError(f"the password file {pgpass.passfile_path()} is "
                              "read-only, so nothing can be saved. Mount it "
                              "writable (see docs/configuration.md)")
    result = test_login(node, user, password)
    if not result["ok"]:
        if result["problem"] != "unreachable" or not save_untested:
            result.update(saved=False, tested_on=node.name)
            return result
    targets = list(cluster.nodes)
    for n in targets:
        pgpass.write_entry(n.host, n.port, user, password)
    pgpass.ensure_env()
    vt = _vault()
    if vt is not None:
        vt.put(_VAULT_PREFIX + user, password,
               meta={"fingerprint": fingerprint(password)})
    record_rotation(f"role:{user}")
    result.update(saved=True, tested_on=node.name,
                  tested=bool(result["ok"]),
                  servers=[n.name for n in targets],
                  fingerprint=fingerprint(password),
                  encrypted_copy=vt is not None)
    return result


def restore_saved_logins(cluster: Cluster) -> int:
    """Put back pgpass entries that the vault holds and the file lost.

    Runs at start-up. Returns how many entries were written. An entry
    already in the file is left alone, so a rotation that wrote the
    file is never undone by an older vault copy.
    """
    vt = _vault()
    if vt is None or not pgpass.writable():
        return 0
    written = 0
    for name in vt.names(_VAULT_PREFIX):
        user = name[len(_VAULT_PREFIX):]
        for n in cluster.nodes:
            if pgpass.read_entry(n.host, n.port, user) is not None:
                continue
            pw = vt.get_text(name)
            if not pw:
                break
            pgpass.write_entry(n.host, n.port, user, pw)
            written += 1
    if written:
        pgpass.ensure_env()
    return written


def logins(cluster: Cluster) -> list[dict]:
    """Every database login the control plane knows about, in plain words.

    First the logins the control plane signs in with today (the ones on
    each server's settings, often `postgres` on a database it did not
    create), then the roles setup creates, then any other login a
    password was saved for. Never a password.
    """
    rot = _rotations()
    primary = cluster.primary_node
    out: list[dict] = []
    seen: set[str] = set()

    def row(user: str, kind: str, used_for: str) -> None:
        if user in seen:
            return
        seen.add(user)
        pw = pgpass.read_entry(primary.host, primary.port, user)
        on = [n.name for n in cluster.nodes if pgpass.read_entry(n.host, n.port, user)]
        out.append({
            "login": user, "kind": kind, "used_for": used_for,
            "stored": bool(pw), "fingerprint": fingerprint(pw), "servers": on,
            "missing_on": [n.name for n in cluster.nodes if n.name not in on] if pw else [],
            "set_at": rot.get(f"role:{user}") if pw else None,
            "rotatable": bool(pw) and user in ROLES,
        })

    for n in cluster.nodes:
        if n.admin_user:
            row(n.admin_user, "connect",
                "The control plane signs in with this login to make changes")
        row(n.superuser, "connect",
            "The control plane signs in with this login to read health")
    for role, used_for in ROLES.items():
        if role == "ha_logical" and not cluster.logical:
            continue
        row(role, "managed", used_for[0].upper() + used_for[1:])
    vt = _vault()
    if vt is not None:
        for name in vt.names(_VAULT_PREFIX):
            row(name[len(_VAULT_PREFIX):], "other", "A login you saved a password for")
    return out


# ---------------------------------------------------------------------------
# PgDog: its admin login, and app logins the operator already has
# ---------------------------------------------------------------------------

def save_pooler_admin(cluster: Cluster, user: str, password: str,
                      save_untested: bool = False) -> dict:
    """Test and keep the PgDog admin login's password.

    It is tested against PgDog's admin database (SHOW POOLS), then saved
    where the control plane reads it (the pgpass file) and as the admin
    password a PgDog deploy writes, so a later deploy keeps it.
    """
    from . import pgdog
    pooler = cluster.pooler
    if pooler is None:
        raise CredentialError("there is no PgDog in the topology yet")
    user = v.pg_ident(user, "the admin login")
    password = _check_password(password)
    if not pgpass.writable():
        raise CredentialError(f"the password file {pgpass.passfile_path()} is "
                              "read-only, so nothing can be saved")
    tls = f"sslmode={pooler.sslmode}" + (f" sslrootcert={pooler.sslrootcert}"
                                          if pooler.sslrootcert else "")
    dsn = (f"host={pooler.host} port={pooler.port} dbname={pooler.admin_db} "
           f"user={user} {tls} connect_timeout=5 application_name=ha-control")
    result = _try_password(pooler.host, pooler.port, user, password, dsn,
                           "SHOW POOLS")
    result.pop("rows", None)
    if not result["ok"] and (result["problem"] != "unreachable" or not save_untested):
        result.update(saved=False, tested_on=pooler.name)
        return result
    pgpass.write_entry(pooler.host, pooler.port, user, password)
    pgpass.ensure_env()
    if pgdog.is_managed(cluster):
        # Our deploy writes the admin password into pgdog.toml: keep the
        # operator's, so the next deploy does not replace it.
        pgdog.Credentials().set_admin_password(password)
    record_rotation("pooler:admin")
    result.update(saved=True, tested=bool(result["ok"]), tested_on=pooler.name,
                  fingerprint=fingerprint(password))
    return result


def adopt_app_login(cluster: Cluster, name: str, database: str,
                    password: str) -> dict:
    """Record an app login that already exists on the database.

    Nothing changes on the database: the login and password are tested
    on the primary (signing in to that database), and only then kept
    for PgDog's users.toml.
    """
    from . import pgdog
    name = v.pg_ident(name, "login")
    database = v.pg_ident(database, "database")
    if name in ROLES or name == "postgres":
        raise CredentialError(f"{name} is reserved for the control plane")
    password = _check_password(password)
    result = test_login(cluster.primary_node, name, password, database)
    result.pop("databases", None)
    if not result["ok"]:
        result.update(saved=False)
        return result
    pgdog.Credentials().set_user(name, database, password)
    record_rotation(f"app:{name}")
    result.update(saved=True, fingerprint=fingerprint(password))
    return result
