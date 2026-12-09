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
    admin = creds.admin_password(create=False)
    return {
        "roles": roles,
        "apps": apps,
        "pooler_admin": {"stored": bool(admin), "fingerprint": fingerprint(admin)},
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


def app_login(cluster: Cluster, name: str, database: str) -> str:
    """Create or re-key an application login. Returns the password, once."""
    from . import pgdog
    name = v.pg_ident(name, "login")
    if name in ROLES or name == "postgres":
        raise CredentialError(f"{name} is reserved for the control plane")
    try:
        password = pgdog.add_user(cluster, name, database)
    except pgdog.PgDogError as exc:
        raise CredentialError(str(exc)) from exc
    record_rotation(f"app:{name}")
    if cluster.pooler is not None and cluster.pooler.enabled:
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
    if cluster.pooler is not None and cluster.pooler.enabled:
        try:
            pgdog.execute(cluster, pgdog.plan_apply(cluster), log=lambda m: None)
        except Exception:  # noqa: BLE001
            pass
    return f"{name} is gone from the database and from PgDog"
