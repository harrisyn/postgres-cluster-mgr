"""A private network between the servers, built with Tailscale.

For servers that cannot reach each other on an internal network. Each
server joins the operator's tailnet with a tagged auth key and gets a
stable 100.x address. Server-to-server traffic then moves onto it:
replication and pg_rewind, read copies, PgDog. The control plane keeps
reaching the servers on their own addresses, over SSH and TLS as before,
so it does not have to be on the tailnet itself.

What makes it safe:

- The auth key is stored write-only on the app host (0600, outside the
  repository) and shown as a fingerprint. It reaches a server on stdin,
  lands in a 0700 directory under /run for the length of one
  `tailscale up`, and is deleted on exit. It is never on a command line.
- Packages come from Tailscale's apt repository, after its signing key
  has been checked against a pinned fingerprint.
- The server joins with Tailscale SSH off, without the tailnet's DNS or
  routes, and under the tags you choose, so your tailnet policy decides
  who may reach it. Use a tag that only these servers carry.
- The mesh is one more way in, not a wider one. pg_hba still admits
  each server by its single address, now its mesh /32 as well, and
  still only over TLS with scram-sha-256. Certificates name the mesh
  address, so verify-full keeps working.

Moving a server onto the mesh needs one PostgreSQL restart (to listen on
the new address). Replicas go first and the primary last, and only when
the operator says a restart is acceptable.
"""
from __future__ import annotations

import base64
import hashlib
import os
import re
import shlex
import time
from pathlib import Path

from . import pki
from . import provision as pv
from . import security
from . import sshkeys
from . import transport as t
from . import validate as v
from .config import Cluster

TS_KEYRING = "/usr/share/keyrings/tailscale-archive-keyring.gpg"
# Tailscale's package signing key (key id 458CA832957F5868).
TS_FINGERPRINT = "2596A99EAAB33821893C0A79458CA832957F5868"
DEFAULT_TAG = "tag:ha-control"
KEY_RE = re.compile(r"tskey-[A-Za-z0-9_-]{8,200}")


class MeshError(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# The auth key
# ---------------------------------------------------------------------------

def _key_path() -> Path:
    return sshkeys.secret_dir() / "tailscale-authkey"


def auth_key() -> str | None:
    try:
        key = _key_path().read_text().strip()
    except OSError:
        return None
    return key or None


def fingerprint(secret: str | None) -> str | None:
    return hashlib.sha256(secret.encode()).hexdigest()[:12] if secret else None


def set_auth_key(key: str) -> str:
    key = str(key or "").strip()
    if not KEY_RE.fullmatch(key):
        raise MeshError("that is not a Tailscale auth key (it starts with "
                        "tskey- and holds letters, digits, - and _ only)")
    p = _key_path()
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, key.encode())
    finally:
        os.close(fd)
    os.replace(tmp, p)
    return fingerprint(key)


def clear_auth_key() -> bool:
    try:
        _key_path().unlink()
        return True
    except FileNotFoundError:
        return False


# ---------------------------------------------------------------------------
# What runs on a server
# ---------------------------------------------------------------------------

def ts_hostname(name: str) -> str:
    h = re.sub(r"[^a-z0-9-]", "-", v.node_name(name).lower()).strip("-")
    return (h or "node")[:63]


def repo_script(fp: str) -> str:
    q = shlex.quote
    return pv._script(
        "if command -v tailscale >/dev/null 2>&1; then echo 'tailscale is installed'; exit 0; fi",
        ". /etc/os-release",
        'case "$ID" in debian|ubuntu) ;; *) echo "only Debian and Ubuntu are supported, not $ID" >&2; exit 7;; esac',
        "apt-get update -q",
        "apt-get install -y -q --no-install-recommends ca-certificates curl gnupg",
        f"install -d -m 0755 {q(os.path.dirname(TS_KEYRING))}",
        'tmp=$(mktemp)',
        'trap \'rm -f "$tmp"\' EXIT',
        "curl -fsSL --proto '=https' --tlsv1.2 "
        '"https://pkgs.tailscale.com/stable/${ID}/${VERSION_CODENAME}.noarmor.gpg" -o "$tmp"',
        "fpr=$(gpg --show-keys --with-colons \"$tmp\" 2>/dev/null "
        "| awk -F: '/^fpr:/ {print $10; exit}')",
        f'if [ "$fpr" != {q(fp)} ]; then',
        '  echo "the Tailscale signing key fingerprint is $fpr, not the pinned one - refusing to trust it" >&2',
        "  exit 4",
        "fi",
        f'install -m 0644 "$tmp" {q(TS_KEYRING)}',
        f'echo "deb [signed-by={TS_KEYRING}] https://pkgs.tailscale.com/stable/${{ID}} '
        '${VERSION_CODENAME} main" > /etc/apt/sources.list.d/tailscale.list',
        "apt-get update -q",
        "apt-get install -y -q tailscale",
        "echo 'tailscale installed'",
    )


def up_script(name: str, tags: list[str]) -> str:
    tags = ",".join(v.tailscale_tag(x) for x in tags)
    host = ts_hostname(name)
    return pv._script(
        "umask 077",
        "install -d -m 0700 /run/ha-control",
        "keyfile=/run/ha-control/tailscale.key",
        'trap \'rm -f "$keyfile"\' EXIT',
        "IFS= read -r key",
        'printf %s "$key" > "$keyfile"',
        "unset key",
        "if [ -d /run/systemd/system ]; then systemctl enable --now --quiet tailscaled; fi",
        # Already on the tailnet (a re-run): leave it as it is. The key
        # may be single-use and already spent.
        "state=$(tailscale status --json 2>/dev/null | tr -d ' \\n' "
        "| sed -n 's/.*\"BackendState\":\"\\([A-Za-z]*\\)\".*/\\1/p' | head -n1)",
        'if [ "$state" != "Running" ]; then',
        '  tailscale up --auth-key="file:$keyfile" '
        f"--hostname={host} --advertise-tags={tags} "
        "--accept-dns=false --accept-routes=false --ssh=false --timeout=120s",
        "fi",
        "ip=$(tailscale ip -4 2>/dev/null | head -n1)",
        '[ -n "$ip" ] || ip=$(tailscale ip -6 2>/dev/null | head -n1)',
        '[ -n "$ip" ] || { echo "tailscale has no address yet" >&2; exit 8; }',
        'echo "mesh_ip=$ip"',
    )


def parse_ip(out: str) -> str:
    for line in reversed(out.splitlines()):
        if line.startswith("mesh_ip="):
            return v.mesh_ip(line.split("=", 1)[1])
    raise MeshError("the server did not report a mesh address")


def subscription_sql(copy_name: str, db: str, conninfo: str) -> str:
    from . import logical
    sub = logical.sub_name(copy_name, db)
    return (f"DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_subscription WHERE "
            f"subname = '{sub}') THEN EXECUTE 'ALTER SUBSCRIPTION {sub} "
            f"CONNECTION ''{conninfo}'''; END IF; END $$;\n")


# ---------------------------------------------------------------------------
# State and the plan
# ---------------------------------------------------------------------------

def members(cluster: Cluster) -> list:
    """Every server that takes part: the nodes, then the read copies."""
    return [("node", n) for n in cluster.nodes if not n.service] + \
           [("copy", lc) for lc in cluster.logical]


def state(cluster: Cluster) -> dict:
    moved = set((cluster.mesh or {}).get("moved") or [])
    key = auth_key()
    rows = [{"name": m.name, "kind": kind, "host": m.host,
             "mesh_ip": m.mesh_ip,
             "state": ("on the mesh" if m.mesh_ip and (kind == "copy" or m.name in moved)
                       else "joined, not moved" if m.mesh_ip else "not joined")}
            for kind, m in members(cluster)]
    return {"key": {"stored": bool(key), "fingerprint": fingerprint(key)},
            "tags": (cluster.mesh or {}).get("tags") or [DEFAULT_TAG],
            "members": rows,
            "complete": bool(rows) and all(r["state"] == "on the mesh" for r in rows),
            "skipped": [n.name for n in cluster.nodes if n.service]}


def plan(cluster: Cluster, data: dict, save) -> pv.Plan:
    """Join every server to the mesh and move the cluster onto it.

    `save(mutator)` persists a change to the topology. It runs re-run
    safe: servers already on the tailnet are left alone, and servers
    already moved are not restarted again.
    """
    if not cluster.pg_version:
        raise MeshError("the cluster's PostgreSQL version is not known yet; "
                        "run the setup first")
    if not cluster.control_cidrs:
        raise MeshError("the control plane's network is not saved yet; run "
                        "the setup first")
    tags = data.get("tags") or (cluster.mesh or {}).get("tags") or [DEFAULT_TAG]
    if isinstance(tags, str):
        tags = [x for x in re.split(r"[,\s]+", tags) if x]
    try:
        tags = [v.tailscale_tag(x) for x in tags]
    except v.ValidationError as exc:
        raise MeshError(str(exc)) from None
    if not auth_key():
        raise MeshError("store a Tailscale auth key first (a reusable, "
                        "pre-approved key for the tag "
                        f"{tags[0]}, from the Tailscale admin console)")
    version = int(cluster.pg_version)
    primary = cluster.primary_node
    moved = list((cluster.mesh or {}).get("moved") or [])
    nodes = [n for n in cluster.nodes if not n.service]
    to_move = [n for n in nodes if n.name not in moved]
    restart = bool(to_move)
    if restart and not data.get("restart_ok"):
        raise MeshError(
            "moving onto the mesh restarts PostgreSQL once on "
            + ", ".join(n.name for n in to_move)
            + " (replicas first, the primary last) so it listens on its mesh "
            "address. Tick 'restart is OK' to go ahead")
    ca = pki.CA()
    if not ca.exists():
        raise MeshError("there is no cluster CA; run the setup first")

    p = pv.Plan(node=primary.name, host=primary.host, version=version, role="mesh")
    p.warnings.append(
        "use a tag that only these servers carry, and a tailnet policy that "
        "lets them reach each other on their PostgreSQL ports; ha-control "
        "turns Tailscale SSH, DNS and routes off on them")
    if cluster.nodes and any(n.service for n in cluster.nodes):
        p.warnings.append("container nodes are skipped; they keep their "
                          "own addresses")
    if any(n.name == primary.name for n in to_move):
        p.warnings.append(
            "the primary restarts once: open connections drop and writes "
            "pause for a few seconds; replicas restart first, one at a time")
    elif restart:
        p.warnings.append(
            "only replicas restart, one at a time; the primary keeps serving")
    from . import settings

    fp = settings.raw("HA_CONTROL_TAILSCALE_FINGERPRINT",
                      TS_FINGERPRINT).replace(" ", "").upper()
    tag_list = list(tags)

    # 1. Join.
    for kind, m in members(cluster):
        target = m if kind == "node" else m.as_node()
        p.steps.append(pv.Step(
            f"install: {m.name}",
            f"install Tailscale on {m.name} from its apt repository, after "
            f"checking the signing key against {fp[-16:]}",
            repo_script(fp), timeout=900, target=target))

        def join(m=m, target=target):
            key = auth_key()
            if not key:
                raise MeshError("the auth key is gone")
            res = t.ssh_exec(target.host, up_script(m.name, tag_list),
                             user=target.ssh_user, key=t._key_for(target),
                             input=key + "\n", timeout=200)
            ip = parse_ip(res.out)
            m.mesh_ip = ip

            def put(c):
                for x in list(c.nodes) + list(c.logical):
                    if x.name == m.name:
                        x.mesh_ip = ip
                c.mesh = {**(c.mesh or {}), "tags": tag_list}
            save(put)
            return f"{m.name} is {ip} on the mesh"
        p.steps.append(pv.Step(
            f"join: {m.name}",
            f"join {m.name} to the tailnet as {ts_hostname(m.name)} with "
            f"{', '.join(tag_list)} (key on stdin, deleted after use) and "
            "record its address", local=join, target=target))

    # 2. Move: certificates, listen address and pg_hba, one restart each.
    def hba():
        return security.hba_conf(cluster, cluster.control_cidrs, cluster.app_cidrs,
                                 replicator=pv.ROLE_NAMES["replicator"],
                                 control_users=[pv.ROLE_NAMES["monitor"],
                                                pv.ROLE_NAMES["admin"]])
    order = [n for n in nodes if n.name != primary.name] + \
            [n for n in nodes if n.name == primary.name]
    for n in order:
        if n.name in moved:
            p.steps.append(pv.Step(
                f"access: {n.name}",
                f"refresh pg_hba.conf on {n.name} so it admits the mesh "
                "addresses, and reload",
                local=lambda n=n: pv._hba_reload_script(version, hba(), n.pg_cluster),
                target=n))
            continue
        p.steps.append(pv.Step(
            f"certificate: {n.name}",
            f"reissue {n.name}'s certificate to name its mesh address too",
            local=lambda n=n: pv._tls_bundle(ca, n), target=n))
        p.steps.append(pv.Step(
            f"configuration: {n.name}",
            f"listen on {n.name}'s mesh address as well, and install a "
            "pg_hba.conf that admits each server's mesh /32 over TLS only",
            local=lambda n=n: pv._conf_script(version, pv.render_conf(n, version),
                                              hba(), n.pg_cluster),
            target=n))

        def restarted(n=n):
            def put(c):
                c.mesh = {**(c.mesh or {}), "tags": tag_list,
                          "moved": sorted(set((c.mesh or {}).get("moved") or [])
                                          | {n.name})}
            return (pv._restart_script(version, n.pg_cluster), None,
                    lambda: save(put))
        p.steps.append(pv.Step(
            f"restart: {n.name}",
            f"restart postgresql@{version}-{n.pg_cluster}"
            + (" (the primary, last)" if n.name == primary.name else ""),
            local=restarted, timeout=180, target=n))

    # 3. Point the traffic at the mesh.
    from . import credentials as creds
    from . import replication as rp
    for n in nodes:
        p.steps.append(pv.Step(
            f"passfile: {n.name}",
            f"add the mesh addresses to the replication passfile on {n.name}",
            local=lambda: (creds._push_passfile_script(pv.REPL_PASSFILE),
                           base64.b64encode(pv._repl_passfile(cluster).encode())
                           .decode() + "\n"),
            target=n))
    for n in nodes:
        if n.name == primary.name:
            continue
        p.steps.append(pv.Step(
            f"repoint: {n.name}",
            f"stream {n.name} from {primary.name} over the mesh (a reload, "
            "no restart)",
            local=lambda n=n: rp.repoint_script(cluster, n, primary), target=n))
    if cluster.logical:
        from . import logical
        from . import secrets as pgpass
        for lc in cluster.logical:
            target = lc.as_node()

            def lpass(lc=lc):
                pw = pgpass.read_entry(primary.host, primary.port, logical.LOGICAL_ROLE)
                if not pw:
                    raise MeshError(f"{logical.LOGICAL_ROLE}'s password is not "
                                    "in the pgpass file")
                return (creds._push_passfile_script(logical.LOGICAL_PASSFILE),
                        base64.b64encode(logical._passfile_body(cluster, pw).encode())
                        .decode() + "\n")
            p.steps.append(pv.Step(
                f"passfile: {lc.name}",
                f"add the mesh addresses to the subscription passfile on {lc.name}",
                local=lpass, target=target))

            def resub(lc=lc):
                target = lc.as_node()  # now with its mesh address
                source = cluster.node(lc.source) if lc.source in \
                    [x.name for x in cluster.nodes] else primary
                sql = "".join(
                    f"\\connect {v.pg_ident(db, 'database')}\n"
                    + subscription_sql(lc.name, db, logical.logical_conninfo(
                        source, db, target).replace("'", ""))
                    for db in lc.databases)
                return (pv._script(
                    "runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 "
                    f"-p {int(lc.port)} -d postgres -f -"), sql)
            p.steps.append(pv.Step(
                f"subscriptions: {lc.name}",
                f"point {lc.name}'s subscriptions at the mesh address",
                local=resub, target=target))
    if cluster.pooler is not None and cluster.pooler.enabled:
        def pooler():
            from . import pgdog
            pgdog.execute(cluster, pgdog.plan_apply(cluster), log=lambda m: None)
            return "PgDog reaches the databases over the mesh" \
                if pgdog.pooler_on_mesh(cluster) else \
                "PgDog's server is not on the mesh, so it keeps the own addresses"
        p.steps.append(pv.Step("pooler", "re-render PgDog's config with the "
                               "mesh addresses and reload it", local=pooler))

    def verify():
        want = {n.name: n.mesh_ip for n in nodes
                if n.name != primary.name and n.mesh_ip}
        deadline = time.time() + 60
        seen = {}
        while time.time() < deadline:
            r = t.query(primary.admin_dsn(), "SELECT application_name, "
                        "host(client_addr) AS addr, state FROM pg_stat_replication")
            seen = {row["application_name"]: (row["addr"], row["state"])
                    for row in r.dicts()}
            if all(seen.get(n, (None, None)) == (ip, "streaming")
                   for n, ip in want.items()):
                return (f"{len(want)} replica(s) streaming over the mesh"
                        if want else "the cluster is on the mesh")
            time.sleep(3)
        bad = [f"{n} ({seen.get(n, ('not connected', ''))[0]})"
               for n, ip in want.items() if seen.get(n, (None, None)) != (ip, "streaming")]
        raise MeshError("not streaming over the mesh yet: " + ", ".join(bad))
    p.steps.append(pv.Step("verify", "check every replica streams from its "
                           "mesh address", changes=False, local=verify))
    return p


def execute(cluster: Cluster, p: pv.Plan, log=print) -> dict:
    try:
        return pv.execute(cluster, p, log=log)
    except pv.ProvisionError as exc:
        raise MeshError(str(exc)) from exc
