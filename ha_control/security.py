"""The security audit, and the hardened configuration it recommends.

The audit is read-only. It asks each reachable node how it is
configured and turns what it finds into console attention items:

- the control plane's own connections are not certificate-checked;
- the server does not have TLS on, or allows TLS older than 1.2;
- `password_encryption` is not `scram-sha-256`;
- `pg_hba.conf` has a `trust` rule for a network address, a `password`
  or `md5` rule, or a `host` (not `hostssl`) rule that accepts
  passwords over the network.

The generators print what a hardened setup looks like - three roles
with only the privileges each needs, and a `pg_hba.conf` that only
accepts scram-sha-256 over TLS from named addresses - so the operator
can review it before anything is applied. Applying them is the job of
the provisioning step.
"""
from __future__ import annotations

import ipaddress
import time

from . import transport as t
from . import validate as v
from .config import VERIFYING_SSLMODES, Cluster, Node

AUDIT_TTL = 300
_CACHE: dict = {}
_changes = 0

_LOCAL_ADDRS = {"127.0.0.1/32", "::1/128", "samehost"}


def _finding(fid: str, title: str, detail: str, node: str | None,
             level: str = "high") -> dict:
    return {"id": f"security-{fid}", "severity": "warning", "level": level,
            "title": title, "detail": detail, "node": node,
            "category": "security"}


def client_tls_findings(cluster: Cluster) -> list[dict]:
    if cluster.sslmode == "verify-full":
        return []
    if cluster.sslmode in VERIFYING_SSLMODES:
        return [_finding(
            "tls-verify-ca", "Server host names are not checked",
            "The control plane checks that a trusted CA signed each "
            "server's certificate (verify-ca) but not that the certificate "
            "was issued for the address it dialled. Use verify-full.",
            None, "medium")]
    return [_finding(
        "tls-unverified", "The control plane does not verify server certificates",
        f"Connections use sslmode={cluster.sslmode}: encrypted when the "
        "server offers TLS, but nothing proves the server is the one it "
        "claims to be, so anyone on the path can impersonate it and collect "
        "the password. Giving each server a certificate from this cluster's "
        "own authority closes that; it needs no restart.",
        None)]


def _is_local(address: str | None) -> bool:
    return address is None or address in _LOCAL_ADDRS


def hba_findings(node: str, rules: list[dict]) -> list[dict]:
    out = []
    for r in rules:
        typ = (r.get("type") or "").strip()
        method = (r.get("auth_method") or "").strip()
        addr = (r.get("address") or "").strip() or None
        mask = (r.get("netmask") or "").strip() or None
        line = r.get("line_number") or "?"
        if addr and mask:
            try:
                # IPv6 networks do not accept a netmask, only a prefix.
                bits = bin(int(ipaddress.ip_address(mask))).count("1")
                addr = str(ipaddress.ip_network(f"{addr}/{bits}", strict=False))
            except ValueError:
                pass
        where = f"line {line} ({typ} {r.get('database')} {r.get('user_name')} {addr or ''} {method})".replace("  ", " ")
        if typ == "local":
            continue
        if method == "trust" and not _is_local(addr):
            out.append(_finding(
                f"hba-trust-{node}-{line}", f"{node} trusts a network address",
                f"pg_hba.conf {where} lets anyone who can reach the port "
                "log in without a password. Replace it with hostssl ... "
                "scram-sha-256.", node, "critical"))
        elif method in ("md5", "password"):
            out.append(_finding(
                f"hba-{method}-{node}-{line}",
                f"{node} accepts {method} authentication",
                f"pg_hba.conf {where}: {'password sends the password in the clear' if method == 'password' else 'md5 hashes are weak and replayable'}. "
                "Use scram-sha-256.", node,
                "critical" if method == "password" else "high"))
        if typ == "host" and method not in ("reject", "cert") \
                and not _is_local(addr):
            out.append(_finding(
                f"hba-nossl-{node}-{line}",
                f"{node} accepts logins without TLS",
                f"pg_hba.conf {where} is a 'host' rule, which matches "
                "plaintext connections too. Use 'hostssl', and end the file "
                "with 'hostnossl all all 0.0.0.0/0 reject'.", node))
    return out


def audit_node(node: Node) -> list[dict]:
    """What a node says about its own security settings."""
    dsn = node.admin_dsn()
    out: list[dict] = []
    settings = t.try_query(
        dsn,
        "SELECT name, setting FROM pg_settings WHERE name IN "
        "('ssl', 'ssl_min_protocol_version', 'password_encryption')",
    )
    if settings is None:
        return out
    s = {r["name"]: r["setting"] for r in settings.dicts()}
    if s.get("ssl") != "on":
        out.append(_finding(
            f"ssl-off-{node.name}", f"TLS is off on {node.name}",
            "ssl = off, so every connection to this server - passwords, "
            "queries and replication - crosses the network in the clear.",
            node.name, "critical"))
    elif s.get("ssl_min_protocol_version") in ("TLSv1", "TLSv1.1"):
        out.append(_finding(
            f"ssl-old-{node.name}", f"{node.name} allows TLS older than 1.2",
            f"ssl_min_protocol_version = {s['ssl_min_protocol_version']}. "
            "Set it to TLSv1.2 or TLSv1.3.", node.name, "medium"))
    if s.get("password_encryption") and s["password_encryption"] != "scram-sha-256":
        out.append(_finding(
            f"pwenc-{node.name}", f"{node.name} stores md5 password hashes",
            "password_encryption is not scram-sha-256, so new passwords are "
            "stored as md5. Set it to scram-sha-256 and reset each role's "
            "password.", node.name))

    rules = t.try_query(
        dsn,
        "SELECT line_number, type, array_to_string(database, ',') AS database, "
        "array_to_string(user_name, ',') AS user_name, address, netmask, "
        "auth_method FROM pg_hba_file_rules WHERE error IS NULL "
        "ORDER BY line_number",
    )
    if rules is None:
        out.append(_finding(
            f"hba-unreadable-{node.name}",
            f"pg_hba.conf on {node.name} could not be audited",
            "pg_hba.conf decides who may connect. This console's login "
            f"({node.admin_user or node.superuser}) may not read it yet, so weak "
            "rules in it would go unnoticed.", node.name, "low"))
    else:
        # One warning with many lines, not many warnings.
        out += [f | {"group": f"hba-{node.name}",
                     "group_title": f"{node.name}'s access rules can be tightened"}
                for f in hba_findings(node.name, rules.dicts())]
    return out


def forget() -> None:
    """Something was changed: the next audit looks again. One that is
    under way saw the servers before the change, so it is not kept."""
    global _changes
    _changes += 1
    _CACHE.clear()


def audit(cluster: Cluster, reachable: set[str] | None = None,
          now: float | None = None) -> list[dict]:
    """Every finding, cached for AUDIT_TTL seconds per topology."""
    now = time.time() if now is None else now
    key = (cluster.sslmode,
           tuple((n.name, n.host, n.port) for n in cluster.nodes),
           tuple(sorted(reachable or ())))
    hit = _CACHE.get("audit")
    if hit and hit[0] == key and now - hit[1] < AUDIT_TTL:
        return hit[2]
    seen = _changes
    out = client_tls_findings(cluster)
    for n in cluster.nodes:
        if reachable is not None and n.name not in reachable:
            continue
        out += audit_node(n)
    if seen == _changes:
        _CACHE["audit"] = (key, now, out)
    return out


# ---------------------------------------------------------------------------
# What a hardened setup looks like
# ---------------------------------------------------------------------------

REWIND_FUNCTIONS = (
    "pg_ls_dir(text, boolean, boolean)",
    "pg_stat_file(text, boolean)",
    "pg_read_binary_file(text)",
    "pg_read_binary_file(text, bigint, bigint, boolean)",
)


def rewind_grants(role: str) -> str:
    role = v.pg_ident(role, "role")
    return "\n".join(f"GRANT EXECUTE ON FUNCTION pg_catalog.{f} TO {role};"
                     for f in REWIND_FUNCTIONS)


def roles_sql(monitor: str = "ha_monitor", admin: str = "ha_admin",
              replicator: str = "replicator") -> str:
    """Three roles, each with only what it needs. No passwords inside:
    set them with \\password, which hashes client-side with SCRAM."""
    monitor = v.pg_ident(monitor, "monitor role")
    admin = v.pg_ident(admin, "admin role")
    replicator = v.pg_ident(replicator, "replication role")
    return f"""-- Generated by ha-control. Run as a superuser on the primary;
-- replicas receive the roles through replication.
SET password_encryption = 'scram-sha-256';

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{monitor}') THEN
    CREATE ROLE {monitor} LOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{admin}') THEN
    CREATE ROLE {admin} LOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{replicator}') THEN
    CREATE ROLE {replicator} LOGIN REPLICATION;
  END IF;
END
$$;

-- Monitoring: read statistics and replication state, nothing else.
GRANT pg_monitor TO {monitor};

-- Administration: what a switch needs, without superuser.
GRANT pg_monitor, pg_signal_backend TO {admin};
GRANT EXECUTE ON FUNCTION pg_promote(boolean, integer) TO {admin};
GRANT EXECUTE ON FUNCTION pg_reload_conf() TO {admin};
ALTER ROLE {admin} REPLICATION;          -- create and drop replication slots
GRANT SELECT ON pg_hba_file_rules TO {admin};   -- lets the audit read pg_hba
GRANT EXECUTE ON FUNCTION pg_hba_file_rules() TO {admin};

-- Replication: streaming and base backups only. Not a superuser and
-- cannot read tables through SQL.
ALTER ROLE {replicator} NOSUPERUSER NOCREATEDB NOCREATEROLE REPLICATION;

-- Rejoining an old primary with pg_rewind: it reads data files from
-- the new primary through these four functions (the set the pg_rewind
-- documentation lists). REPLICATION already lets this role copy every
-- data file with a base backup, so this adds no access to data; it
-- only lets a rewind copy the changed blocks instead of everything.
{rewind_grants(replicator)}

-- Now set each password from psql (hashed on the client, never sent
-- or logged in the clear):
--   \\password {monitor}
--   \\password {admin}
--   \\password {replicator}
-- and put them in the control plane's pgpass file (0600).
"""


def _one(h: str) -> str:
    try:
        ip = ipaddress.ip_address(h)
        return f"{ip}/{32 if ip.version == 4 else 128}"
    except ValueError:
        return h  # pg_hba accepts a host name


def _node_nets(n) -> list[str]:
    # The node's own address, and its mesh address once it has one,
    # so traffic is admitted on either while a cluster moves.
    out = [_one(n.host)]
    if getattr(n, "mesh_ip", None):
        out.append(_one(n.mesh_ip))
    if getattr(n, "private_ip", None):
        out.append(_one(n.private_ip))
    # Over the internet a peer arrives from its public address.
    if getattr(n, "network", None) == "public" and \
            getattr(n, "public_host", None):
        out.append(_one(n.public_host))
    return list(dict.fromkeys(out))


_HBA_ROW = "{:<10} {:<14} {:<22} {:<20} {}"


def copy_rules(cluster: Cluster) -> list[str]:
    """What lets each read copy follow its databases, and nothing else."""
    out = []
    for lc in cluster.logical:
        dbs = ",".join(v.pg_ident(d, "database") for d in lc.databases)
        out += [_HBA_ROW.format("hostssl", dbs, "ha_logical", net, "scram-sha-256")
                for net in _node_nets(lc)]
    return out


def hba_conf(cluster: Cluster, control_cidrs: list[str],
             app_cidrs: list[str] | None = None,
             replicator: str = "replicator",
             app_databases: list[str] | None = None,
             control_users: list[str] | None = None) -> str:
    """A pg_hba.conf that only accepts scram-sha-256 over TLS."""
    replicator = v.pg_ident(replicator, "replication role")

    def cidr(c: str) -> str:
        try:
            net = ipaddress.ip_network(c.strip(), strict=False)
        except ValueError:
            raise v.ValidationError(f"{c!r} is not a CIDR") from None
        if net.prefixlen == 0:
            raise v.ValidationError(
                f"{c} matches every address; name the networks instead")
        return str(net)

    if not control_cidrs:
        raise v.ValidationError("name the control plane's address (CIDR)")
    control = [cidr(c) for c in control_cidrs]
    apps = [cidr(c) for c in app_cidrs or []]
    monitor = {n.superuser for n in cluster.nodes}
    admins = {n.admin_user for n in cluster.nodes if n.admin_user}
    extra = {v.pg_ident(u, "role") for u in control_users or []}
    cp_users = ",".join(sorted(monitor | admins | extra))
    dbs = ",".join(v.pg_ident(d, "database") for d in (
        app_databases or sorted({d for n in cluster.nodes for d in n.databases})
    )) or "all"

    w = _HBA_ROW
    lines = [
        "# Generated by ha-control. Reviewed? Then install it on every node",
        "# and run SELECT pg_reload_conf(). Rules are matched top to bottom.",
        "#",
        w.format("# TYPE", "DATABASE", "USER", "ADDRESS", "METHOD"),
        w.format("local", "all", "postgres", "", "peer"),
        w.format("local", "all", "all", "", "scram-sha-256"),
        "",
        "# Streaming replication and base backups, between the nodes only.",
    ]
    for n in cluster.nodes:
        for net in _node_nets(n):
            lines.append(w.format("hostssl", "replication", replicator,
                                  net, "scram-sha-256"))
    lines += ["", "# pg_rewind, when an old primary rejoins: the same role, the",
              "# postgres database only, from the nodes only."]
    for n in cluster.nodes:
        for net in _node_nets(n):
            lines.append(w.format("hostssl", "postgres", replicator,
                                  net, "scram-sha-256"))
    if getattr(cluster, "logical", None):
        lines += ["", "# Read copies: logical replication of the copied databases",
                  "# only, from each copy's address only."]
        lines += copy_rules(cluster)
    lines += ["", "# The control plane."]
    for c in control:
        lines.append(w.format("hostssl", "all", cp_users, c, "scram-sha-256"))
    pooler = getattr(cluster, "pooler", None)
    mesh_pooler = [n for n in cluster.nodes if pooler is not None and n.mesh_ip
                   and pooler.host in (n.host, n.public_host)]
    if apps or mesh_pooler:
        lines += ["", "# Applications (and the pooler)."]
        for c in apps:
            lines.append(w.format("hostssl", dbs, "all", c, "scram-sha-256"))
        for n in mesh_pooler:
            lines.append(w.format("hostssl", dbs, "all", _one(n.mesh_ip),
                                  "scram-sha-256"))
    lines += [
        "",
        "# Everything else is refused, and nothing is accepted without TLS.",
        w.format("hostnossl", "all", "all", "0.0.0.0/0", "reject"),
        w.format("hostnossl", "all", "all", "::/0", "reject"),
        w.format("host", "all", "all", "0.0.0.0/0", "reject"),
        w.format("host", "all", "all", "::/0", "reject"),
        "",
    ]
    return "\n".join(lines)
