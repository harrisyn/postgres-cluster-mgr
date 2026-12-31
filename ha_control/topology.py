"""The architecture, as one tree the console can draw.

    control plane
      └─ PgDog (or a place to add one)
           ├─ primary      <- writes and reads
           ├─ replica      <- reads, streamed from the primary
           └─ read copy    <- chosen databases, logical replication

Everything here is built from what the app already knows - the
topology, the last status snapshot and the mesh state - so drawing the
tree never opens a connection of its own.

Connection details are for people: addresses, ports, the TLS mode and
the login *names*. No password, verifier or key is ever part of this
answer; a connection string carries a placeholder where a password
would go, and points at the cluster CA for verify-full.
"""
from __future__ import annotations

from . import mesh as mesh_mod
from . import pgdog
from . import pooltraffic
from . import secrets as pgpass
from . import validate as v
from .config import Cluster

CA_FILE = "ha-control-ca.crt"


def _addr_kind(host: str | None) -> str | None:
    """lan, tailnet, public or name - what kind of address this is."""
    return v.address_kind(host) if host else None


def resolved_network(node) -> str:
    """The network the other servers actually use to reach a node."""
    if node.network == "public" and node.public_host:
        return "public"
    if node.network == "lan":
        return "lan"
    if node.mesh_ip:
        return "tailnet"
    kind = _addr_kind(node.host)
    return "public" if kind == "public" else "lan"


def _uri(user: str, host: str, port: int, db: str, sslmode: str) -> str:
    host = f"[{host}]" if ":" in host else host
    q = f"sslmode={sslmode}"
    if sslmode in ("verify-full", "verify-ca"):
        q += f"&sslrootcert={CA_FILE}"
    return f"postgresql://{user}@{host}:{port}/{db}?{q}"


def _endpoints(node) -> list[dict]:
    out = [{"label": "control plane uses", "kind": _addr_kind(node.host),
            "host": node.host}]
    if node.public_host and node.public_host != node.host:
        out.append({"label": "public", "kind": _addr_kind(node.public_host),
                    "host": node.public_host})
    if node.mesh_ip and node.mesh_ip != node.host:
        out.append({"label": "tailnet", "kind": "tailnet",
                    "host": node.mesh_ip})
    return out


def _tailnet(member, cluster: Cluster, mesh_rows: dict) -> dict | None:
    if member is None:
        return None
    row = mesh_rows.get(member.name) or {}
    tags = (cluster.mesh or {}).get("tags") or [mesh_mod.DEFAULT_TAG]
    return {
        "ip": member.mesh_ip,
        "hostname": mesh_mod.ts_hostname(member.name),
        "state": row.get("state") or ("joined" if member.mesh_ip else "not joined"),
        "tags": list(tags),
    }


def _node_features(s: dict, node) -> list[str]:
    out = []
    if s.get("wal_log_hints") == "on":
        out.append("wal_log_hints")
    if s.get("data_checksums"):
        out.append("checksums")
    if s.get("can_rewind"):
        out.append("pg_rewind ready")
    if node.pg_cluster != "main":
        out.append(f"cluster {node.pg_cluster}")
    return out


def _routing(cluster: Cluster, snap_nodes: dict, pooler_state: dict | None):
    """Who gets writes and who gets reads through PgDog.

    PgDog runs with `read_write_split = "include_primary"`: writes go to
    the primary, reads are balanced across every healthy server,
    primary included. When PgDog answers, its own view (SHOW POOLS)
    wins (see pooltraffic.identify); otherwise the routing is what the
    configuration implies.
    """
    fenced = set(cluster.fenced or [])
    pools = (pooler_state or {}).get("pools") or []
    if pooler_state and pooler_state.get("reachable") and pools:
        writes, reads = [], []
        for p in pools:
            name = pooltraffic.identify(cluster, p.get("host"), p.get("port"))
            if not name:
                continue
            if name not in reads:
                reads.append(name)
            if str(p.get("role")).lower() == "primary" and name not in writes:
                writes.append(name)
        # With addresses that mean nothing to us yet (Docker names, inside
        # ports), what the configuration implies is the better drawing.
        if reads:
            return {"source": "pgdog", "writes": writes, "reads": reads}
    writes, reads = [], []
    for n in cluster.nodes:
        s = snap_nodes.get(n.name) or {}
        if not n.databases or n.name in fenced or not s.get("reachable", True):
            continue
        reads.append(n.name)
        if s.get("writable") or (not s and n.name == cluster.primary):
            writes.append(n.name)
    return {"source": "config", "writes": writes, "reads": reads}


def cluster_view(cluster: Cluster) -> dict:
    """What this cluster is called, and whether somebody chose that."""
    from . import adoption
    return {"name": cluster.title, "chosen": bool(cluster.name),
            "primary": cluster.primary, "servers": len(cluster.nodes),
            "pg_version": cluster.pg_version,
            # Adding a whole-server replica rewrites the primary's access
            # file, which an adopted cluster keeps as its own.
            "adopting": adoption.applies(cluster),
            "networks_saved": bool(cluster.control_cidrs)}


def build(cluster: Cluster, snap: dict, *, mesh_state: dict | None = None,
          app_logins: list[str] | None = None, fencing: dict | None = None,
          revision: str = "", read_only: bool = False,
          ca_available: bool = False) -> dict:
    snap_nodes = {n["name"]: n for n in (snap or {}).get("nodes") or []}
    mesh_state = mesh_state or {}
    mesh_rows = {r["name"]: r for r in mesh_state.get("members") or []}
    sslmode = cluster.sslmode
    client_mode = "verify-full" if ca_available else "require"
    fenced = set(cluster.fenced or [])
    mesh_configured = bool((mesh_state.get("key") or {}).get("stored")) or \
        any(n.mesh_ip for n in cluster.nodes)
    actual_primary = (snap or {}).get("actual_primary") or cluster.primary

    nodes = []
    for n in cluster.nodes:
        s = snap_nodes.get(n.name) or {}
        role = s.get("role") or ("primary" if n.name == cluster.primary else "replica")
        if n.name in fenced:
            role = "fenced"
        version = s.get("version")
        dbs = [d for d in (s.get("databases") or n.databases) if d]
        app_dbs = [d for d in n.databases] or [d for d in dbs if d != "postgres"]
        login = n.admin_user or n.superuser
        nodes.append({
            "name": n.name,
            "role": role,
            "is_primary": n.name == actual_primary and role != "fenced",
            "reachable": s.get("reachable"),
            "version": version,
            "version_major": (str(version).split(".")[0] if version else None),
            "host": n.host,
            "port": n.port,
            "public_host": n.public_host,
            "mesh_ip": n.mesh_ip,
            "network": resolved_network(n),
            "network_choice": n.network or "auto",
            "peer": n.peer,
            "pg_cluster": n.pg_cluster,
            "runtime": n.runtime_kind,
            "container": n.service,
            "databases": dbs,
            "app_databases": app_dbs,
            "allowed_roles": list(n.allowed_roles),
            "lag_bytes": s.get("lag_bytes"),
            "lag_seconds": s.get("lag_seconds"),
            "features": _node_features(s, n),
            "error": s.get("error"),
            "connection": {
                "endpoints": _endpoints(n),
                "port": n.port,
                "sslmode": client_mode,
                "ca_file": CA_FILE if ca_available else None,
                "login": login,
                # Whether its secret is saved (never the secret itself).
                "login_saved": pgpass.read_entry(n.host, n.port, login) is not None,
                "uri": _uri(login, n.host, n.port,
                            (app_dbs or ["postgres"])[0], client_mode),
                "note": ("Direct connections are for operators. "
                         "Applications should go through PgDog."),
            },
            "tailnet": _tailnet(n, cluster, mesh_rows) if (n.mesh_ip or mesh_configured) else None,
        })
    # The primary first, then replicas in topology order.
    nodes.sort(key=lambda x: (not x["is_primary"],))

    copies = [{
        "name": lc.name, "host": lc.host, "port": lc.port,
        "databases": list(lc.databases), "source": lc.source or actual_primary,
        "version": lc.version, "mesh_ip": lc.mesh_ip,
        "connection": {
            "endpoints": [{"label": "address", "kind": _addr_kind(lc.host), "host": lc.host}]
            + ([{"label": "tailnet", "kind": "tailnet", "host": lc.mesh_ip}] if lc.mesh_ip else []),
            "port": lc.port, "sslmode": client_mode,
            "ca_file": CA_FILE if ca_available else None,
            "login": "<login>",
            "uri": _uri("<login>", lc.host, lc.port, (lc.databases or ["postgres"])[0], client_mode),
            "note": "A read copy: reads only, never promoted.",
        },
        "tailnet": _tailnet(lc, cluster, mesh_rows) if lc.mesh_ip else None,
    } for lc in cluster.logical]

    pooler_state = (snap or {}).get("pooler")
    pooler = None
    if cluster.pooler is not None and cluster.pooler.enabled:
        p = cluster.pooler
        host_node = pgdog.pooler_node(cluster)
        try:
            dbs = sorted({d for n in cluster.nodes for d in n.databases})
        except Exception:  # noqa: BLE001
            dbs = []
        logins = sorted(app_logins or [])
        sample_login = logins[0] if logins else "<app login>"
        managed = pgdog.is_managed(cluster)
        pool_mode = client_mode if managed else "prefer"
        pooler = {
            "managed": managed,
            "admin_tls": p.sslmode,
            "name": p.name,
            "host": p.host,
            "port": p.port,
            "reachable": bool(pooler_state and pooler_state.get("reachable")),
            "error": (pooler_state or {}).get("error"),
            "shares_server_with": host_node.name if host_node else None,
            "on_mesh": pgdog.pooler_on_mesh(cluster),
            "mode": "transaction pooling, reads split across replicas",
            "connection": {
                "endpoints": [{"label": "applications use", "kind": _addr_kind(p.host), "host": p.host}]
                + ([{"label": "tailnet", "kind": "tailnet", "host": host_node.mesh_ip}]
                   if host_node is not None and host_node.mesh_ip else []),
                "port": p.port,
                "sslmode": pool_mode,
                "tls_required": bool(managed),
                "ca_file": CA_FILE if ca_available and managed else None,
                "databases": dbs,
                "logins": logins,
                "admin_db": p.admin_db,
                "admin_user": p.admin_user,
                # Whether the admin login's secret is saved (never the secret).
                "admin_saved": pgpass.read_entry(p.host, p.port, p.admin_user) is not None,
                "uri": _uri(sample_login, p.host, p.port, (dbs or ["appdb"])[0], pool_mode),
                "note": ("PgDog refuses clients without TLS. Each app login's "
                         "password was shown once when it was made; re-key it "
                         "on the Credentials page if it is lost.") if managed else (
                         "This PgDog was connected as it was: its TLS and its "
                         "logins are set in its own pgdog.toml and users.toml."),
            },
            "tailnet": _tailnet(host_node, cluster, mesh_rows) if host_node is not None and host_node.mesh_ip else None,
        }

    routing = _routing(cluster, snap_nodes, pooler_state) if pooler else \
        {"source": "none", "writes": [], "reads": []}
    links = []
    if pooler:
        for name in routing["reads"]:
            links.append({"from": "pooler", "to": name,
                          "kind": "write" if name in routing["writes"] else "read"})
    primary_name = next((n["name"] for n in nodes if n["is_primary"]), None)
    for n in nodes:
        if primary_name and n["name"] != primary_name and n["role"] == "replica":
            links.append({"from": primary_name, "to": n["name"], "kind": "replication"})
    for c in copies:
        links.append({"from": c["source"], "to": c["name"], "kind": "logical"})

    af = cluster.auto_failover or {}
    return {
        "cluster": cluster_view(cluster),
        "control_plane": {
            "name": "HA Control",
            "revision": revision or None,
            "read_only": read_only,
            "sslmode": sslmode,
            "fencing": bool((fencing or {}).get("reachable")),
            "auto_failover": bool(af.get("enabled")),
            "control_cidrs": list(cluster.control_cidrs),
            "pg_version": cluster.pg_version,
        },
        "pooler": pooler,
        "nodes": nodes,
        "copies": copies,
        "routing": routing,
        "links": links,
        "mesh": {
            "configured": mesh_configured,
            "key_stored": bool((mesh_state.get("key") or {}).get("stored")),
            "complete": bool(mesh_state.get("complete")),
            "tags": mesh_state.get("tags") or [],
        },
        "generated_at": (snap or {}).get("generated_at"),
    }
