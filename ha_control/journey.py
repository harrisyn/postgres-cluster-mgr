"""The guided setup: look at every server, then say what to do next.

The Setup page leads a new operator through one path:

    1  what is in place        (onboarding.readiness)
    2  add the servers         (the add-a-server drawer: address, how to
                                get in, test the connection)
    3  what is on them         (this module: scan + survey)
    4  the database            keep / upgrade what was found, or install
    5  replicas, pooler, who may connect, review and run (onboarding.build)

`scan()` reads every server in the topology with the same read-only
discovery script the drawer uses (nothing is installed, started or
changed), and `survey()` turns those facts into plain answers a
non-specialist can act on:

- which PostgreSQL servers exist, and which one accepts writes (the
  primary) - from `pg_lsclusters`, where a standby shows "recovery";
- what could not be told apart (a container or a hand-started server),
  so the page asks instead of guessing;
- whether PgDog already runs anywhere;
- a blank server - nothing installed - is fine: the setup installs
  PostgreSQL on it.

`survey()` is pure so the decision rules are easy to test.
"""
from __future__ import annotations

import ipaddress
import re
from concurrent.futures import ThreadPoolExecutor

from . import discover
from . import sshkeys
from . import transport as t
from .config import Cluster, ROLE_PRIMARY

_DEBIAN_DIR = re.compile(r"^/var/lib/postgresql/\d+/[^/]+/?$")


def _instances(facts: dict) -> list[dict]:
    """Every PostgreSQL found on one server, with what is known of it."""
    out: list[dict] = []
    for p in facts.get("postgres") or []:
        status = str(p.get("status") or "")
        online = status.startswith("online")
        role = ("replica" if "recovery" in status else "primary") if online else "stopped"
        out.append({"where": "host", "version": p.get("version"),
                    "cluster": p.get("cluster"), "port": p.get("port"),
                    "running": online, "role": role})
    for c in facts.get("containers") or []:
        out.append({"where": "swarm" if c.get("swarm_service") else "container",
                    "name": c.get("swarm_service") or c.get("name"),
                    "image": c.get("image"), "port": c.get("port"),
                    "running": c.get("running", True),
                    "role": "unknown" if c.get("running", True) else "stopped"})
    if not out:
        # A server started by hand, outside the Debian layout.
        for p in facts.get("pg_processes") or []:
            if _DEBIAN_DIR.match(p.get("data_dir") or ""):
                continue
            out.append({"where": "process", "data_dir": p.get("data_dir"),
                        "port": 5432 if 5432 in (facts.get("listening") or []) else None,
                        "running": True, "role": "unknown"})
    if not out and 5432 in (facts.get("listening") or []):
        out.append({"where": "port", "port": 5432, "running": True,
                    "role": "unknown"})
    return out


def _server(node, facts: dict | None, error: str | None, primary: str) -> dict:
    base = {"name": node.name, "host": node.host, "port": node.port,
            "configured_primary": node.name == primary,
            "reachable": facts is not None, "error": error}
    if facts is None:
        return base | {"instances": [], "installed": [], "pgdog": None,
                       "blank": False}
    inst = _instances(facts)
    pgdog = facts.get("pgdog")
    installed = sorted(set(facts.get("pg_installed") or []))
    return base | {
        "hostname": facts.get("hostname"),
        "os": facts.get("os"),
        "instances": inst,
        "installed": installed,
        "pgdog": pgdog,
        "docker": bool(facts.get("docker")),
        "docker_denied": facts.get("docker") == "denied",
        "blank": not inst and not installed and not pgdog,
        "client_ip": facts.get("client_ip"),
    }


def _cidr(ip: str | None) -> str | None:
    try:
        a = ipaddress.ip_address(ip or "")
    except ValueError:
        return None
    return f"{a}/{32 if a.version == 4 else 128}"


LIVE_SQL = ("SELECT pg_is_in_recovery(), "
            "(SELECT system_identifier FROM pg_control_system())")
FEEDS_SQL = ("SELECT coalesce(client_addr::text, 'local'), usename, "
             "application_name FROM pg_stat_replication "
             "WHERE state IN ('streaming', 'catchup')")


def ask_databases(cluster: Cluster, timeout: int = 8) -> dict:
    """Ask each node's PostgreSQL itself whether it is a standby.

    Discovery cannot see inside a container; the database can say.
    Read-only, and a node that does not answer is simply left out.
    """
    def one(node):
        r = t.try_query(node.dsn(), LIVE_SQL, timeout=timeout)
        if r is None or not r.rows or len(r.rows[0]) < 2:
            return node.name, None
        rec, sysid = r.rows[0][:2]
        return node.name, {"in_recovery": rec in ("t", "true"), "system": sysid}

    if not cluster.nodes:
        return {}
    with ThreadPoolExecutor(max_workers=min(8, len(cluster.nodes))) as pool:
        return {n: r for n, r in pool.map(one, cluster.nodes) if r}


def standing_copies(cluster: Cluster, live: dict) -> list[str]:
    """The nodes that already are standby copies of the primary."""
    main = live.get(cluster.primary)
    if not main or main["in_recovery"]:
        return []
    return [n.name for n in cluster.nodes
            if n.name != cluster.primary and n.name in live
            and live[n.name]["in_recovery"]
            and live[n.name]["system"] == main["system"]]


def fed_by_primary(cluster: Cluster, timeout: int = 8) -> list[str]:
    """Who replicates from the primary now, registered here or not."""
    r = t.try_query(cluster.primary_node.admin_dsn(), FEEDS_SQL, timeout=timeout)
    return [f"{row[2] or row[1]} ({row[0]}, login {row[1]})"
            for row in (r.rows if r else []) if len(row) >= 3]


def _is_chosen(chosen: dict, c: dict) -> bool:
    return (bool(chosen) and c["node"] == chosen.get("node")
            and c.get("port") == chosen.get("port")
            and (c.get("name") or None) == (chosen.get("name") or None))


def survey(cluster: Cluster, results: dict, live: dict | None = None) -> dict:
    """Plain answers from what each server reported.

    `results` maps a node name to its discovery facts, or to an error
    string when the server could not be read. `live` is what the
    databases said themselves (`ask_databases`).
    """
    live = live or {}
    servers = []
    for n in cluster.nodes:
        r = results.get(n.name)
        if isinstance(r, dict):
            servers.append(_server(n, r, None, cluster.primary))
        else:
            servers.append(_server(n, None, str(r or "not read yet"), cluster.primary))

    # Discovery cannot see inside a container; its database can say.
    for s in servers:
        said = live.get(s["name"])
        if said:
            for i in s["instances"]:
                if i["role"] == "unknown" and i.get("port") == s["port"]:
                    i["role"] = "replica" if said["in_recovery"] else "primary"
    standing = standing_copies(cluster, live)

    writable, unknown, standbys = [], [], []
    for s in servers:
        for i in s["instances"]:
            pick = {"node": s["name"], "host": s["host"]} | i
            if i["role"] == "primary":
                writable.append(pick)
            elif i["role"] == "unknown":
                unknown.append(pick)
            elif i["role"] == "replica":
                standbys.append(pick)

    if not writable:
        # Something we cannot see inside, on the server marked primary and
        # on its port: the operator put it there (or chose it). Take it as
        # the primary; connecting to it next proves it is not a standby.
        mine = [u for u in unknown if u["node"] == cluster.primary and u["where"] != "port"
                and u.get("port") == _port_of(cluster, cluster.primary)]
        if len(mine) == 1:
            writable = [mine[0] | {"assumed": True}]
            unknown = [u for u in unknown if u is not mine[0]]

    unreachable = [s["name"] for s in servers if not s["reachable"]]
    primary = None
    everything = writable + unknown
    picked = [c for c in everything if _is_chosen(cluster.setup.get("chosen"), c)]
    if len(writable) == 1 and not unknown:
        state = "found_primary"
        primary = writable[0]
    elif len(picked) == 1:
        # The operator already answered; a fresh look does not ask again.
        state = "found_primary"
        primary = picked[0] | {"chosen": True}
    elif (len(writable) == 1 and standing
          and writable[0]["node"] == cluster.primary
          and writable[0].get("port") == _port_of(cluster, cluster.primary)):
        # It accepts writes and a server here is a standby copy of it.
        # Whatever else runs nearby is not this cluster's database.
        state = "found_primary"
        primary = writable[0]
    elif writable or unknown:
        # Two servers accept writes, or something we cannot see inside:
        # the operator says which one the applications write to.
        state = "ask_which"
    elif standbys:
        state = "only_replicas"
    elif unreachable and len(unreachable) == len(servers):
        state = "unreachable"
    else:
        state = "none"

    needs_move = bool(primary and (primary["node"] != cluster.primary or (
        primary.get("port") and primary["port"] != _port_of(cluster, primary["node"]))))

    pgdogs = [{"node": s["name"], "host": s["host"]} | s["pgdog"]
              for s in servers if s.get("pgdog") and s["pgdog"].get("running")]
    client = next((s.get("client_ip") for s in servers if s.get("client_ip")), None)

    return {
        "servers": servers,
        "state": state,
        "primary": primary,
        "primary_needs_update": needs_move,
        "candidates": everything,
        "standbys": standbys,
        "standing": standing,
        "unreachable": unreachable,
        "pgdog": pgdogs,
        "blank": [s["name"] for s in servers if s.get("blank")],
        "suggested_control_cidr": _cidr(client),
        "mode": {"found_primary": "existing", "none": "new"}.get(state),
        "summary": _summary(state, primary, servers, unreachable),
    }


def _port_of(cluster: Cluster, name: str) -> int | None:
    return cluster.node(name).port if cluster.has_node(name) else None


def _summary(state: str, primary: dict | None, servers: list[dict],
             unreachable: list[str]) -> str:
    n = len(servers)
    some = f"{n} server{'s' if n != 1 else ''}"
    if state == "found_primary" and primary.get("chosen"):
        return (f"You said your main database is on {primary['node']}. "
                "We check it is the primary when we connect.")
    if state == "found_primary" and primary.get("assumed"):
        return (f"PostgreSQL is running on {primary['node']}, where you said "
                "your database is. We check it is the primary when we connect.")
    if state == "found_primary":
        where = f"{primary['node']}"
        ver = f"PostgreSQL {primary['version']} " if primary.get("version") else "PostgreSQL "
        return (f"{ver}is running on {where} and accepts writes, so it is "
                "your primary. You can keep it as it is or upgrade it.")
    if state == "ask_which":
        return ("PostgreSQL is running, but we cannot tell on our own which "
                "copy your applications write to. Pick it below.")
    if state == "only_replicas":
        return ("We only found standby copies. The primary they follow is on "
                "a server that is not added yet - add it.")
    if state == "unreachable":
        return (f"We could not sign in to {', '.join(unreachable)}. Check the "
                "address and the key, then look again.")
    return (f"No PostgreSQL on {'the server' if n == 1 else 'any of the ' + some}. "
            "That is fine: the setup installs it for you.")


def scan(cluster: Cluster, timeout: int = 25) -> dict:
    """Read every server (read-only) and survey the result."""
    store = sshkeys.get_store()

    def one(node):
        try:
            key = t._key_for(node)
            if not key and store.has_shared_key():
                # Added by address with the shared key already on it.
                key = str(store.shared_key_path)
            res = discover.run(node.host, node.ssh_user, key,
                               None, timeout=timeout)
            return node.name, res["facts"]
        except Exception as exc:  # noqa: BLE001 - shown to the operator
            return node.name, str(exc)[:400]

    results: dict = {}
    if cluster.nodes:
        with ThreadPoolExecutor(max_workers=min(8, len(cluster.nodes))) as pool:
            for name, r in pool.map(one, cluster.nodes):
                results[name] = r
    return survey(cluster, results, ask_databases(cluster))


def choose_primary(cluster: Cluster, name: str, port: int | None = None,
                   chosen: dict | None = None) -> None:
    """Before the cluster is built: mark which server holds the primary.

    Refused once the setup has run - after that the primary changes
    only by a switchover or a failover, which fence the old one.
    """
    if cluster.is_set_up:
        raise ValueError("the cluster is already set up; change the primary "
                         "with a switchover on the Replication page")
    node = cluster.node(name)          # KeyError -> 404
    if port is not None:
        if not 1 <= int(port) <= 65535:
            raise ValueError("the port has to be between 1 and 65535")
        for other in cluster.nodes:
            if other is not node and other.host == node.host and other.port == port:
                raise ValueError(f"{other.name} already uses {node.host}:{port}")
        node.port = int(port)
    if ROLE_PRIMARY not in node.allowed_roles:
        node.allowed_roles = [ROLE_PRIMARY] + [r for r in node.allowed_roles
                                                if r != ROLE_PRIMARY]
    cluster.primary = name
    # The answer is kept, so looking again does not ask again.
    cluster.setup["chosen"] = chosen or {"node": name, "port": port, "name": None}
