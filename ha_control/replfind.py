"""What replication is already in place, asked of the primary itself.

Setup must never build a second copy next to one that already works, or
secure a primary in a way that cuts an existing copy off. So once the
primary is known and can be signed in to, this module reads (and only
reads):

- who replicates from it now (`pg_stat_replication`), whether each is a
  whole-server standby (streaming) or a reader of chosen databases
  (logical), synchronous or not, and how far behind;
- replication slots nobody is using: a copy that was set up and is not
  connected, and that keeps WAL on the primary's disk meanwhile;
- subscriptions through which this server itself receives data;
- registered servers that are standbys of this database but are not
  connected to it (fed from an archive, or broken).

When the login may not see this, the answer is "unknown", never "none".
"""
from __future__ import annotations

import ipaddress

from . import transport as t
from .config import Cluster, Node

ACCESS_SQL = "SELECT pg_has_role(current_user, 'pg_monitor', 'MEMBER')"

SENDERS_SQL = """
SELECT r.application_name AS app, r.usename AS login,
       host(r.client_addr) AS addr, r.state, r.sync_state AS sync,
       CASE WHEN pg_is_in_recovery() THEN NULL
            ELSE pg_wal_lsn_diff(pg_current_wal_lsn(), r.replay_lsn)::bigint
       END AS lag_bytes,
       s.slot_name AS slot, coalesce(s.slot_type, 'physical') AS type,
       s.database AS db, s.plugin
  FROM pg_stat_replication r
  LEFT JOIN pg_replication_slots s ON s.active_pid = r.pid
 WHERE r.state IS DISTINCT FROM 'backup'
   AND r.application_name <> 'pg_basebackup'
 ORDER BY 1, 3"""

IDLE_SLOTS_SQL = """
SELECT slot_name AS slot, slot_type AS type, database AS db, plugin,
       CASE WHEN pg_is_in_recovery() THEN NULL
            ELSE pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn)::bigint
       END AS kept_bytes
  FROM pg_replication_slots
 WHERE NOT active AND NOT temporary
 ORDER BY 1"""

SUBSCRIPTIONS_SQL = """
SELECT s.subname AS name, d.datname AS db, s.subenabled AS enabled
  FROM pg_subscription s JOIN pg_database d ON d.oid = s.subdbid
 ORDER BY 1"""


def _addresses(n: Node) -> set[str]:
    out = set()
    for a in (n.host, n.mesh_ip, n.private_ip, n.public_host):
        try:
            out.add(str(ipaddress.ip_address(a or "")))
        except ValueError:
            continue        # a name: matched through what the server says
    return out


def _num(raw) -> int | None:
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def find(cluster: Cluster, live: dict | None = None, timeout: int = 10) -> dict:
    """What already replicates from the primary. Read-only.

    `live` is what each node's database said of itself
    (`journey.ask_databases`); it is asked for when not given.
    """
    from . import journey
    dsn = cluster.primary_node.admin_dsn()
    out = {"state": "unknown", "copies": [], "readers": [], "idle_slots": [],
           "subscriptions": [], "error": None}
    try:
        if t.scalar(dsn, ACCESS_SQL, timeout=timeout) not in ("t", "true"):
            out["error"] = ("this login may not see replication; it needs to be "
                            "a superuser or a member of pg_monitor")
            return out
        senders = t.query(dsn, SENDERS_SQL, timeout=timeout).dicts()
        idle = t.query(dsn, IDLE_SLOTS_SQL, timeout=timeout).dicts()
        subs = t.query(dsn, SUBSCRIPTIONS_SQL, timeout=timeout).dicts()
    except t.SQLError as exc:
        out["error"] = str(exc)[:300]
        return out

    others = [n for n in cluster.nodes if n.name != cluster.primary]
    for r in senders:
        item = {"app": r["app"], "login": r["login"], "addr": r["addr"] or None,
                "state": r["state"] or None, "lag_bytes": _num(r["lag_bytes"]),
                "slot": r["slot"] or None}
        if r["type"] == "logical":
            out["readers"].append(item | {"db": r["db"] or None,
                                          "plugin": r["plugin"] or None})
            continue
        at = [n.name for n in others if r["addr"] and r["addr"] in _addresses(n)]
        named = [n for n in at if n == r["app"]] or \
                [n.name for n in others if n.name == r["app"]]
        node = named[0] if named else (at[0] if len(at) == 1 else None)
        out["copies"].append(item | {"node": node, "sync": r["sync"] or None})

    # Which registered servers are standbys of this very database.
    if live is None:
        live = journey.ask_databases(cluster)
    known = {c["node"] for c in out["copies"]}
    unplaced = [c for c in out["copies"] if not c["node"]]
    missing = [n for n in journey.standing_copies(cluster, live) if n not in known]
    if len(unplaced) == 1 and len(missing) == 1:
        # Behind NAT (a container), the primary sees another address.
        unplaced[0]["node"] = missing.pop()
    for name in missing if not unplaced else []:
        out["copies"].append({"node": name, "app": None, "login": None,
                              "addr": None, "state": "disconnected", "sync": None,
                              "lag_bytes": None, "slot": None})
    out["idle_slots"] = [{"slot": r["slot"], "type": r["type"], "db": r["db"] or None,
                          "plugin": r["plugin"] or None,
                          "kept_bytes": _num(r["kept_bytes"])} for r in idle]
    out["subscriptions"] = [{"name": r["name"], "db": r["db"],
                             "enabled": r["enabled"] in ("t", "true")} for r in subs]
    out["state"] = ("found" if out["copies"] or out["readers"] or out["idle_slots"]
                    else "none")
    return out


def names(found: dict) -> list[str]:
    """Everything in place, named for a message."""
    out = [(c["node"] or c["app"] or "a standby") + " (streaming copy)"
           for c in found["copies"]]
    out += [f"{r['app'] or r['slot']} (reads {r['db'] or 'a database'}, logical)"
            for r in found["readers"]]
    return out + [f"slot {s['slot']} ({s['type']}, not connected)"
                  for s in found["idle_slots"]]
