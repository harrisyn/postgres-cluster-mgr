"""What is flowing through PgDog right now, and to which server.

PgDog counts every transaction it hands to a server, as a read or as a
write (`SHOW STATS`). Those counters only ever grow, so the difference
between two looks is the traffic in between. `Meter` takes a look when
the console asks for one, keeps the last few minutes in memory, and
says per server, per database login and per application how much moved.
Nobody watching means nobody asking PgDog.

PgDog counts its own checks too: once a second or so it asks each server
whether it is the primary, and books that as a write. Those are taken out
(`Own`), or an idle cluster would look busy.

No query text is ever read: PgDog is asked for counts, not for what the
applications send.

**Which server is that?** PgDog knows a server by the address in its own
configuration. For a PgDog that was connected as it was, that can be a
Docker name or an inside port that appears nowhere in our topology.
`identify` first compares addresses and names; for one that is left, it
takes the process ids of PgDog's own connections and looks for them on
each server. Only the server that has them all is a match. An address
that cannot be told is shown as it is, never guessed.
"""
from __future__ import annotations

import re
import threading
import time
from collections import deque

from . import runtimes
from . import transport as t
from .config import Cluster

EVERY = 2.0             # seconds between looks, however many are watching
GAP = 20.0              # older than this, the last look is no baseline
KEEP = 300              # seconds of history for the chart
FEED = 40               # movements kept for the list
PROOF_TTL = 60          # seconds before trying again to place an address

STATS, POOLS, CLIENTS, CONFIG = "SHOW STATS", "SHOW POOLS", "SHOW CLIENTS", "SHOW CONFIG"
WAL_SQL = "SELECT pg_wal_lsn_diff(pg_current_wal_lsn(), '0/0')::bigint"


def _int(value) -> int:
    try:
        return int(float(value or 0))
    except (TypeError, ValueError):
        return 0


# -- which server an address is ------------------------------------------------

_LOCK = threading.Lock()
_PROVEN: dict[tuple, tuple[float, str | None]] = {}


def _names(node) -> set[str]:
    """The Docker names a node answers to."""
    out = {node.service} if node.service else set()
    place = runtimes.last(node)
    for name in (place.get("service"), place.get("container")):
        if name:
            out |= {name, f"tasks.{name}"}
    return out


def _key(cluster: Cluster, host: str, port: int) -> tuple:
    # The servers are part of the key: a changed topology asks again.
    return (host, port, tuple((n.name, n.host, n.port) for n in cluster.nodes))


def identify(cluster: Cluster, host: str, port) -> str | None:
    """The node behind an address in PgDog's configuration, or None.
    From what is known already; it never opens a connection."""
    host, port = str(host or ""), _int(port)
    for n in cluster.nodes:
        if port == int(n.port) and host in (n.host, n.public_host, n.mesh_ip):
            return n.name
    named = [n.name for n in cluster.nodes if host in _names(n)]
    if len(named) == 1:
        return named[0]
    with _LOCK:
        return _PROVEN.get(_key(cluster, host, port), (0, None))[1]


def prove(cluster: Cluster, unknown: list[tuple[str, int]]) -> None:
    """Find the servers behind addresses that nothing else explains, by
    PgDog's own connections to them."""
    now = time.time()
    with _LOCK:
        due = [a for a in unknown
               if now - _PROVEN.get(_key(cluster, *a), (0, None))[0] > PROOF_TTL]
        for a in due:       # one look at a time
            _PROVEN[_key(cluster, *a)] = (now, _PROVEN.get(_key(cluster, *a), (0, None))[1])
    if not due:
        return
    got = t.try_query(cluster.pooler.dsn(), "SHOW SERVERS")
    if got is None:
        return
    held: dict[tuple, set] = {}
    for r in got.dicts():
        pid = _int(r.get("remote_pid"))
        if pid > 0:
            held.setdefault((r.get("addr"), _int(r.get("port"))), set()).add(
                (pid, r.get("database"), r.get("user")))
    seen: dict[str, set] = {}
    for n in cluster.nodes:
        rows = t.try_query(n.dsn(), "SELECT pid, datname, usename FROM pg_stat_activity "
                                    "WHERE datname IS NOT NULL", timeout=8)
        if rows is not None:
            seen[n.name] = {(_int(r[0]), r[1], r[2]) for r in rows.rows if len(r) == 3}
    for a in due:
        mine = held.get(a) or set()
        # A connection may close between the two looks, so most is enough;
        # but it has to be one server only.
        hits = [name for name, have in seen.items()
                if mine and len(mine & have) * 2 > len(mine)]
        with _LOCK:
            old = _PROVEN.get(_key(cluster, *a), (0, None))[1]
            _PROVEN[_key(cluster, *a)] = (
                time.time(), hits[0] if len(hits) == 1 else old)


# -- the looks -------------------------------------------------------------

def _look(cluster: Cluster) -> dict:
    """One look at PgDog. Raises SQLError when it does not answer."""
    stats, pools, clients, config = t.query_many(
        cluster.pooler.dsn(), [STATS, POOLS, CLIENTS, CONFIG], timeout=8)
    if stats is None:
        raise t.SQLError("PgDog did not answer SHOW STATS")
    look = {"at": time.time(), "flows": {}, "pools": {}, "clients": {}}
    conf = {r[0]: _seconds(r[1]) for r in (config.rows if config else []) if len(r) == 2}
    # How often a second PgDog sends something of its own to each server.
    roles = conf.get("lsn_check_interval") \
        if (conf.get("lsn_check_delay") or 0) < 1e6 and "lsn_check_delay" in conf else None
    idle = conf.get("idle_healthcheck_interval")
    look["checks"] = 1 / roles if roles else 0.0
    look["health"] = 1 / idle if idle else 0.0
    counts, modes = "total_reads" in stats.columns, {}
    for r in (pools.dicts() if pools else []):
        k = (r.get("database"), r.get("user"), r.get("addr"), _int(r.get("port")))
        modes[k] = r.get("pool_mode")
        look["pools"][k] = {
            "role": r.get("role"), "active": _int(r.get("sv_active")),
            "idle": _int(r.get("sv_idle")), "waiting": _int(r.get("cl_waiting")),
            "banned": r.get("banned") == "t", "healthy": r.get("healthy") != "f"}
    for r in stats.dicts():
        k = (r.get("database"), r.get("user"), r.get("addr"), _int(r.get("port")))
        # An older PgDog, or one that gives a client a whole session, only
        # counts transactions (see _moved).
        f = look["flows"].setdefault(k, {"role": r.get("role"), "reads": 0, "writes": 0,
                                         "errors": 0, "xacts": 0, "ms": 0.0,
                                         "split": counts and modes.get(k) != "session"})
        f["reads"] += _int(r.get("total_reads"))
        f["writes"] += _int(r.get("total_writes"))
        f["errors"] += _int(r.get("total_errors"))
        f["xacts"] += _int(r.get("total_xact_count"))
        f["ms"] += _float(r.get("total_xact_time"))
    look["split"] = all(f["split"] for f in look["flows"].values())
    for r in (clients.dicts() if clients else []):
        if r.get("database") == cluster.pooler.admin_db:
            continue            # that is us
        look["clients"][r.get("id")] = {
            "app": (r.get("application_name") or "")[:80], "addr": r.get("addr") or "",
            "database": r.get("database"), "user": r.get("user"),
            "active": r.get("state") == "active",
            "transactions": _int(r.get("transactions"))}
    return look


def _float(value) -> float:
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


def _seconds(value) -> float | None:
    """A duration as PgDog prints it: 1s, 500ms, 5m."""
    m = re.fullmatch(r"([\d.]+)\s*(ms|s|m|h|d)", str(value or "").strip())
    if not m:
        return None
    return float(m[1]) * {"ms": .001, "s": 1, "m": 60, "h": 3600, "d": 86400}[m[2]]


def _grew(new, old) -> float:
    """A counter that went back was reset (PgDog restarted or reloaded):
    what it says now has all happened since."""
    return new - old if new >= old else new


COUNTERS = ("reads", "writes", "errors", "xacts", "ms")


class Own:
    """Takes PgDog's own checks out of a counter.

    They come at a steady pace, but a look may fall just before or just
    after one. So what is left over is kept, and only a new high counts as
    traffic: one check too many is never shown, and at most one or two real
    transactions are held back.
    """

    def __init__(self) -> None:
        self.left, self.high = 0.0, 1.0

    def take(self, grew: float, checks: float) -> int:
        if not checks:
            return int(grew)
        self.left = max(self.left + grew - checks, self.high - 2)
        new = int(self.left - self.high + 1e-6)
        if new <= 0:
            return 0
        self.high += new
        return new


def _moved(f: dict, was: dict | None, own: Own, look: dict, dt: float) -> dict:
    d = {x: _grew(f[x], (was or {}).get(x, 0)) for x in COUNTERS}
    if not f["split"]:
        # Only transactions are known: go by the role of the server.
        n = own.take(d["xacts"], (look["checks"] + look["health"]) * dt)
        d["reads"], d["writes"] = (0, n) if f["role"] == "primary" else (n, 0)
    elif f["role"] == "primary":
        d["writes"] = own.take(d["writes"], look["checks"] * dt)
    else:
        d["writes"] = 0         # a replica takes none: these are checks
    return d


class Meter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._of = None
        self._reset()

    def _reset(self) -> None:
        self.last: dict | None = None
        self.own: dict[tuple, Own] = {}
        self.now: dict | None = None        # the latest difference
        self.series: deque = deque()
        self.feed: deque = deque(maxlen=FEED)
        self.writes_to: str | None = None
        self.moved_at: float | None = None
        self.leaderless: float | None = None    # no primary, since when
        self.error: str | None = None
        self.tried = 0.0
        self.wal_after = 0.0

    def _wal(self, cluster: Cluster) -> int | None:
        """How much the primary has written, for the replication wires. A
        primary that does not answer is left alone for a while, so it does
        not hold up the rest."""
        node = next((n for n in cluster.nodes if n.name == cluster.primary), None)
        if node is None or time.time() < self.wal_after:
            return None
        got = t.try_query(node.dsn(), WAL_SQL, timeout=4)
        if got is None or not got.rows:
            self.wal_after = time.time() + 30
            return None
        return _int(got.scalar())

    def read(self, cluster: Cluster) -> dict:
        """The traffic now. Several people watching share one look."""
        p = cluster.pooler
        if p is None or not p.enabled:
            return {"pooler": False}
        with self._lock:
            of = (p.host, p.port, p.admin_db, p.admin_user)
            if of != self._of:
                self._of = of
                self._reset()
            if time.time() - self.tried >= EVERY:
                fresh = self.last is None or time.time() - self.last["at"] > GAP
                try:
                    self._take(cluster)
                    if fresh:
                        # A first look has nothing to compare with.
                        time.sleep(1.0)
                        self._take(cluster)
                    self.error = None
                except t.SQLError:
                    self.error = ("PgDog's admin database did not answer. Check "
                                  "that PgDog runs, and its admin login.")
                    self.last = self.now = None
                self.tried = time.time()
            return self._view(cluster)

    def _take(self, cluster: Cluster) -> None:
        look = _look(cluster)
        look["wal"] = self._wal(cluster)
        old, self.last = self.last, look
        unknown = sorted({(k[2], k[3]) for k in look["flows"]
                          if identify(cluster, k[2], k[3]) is None})
        if unknown:
            prove(cluster, unknown)
        self._primary(cluster, look)
        if old is None or look["at"] - old["at"] > GAP:
            self.now = None
            return
        dt = max(look["at"] - old["at"], 0.1)
        flows = []
        for k, f in look["flows"].items():
            # A server that changed role starts over.
            own = self.own.setdefault((k, f["role"]), Own())
            flows.append({"key": k, "role": f["role"]}
                         | _moved(f, old["flows"].get(k), own, look, dt))
        clients = {}
        for cid, c in look["clients"].items():
            was = old["clients"].get(cid)
            clients[cid] = _grew(c["transactions"], was["transactions"]) if was \
                else c["transactions"]
        self.now = {"dt": dt, "flows": flows, "clients": clients,
                    "wal": max(0, look["wal"] - old["wal"]) / dt
                    if look["wal"] is not None and old["wal"] is not None else None}
        at = look["at"]
        self.series.append((round(at, 1),
                            round(sum(f["reads"] for f in flows) / dt, 2),
                            round(sum(f["writes"] for f in flows) / dt, 2)))
        while self.series and at - self.series[0][0] > KEEP:
            self.series.popleft()
        for f in sorted(flows, key=lambda x: -(x["reads"] + x["writes"])):
            if f["reads"] or f["writes"]:
                db, user, host, port = f["key"]
                self.feed.append({"at": at, "kind": "flow", "database": db, "user": user,
                                  "to": identify(cluster, host, port) or f"{host}:{port}",
                                  "reads": int(f["reads"]), "writes": int(f["writes"]),
                                  "over": round(dt, 1)})

    def _primary(self, cluster: Cluster, look: dict) -> None:
        """Remember where the writes go, and when that changed."""
        to = sorted({identify(cluster, k[2], k[3]) or f"{k[2]}:{k[3]}"
                     for k, f in look["flows"].items() if f["role"] == "primary"})
        to = ", ".join(to) or None
        if to and self.writes_to and to != self.writes_to:
            self.moved_at = look["at"]
            self.feed.append({"at": look["at"], "kind": "primary",
                              "from": self.writes_to, "to": to})
        if to:
            self.writes_to = to
        self.leaderless = None if to or not look["flows"] else (
            self.leaderless or look["at"])

    def _view(self, cluster: Cluster) -> dict:
        look, now = self.last, self.now
        out = {"pooler": True, "reachable": self.error is None and look is not None,
               "error": self.error, "at": look["at"] if look else None,
               "split": bool(look and look["split"]), "measured": now is not None,
               "servers": [], "flows": [], "apps": [], "feed": list(self.feed)[::-1],
               "series": list(self.series), "writes_to": self.writes_to if look and not self.leaderless else None,
               "moved_at": self.moved_at,
               # A PgDog that just started needs a moment to find it.
               "no_primary": bool(look and self.leaderless
                                  and look["at"] - self.leaderless > 15), "wal_bps": now["wal"] if now else None}
        if look is None:
            return out
        dt = now["dt"] if now else 1.0
        moved = {f["key"]: f for f in now["flows"]} if now else {}
        servers: dict[tuple, dict] = {}
        for k, f in look["flows"].items():
            db, user, host, port = k
            name = identify(cluster, host, port)
            d = moved.get(k) or {}
            pool = look["pools"].get(k) or {}
            s = servers.setdefault((host, port), {
                "node": name, "host": host, "port": port, "role": f["role"],
                "reads": 0.0, "writes": 0.0, "errors": 0, "active": 0, "idle": 0,
                "waiting": 0, "banned": False, "_x": 0, "_ms": 0.0})
            s["reads"] += d.get("reads", 0) / dt
            s["writes"] += d.get("writes", 0) / dt
            s["errors"] += int(d.get("errors", 0))
            s["_x"] += d.get("xacts", 0)
            s["_ms"] += d.get("ms", 0)
            for x in ("active", "idle", "waiting"):
                s[x] += pool.get(x, 0)
            s["banned"] = s["banned"] or bool(pool.get("banned")) or pool.get("healthy") is False
            if f["role"] == "primary":
                s["role"] = "primary"
            out["flows"].append({
                "database": db, "user": user, "to": name or f"{host}:{port}",
                "reads": round(d.get("reads", 0) / dt, 2),
                "writes": round(d.get("writes", 0) / dt, 2)})
        for s in servers.values():
            x, ms = s.pop("_x"), s.pop("_ms")
            s["avg_ms"] = round(ms / x, 2) if x else None
            s["reads"], s["writes"] = round(s["reads"], 2), round(s["writes"], 2)
            out["servers"].append(s)
        out["servers"].sort(key=lambda s: (s["role"] != "primary", s["node"] or s["host"]))
        out["flows"].sort(key=lambda f: (-(f["reads"] + f["writes"]), f["database"] or "",
                                         f["user"] or "", f["to"]))
        apps: dict[tuple, dict] = {}
        for cid, c in look["clients"].items():
            a = apps.setdefault((c["app"], c["database"], c["user"]), {
                "app": c["app"], "database": c["database"], "user": c["user"],
                "from": [], "clients": 0, "active": 0, "rate": 0.0})
            a["clients"] += 1
            a["active"] += c["active"]
            a["rate"] += (now["clients"].get(cid, 0) / dt) if now else 0
            if c["addr"] and c["addr"] not in a["from"] and len(a["from"]) < 5:
                a["from"].append(c["addr"])
        out["apps"] = sorted(apps.values(), key=lambda a: (-a["rate"], -a["clients"]))[:20]
        for a in out["apps"]:
            a["rate"] = round(a["rate"], 2)
        out["totals"] = {
            "reads": round(sum(s["reads"] for s in out["servers"]), 2),
            "writes": round(sum(s["writes"] for s in out["servers"]), 2),
            "clients": len(look["clients"]),
            "waiting": sum(s["waiting"] for s in out["servers"])}
        return out
