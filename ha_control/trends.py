"""How each server is doing over time, for the Monitoring page's graphs.

Once a minute, per server: over SQL, what PostgreSQL counted since the last
look (transactions, rows changed, cache hits), who is connected and what is
waiting; over SSH, the processor, the memory and the disk. The replication
lag comes from the samples the alert monitor takes anyway.

This runs in a thread of its own, on purpose. The alert monitor also decides
on automatic failover, and a server that is slow to answer a question about
its memory must never delay that.

One point a minute is kept for a day, one per ten minutes for a month, in a
small encrypted file next to the node store (see `history`), so the graphs
survive an update of the console. Each point keeps the average and the
highest value, because an average over ten minutes hides a short spike.

Only numbers are read: no query text, no row of anybody's data.
"""
from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import history
from . import transport as t
from .config import Cluster, Node

RANGES = {"1h": 3600, "6h": 6 * 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}
FINE, COARSE = 60, 600
FINE_KEEP = 86400 + 3600
_STEPS = (60, 120, 300, 600, 1800, 3600, 7200, 10800)
POINTS = 300                # the most one graph is given
FLUSH_EVERY = 300.0         # the whole file is written each time
SIZE_EVERY = 600.0          # adding up the files of a large database is work
SSH_RETRY = 300.0           # a server that refuses SSH is not asked every minute

METRICS = ("tps", "changed", "connections", "active", "waiting", "longest", "hit",
           "lag", "lag_seconds", "cpu", "memory", "disk", "size", "up")

SCHEMA = """
CREATE TABLE IF NOT EXISTS point (
    step INTEGER NOT NULL, at INTEGER NOT NULL, node TEXT NOT NULL,
    data TEXT NOT NULL,
    PRIMARY KEY (step, at, node)
);
"""

# Without the right to see other sessions, their state is NULL, and
# counting them would say "nothing is running". Then it is not known.
STATS_SQL = """
SELECT (SELECT count(datid) FROM pg_stat_activity) AS connections,
       current_setting('max_connections')::int AS max_connections,
       CASE WHEN s.ok THEN (SELECT count(*) FROM pg_stat_activity
            WHERE state = 'active' AND datid IS NOT NULL
              AND pid <> pg_backend_pid()) END AS active,
       CASE WHEN s.ok THEN (SELECT count(*) FROM pg_stat_activity
            WHERE wait_event_type = 'Lock') END AS waiting,
       CASE WHEN s.ok THEN (SELECT coalesce(max(extract(epoch FROM
            clock_timestamp() - query_start)), 0)::float8 FROM pg_stat_activity
            WHERE state = 'active' AND datid IS NOT NULL
              AND backend_type = 'client backend'
              AND pid <> pg_backend_pid()) END AS longest,
       d.*
FROM (SELECT pg_has_role('pg_read_all_stats', 'USAGE') AS ok) s,
     (SELECT coalesce(sum(xact_commit + xact_rollback), 0)::bigint AS xacts,
             coalesce(sum(tup_inserted + tup_updated + tup_deleted), 0)::bigint AS changed,
             coalesce(sum(blks_hit), 0)::bigint AS hit,
             coalesce(sum(blks_read), 0)::bigint AS read
      FROM pg_stat_database) d
"""
SIZE_SQL = ("SELECT coalesce(sum(pg_database_size(oid)), 0)::bigint AS size "
            "FROM pg_database WHERE datallowconn AND "
            "has_database_privilege(oid, 'CONNECT')")

# /proc/stat only counts up, so the load of a minute is the difference
# between two looks. One connection answers everything.
HOST_SCRIPT = ("head -n 1 /proc/stat; "
               "awk '/^MemTotal/ {t=$2} /^MemAvailable/ {a=$2} END {print \"mem\", t, a}' "
               "/proc/meminfo; "
               "echo cores $(grep -c '^processor' /proc/cpuinfo); "
               "df -Pk / | tail -n 1")


def parse_host(text: str) -> dict:
    """What HOST_SCRIPT printed. A line that makes no sense is left out."""
    out: dict = {}
    for line in text.splitlines():
        f = line.split()
        try:
            if f and f[0] == "cpu":
                # user nice system idle iowait irq softirq steal; the guest
                # times after them are already inside user and nice.
                n = [int(x) for x in f[1:9]]
                out["cpu"] = (sum(n), n[3] + n[4])
            elif len(f) == 3 and f[0] == "mem" and int(f[1]) > 0:
                out["memory_total"] = int(f[1]) * 1024
                out["memory"] = 100.0 * (int(f[1]) - int(f[2])) / int(f[1])
            elif len(f) == 2 and f[0] == "cores":
                out["cores"] = int(f[1])
            elif len(f) >= 6 and f[4].endswith("%"):
                out["disk"] = float(f[4][:-1])
                out["disk_total"] = int(f[1]) * 1024
                out["disk_free"] = int(f[3]) * 1024
        except (ValueError, IndexError):
            continue
    return out


def _query(node: Node, sql: str) -> dict:
    from .perf import _rows
    return _rows(node, sql, limit=10)[0]


def _host(node: Node) -> dict:
    res = t.ssh_exec(node.host, HOST_SCRIPT, user=node.ssh_user,
                     key=t._key_for(node), timeout=20, check=False)
    got = parse_host(res.stdout or "") if res.ok else {}
    if not got:
        raise t.SSHError("the server did not say how busy it is")
    return got


def _merge(a: dict, b: dict) -> dict:
    """Two points as one: [sum, count, highest] per metric."""
    out = dict(a)
    for k, (total, n, high) in b.items():
        o = out.get(k)
        out[k] = [total, n, high] if o is None else [o[0] + total, o[1] + n, max(o[2], high)]
    return out


class Trends:
    def __init__(self, load, monitor=None, db: history.SealedDB | None = None,
                 interval: float = 60.0, query=_query, host=_host) -> None:
        self.load = load
        self.monitor = monitor
        self.db = db or history.SealedDB("trends.db.enc", SCHEMA)
        self.interval = interval
        self.query, self.host = query, host
        self.error: str | None = None
        self.facts: dict[str, dict] = {}        # what does not belong on a graph
        self._last: dict[tuple, tuple] = {}
        self._size: dict[str, tuple] = {}
        self._no_ssh: dict[str, float] = {}
        self._seen = 0.0
        self._flushed = time.time()
        self._stop = threading.Event()

    # -- one look ---------------------------------------------------------

    def tick(self, now: float | None = None) -> None:
        now = now or time.time()
        try:
            cluster = self.load()
            if cluster.is_empty:
                return
            watched = self._watched(now)
            with ThreadPoolExecutor(max_workers=min(8, len(cluster.nodes))) as pool:
                got = list(pool.map(lambda n: self._node(n, now), cluster.nodes))
            rows = {n.name: _merge(g, watched.get(n.name, {}))
                    for n, g in zip(cluster.nodes, got)}
            self._save(now, {k: v for k, v in rows.items() if v})
            self.error = self.db.error
        except Exception as exc:  # noqa: BLE001 - never stop the thread
            self.error = str(exc)[:300]

    def _watched(self, now: float) -> dict[str, dict]:
        """What the alert monitor saw since the last look. It looks more
        often, so a short spike of lag is not missed."""
        if self.monitor is None:
            return {}
        with self.monitor._lock:
            samples = [s for s in self.monitor.history if self._seen < s.at <= now]
        if samples:
            self._seen = samples[-1].at
        out: dict[str, dict] = {}
        for s in samples:
            for name, v in s.nodes.items():
                up = 100.0 if v.get("reachable") else 0.0
                out[name] = _merge(out.get(name, {}), {"up": [up, 1, up]})
            for name, r in s.replication.items():
                out[name] = _merge(out.get(name, {}), {
                    "lag": [r["lag_bytes"], 1, r["lag_bytes"]],
                    "lag_seconds": [r["lag_seconds"], 1, r["lag_seconds"]]})
        return out

    def _rate(self, key: tuple, now: float, value: float) -> float | None:
        """Per second since the last look; None when that is not known:
        the first look, or the counter was reset in between."""
        old = self._last.get(key)
        self._last[key] = (now, value)
        if old is None or now <= old[0] or value < old[1]:
            return None
        return (value - old[1]) / (now - old[0])

    def _node(self, node: Node, now: float) -> dict:
        out: dict[str, float | None] = {}
        facts = dict(self.facts.get(node.name, {}))
        try:
            r = self.query(node, STATS_SQL)
            for k in ("connections", "active", "waiting", "longest"):
                out[k] = r[k]
            facts["max_connections"] = r["max_connections"]
            out["tps"] = self._rate((node.name, "xacts"), now, r["xacts"])
            out["changed"] = self._rate((node.name, "changed"), now, r["changed"])
            hit = self._rate((node.name, "hit"), now, r["hit"])
            read = self._rate((node.name, "read"), now, r["read"])
            if hit is not None and read is not None and hit + read > 0:
                out["hit"] = 100.0 * hit / (hit + read)
            at, size = self._size.get(node.name, (0.0, None))
            if now - at >= SIZE_EVERY:
                self._size[node.name] = (now, size)     # also when it fails
                size = self.query(node, SIZE_SQL)["size"]
                self._size[node.name] = (now, size)
            out["size"] = size
        except Exception:  # noqa: BLE001,S110 - down is the monitor's news
            pass
        if now - self._no_ssh.get(node.name, 0.0) >= SSH_RETRY:
            try:
                h = self.host(node)
                for k in ("memory", "disk"):
                    out[k] = h.get(k)
                for k in ("memory_total", "cores", "disk_total", "disk_free"):
                    if h.get(k):
                        facts[k] = h[k]
                if "cpu" in h:
                    total = self._rate((node.name, "cpu"), now, h["cpu"][0])
                    idle = self._rate((node.name, "idle"), now, h["cpu"][1])
                    if total and idle is not None:
                        out["cpu"] = min(100.0, max(0.0, 100.0 * (1 - idle / total)))
                self._no_ssh.pop(node.name, None)
                facts["host"] = True
            except Exception:  # noqa: BLE001
                self._no_ssh[node.name] = now
                facts["host"] = False
        self.facts[node.name] = facts
        return {k: [round(float(v), 3), 1, round(float(v), 3)]
                for k, v in out.items() if v is not None}

    # -- keeping it -------------------------------------------------------

    def _save(self, now: float, rows: dict[str, dict]) -> None:
        def write(c) -> None:
            for node, data in rows.items():
                for step in (FINE, COARSE):
                    at = int(now // step) * step
                    old = c.execute("SELECT data FROM point WHERE step = ? AND at = ? "
                                    "AND node = ?", (step, at, node)).fetchone()
                    d = _merge(json.loads(old[0]), data) if old else data
                    c.execute("INSERT OR REPLACE INTO point VALUES (?, ?, ?, ?)",
                              (step, at, node, json.dumps(d, separators=(",", ":"))))
            c.execute("DELETE FROM point WHERE step = ? AND at < ?",
                      (FINE, int(now - FINE_KEEP)))
            c.execute("DELETE FROM point WHERE at < ?",
                      (int(now - history.HISTORY_DAYS * 86400),))
        flush = now - self._flushed >= FLUSH_EVERY
        if flush:
            self._flushed = now
        self.db.write(write, flush=flush)

    def view(self, start: float, end: float, cluster: Cluster | None = None,
             now: float | None = None) -> dict:
        """The points between two moments: for every server and metric a list
        of averages and one of highest values, along one list of moments."""
        now = now or time.time()
        end = min(end, now)
        start = max(start, now - history.HISTORY_DAYS * 86400)
        if end - start < 300:
            raise ValueError("choose at least five minutes, in the last "
                             f"{history.HISTORY_DAYS} days")
        kept = FINE if start >= now - FINE_KEEP else COARSE
        step = next((s for s in _STEPS if s >= max(kept, self.interval)
                     and (end - start) / s <= POINTS), _STEPS[-1])
        names = [n.name for n in cluster.nodes] if cluster is not None else None
        slots: dict[int, dict[str, dict]] = {}
        for at, node, data in self.db.read(
                "SELECT at, node, data FROM point WHERE step = ? AND at >= ? AND at <= ? "
                "ORDER BY at", (kept, int(start // step) * step, int(end))):
            if names is not None and node not in names:
                continue
            slot = slots.setdefault(at // step * step, {})
            slot[node] = _merge(slot.get(node, {}), json.loads(data))
        ats = sorted(slots)
        found = names if names is not None else sorted({n for s in slots.values() for n in s})
        nodes: dict[str, dict] = {}
        for name in found:
            series = {}
            for m in METRICS:
                got = [slots[a].get(name, {}).get(m) for a in ats]
                if any(got):
                    series[m] = {"avg": [round(g[0] / g[1], 2) if g else None for g in got],
                                 "max": [g[2] if g else None for g in got]}
            nodes[name] = series
        first = self.db.read("SELECT min(at) FROM point")[0][0]
        latest: dict[str, dict] = {n: {} for n in found}
        for node, data in self.db.read(
                "SELECT node, data FROM point WHERE step = ? AND at >= ? ORDER BY at",
                (FINE, int(now - 300))):
            if node in latest:
                latest[node].update({k: round(v[0] / v[1], 2)
                                     for k, v in json.loads(data).items()})
        return {"from": start, "to": end, "step": step, "at": ats, "nodes": nodes,
                "now": latest,
                "facts": {n: self.facts.get(n, {}) for n in found},
                "since": first, "durable": self.db.durable, "error": self.error}

    # -- the thread -------------------------------------------------------

    def start(self) -> None:
        def loop() -> None:
            while not self._stop.is_set():
                began = time.monotonic()
                self.tick()
                self._stop.wait(max(1.0, self.interval - (time.monotonic() - began)))
        threading.Thread(target=loop, daemon=True, name="trends").start()

    def stop(self) -> None:
        self._stop.set()
