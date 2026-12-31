"""Ongoing monitoring: a sampler, a history, alert rules and notifications.

A background thread samples the cluster every `HA_CONTROL_MONITOR_INTERVAL`
seconds (30 by default; 0 turns it off):

* every node over SQL - reachable, primary or replica, version;
* from the primary - each replica's state and lag (bytes and seconds),
  and every replication slot with the WAL it holds back;
* every few minutes, over SSH - how full each node's disk is;
* from the control plane's own files - when each node certificate and
  the CA expire.

Each sample is kept in a bounded in-memory history (24 hours by
default); `/metrics` exposes the newest to Prometheus, and `trends`
keeps the long history that the console draws. Each sample is also run through the alert rules. An alert
fires only after its condition has held for `HA_CONTROL_ALERT_FOR`
samples in a row (2 by default), so a single slow query does not page
anyone, and resolves on the first clean sample. Firing and resolving
are sent to a webhook, signed with HMAC-SHA256.

Rules, in the spirit of the usual PostgreSQL alerting sets (pgwatch,
postgres_exporter's mixin, Patroni's health checks):

    primary-down        no node accepts writes                  critical
    split-brain         more than one node accepts writes       critical
    node-down:<n>       a node does not answer                  critical (primary) / warning
    not-streaming:<n>   a reachable replica is not streaming    critical
    lag:<n>             replay lag over the byte or time limit  warning
    slot-wal:<s>        an inactive slot holds back too much WAL warning; critical when near max_slot_wal_keep_size
    slot-lost:<s>       a slot's WAL was removed (wal_status=lost) critical
    disk:<n>            the filesystem is over 85% / 95%        warning / critical
    connections:<n>     over 90% of max_connections             warning
    cert:<n>            a certificate expires within 21 / 7 days warning / critical
    eol                 the major version is near or past end of life
    copy:<c>            a read copy stopped, or lags too far    warning
    sync-off            zero-loss replication has no standby     critical
    backup-*            too old, failing, or a failed restore test warning / critical
"""
from __future__ import annotations

import collections
import datetime as dt
import email.utils
import hashlib
import hmac
import json
import os
import re
import smtplib
import ssl
import threading
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Callable

from . import pki
from . import serverstatus
from . import settings as settings_mod
from . import transport as t
from . import versions
from .config import Cluster, Node


def _env_num(name: str, default: float) -> float:
    """A threshold: the environment, the Settings page, the default."""
    from . import settings

    raw = settings.raw(name, "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


@dataclass
class Thresholds:
    lag_bytes: int = 16 * 1024 * 1024
    lag_seconds: float = 60.0
    slot_bytes: int = 8 * 1024 ** 3
    disk_warn: int = 85
    disk_crit: int = 95
    conn_ratio: float = 0.9
    cert_warn_days: int = 21
    cert_crit_days: int = 7
    eol_warn_days: int = 180
    fire_after: int = 2

    @classmethod
    def from_env(cls, cluster: Cluster | None = None) -> "Thresholds":
        d = cls()
        if cluster is not None:
            d.lag_bytes = cluster.max_lag_bytes
        return cls(
            lag_bytes=int(_env_num("HA_CONTROL_ALERT_LAG_BYTES", d.lag_bytes)),
            lag_seconds=_env_num("HA_CONTROL_ALERT_LAG_SECONDS", d.lag_seconds),
            slot_bytes=int(_env_num("HA_CONTROL_ALERT_SLOT_BYTES", d.slot_bytes)),
            disk_warn=int(_env_num("HA_CONTROL_ALERT_DISK_WARN", d.disk_warn)),
            disk_crit=int(_env_num("HA_CONTROL_ALERT_DISK_CRIT", d.disk_crit)),
            conn_ratio=_env_num("HA_CONTROL_ALERT_CONNECTIONS", d.conn_ratio),
            cert_warn_days=int(_env_num("HA_CONTROL_ALERT_CERT_DAYS",
                                        d.cert_warn_days)),
            cert_crit_days=d.cert_crit_days,
            eol_warn_days=d.eol_warn_days,
            fire_after=max(1, int(_env_num("HA_CONTROL_ALERT_FOR", d.fire_after))),
        )

    def view(self) -> dict:
        return dict(self.__dict__)


# ---------------------------------------------------------------------------
# Sampling
# ---------------------------------------------------------------------------

NODE_SQL = (
    "SELECT pg_is_in_recovery() AS rec, "
    "current_setting('default_transaction_read_only') AS ro, "
    "current_setting('server_version_num')::int AS ver, "
    "current_setting('max_connections')::int AS maxc, "
    # Not count(*): PostgreSQL's own helpers are listed too, and only a
    # session in a database takes one of max_connections.
    "(SELECT count(datid) FROM pg_stat_activity) AS conns, "
    "current_setting('synchronous_standby_names') AS sync"
)

REPLICATION_SQL = (
    "SELECT application_name, state, "
    "COALESCE(pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn), 0)::bigint, "
    "COALESCE(EXTRACT(EPOCH FROM replay_lag), 0)::float8, "
    "COALESCE(host(client_addr), ''), "
    "EXISTS (SELECT 1 FROM pg_replication_slots s "
    "WHERE s.active_pid = r.pid AND s.slot_type = 'logical') "
    "FROM pg_stat_replication r"
)

# On a standby: is something fetching changes at all. A row is there for
# any login, even one that may not read its columns.
RECEIVER_SQL = "SELECT count(*) FROM pg_stat_wal_receiver"

SLOTS_SQL = (
    "SELECT slot_name, active, "
    "COALESCE(pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn), 0)::bigint, "
    "COALESCE(wal_status, ''), "
    "COALESCE(current_setting('max_slot_wal_keep_size'), '-1') "
    "FROM pg_replication_slots WHERE slot_type = 'physical'"
)


def _size_bytes(setting: str) -> int | None:
    """max_slot_wal_keep_size as bytes; None when unlimited (-1)."""
    s = setting.strip().upper()
    if s in ("-1", ""):
        return None
    units = {"KB": 1024, "MB": 1024 ** 2, "GB": 1024 ** 3, "TB": 1024 ** 4}
    for u, mult in units.items():
        if s.endswith(u):
            try:
                return int(float(s[:-2]) * mult)
            except ValueError:
                return None
    try:
        return int(s) * 1024 ** 2  # the unit is MB
    except ValueError:
        return None


@dataclass
class Sample:
    at: float
    nodes: dict[str, dict] = field(default_factory=dict)
    replication: dict[str, dict] = field(default_factory=dict)
    slots: dict[str, dict] = field(default_factory=dict)
    disk: dict[str, int | None] = field(default_factory=dict)
    certs: dict[str, int | None] = field(default_factory=dict)
    eol: dict | None = None
    duration: float = 0.0
    primary: str = ""
    expected: list[str] = field(default_factory=list)
    # Read copies: name -> {"problems": [...], "lag_bytes": n}.
    copies: dict[str, dict] = field(default_factory=dict)
    sync_wanted: bool = False
    # backup.Scheduler.health(), and whether changes reach the storage.
    backup: dict | None = None

    def writers(self) -> list[str]:
        return [n for n, s in self.nodes.items() if s.get("writable")]

    def view(self) -> dict:
        return {"at": self.at, "nodes": self.nodes,
                "replication": self.replication, "slots": self.slots,
                "disk": self.disk, "certs": self.certs, "eol": self.eol,
                "duration": round(self.duration, 3)}


def _sample_node(node: Node) -> dict:
    r = t.try_query(node.dsn(), NODE_SQL)
    if r is None or not r.rows:
        return {"reachable": False}
    row = r.dicts()[0]
    rec = row["rec"] == "t"
    try:
        conns, maxc = int(row["conns"]), int(row["maxc"])
    except (TypeError, ValueError):
        conns, maxc = None, None
    return {"reachable": True, "in_recovery": rec,
            "writable": (not rec) and row["ro"] != "on",
            "version_num": int(row["ver"]), "connections": conns,
            "max_connections": maxc, "sync": row.get("sync")}


def _place(cluster: Cluster, s: Sample, source: str, rows) -> dict[str, dict]:
    """Which registered server each connected standby is.

    A standby that this console built says its own name. One that was
    already there usually calls itself "walreceiver", so it is known by its
    address, and behind a container's network by being the only one left on
    both sides. What it calls itself stays in `app`: only a standby that
    says its own name can be listed in synchronous_standby_names.
    """
    from .replfind import _addresses
    out: dict[str, dict] = {}
    rest = []
    expected = [n for n in cluster.nodes if n.name != source]
    known = {n.name for n in expected}
    for row in rows:
        if len(row) < 4:
            continue
        try:
            rep = {"app": row[0], "state": row[1], "lag_bytes": int(row[2] or 0),
                   "lag_seconds": float(row[3] or 0)}
        except (TypeError, ValueError):
            continue
        logical = len(row) > 5 and row[5] in ("t", "true")
        if row[0] in known or logical or len(row) < 5:
            out[row[0]] = rep
        else:
            rest.append((rep, row[4]))

    def left() -> list[Node]:
        return [n for n in expected if n.name not in out
                and s.nodes.get(n.name, {}).get("in_recovery")]

    unknown = []
    for rep, addr in rest:
        at = [n for n in left() if addr and addr in _addresses(n)]
        same = [a for _, a in rest if a == addr]
        if len(at) == 1 and len(same) == 1:
            out[at[0].name] = rep
        else:
            unknown.append(rep)
    following = [r for r in unknown if r["state"] in ("streaming", "catchup")]
    if len(following) == 1 and len(left()) == 1:
        node = left()[0]
        r = t.try_query(node.dsn(), RECEIVER_SQL)
        if r is not None and str(r.scalar() or "0") != "0":
            out[node.name] = following[0]
            unknown.remove(following[0])
    for rep in unknown:
        out.setdefault(rep["app"], rep)
    return out


def _sample_copies(cluster: Cluster) -> dict[str, dict]:
    from . import logical
    try:
        rows = logical.status(cluster)
    except Exception:  # noqa: BLE001 - the primary is the bigger news
        return {}
    out = {}
    for r in rows:
        # The first copy of the tables takes as long as it takes.
        bad = [p for p in r["problems"] if not p.endswith(": copying")]
        lags = [d["lag_bytes"] for d in r["databases"] if d.get("lag_bytes") is not None]
        out[r["name"]] = {"problems": bad, "lag_bytes": max(lags, default=None),
                          "copying": len(bad) < len(r["problems"])}
    return out


def sample(cluster: Cluster, with_disk: bool = False,
           with_certs: bool = True) -> Sample:
    started = time.monotonic()
    s = Sample(at=time.time(), primary=cluster.primary,
               expected=[n.name for n in cluster.nodes
                         if n.name != cluster.primary])
    for node in cluster.nodes:
        s.nodes[node.name] = _sample_node(node)
    writers = s.writers()
    source = cluster.node(writers[0]) if len(writers) == 1 else None
    if source is not None:
        r = t.try_query(source.dsn(), REPLICATION_SQL)
        s.replication = _place(cluster, s, source.name, r.rows if r else [])
        r = t.try_query(source.dsn(), SLOTS_SQL)
        for row in (r.rows if r else []):
            if len(row) < 5:
                continue
            try:
                s.slots[row[0]] = {"active": row[1] == "t",
                                   "retained_bytes": int(row[2] or 0),
                                   "wal_status": row[3] or None,
                                   "keep_limit": _size_bytes(row[4] or "-1")}
            except (TypeError, ValueError):
                continue
        ver = s.nodes[source.name].get("version_num")
        if ver:
            a = versions.assess(ver)
            s.eol = {"major": a.major, "eol": a.eol, "supported": a.supported}
    s.sync_wanted = bool((cluster.sync or {}).get("enabled"))
    if source is not None and cluster.logical:
        s.copies = _sample_copies(cluster)
    if with_disk:
        for node in cluster.nodes:
            try:
                d = serverstatus.disk_usage(node, deadline=time.monotonic() + 20)
            except Exception:  # noqa: BLE001
                d = {"available": False}
            s.disk[node.name] = d.get("percent") if d.get("available") else None
    if with_certs:
        ca = pki.CA()
        if ca.exists():
            st = ca.status([n.name for n in cluster.nodes])
            s.certs["(ca)"] = st["ca"]["days_left"] if st.get("ca") else None
            for name, info in st["nodes"].items():
                if info is not None:
                    s.certs[name] = info["days_left"]
    s.duration = time.monotonic() - started
    return s


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

@dataclass
class Alert:
    id: str
    severity: str           # "critical" or "warning"
    title: str
    detail: str

    def view(self) -> dict:
        return dict(self.__dict__)


def _mb(n: int) -> str:
    return f"{n / 1024 ** 2:.0f} MB" if n < 1024 ** 3 else f"{n / 1024 ** 3:.1f} GB"


def _backup_alerts(s: Sample) -> list[Alert]:
    from .backup import CRIT_HOURS, WARN_HOURS
    b = s.backup
    if not b or not b.get("enabled"):
        return []
    out = []
    if b.get("archive_failing"):
        out.append(Alert(
            "backup-archive", "critical", "Changes are not reaching the backup storage",
            f"{s.primary} can not send its changes. A restore would stop at the last "
            "one that arrived. Check the storage and its key on the Backups page."))
    since = b.get("last") or b.get("since")
    age = (s.at - since) / 3600 if since else None
    if age is not None and age > WARN_HOURS and not b.get("running"):
        out.append(Alert(
            "backup-old", "critical" if age > CRIT_HOURS else "warning",
            "There is no recent backup" if b.get("last") else "There is no backup yet",
            (f"The last one finished {age:.0f} hours ago." if b.get("last") else
             f"Backups were turned on {age:.0f} hours ago.")
            + (f" {b['error']}" if b.get("error") else "")))
    test = b.get("test")
    if test and not test.get("ok"):
        out.append(Alert(
            "backup-test", "critical", "The last restore test failed",
            f"The newest backup could not be restored: {test.get('error')}"))
    return out


def evaluate(s: Sample, th: Thresholds, today: dt.date | None = None) -> list[Alert]:
    out: list[Alert] = []
    writers = s.writers()
    reachable = [n for n, v in s.nodes.items() if v.get("reachable")]
    if not writers:
        out.append(Alert("primary-down", "critical", "No node accepts writes",
                         f"None of {', '.join(s.nodes)} is a writable primary"
                         + ("" if reachable else "; none of them answered")
                         + ". Applications cannot write."))
    elif len(writers) > 1:
        out.append(Alert("split-brain", "critical",
                         "More than one node accepts writes",
                         f"{', '.join(writers)} are all writable. Fence all "
                         "but one before applications write to both."))
    for name, v in s.nodes.items():
        if not v.get("reachable"):
            crit = name == s.primary
            out.append(Alert(f"node-down:{name}",
                             "critical" if crit else "warning",
                             f"{name} does not answer",
                             f"{name} did not answer a query"
                             + (" and it is the configured primary" if crit else "")))
            continue
        maxc, conns = v.get("max_connections"), v.get("connections")
        if maxc and conns is not None and conns >= th.conn_ratio * maxc:
            out.append(Alert(f"connections:{name}", "warning",
                             f"{name} is near its connection limit",
                             f"{conns} of {maxc} connections are in use"))
    if len(writers) == 1:
        for name in s.expected:
            v = s.nodes.get(name, {})
            if name in writers or not v.get("reachable"):
                continue
            rep = s.replication.get(name)
            if rep is None or rep.get("state") != "streaming":
                out.append(Alert(
                    f"not-streaming:{name}", "critical",
                    f"{name} is not replicating",
                    f"{name} answers but is "
                    + ("not connected to" if rep is None else
                       f"'{rep.get('state')}' on")
                    + f" {writers[0]}. It is falling behind and cannot be "
                      "switched to safely."))
                continue
            over_b = rep["lag_bytes"] > th.lag_bytes
            over_s = rep["lag_seconds"] > th.lag_seconds
            if over_b or over_s:
                out.append(Alert(
                    f"lag:{name}", "warning", f"{name} is lagging",
                    f"{_mb(rep['lag_bytes'])} and {rep['lag_seconds']:.0f}s "
                    f"behind {writers[0]} (limits {_mb(th.lag_bytes)}, "
                    f"{th.lag_seconds:.0f}s)"))
    if len(writers) == 1 and s.sync_wanted and not s.nodes[writers[0]].get("sync"):
        out.append(Alert(
            "sync-off", "critical", "Writes are not protected by a second server",
            "Zero-loss replication is on, but no standby is following "
            f"{writers[0]}. Writes go on without the guarantee until one is back."))
    for name, c in s.copies.items():
        lag = c.get("lag_bytes") or 0
        if c.get("problems"):
            out.append(Alert(f"copy:{name}", "warning",
                             f"The read copy {name} has stopped following",
                             "; ".join(c["problems"])
                             + ". Until it is back, the primary keeps the changes for "
                               "it, which takes disk space."))
        elif lag > max(th.lag_bytes, 0) and not c.get("copying"):
            out.append(Alert(f"copy:{name}", "warning",
                             f"The read copy {name} is behind",
                             f"{_mb(lag)} behind {s.primary} (limit {_mb(th.lag_bytes)})"))
    out += _backup_alerts(s)
    for slot, v in s.slots.items():
        if v.get("wal_status") == "lost":
            out.append(Alert(f"slot-lost:{slot}", "critical",
                             f"Slot {slot} lost its WAL",
                             "The primary removed WAL this slot still needed; "
                             "its replica must be rebuilt."))
            continue
        if v.get("active"):
            continue
        held, limit = v.get("retained_bytes") or 0, v.get("keep_limit")
        if held > th.slot_bytes or (limit and held > 0.8 * limit):
            near = bool(limit and held > 0.8 * limit)
            out.append(Alert(
                f"slot-wal:{slot}", "critical" if near else "warning",
                f"Slot {slot} is holding back WAL",
                f"An inactive slot is keeping {_mb(held)} of WAL on the "
                "primary" + (f", {held * 100 // limit}% of "
                             "max_slot_wal_keep_size; past it the slot is "
                             "invalidated" if limit else
                             "; with no max_slot_wal_keep_size it can fill "
                             "the disk") + ". Bring its replica back or drop "
                "the slot."))
    for name, pct in s.disk.items():
        if pct is None:
            continue
        if pct >= th.disk_crit or pct >= th.disk_warn:
            out.append(Alert(f"disk:{name}",
                             "critical" if pct >= th.disk_crit else "warning",
                             f"{name}'s disk is {pct}% full",
                             f"Limits: warning at {th.disk_warn}%, critical at "
                             f"{th.disk_crit}%."))
    for name, days in s.certs.items():
        if days is None or days > th.cert_warn_days:
            continue
        what = "The cluster CA" if name == "(ca)" else f"{name}'s certificate"
        out.append(Alert(f"cert:{name}",
                         "critical" if days <= th.cert_crit_days else "warning",
                         f"{what} expires in {max(days, 0)} days",
                         "Re-issue it with 'ha-control tls issue' and run the "
                         "provision's tls step (or the setup) again."))
    if s.eol and s.eol.get("eol"):
        today = today or dt.date.today()
        end = dt.date.fromisoformat(s.eol["eol"])
        left = (end - today).days
        if left <= th.eol_warn_days:
            out.append(Alert(
                "eol", "critical" if left < 0 else "warning",
                f"PostgreSQL {s.eol['major']} "
                + ("is past end of life" if left < 0 else
                   f"reaches end of life in {left} days"),
                f"End of life {s.eol['eol']}: no security fixes after it. "
                "The Upgrades page moves it to a newer version."))
    return out


# ---------------------------------------------------------------------------
# Notifications
# ---------------------------------------------------------------------------

class Webhook:
    """POST alert events as JSON, signed with HMAC-SHA256.

    The receiver checks `X-HA-Control-Signature: sha256=<hex>` over
    `<timestamp>.<body>` with the shared secret, and rejects an old
    timestamp, so a captured request cannot be replayed later.
    """

    def __init__(self, url: str, secret: str | None,
                 opener: Callable | None = None) -> None:
        p = urllib.parse.urlparse(url)
        local = p.hostname in ("localhost", "127.0.0.1", "::1")
        if p.scheme != "https" and not (p.scheme == "http" and local):
            raise ValueError("the alert webhook must be an https:// URL")
        if p.username or p.password:
            raise ValueError("put no credentials in the webhook URL; use "
                             "HA_CONTROL_ALERT_WEBHOOK_SECRET")
        self.url = url
        self.secret = secret or ""
        self._open = opener or urllib.request.urlopen

    @classmethod
    def from_env(cls) -> "Webhook | None":
        from . import settings

        url = settings.raw("HA_CONTROL_ALERT_WEBHOOK", "").strip()
        if not url:
            return None
        secret = settings.raw("HA_CONTROL_ALERT_WEBHOOK_SECRET", "")
        path = os.environ.get("HA_CONTROL_ALERT_WEBHOOK_SECRET_FILE", "").strip()
        if not secret and path:
            try:
                with open(path, encoding="utf-8") as fh:
                    secret = fh.read().strip()
            except OSError:
                secret = ""
        return cls(url, secret)

    def headers(self, body: bytes, ts: int) -> dict:
        h = {"Content-Type": "application/json", "User-Agent": "ha-control",
             "X-HA-Control-Timestamp": str(ts)}
        if self.secret:
            mac = hmac.new(self.secret.encode(), f"{ts}.".encode() + body,
                           hashlib.sha256).hexdigest()
            h["X-HA-Control-Signature"] = f"sha256={mac}"
        return h

    def send(self, payload: dict, attempts: int = 3) -> bool:
        body = json.dumps(payload, sort_keys=True).encode()
        for i in range(attempts):
            ts = int(time.time())
            req = urllib.request.Request(self.url, data=body, method="POST",
                                         headers=self.headers(body, ts))
            try:
                with self._open(req, timeout=5) as resp:  # noqa: S310 - checked scheme
                    if 200 <= resp.status < 300:
                        return True
            except Exception:  # noqa: BLE001
                pass
            if i + 1 < attempts:
                time.sleep(2 ** i)
        return False


class Email:
    """Alerts by email, over TLS only.

    Port 465 is TLS from the first byte; any other port has to offer
    STARTTLS, and the certificate is always checked. Without that, the
    login and the alert would cross the network in the clear, so nothing
    is sent.
    """

    def __init__(self, host: str, port: int, sender: str, to: list[str],
                 user: str = "", password: str = "", connect=None) -> None:
        if not host or not sender or not to:
            raise ValueError("email alerts need a server, a sender and a recipient")
        for a in [sender, *to]:
            if not settings_mod._EMAIL_RE.fullmatch(a):  # noqa: SLF001
                raise ValueError(f"{a!r} is not an email address")
        self.host, self.port, self.sender, self.to = host, port, sender, to
        self.user, self.password = user, password
        self._connect = connect or self._smtp
        self.last_error: str | None = None

    @classmethod
    def from_env(cls) -> "Email | None":
        from . import settings

        host = settings.raw("HA_CONTROL_SMTP_HOST", "").strip()
        to = [x.strip() for x in settings.raw("HA_CONTROL_ALERT_EMAIL", "").split(",")
              if x.strip()]
        if not host or not to:
            return None
        user = settings.raw("HA_CONTROL_SMTP_USER", "").strip()
        sender = settings.raw("HA_CONTROL_SMTP_FROM", "").strip() or user
        return cls(host, int(settings.number("HA_CONTROL_SMTP_PORT", 587)), sender, to,
                   user, settings.raw("HA_CONTROL_SMTP_PASSWORD", ""))

    def _smtp(self):
        ctx = ssl.create_default_context()
        if self.port == 465:
            return smtplib.SMTP_SSL(self.host, self.port, timeout=15, context=ctx)
        s = smtplib.SMTP(self.host, self.port, timeout=15)
        try:
            s.starttls(context=ctx)     # raises when it is not offered
        except Exception:
            s.close()
            raise
        return s

    def message(self, payload: dict) -> EmailMessage:
        a = payload.get("alert") or {}
        clean = lambda x: re.sub(r"[\x00-\x1f\x7f]+", " ", str(x or ""))  # noqa: E731
        head = {"firing": "Problem", "resolved": "Solved",
                "test": "Test"}.get(payload.get("event"), "Notice")
        what = clean(a.get("title") or payload.get("message")
                     or payload.get("event") or "HA Control")
        m = EmailMessage()
        m["Subject"] = f"[HA Control] {head}: {what}"[:200]
        m["From"], m["To"] = self.sender, ", ".join(self.to)
        m["Date"] = email.utils.formatdate()
        m["Message-ID"] = email.utils.make_msgid(domain=self.sender.rsplit("@", 1)[1])
        c = payload.get("cluster") or {}
        m.set_content("\n".join(x for x in (
            what, "", clean(a.get("detail")), "",
            f"When: {payload.get('at')}",
            f"Primary: {clean(c.get('primary'))}" if c.get("primary") else "",
            "", "Open the console, Monitoring page, for the details.") if x is not None))
        return m

    def send(self, payload: dict, attempts: int = 3) -> bool:
        msg = self.message(payload)
        for i in range(attempts):
            try:
                with self._connect() as s:
                    if self.user:
                        s.login(self.user, self.password)
                    s.send_message(msg)
                self.last_error = None
                return True
            except Exception as exc:  # noqa: BLE001
                self.last_error = f"{type(exc).__name__}: {exc}"[:200]
            if i + 1 < attempts:
                time.sleep(2 ** i)
        return False


class Fanout:
    """Every configured way to tell somebody."""

    def __init__(self, targets: list) -> None:
        self.targets = targets

    def has(self, kind) -> bool:
        return any(isinstance(x, kind) for x in self.targets)

    def send(self, payload: dict, attempts: int = 3) -> bool:
        # Each on its own: a slow mail server never holds up the webhook.
        res = [False] * len(self.targets)

        def one(i, target):
            res[i] = target.send(payload, attempts=attempts)
        ts = [threading.Thread(target=one, args=(i, x), daemon=True)
              for i, x in enumerate(self.targets)]
        for th in ts:
            th.start()
        for th in ts:
            th.join(90)
        return bool(res) and all(res)

    @classmethod
    def from_env(cls, say=print) -> "Fanout | None":
        out = []
        for kind, what in ((Webhook, "webhook"), (Email, "email")):
            try:
                x = kind.from_env()
            except ValueError as exc:
                say(f"ha-control: alert {what} disabled: {exc}")
                continue
            if x is not None:
                out.append(x)
        return cls(out) if out else None


# ---------------------------------------------------------------------------
# The monitor
# ---------------------------------------------------------------------------

class Monitor:
    """Samples, remembers, evaluates and notifies."""

    def __init__(self, load: Callable[[], Cluster], interval: float = 30.0,
                 history_seconds: float = 24 * 3600,
                 notifier: Webhook | None = None,
                 disk_every: int = 10,
                 sampler: Callable = sample,
                 activity: Callable[[str, str, str], None] | None = None,
                 guard: Callable | None = None,
                 on_sample: Callable | None = None,
                 enrich: Callable | None = None) -> None:
        # enrich(cluster, sample): adds what the backups know.
        self.enrich = enrich
        # on_sample(cluster, sample): automatic failover watches here.
        self.on_sample = on_sample
        # guard(cluster, writers): fences an old primary that came back.
        self.guard = guard
        self.load = load
        self.interval = interval
        self.notifier = notifier
        self.disk_every = max(1, disk_every)
        self.sampler = sampler
        self.activity = activity
        maxlen = max(10, int(history_seconds / max(interval, 1)))
        self.history: collections.deque[Sample] = collections.deque(maxlen=maxlen)
        self.events: collections.deque[dict] = collections.deque(maxlen=200)
        self.firing: dict[str, dict] = {}
        self._pending: dict[str, int] = {}
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._count = 0
        self._last_disk: dict[str, int | None] = {}
        self.thresholds = Thresholds()
        self.last_error: str | None = None

    # -- one round --------------------------------------------------------

    def tick(self) -> Sample | None:
        try:
            cluster = self.load()
        except Exception as exc:  # noqa: BLE001
            self.last_error = f"the topology could not be loaded: {exc}"
            return None
        self.thresholds = Thresholds.from_env(cluster)
        with_disk = self._count % self.disk_every == 0
        self._count += 1
        try:
            s = self.sampler(cluster, with_disk=with_disk)
        except Exception as exc:  # noqa: BLE001
            self.last_error = f"sampling failed: {exc}"
            return None
        self.last_error = None
        if self.guard is not None and cluster.fenced:
            try:
                self.guard(cluster, s.writers())
            except Exception as exc:  # noqa: BLE001
                self.last_error = f"the fencing guard failed: {exc}"
        if self.on_sample is not None:
            try:
                self.on_sample(cluster, s)
            except Exception as exc:  # noqa: BLE001
                self.last_error = f"automatic failover check failed: {exc}"
        if self.enrich is not None:
            try:
                self.enrich(cluster, s)
            except Exception as exc:  # noqa: BLE001
                self.last_error = f"the backup check failed: {exc}"
        if with_disk:
            self._last_disk = dict(s.disk)
        else:
            s.disk = dict(self._last_disk)
        alerts = evaluate(s, self.thresholds)
        with self._lock:
            self.history.append(s)
            transitions = self._update(alerts, s.at)
        for ev in transitions:
            self._notify(ev, cluster)
        return s

    def _update(self, alerts: list[Alert], at: float) -> list[dict]:
        now = {a.id: a for a in alerts}
        out = []
        for aid, a in now.items():
            if aid in self.firing:
                self.firing[aid]["alert"] = a.view()
                self.firing[aid]["last_seen"] = at
                continue
            self._pending[aid] = self._pending.get(aid, 0) + 1
            if self._pending[aid] >= self.thresholds.fire_after:
                self._pending.pop(aid, None)
                self.firing[aid] = {"alert": a.view(), "since": at,
                                    "last_seen": at}
                out.append({"event": "firing", "at": at, "alert": a.view()})
        for aid in list(self._pending):
            if aid not in now:
                self._pending.pop(aid, None)
        for aid in list(self.firing):
            if aid not in now:
                entry = self.firing.pop(aid)
                out.append({"event": "resolved", "at": at,
                            "alert": entry["alert"], "since": entry["since"]})
        self.events.extend(out)
        return out

    def _notify(self, ev: dict, cluster: Cluster) -> None:
        a = ev["alert"]
        if self.activity:
            self.activity("monitor", f"alert {ev['event']} -> {a['id']}",
                          a["severity"] if ev["event"] == "firing" else "ok",
                          a["title"])
        if self.notifier is None:
            return
        payload = {"source": "ha-control", "event": ev["event"],
                   "at": dt.datetime.fromtimestamp(ev["at"], dt.timezone.utc)
                   .strftime("%Y-%m-%dT%H:%M:%SZ"),
                   "cluster": {"primary": cluster.primary,
                               "nodes": [n.name for n in cluster.nodes]},
                   "alert": a}
        threading.Thread(target=self.notifier.send, args=(payload,),
                         daemon=True, name="alert-webhook").start()

    # -- the thread -------------------------------------------------------

    def start(self) -> None:
        def loop() -> None:
            while not self._stop.is_set():
                started = time.monotonic()
                self.tick()
                self._stop.wait(max(1.0, self.interval
                                    - (time.monotonic() - started)))
        threading.Thread(target=loop, daemon=True, name="monitor").start()

    def stop(self) -> None:
        self._stop.set()

    # -- what the API reads ----------------------------------------------

    def latest(self) -> Sample | None:
        with self._lock:
            return self.history[-1] if self.history else None

    def view(self, window: float = 3600, points: int = 120) -> dict:
        with self._lock:
            samples = list(self.history)
            firing = sorted(self.firing.values(),
                            key=lambda e: (e["alert"]["severity"] != "critical",
                                           e["since"]))
            events = list(self.events)[-50:]
        cutoff = time.time() - window
        recent = [s for s in samples if s.at >= cutoff]
        step = max(1, len(recent) // points)
        series: dict[str, list] = {}
        for s in recent[::step]:
            for name, rep in s.replication.items():
                series.setdefault(name, []).append(
                    [round(s.at), rep["lag_bytes"], round(rep["lag_seconds"], 1)])
        last = samples[-1] if samples else None
        return {
            "enabled": True,
            "interval": self.interval,
            "last_sample": last.view() if last else None,
            "firing": firing,
            "events": list(reversed(events)),
            "lag_series": series,
            "thresholds": self.thresholds.view(),
            "webhook": bool(self.notifier is not None
                            and self.notifier.has(Webhook)),
            "email": bool(self.notifier is not None and self.notifier.has(Email)),
            "error": self.last_error,
        }


# ---------------------------------------------------------------------------
# Prometheus
# ---------------------------------------------------------------------------

def _label(v: str) -> str:
    return str(v).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def metrics_text(mon: Monitor) -> str:
    s = mon.latest()
    with mon._lock:  # noqa: SLF001 - same module
        firing = list(mon.firing.values())
    lines: list[str] = []

    def metric(name: str, kind: str, help_: str, rows: list[tuple[dict, float]]):
        lines.append(f"# HELP ha_control_{name} {help_}")
        lines.append(f"# TYPE ha_control_{name} {kind}")
        for labels, value in rows:
            lab = ",".join(f'{k}="{_label(v)}"' for k, v in labels.items())
            lines.append(f"ha_control_{name}{{{lab}}} {value}" if lab
                         else f"ha_control_{name} {value}")

    if s is not None:
        metric("node_up", "gauge", "1 if the node answered a query",
               [({"node": n}, 1 if v.get("reachable") else 0)
                for n, v in s.nodes.items()])
        metric("node_writable", "gauge", "1 if the node accepts writes",
               [({"node": n}, 1 if v.get("writable") else 0)
                for n, v in s.nodes.items()])
        metric("node_connections", "gauge", "client connections",
               [({"node": n}, v["connections"]) for n, v in s.nodes.items()
                if v.get("connections") is not None])
        metric("replication_streaming", "gauge",
               "1 if the replica is streaming from the primary",
               [({"node": n}, 1 if r.get("state") == "streaming" else 0)
                for n, r in s.replication.items()])
        metric("replication_lag_bytes", "gauge", "replay lag in bytes",
               [({"node": n}, r["lag_bytes"]) for n, r in s.replication.items()])
        metric("replication_lag_seconds", "gauge", "replay lag in seconds",
               [({"node": n}, r["lag_seconds"]) for n, r in s.replication.items()])
        metric("slot_active", "gauge", "1 if the replication slot is in use",
               [({"slot": n}, 1 if v.get("active") else 0)
                for n, v in s.slots.items()])
        metric("slot_retained_bytes", "gauge", "WAL the slot holds back",
               [({"slot": n}, v.get("retained_bytes") or 0)
                for n, v in s.slots.items()])
        metric("disk_used_percent", "gauge", "filesystem usage",
               [({"node": n}, p) for n, p in s.disk.items() if p is not None])
        metric("certificate_days_left", "gauge", "days until expiry",
               [({"cert": n}, d) for n, d in s.certs.items() if d is not None])
        metric("last_sample_timestamp_seconds", "gauge",
               "when the last sample was taken", [({}, round(s.at, 3))])
        metric("sample_duration_seconds", "gauge", "how long it took",
               [({}, round(s.duration, 3))])
    by_sev = collections.Counter(e["alert"]["severity"] for e in firing)
    metric("alerts_firing", "gauge", "alerts firing now",
           [({"severity": sev}, by_sev.get(sev, 0))
            for sev in ("critical", "warning")])
    return "\n".join(lines) + "\n"
