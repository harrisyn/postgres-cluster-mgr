"""PostgreSQL release information: what is current, what is supported.

The table below is a snapshot of https://www.postgresql.org/versions.json
taken on 2026-12-08. `refresh()` fetches the live file (HTTPS, short
timeout, strictly parsed) when the control plane can reach it, and the
snapshot is used otherwise - an air-gapped control plane still gets an
answer, just one that may be a few minor releases old.
"""
from __future__ import annotations

import datetime as dt
import json
import threading
import time
import urllib.request
from dataclasses import dataclass

VERSIONS_URL = "https://www.postgresql.org/versions.json"
SNAPSHOT_DATE = "2026-12-08"

# major: (latest minor, end of life)
SNAPSHOT: dict[int, tuple[int, str]] = {
    13: (23, "2025-11-13"),
    14: (25, "2026-11-12"),
    15: (20, "2027-11-11"),
    16: (16, "2028-11-09"),
    17: (12, "2029-11-08"),
    18: (7, "2030-11-14"),
    19: (0, "2031-11-19"),
}

_lock = threading.Lock()
_live: dict = {"table": None, "at": 0.0, "source": "snapshot"}
TTL = 24 * 3600


@dataclass
class Assessment:
    major: int
    minor: int
    latest_minor: int | None
    latest_major: int
    eol: str | None
    supported: bool
    source: str

    @property
    def minors_behind(self) -> int | None:
        if self.latest_minor is None:
            return None
        return max(0, self.latest_minor - self.minor)

    @property
    def majors_behind(self) -> int:
        return max(0, self.latest_major - self.major)

    def summary(self) -> str:
        parts = [f"PostgreSQL {self.major}.{self.minor}"]
        if self.minors_behind:
            parts.append(f"{self.minors_behind} minor release(s) behind "
                         f"{self.major}.{self.latest_minor}")
        if self.majors_behind:
            parts.append(f"{self.majors_behind} major version(s) behind "
                         f"{self.latest_major}")
        if not self.supported:
            parts.append(f"past end of life ({self.eol}): no more security fixes")
        elif self.eol:
            parts.append(f"supported until {self.eol}")
        return "; ".join(parts)

    def view(self) -> dict:
        return {"major": self.major, "minor": self.minor,
                "latest_minor": self.latest_minor,
                "latest_major": self.latest_major, "eol": self.eol,
                "supported": self.supported,
                "minors_behind": self.minors_behind,
                "majors_behind": self.majors_behind,
                "summary": self.summary(), "source": self.source}


def parse(raw: str) -> dict[int, tuple[int, str]]:
    """The live file, strictly: anything unexpected is rejected."""
    data = json.loads(raw)
    if not isinstance(data, list):
        raise ValueError("versions.json is not a list")
    out: dict[int, tuple[int, str]] = {}
    for e in data:
        major = int(str(e["major"]).split(".")[0])
        if major < 10:  # 9.x used two-part majors; not managed here
            continue
        minor = int(e["latestMinor"])
        eol = str(e["eolDate"])
        dt.date.fromisoformat(eol)
        out[major] = (minor, eol)
    if not out:
        raise ValueError("versions.json has no usable entries")
    return out


def refresh(timeout: float = 5.0) -> str:
    """Fetch the live table if it is stale. Returns its source."""
    with _lock:
        if _live["table"] and time.time() - _live["at"] < TTL:
            return _live["source"]
    try:
        req = urllib.request.Request(VERSIONS_URL,
                                     headers={"User-Agent": "ha-control"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - fixed https URL
            table = parse(resp.read(256 * 1024).decode())
        source = "postgresql.org"
    except Exception:  # noqa: BLE001
        table, source = None, f"snapshot of {SNAPSHOT_DATE}"
    with _lock:
        _live.update(table=table, at=time.time(), source=source)
    return source


def table() -> tuple[dict[int, tuple[int, str]], str]:
    with _lock:
        if _live["table"]:
            return _live["table"], _live["source"]
    return SNAPSHOT, f"snapshot of {SNAPSHOT_DATE}"


def supported_majors(today: dt.date | None = None) -> list[int]:
    today = today or dt.date.today()
    tab, _ = table()
    return sorted(m for m, (_, eol) in tab.items()
                  if dt.date.fromisoformat(eol) > today)


def assess(server_version_num: int, today: dt.date | None = None) -> Assessment:
    """Where a running server stands. `server_version_num` is what
    `SHOW server_version_num` returns, e.g. 160004 for 16.4."""
    n = int(server_version_num)
    major, minor = n // 10000, n % 10000
    today = today or dt.date.today()
    tab, source = table()
    latest_major = max(m for m, (_, eol) in tab.items())
    latest_minor, eol = tab.get(major, (None, None))
    supported = bool(eol) and dt.date.fromisoformat(eol) > today
    return Assessment(major, minor, latest_minor, latest_major, eol,
                      supported, source)
