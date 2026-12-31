"""Small encrypted databases next to the store: history and the audit log.

The topology store is decrypted, changed and written back on every
change, which suits a few kilobytes of configuration. The performance
history and the audit log grow, and are written all the time, so each
has a file of its own, with the same encryption (AES-256-GCM under a
key derived from the store key) and the same atomic replace.

The database is held in memory and written out by `flush`. Without a
store configured it still works, but only until the process stops, and
`durable` says so.
"""
from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path

from . import store as store_mod

AUDIT_KEEP = 10_000
HISTORY_DAYS = 30


class SealedDB:
    """An in-memory SQLite database with an encrypted copy on disk."""

    def __init__(self, name: str, schema: str,
                 store: store_mod.Store | None = None) -> None:
        self.lock = threading.RLock()
        self.error: str | None = None
        self._file: store_mod.Store | None = None
        st = store or store_mod.get_store()
        self.conn = sqlite3.connect(":memory:", check_same_thread=False)
        if st is not None:
            f = store_mod.Store(Path(st.path).with_name(name), st.passphrase())
            if f.path.is_file():
                try:
                    self.conn.deserialize(f._decrypt(f.path.read_bytes()))  # noqa: SLF001
                except store_mod.StoreError as exc:
                    # A wrong key or a damaged file. Never overwrite it:
                    # set it aside and start again, and say so.
                    aside = f.path.with_name(f"{name}.unreadable-{int(time.time())}")
                    f.path.rename(aside)
                    f = store_mod.Store(f.path, st.passphrase())
                    self.error = f"{exc} It was kept as {aside.name}."
            self._file = f
        self.conn.executescript(schema)
        self.conn.commit()

    @property
    def durable(self) -> bool:
        return self._file is not None

    def write(self, fn, flush: bool = True):
        with self.lock:
            out = fn(self.conn)
            self.conn.commit()
            if flush:
                self.flush()
            return out

    def read(self, sql: str, args=()) -> list[tuple]:
        with self.lock:
            return self.conn.execute(sql, args).fetchall()

    def flush(self) -> None:
        if self._file is None:
            return
        with self.lock:
            try:
                self._file._write(self.conn.serialize())  # noqa: SLF001
            except OSError as exc:
                self.error = f"could not be saved: {exc}"


AUDIT_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    outcome TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
"""

PERF_SCHEMA = """
CREATE TABLE IF NOT EXISTS query_text (
    qid TEXT NOT NULL, db TEXT NOT NULL, text TEXT NOT NULL,
    PRIMARY KEY (qid, db)
);
CREATE TABLE IF NOT EXISTS query_hour (
    hour INTEGER NOT NULL, qid TEXT NOT NULL, db TEXT NOT NULL,
    calls INTEGER NOT NULL, ms REAL NOT NULL, rows INTEGER NOT NULL,
    PRIMARY KEY (hour, qid, db)
);
CREATE TABLE IF NOT EXISTS db_point (
    at INTEGER NOT NULL, db TEXT NOT NULL,
    xacts REAL NOT NULL, calls REAL, ms REAL,
    hit REAL, size INTEGER, connections INTEGER,
    PRIMARY KEY (at, db)
);
CREATE TABLE IF NOT EXISTS index_seen (
    db TEXT NOT NULL, oid INTEGER NOT NULL, at REAL NOT NULL,
    PRIMARY KEY (db, oid)
);
"""


BACKUP_SCHEMA = """
CREATE TABLE IF NOT EXISTS note (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


# What an audit entry is about, from how its action starts. The first
# match counts; whatever is left is a change to the cluster.
_KINDS = (
    ("alerts", ("alert",)),
    ("access", ("sign-", "terminal", "command", "logs ->", "password", "rotate",
                "app login", "ssh key", "shared key", "shared ssh key", "key ",
                "uploaded key", "install shared key", "bootstrap", "pgdog admin login",
                "mesh key", "credential", "connect ->")),
    ("performance", ("query ", "add an index", "index the link", "drop ",
                     "remove the broken index", "vacuum ", "clean up ", "refresh the statistics",
                     "give postgresql more", "recommendation", "1 recommendation")),
    ("backups", ("backup",)),
    ("settings", ("settings",)),
    ("setup", ("setup", "primary chosen", "discover", "node ", "pooler", "cloud",
               "firewall")),
)
KINDS = ("alerts", "changes", "performance", "access", "setup", "backups", "settings")


def audit_kind(action: str) -> str:
    a = action.lower()
    for kind, starts in _KINDS:
        if a.startswith(starts):
            return kind
    head = a.split(" ", 1)
    if len(head) == 2 and head[0].isdigit() and head[1].startswith("recommendation"):
        return "performance"
    return "changes"


def audit_result(outcome: str) -> str:
    """good, bad (did not work, or a critical alert) or note."""
    if outcome == "ok":
        return "good"
    return "bad" if outcome in ("failed", "critical") else "note"


def audit_db() -> SealedDB:
    return SealedDB("audit.db.enc", AUDIT_SCHEMA)


def perf_db() -> SealedDB:
    return SealedDB("history.db.enc", PERF_SCHEMA)


def backup_db() -> SealedDB:
    return SealedDB("backups.db.enc", BACKUP_SCHEMA)
