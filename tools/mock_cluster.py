"""Run the control plane against a simulated cluster.

This is a development tool. It is not part of the package and it is
not copied into the image - it exists so the UI can be exercised
without a live PostgreSQL cluster, and so the blocked states (no SSH to
the primary, `wal_log_hints` off) can be seen on purpose.

    HA_CONTROL_CONFIG=tools/mock-cluster.yaml \\
    HA_CONTROL_UI_PASSWORD=... \\
    python tools/mock_cluster.py

The simulated cluster matches the real one: a primary at 10.1.0.3 that
the app cannot reach over SSH, a streaming replica at 10.1.0.4, and a
pgdog pooler that follows the primary.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ha_control import transport as t  # noqa: E402

PRIMARY_HOST = "10.1.0.3"
REPLICA_HOST = "10.1.0.4"
POOLER_HOST = "10.1.0.4"

# Set MOCK_SSH_OK=1 to pretend the app can reach the primary over SSH.
# The switch plan then renders instead of being blocked, which is how
# the dry-run preview and the typed confirmation are exercised.
SSH_OK = os.environ.get("MOCK_SSH_OK", "").strip().lower() in (
    "1", "true", "yes", "on")

DATABASES = ("appdb", "postgres")

SSH_DENIED = (
    "root@10.1.0.3: Permission denied (publickey).\r\n"
)


def _host_of(dsn: str) -> str:
    for part in dsn.split():
        if part.startswith("host="):
            return part.split("=", 1)[1]
    return ""


def _is_pooler(dsn: str) -> bool:
    return POOLER_HOST in dsn and "pgdog_admin" in dsn


def _rows(columns, rows):
    return t.SQLResult(columns, [tuple(r) for r in rows])


def fake_query(dsn: str, sql: str, timeout: int = 30):
    """Stand in for psql."""
    host = _host_of(dsn)
    flat = " ".join(sql.split()).lower()

    if _is_pooler(dsn):
        if "show pools" in flat:
            return _rows(
                ["pool_id", "database", "user", "host", "port", "mode",
                 "role", "replication", "state"],
                [
                    (1, "appdb", "app", PRIMARY_HOST, 5432, "transaction",
                     "primary", "1", "idle"),
                    (1, "appdb", "app", REPLICA_HOST, 5432, "transaction",
                     "replica", "1", "idle"),
                ],
            )
        return _rows(["?column?"], [("1",)])

    if "pg_stat_replication" in flat:
        return _rows(
            ["application_name", "lag_bytes", "lag_seconds"],
            [("standby-1", "4096", "0.21")],
        )
    if "pg_is_in_recovery" in flat:
        return _rows(["pg_is_in_recovery"],
                     [("f" if host == PRIMARY_HOST else "t",)])
    if "server_version" in flat:
        return _rows(["server_version"], [("17.7",)])
    if "wal_log_hints" in flat:
        return _rows(["wal_log_hints"], [("off",)])
    if "data_checksums" in flat:
        return _rows(["data_checksums"], [("f",)])
    if "default_transaction_read_only" in flat:
        return _rows(["default_transaction_read_only"], [("off",)])
    if "pg_last_wal_replay_lsn" in flat:
        return _rows(["pg_last_wal_replay_lsn"], [("0/16B3748",)])
    if "pg_last_wal_receive_lsn" in flat:
        return _rows(["pg_last_wal_receive_lsn"], [("0/16B37D0",)])
    if "pg_current_wal_lsn" in flat:
        return _rows(["pg_current_wal_lsn"], [("0/16B37D0",)])
    if "pg_database" in flat:
        return _rows(["datname"], [(d,) for d in DATABASES])
    return _rows(["?column?"], [("1",)])


def fake_scalar(dsn: str, sql: str, timeout: int = 30):
    return fake_query(dsn, sql, timeout).scalar()


def fake_execute(dsn: str, sql: str, timeout: int = 60) -> str:
    fake_query(dsn, sql, timeout)
    return ""


def fake_try_query(dsn: str, sql: str, timeout: int = 30):
    try:
        return fake_query(dsn, sql, timeout)
    except Exception:  # noqa: BLE001
        return None


def fake_ssh_exec(host: str, command: str, user: str = "root",
                  key: str | None = None, timeout: int = 60,
                  check: bool = True):
    """The primary refuses every SSH connection - that is the point."""
    if host == PRIMARY_HOST and not SSH_OK:
        res = t.SSHResult("", SSH_DENIED, 255)
        if check:
            raise t.SSHError(
                f"command failed on {host} (rc=255): {SSH_DENIED.strip()}"
            )
        return res
    return t.SSHResult("/var/lib/postgresql/17/main/postgresql.auto.conf",
                       "", 0)


def fake_ssh_reachable(host: str, user: str = "root",
                       key: str | None = None, timeout: int = 8) -> bool:
    if host == PRIMARY_HOST:
        return SSH_OK
    return True


def main() -> None:
    t.query = fake_query
    t.scalar = fake_scalar
    t.execute = fake_execute
    t.try_query = fake_try_query
    t.ssh_exec = fake_ssh_exec
    t.ssh_reachable = fake_ssh_reachable

    from ha_control import api
    api.t = t  # the module the API reached for the transport

    print("mock cluster: primary-1 at 10.1.0.3 (SSH refused), "
          "standby-1 at 10.1.0.4, pgdog at 10.1.0.4:6545", flush=True)
    api.serve()


if __name__ == "__main__":
    main()
