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

**Modes**

- default - the primary refuses every SSH connection. The switch is
  blocked and the primary shows up as unreachable in the server status.
- `MOCK_SSH_OK=1` - the app can reach the primary over SSH. The switch
  plan renders instead of being blocked, which is how the dry-run
  preview and the typed confirmation are exercised.
- `MOCK_BOOTSTRAP=1` - the primary accepts *only* an initial credential
  (a password, or the one-time key in `MOCK_INITIAL_KEY_FILE`) and,
  once the shared key has been installed into its `authorized_keys`,
  only the shared key. This is the credential bootstrap flow.

The server status is simulated too: disk, memory, the PostgreSQL
state and the log.
"""
from __future__ import annotations

import os
import re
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

# Set MOCK_BOOTSTRAP=1 to run the credential bootstrap: the primary is
# only reachable with the initial credential, and afterwards only with
# the shared key.
BOOTSTRAP = os.environ.get("MOCK_BOOTSTRAP", "").strip().lower() in (
    "1", "true", "yes", "on")

# Set MOCK_STORE=1 to run with the encrypted node store, so the console
# edits the topology instead of reading it from the seed file.
STORE = os.environ.get("MOCK_STORE", "").strip().lower() in (
    "1", "true", "yes", "on")

# The initial credential the simulated primary accepts.
INITIAL_PASSWORD = os.environ.get("MOCK_INITIAL_PASSWORD",
                                   "demo-initial-password")
# An optional one-time bootstrap key, as a path to a private key file.
INITIAL_KEY_FILE = os.environ.get("MOCK_INITIAL_KEY_FILE", "").strip()

DATABASES = ("appdb", "postgres")

SSH_DENIED = (
    "root@10.1.0.3: Permission denied (publickey).\r\n"
)

# The public key that has been installed on a node, per host. The
# bootstrap flow writes it; the rollback flow takes it away again.
_INSTALLED: dict[str, str] = {}

# The simulated server readings.
DISK_LINE = ("/dev/vda1         51475068 12345678  37000000  26% /")
MEM_LINE = "16384000 8192000"
PG_LOG_PATH = "/var/log/postgresql/postgresql-17-main.log"
AUTO_CONF_PATH = "/var/lib/postgresql/17/main/postgresql.auto.conf"

LOG_LINES = [
    "2026-12-07 09:12:01 UTC [12] LOG:  database system is ready to accept "
    "connections",
    "2026-12-07 09:12:04 UTC [14] LOG:  checkpoint starting: time",
    "2026-12-07 09:12:04 UTC [14] LOG:  checkpoint complete: wrote 42 "
    "buffers (0.3%); 0 WAL file(s) added, 0 recycled",
    "2026-12-07 09:14:22 UTC [16] LOG:  connection received: "
    "host=app-01 port=51422",
    "2026-12-07 09:14:22 UTC [16] LOG:  connection authorized: user=app "
    "database=appdb",
    "2026-12-07 09:14:26 UTC [16] WARNING:  password authentication failed "
    'for user "app"',
    "2026-12-07 09:16:11 UTC [19] LOG:  replication user password=hunter2 "
    "reconnecting",
    "2026-12-07 09:16:44 UTC [20] LOG:  restore command: "
    'psql "postgresql://app:s3cr3t@10.1.0.3:5432/appdb"',
    "2026-12-07 09:17:02 UTC [21] LOG:  automatic vacuum of table "
    '"appdb.public.orders": index scans: 1',
]

# The log lines a containerised node would show.
DOCKER_LOG_LINES = [
    "postgres | LOG:  database system is ready to accept connections",
    "postgres | LOG:  received fast shutdown request",
    "postgres | LOG:  database system is shut down",
]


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
    if "pg_current_logfile" in flat:
        return _rows(["pg_current_logfile"], [(PG_LOG_PATH,)])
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


# ---------------------------------------------------------------------------
# The simulated SSH surface
# ---------------------------------------------------------------------------


def _secret_dir() -> Path:
    return Path(os.environ.get("HA_CONTROL_SSH_SECRET_DIR",
                               "/etc/ha-control/secrets"))


def _shared_key_path() -> str:
    return str(_secret_dir() / "id_rsa")


def _shared_pubkey() -> str:
    try:
        return (_secret_dir() / "id_rsa.pub").read_text(
            encoding="utf-8").strip()
    except OSError:
        return ""


def _normalise_key(key: str) -> str:
    """A public key without its comment.

    The app installs the key type and the blob, and drops the comment,
    so the comparison has to be made the same way.
    """
    parts = (key or "").strip().split()
    return " ".join(parts[:2]) if len(parts) >= 2 else (key or "").strip()


def _read_key(path: str | None) -> str:
    if not path:
        return ""
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _accepted(host: str, key: str | None, password: str | None) -> bool:
    """Would the simulated host accept this connection?"""
    if host != PRIMARY_HOST:
        # The replica answers over SSH the whole time.
        return True
    if SSH_OK:
        return True
    if not BOOTSTRAP:
        return False
    # The bootstrap mode: the primary accepts the initial credential,
    # and the shared key once it has been installed.
    if password:
        return password == INITIAL_PASSWORD
    if key:
        if key == _shared_key_path():
            installed = _INSTALLED.get(host)
            return (bool(installed)
                    and installed == _normalise_key(_shared_pubkey()))
        if INITIAL_KEY_FILE and _read_key(key) == _read_key(INITIAL_KEY_FILE):
            return True
    return False


def _denied(host: str) -> t.SSHResult:
    return t.SSHResult("", SSH_DENIED, 255)


def _install_public_key(host: str, command: str) -> None:
    """Record the public key the install script put into authorized_keys."""
    match = re.search(r"(ssh-[A-Za-z0-9-]+ [A-Za-z0-9+/=]+)", command)
    if match:
        _INSTALLED[host] = match.group(1)


def _server_command(command: str) -> t.SSHResult:
    """What the simulated server answers for a read-only command."""
    flat = " ".join(command.split())

    if "df -Pk" in flat:
        return t.SSHResult(DISK_LINE + "\n", "", 0)
    if "meminfo" in flat:
        return t.SSHResult(MEM_LINE + "\n", "", 0)
    if "pgrep -x postgres" in flat:
        return t.SSHResult("running\n", "", 0)
    if "docker ps" in flat:
        return t.SSHResult("pg_replica\n", "", 0)
    if "docker logs" in flat:
        return t.SSHResult("\n".join(DOCKER_LOG_LINES) + "\n", "", 0)
    if "journalctl" in flat:
        return t.SSHResult("\n".join(LOG_LINES) + "\n", "", 0)
    if "tail -n" in flat:
        return t.SSHResult("\n".join(LOG_LINES) + "\n", "", 0)
    if "test -f" in flat and "postgresql.auto.conf" in flat:
        return t.SSHResult(AUTO_CONF_PATH + "\n", "", 0)
    # Everything else - the switch commands - answers with the config
    # path, which is what the previous mock did.
    return t.SSHResult(AUTO_CONF_PATH + "\n", "", 0)


def fake_ssh_exec(host: str, command: str, user: str = "root",
                  key: str | None = None, timeout: int = 60,
                  check: bool = True, password: str | None = None):
    """The simulated SSH server."""
    accepted = _accepted(host, key, password)
    if not accepted:
        res = _denied(host)
        if check:
            raise t.SSHError(
                f"command failed on {host} (rc=255): {SSH_DENIED.strip()}"
            )
        return res

    # The install of the shared public key.
    if "grep -qxF" in command and "authorized_keys" in command:
        _install_public_key(host, command)
        return t.SSHResult("", "", 0)
    # The rollback: the node goes back to the way it was.
    if "authorized_keys.ha-control.bak" in command and "rm -f" in command:
        _INSTALLED.pop(host, None)
        return t.SSHResult("", "", 0)

    return _server_command(command)


def fake_ssh_reachable(host: str, user: str = "root",
                       key: str | None = None, timeout: int = 8,
                       password: str | None = None) -> bool:
    return _accepted(host, key, password)


def main() -> None:
    t.query = fake_query
    t.scalar = fake_scalar
    t.execute = fake_execute
    t.try_query = fake_try_query
    t.ssh_exec = fake_ssh_exec
    t.ssh_reachable = fake_ssh_reachable

    from ha_control import api
    api.t = t  # the module the API reached for the transport

    if STORE:
        # The console edits the topology in the encrypted store.
        store_dir = os.environ.get("MOCK_STORE_DIR", "/tmp/ha-control-store")
        os.makedirs(store_dir, exist_ok=True)
        os.environ["HA_CONTROL_STORE"] = f"{store_dir}/cluster.db.enc"
        os.environ.setdefault("HA_CONTROL_STORE_KEY", "mock-store-key")

        from ha_control import store as store_mod

        store = store_mod.get_store()
        if store is not None and store.seed_if_missing():
            print(f"mock cluster: seeded the node store {store.path}", flush=True)

    if BOOTSTRAP:
        print("mock cluster: primary-1 at 10.1.0.3 needs an initial "
              "credential, standby-1 at 10.1.0.4, pgdog at 10.1.0.4:6545",
              flush=True)
    elif SSH_OK:
        print("mock cluster: primary-1 at 10.1.0.3 (SSH reachable), "
              "standby-1 at 10.1.0.4, pgdog at 10.1.0.4:6545", flush=True)
    else:
        print("mock cluster: primary-1 at 10.1.0.3 (SSH refused), "
              "standby-1 at 10.1.0.4, pgdog at 10.1.0.4:6545", flush=True)
    api.serve()


if __name__ == "__main__":
    main()
