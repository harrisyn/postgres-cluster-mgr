"""The encrypted node store.

The node definitions - who the servers are, where they are, how the app
reaches them - used to live in `cluster.yaml`, which the compose mounts
**read-only** into the container. That made them impossible to change
from the console: an IP that moved, a port that changed, a node that
had to be taken out of the cluster. The operator had to edit a file on
the host and hope the deployment picked it up.

They live in an SQLite database now, and the console owns them.

**The whole store is encrypted.** The database file on disk is an
AES-256-GCM ciphertext; the plaintext database only ever exists in
memory. The key comes from the environment (`HA_CONTROL_STORE_KEY`, or
a mounted file), never from the file itself.

    header:  magic "HACONF\\x01" | salt (16) | nonce (12)
    body:    AES-256-GCM(plaintext SQLite bytes), magic as the AAD

The key is derived from the passphrase with PBKDF2-HMAC-SHA256 and the
salt from the header, so the same passphrase always opens the same
file. The derivation is done once per process and cached - it is
deliberately slow, and the app reads the store on every request.

`cluster.yaml` is not thrown away: it is the **seed**. The first time
the app starts with a store configured, the seed is imported into it
and the seed file stays exactly where it is, read-only.

Besides the topology the store keeps the console's settings
(`ha_control/settings.py`) and a table of secrets - uploaded SSH login
keys, the session key, webhook and metrics tokens - each encrypted a
second time under a key derived from the store key
(`ha_control/vault.py`). Saving the topology never touches them.

A fresh install has no `cluster.yaml`: the store then starts with an
empty topology, and Setup adds the first server.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
import threading
import time
from pathlib import Path
from typing import Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import Cluster, LogicalCopy, Node, Pooler

DEFAULT_STORE_PATH = "/var/lib/ha-control/cluster.db.enc"
SCHEMA_VERSION = "1"

_MAGIC = b"HACONF\x01"
_SALT_LEN = 16
_NONCE_LEN = 12
_PBKDF2_ROUNDS = 600_000

_LOCK = threading.RLock()


class StoreError(RuntimeError):
    """The node store cannot be read or written."""


# ---------------------------------------------------------------------------
# The key
# ---------------------------------------------------------------------------


def store_path() -> Path | None:
    """Where the store lives, or None when the store is not in use.

    The store is opt-in: without `HA_CONTROL_STORE` the YAML file stays
    the source of truth, which is what the CLI and the tests use.
    """
    raw = os.environ.get("HA_CONTROL_STORE", "").strip()
    if not raw:
        return None
    return Path(raw)


def store_passphrase() -> str | None:
    """The passphrase the store is encrypted with.

    It comes from the environment or from a mounted file. There is no
    default: a store without a key cannot be opened, and that is on
    purpose.
    """
    raw = os.environ.get("HA_CONTROL_STORE_KEY", "")
    if raw.strip():
        return raw.strip()
    path = os.environ.get("HA_CONTROL_STORE_KEY_FILE", "").strip()
    if path:
        try:
            return Path(path).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise StoreError(
                f"the store key file {path} could not be read: {exc}"
            ) from exc
    return None


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256", passphrase.encode("utf-8"), salt, _PBKDF2_ROUNDS, 32
    )


# ---------------------------------------------------------------------------
# The store
# ---------------------------------------------------------------------------


class Store:
    """The encrypted SQLite node store."""

    def __init__(self, path: str | Path | None = None,
                 passphrase: str | None = None) -> None:
        self.path = Path(path) if path else (store_path() or
                                              Path(DEFAULT_STORE_PATH))
        self._passphrase = passphrase
        self._salt: bytes | None = None
        self._key: tuple[str, bytes] | None = None

    # -- the key ---------------------------------------------------------

    def passphrase(self) -> str:
        if self._passphrase is None:
            self._passphrase = store_passphrase()
        if not self._passphrase:
            raise StoreError(
                "the node store is encrypted, but no key was given. Set "
                "HA_CONTROL_STORE_KEY, or HA_CONTROL_STORE_KEY_FILE to a "
                "mounted file. The app refuses to fall back to an "
                "unencrypted topology."
            )
        return self._passphrase

    def _salt_bytes(self) -> bytes:
        if self._salt is not None:
            return self._salt
        if self.path.exists():
            data = self.path.read_bytes()
            if not data.startswith(_MAGIC):
                raise StoreError(
                    f"{self.path} is not an encrypted node store - it does "
                    "not start with the expected header"
                )
            end = len(_MAGIC) + _SALT_LEN
            if len(data) < end:
                raise StoreError(f"{self.path} is truncated")
            self._salt = data[len(_MAGIC):end]
        else:
            self._salt = os.urandom(_SALT_LEN)
        return self._salt

    def _key_bytes(self, salt: bytes) -> bytes:
        if self._key and self._key[0] == salt.hex():
            return self._key[1]
        key = _derive_key(self.passphrase(), salt)
        self._key = (salt.hex(), key)
        return key

    # -- encryption ------------------------------------------------------

    def _encrypt(self, plain: bytes) -> bytes:
        salt = self._salt_bytes()
        nonce = os.urandom(_NONCE_LEN)
        key = self._key_bytes(salt)
        body = AESGCM(key).encrypt(nonce, plain, _MAGIC)
        return _MAGIC + salt + nonce + body

    def _decrypt(self, blob: bytes) -> bytes:
        if not blob.startswith(_MAGIC):
            raise StoreError(
                f"{self.path} is not an encrypted node store - it does not "
                "start with the expected header"
            )
        end_salt = len(_MAGIC) + _SALT_LEN
        end_nonce = end_salt + _NONCE_LEN
        if len(blob) < end_nonce:
            raise StoreError(f"{self.path} is truncated")
        salt = blob[len(_MAGIC):end_salt]
        nonce = blob[end_salt:end_nonce]
        key = self._key_bytes(salt)
        try:
            return AESGCM(key).decrypt(nonce, blob[end_nonce:], _MAGIC)
        except InvalidTag as exc:
            raise StoreError(
                f"{self.path} could not be decrypted. The key is wrong, or "
                "the file has been tampered with."
            ) from exc

    def _write(self, plain: bytes) -> None:
        """Write the store, atomically and with tight permissions."""
        blob = self._encrypt(plain)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=str(self.path.parent),
                                    prefix=".cluster-", suffix=".enc")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(blob)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    # -- the database ----------------------------------------------------

    @staticmethod
    def _schema(conn: sqlite3.Connection) -> None:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS nodes (
                name TEXT PRIMARY KEY,
                host TEXT NOT NULL,
                port INTEGER NOT NULL DEFAULT 5432,
                public_host TEXT,
                ssh_user TEXT NOT NULL DEFAULT 'root',
                ssh_key TEXT,
                superuser TEXT NOT NULL DEFAULT 'postgres',
                admin_user TEXT,
                service TEXT,
                process_name TEXT NOT NULL DEFAULT 'postgres',
                databases TEXT NOT NULL DEFAULT '[]',
                allowed_roles TEXT NOT NULL DEFAULT '["replica"]',
                position INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS pooler (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                name TEXT NOT NULL,
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                admin_db TEXT NOT NULL,
                admin_user TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1
            );
            """
        )
        Store._extra_schema(conn)

    @staticmethod
    def _extra_schema(conn: sqlite3.Connection) -> None:
        """The tables that are not the topology.

        `settings` holds the console's settings (plain values; a secret
        setting lives in `secrets`). `secrets` holds values that are
        encrypted a second time, each under its own nonce and bound to
        its name (see `ha_control/vault.py`), so the plaintext of a
        secret is not even in the decrypted database. Saving the
        topology never touches either table.
        """
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS secrets (
                name TEXT PRIMARY KEY,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                meta TEXT NOT NULL DEFAULT '{}',
                updated_at TEXT NOT NULL DEFAULT ''
            );
            """
        )

    def _connect(self, plain: bytes | None = None) -> sqlite3.Connection:
        conn = sqlite3.connect(":memory:")
        if plain is not None:
            conn.deserialize(plain)
        else:
            self._schema(conn)
        self._migrate(conn)
        return conn

    @staticmethod
    def _migrate(conn: sqlite3.Connection) -> None:
        # Columns added after the first release. A store written by an
        # older version gets them, with the value it implied.
        cols = {r[1] for r in conn.execute("PRAGMA table_info(nodes)")}
        if "pg_cluster" not in cols:
            conn.execute("ALTER TABLE nodes ADD COLUMN pg_cluster TEXT "
                         "NOT NULL DEFAULT 'main'")
        if "mesh_ip" not in cols:
            conn.execute("ALTER TABLE nodes ADD COLUMN mesh_ip TEXT")
        if "network" not in cols:
            conn.execute("ALTER TABLE nodes ADD COLUMN network TEXT")
        if "runtime" not in cols:
            conn.execute("ALTER TABLE nodes ADD COLUMN runtime TEXT")
        for col in ("private_ip", "private_net"):
            if col not in cols:
                conn.execute(f"ALTER TABLE nodes ADD COLUMN {col} TEXT")
        pcols = {r[1] for r in conn.execute("PRAGMA table_info(pooler)")}
        if pcols and "managed" not in pcols:
            # NULL: an older store did not record it (pgdog.is_managed).
            conn.execute("ALTER TABLE pooler ADD COLUMN managed INTEGER")
        pcols = {r[1] for r in conn.execute("PRAGMA table_info(pooler)")}
        if pcols and "tls" not in pcols:
            conn.execute("ALTER TABLE pooler ADD COLUMN tls TEXT")
        Store._extra_schema(conn)

    def _cluster_from(self, conn: sqlite3.Connection) -> Cluster:
        meta = {k: v for k, v in conn.execute(
            "SELECT key, value FROM meta")}
        nodes = []
        for row in conn.execute(
            "SELECT name, host, port, public_host, ssh_user, ssh_key, "
            "superuser, admin_user, service, process_name, databases, "
            "allowed_roles, pg_cluster, mesh_ip, network, runtime, "
            "private_ip, private_net FROM nodes "
            "ORDER BY position, name"
        ):
            (name, host, port, public_host, ssh_user, ssh_key, superuser,
             admin_user, service, process_name, databases,
             allowed_roles, pg_cluster, mesh_ip, network, runtime,
             private_ip, private_net) = row
            nodes.append(Node(
                name=name,
                host=host,
                port=int(port),
                public_host=public_host,
                ssh_user=ssh_user,
                ssh_key=ssh_key,
                superuser=superuser,
                admin_user=admin_user,
                service=service,
                process_name=process_name,
                databases=json.loads(databases or "[]"),
                allowed_roles=json.loads(allowed_roles or '["replica"]'),
                pg_cluster=pg_cluster or "main",
                mesh_ip=mesh_ip or None,
                network=network or None,
                runtime=runtime or None,
                private_ip=private_ip or None,
                private_net=private_net or None,
            ))
        pooler = None
        row = conn.execute(
            "SELECT name, host, port, admin_db, admin_user, enabled, managed, "
            "tls FROM pooler WHERE id = 1"
        ).fetchone()
        if row:
            pooler = Pooler(
                name=row[0], host=row[1], port=int(row[2]),
                admin_db=row[3], admin_user=row[4], enabled=bool(row[5]),
                managed=None if row[6] is None else bool(row[6]),
                tls=row[7] or None,
            )
        return Cluster(
            primary=meta.get("primary", ""),
            nodes=nodes,
            pooler=pooler,
            max_lag_bytes=int(meta.get("max_lag_bytes", 16 * 1024 * 1024)),
            backup_dir=meta.get("backup_dir", "/var/backups/ha-control"),
            sslmode=meta.get("tls_sslmode") or "prefer",
            ssl_root_cert=meta.get("tls_root_cert") or None,
            pg_version=int(meta["pg_version"]) if meta.get("pg_version") else None,
            control_cidrs=json.loads(meta.get("control_cidrs") or "[]"),
            app_cidrs=json.loads(meta.get("app_cidrs") or "[]"),
            logical=[LogicalCopy.from_dict(d)
                     for d in json.loads(meta.get("logical") or "[]")],
            mesh=json.loads(meta.get("mesh") or "{}"),
            fenced=json.loads(meta.get("fenced") or "[]"),
            auto_failover=json.loads(meta.get("auto_failover") or "{}"),
            backup=json.loads(meta.get("backup") or "{}"),
            sync=json.loads(meta.get("sync") or "{}"),
            setup=json.loads(meta.get("setup") or "{}"),
            upgrade=json.loads(meta.get("upgrade") or "{}"),
            cloud=json.loads(meta.get("cloud") or "{}"),
            name=meta.get("cluster_name") or "",
        )

    def _write_cluster(self, conn: sqlite3.Connection,
                       cluster: Cluster) -> None:
        conn.execute("DELETE FROM nodes")
        conn.execute("DELETE FROM pooler")
        conn.execute("DELETE FROM meta")
        conn.executemany(
            "INSERT INTO meta (key, value) VALUES (?, ?)",
            [
                ("schema_version", SCHEMA_VERSION),
                ("primary", cluster.primary),
                ("max_lag_bytes", str(cluster.max_lag_bytes)),
                ("backup_dir", cluster.backup_dir),
                ("tls_sslmode", cluster.sslmode),
                ("tls_root_cert", cluster.ssl_root_cert or ""),
                ("pg_version", str(cluster.pg_version or "")),
                ("control_cidrs", json.dumps(list(cluster.control_cidrs))),
                ("app_cidrs", json.dumps(list(cluster.app_cidrs))),
                ("logical", json.dumps([lc.view() for lc in cluster.logical])),
                ("mesh", json.dumps(cluster.mesh or {})),
                ("fenced", json.dumps(list(cluster.fenced or []))),
                ("auto_failover", json.dumps(cluster.auto_failover or {})),
                ("backup", json.dumps(cluster.backup or {})),
                ("sync", json.dumps(cluster.sync or {})),
                ("setup", json.dumps(cluster.setup or {})),
                ("upgrade", json.dumps(cluster.upgrade or {})),
                ("cloud", json.dumps(cluster.cloud or {})),
                ("cluster_name", cluster.name or ""),
                ("updated_at", time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                             time.gmtime())),
            ],
        )
        rows = []
        for position, n in enumerate(cluster.nodes):
            rows.append((
                n.name, n.host, n.port, n.public_host, n.ssh_user, n.ssh_key,
                n.superuser, n.admin_user, n.service, n.process_name,
                json.dumps(n.databases), json.dumps(n.allowed_roles),
                position,
                time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                n.pg_cluster or "main", n.mesh_ip, n.network, n.runtime,
                n.private_ip, n.private_net,
            ))
        conn.executemany(
            "INSERT INTO nodes (name, host, port, public_host, ssh_user, "
            "ssh_key, superuser, admin_user, service, process_name, "
            "databases, allowed_roles, position, updated_at, pg_cluster, "
            "mesh_ip, network, runtime, private_ip, private_net) VALUES ("
            + ", ".join("?" * 20) + ")",
            rows)
        if cluster.pooler:
            conn.execute(
                "INSERT INTO pooler (id, name, host, port, admin_db, "
                "admin_user, enabled, managed, tls) "
                "VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)",
                (cluster.pooler.name, cluster.pooler.host,
                 cluster.pooler.port, cluster.pooler.admin_db,
                 cluster.pooler.admin_user,
                 1 if cluster.pooler.enabled else 0,
                 None if cluster.pooler.managed is None
                 else int(cluster.pooler.managed),
                 cluster.pooler.tls or None),
            )
        conn.commit()

    # -- the operations --------------------------------------------------

    def exists(self) -> bool:
        return self.path.is_file()

    def load(self) -> Cluster:
        """The topology, decrypted."""
        if not self.path.is_file():
            raise StoreError(
                f"the node store {self.path} does not exist. It is seeded "
                "from the configuration file the first time the app starts."
            )
        plain = self._decrypt(self.path.read_bytes())
        conn = self._connect(plain)
        try:
            return self._cluster_from(conn)
        finally:
            conn.close()

    def save(self, cluster: Cluster) -> None:
        """Write the topology, encrypted.

        The settings and the secrets already in the store are kept: the
        topology tables are rewritten inside the existing database
        rather than a fresh one.
        """
        with _LOCK:
            conn = self._open()
            try:
                self._write_cluster(conn, cluster)
                plain = conn.serialize()
            finally:
                conn.close()
            self._write(plain)

    def _open(self) -> sqlite3.Connection:
        """The decrypted database, or a new empty one."""
        if self.path.is_file():
            return self._connect(self._decrypt(self.path.read_bytes()))
        return self._connect()

    def transaction(self, fn: Callable[[sqlite3.Connection], object]):
        """Run `fn` against the decrypted database and write it back.

        Used for the settings and the secrets. A store that does not
        exist yet is seeded first - from `cluster.yaml` when there is
        one, so a secret written early never hides the seed - and with
        an empty topology otherwise.
        """
        with _LOCK:
            if not self.path.is_file():
                self.seed_if_missing()
            conn = self._open()
            try:
                out = fn(conn)
                conn.commit()
                plain = conn.serialize()
            finally:
                conn.close()
            self._write(plain)
            return out

    def read(self, fn: Callable[[sqlite3.Connection], object]):
        """Run a read-only `fn` against the decrypted database."""
        if not self.path.is_file():
            conn = self._connect()
        else:
            conn = self._connect(self._decrypt(self.path.read_bytes()))
        try:
            return fn(conn)
        finally:
            conn.close()

    def vault_key(self) -> bytes:
        """The key the secrets table is encrypted with.

        Derived from the store key (HKDF, its own label), so a secret
        is encrypted twice: once inside the database, and again with
        the database itself.
        """
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF

        base = self._key_bytes(self._salt_bytes())
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                    info=b"ha-control vault v1").derive(base)

    def mutate(self, fn: Callable[[Cluster], None]) -> Cluster:
        """Change the topology under the lock.

        The cluster is read, the function changes it, it is validated,
        and it is written back - all without another writer getting in
        between. If the change would leave an unusable topology, nothing
        is written.
        """
        with _LOCK:
            cluster = self.load()
            fn(cluster)
            cluster.validate()
            self.save(cluster)
            return cluster

    def import_yaml(self, path: str | Path) -> Cluster:
        """Seed the store from a configuration file.

        This is what happens the first time the app starts with a store
        configured: the read-only file becomes the seed, and the store
        becomes the live topology from then on.
        """
        from . import config as cfg

        with _LOCK:
            cluster = cfg.load_yaml(path)
            self.save(cluster)
            return cluster

    def seed_if_missing(self, path: str | Path | None = None) -> bool:
        """Create the store if it does not exist yet.

        From the seed file when there is one. A fresh install has no
        `cluster.yaml`, and that is fine: the store starts with an
        empty topology and the first server is added in Setup.
        """
        if self.exists():
            return False
        seed = Path(path or cfg_seed_path())
        if seed.is_file():
            self.import_yaml(seed)
        else:
            self.save(empty_cluster())
        return True


def empty_cluster() -> Cluster:
    """The topology of a fresh install: no servers yet."""
    return Cluster(primary="", nodes=[])


def cfg_seed_path() -> Path:
    from . import config as cfg

    return cfg.DEFAULT_CONFIG_PATH


# ---------------------------------------------------------------------------
# The process-wide store
# ---------------------------------------------------------------------------


# One store per (path, passphrase) per process. The key derivation is
# deliberately slow - PBKDF2 with 600 000 rounds - and the store is
# read on every request, so the derived key has to be kept.
_STORE_CACHE: dict[tuple[str, str], "Store"] = {}


def get_store() -> Store | None:
    """The store, or None when the YAML file is still the source of truth.

    A store that is configured but has no key *and* nothing to open yet
    is not used: the seed file stays the source of truth until the
    operator sets a key. That is what makes the upgrade safe - setting
    `HA_CONTROL_STORE` alone changes nothing until there is a key to
    encrypt with.
    """
    path = store_path()
    if path is None:
        return None
    passphrase = store_passphrase()
    if not passphrase and not Path(path).is_file():
        return None
    cache_key = (str(path), passphrase or "")
    store = _STORE_CACHE.get(cache_key)
    if store is None:
        store = Store(path, passphrase=passphrase)
        _STORE_CACHE[cache_key] = store
    return store


def load_cluster() -> Cluster | None:
    store = get_store()
    if store is None:
        return None
    return store.load()


def save_cluster(cluster: Cluster) -> None:
    store = get_store()
    if store is None:
        raise StoreError("the node store is not configured")
    with _LOCK:
        store.save(cluster)
