"""Secrets kept in the encrypted store.

The node store (`ha_control/store.py`) is an AES-256-GCM ciphertext on
disk. A secret kept there is encrypted a second time, on its own:

    secrets(name, nonce, ciphertext, meta)
    ciphertext = AES-256-GCM(vault key, nonce, plaintext, aad=name)

The vault key is derived from the store key with HKDF under its own
label, so a decrypted copy of the database (a debugger, a core dump of
the SQLite page cache) still does not hold a secret in the clear, and
a ciphertext cannot be moved to another name: the name is the
associated data, and decryption under another name fails.

What the vault never does:

- hand a secret back through the API: the console only ever sees the
  `meta` (a fingerprint, a type, when it was set);
- write a secret to a log or an error message;
- keep a decrypted secret on disk. A private key that ssh has to read
  from a file is written to a private 0700 directory (in memory, under
  /dev/shm, when there is one) with 0600 permissions, for one
  connection, and removed straight afterwards (`temp_key_file`).
"""
from __future__ import annotations

import contextlib
import json
import os
import shutil
import tempfile
import time
from pathlib import Path
from typing import Iterator

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import store as store_mod

_NONCE = 12


class VaultError(RuntimeError):
    """A secret cannot be stored or read."""


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _store() -> store_mod.Store:
    st = store_mod.get_store()
    if st is None:
        raise VaultError(
            "secrets are only kept in the encrypted store, and no store is "
            "configured. Set HA_CONTROL_STORE and HA_CONTROL_STORE_KEY."
        )
    return st


def available() -> bool:
    return store_mod.get_store() is not None


def put(name: str, value: bytes | str, meta: dict | None = None,
        store: store_mod.Store | None = None) -> None:
    """Encrypt and keep a secret under `name`."""
    st = store or _store()
    plain = value.encode("utf-8") if isinstance(value, str) else bytes(value)
    if not plain:
        raise VaultError("refusing to store an empty secret")
    key = st.vault_key()
    nonce = os.urandom(_NONCE)
    blob = AESGCM(key).encrypt(nonce, plain, name.encode("utf-8"))
    meta_json = json.dumps(meta or {}, sort_keys=True)

    def write(conn):
        conn.execute(
            "INSERT INTO secrets (name, nonce, ciphertext, meta, updated_at) "
            "VALUES (?, ?, ?, ?, ?) ON CONFLICT(name) DO UPDATE SET "
            "nonce = excluded.nonce, ciphertext = excluded.ciphertext, "
            "meta = excluded.meta, updated_at = excluded.updated_at",
            (name, nonce, blob, meta_json, _now()))

    st.transaction(write)


def get(name: str, store: store_mod.Store | None = None) -> bytes | None:
    """The decrypted secret, or None when there is none."""
    st = store or _store()
    row = st.read(lambda c: c.execute(
        "SELECT nonce, ciphertext FROM secrets WHERE name = ?",
        (name,)).fetchone())
    if row is None:
        return None
    try:
        return AESGCM(st.vault_key()).decrypt(bytes(row[0]), bytes(row[1]),
                                              name.encode("utf-8"))
    except InvalidTag as exc:
        raise VaultError(
            f"the secret {name!r} could not be decrypted - it was tampered "
            "with or moved") from exc


def get_text(name: str, store: store_mod.Store | None = None) -> str | None:
    raw = get(name, store)
    return raw.decode("utf-8") if raw is not None else None


def meta(name: str, store: store_mod.Store | None = None) -> dict | None:
    """What is known about a secret, without the secret."""
    st = store or _store()
    row = st.read(lambda c: c.execute(
        "SELECT meta, updated_at FROM secrets WHERE name = ?",
        (name,)).fetchone())
    if row is None:
        return None
    out = json.loads(row[0] or "{}")
    out["updated_at"] = row[1]
    return out


def names(prefix: str = "", store: store_mod.Store | None = None) -> list[str]:
    st = store or _store()
    rows = st.read(lambda c: c.execute(
        "SELECT name FROM secrets WHERE name LIKE ? ESCAPE '\\' ORDER BY name",
        (prefix.replace("\\", "\\\\").replace("%", "\\%")
         .replace("_", "\\_") + "%",)).fetchall())
    return [r[0] for r in rows]


def delete(name: str, store: store_mod.Store | None = None) -> bool:
    st = store or _store()
    return bool(st.transaction(lambda c: c.execute(
        "DELETE FROM secrets WHERE name = ?", (name,)).rowcount))


# ---------------------------------------------------------------------------
# A private key, on disk for one connection
# ---------------------------------------------------------------------------


def _private_dir() -> str:
    """A 0700 directory for a key that ssh has to read from a file.

    /dev/shm is memory: nothing is ever written to a disk. Where it is
    missing or not writable, the system temp directory is used.
    """
    base = "/dev/shm" if os.path.isdir("/dev/shm") and os.access(
        "/dev/shm", os.W_OK) else None
    d = tempfile.mkdtemp(prefix="ha-control-", dir=base)
    os.chmod(d, 0o700)
    return d


@contextlib.contextmanager
def temp_key_file(private_key: bytes | str) -> Iterator[str]:
    """Write a private key to a 0600 file, yield its path, then remove it.

    The file is overwritten with zeros before it is unlinked. On a
    memory file system that is belt and braces; on a disk it is the
    best that can be done from user space.
    """
    data = (private_key.encode("utf-8") if isinstance(private_key, str)
            else bytes(private_key))
    if not data.endswith(b"\n"):
        data += b"\n"
    d = _private_dir()
    path = os.path.join(d, "key")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        yield path
    finally:
        try:
            size = os.path.getsize(path)
            with open(path, "r+b") as fh:
                fh.write(b"\0" * size)
                fh.flush()
                os.fsync(fh.fileno())
        except OSError:
            pass
        shutil.rmtree(d, ignore_errors=True)


def cleanup_stale(max_age: float = 3600) -> None:
    """Remove key directories a crashed process left behind."""
    for base in ("/dev/shm", tempfile.gettempdir()):
        try:
            for p in Path(base).glob("ha-control-*"):
                try:
                    if time.time() - p.stat().st_mtime <= max_age:
                        continue
                    if p.is_dir():
                        shutil.rmtree(p, ignore_errors=True)
                    elif p.name.startswith(("ha-control-bootstrap-",
                                            "ha-control-key-")):
                        p.unlink(missing_ok=True)   # a stray key file
                except OSError:
                    continue
        except OSError:
            continue
