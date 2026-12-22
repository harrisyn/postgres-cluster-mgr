"""The SSH credential store, and the shared key.

Every server ends up sharing one key pair. A node that has not been
onboarded yet is reached with an *initial* credential - a password or
a one-time bootstrap private key - and the first connection installs
the shared public key into the node's `authorized_keys`. From then on
the node is reached with the shared key and nothing else.

**Nothing secret lives in the repository.** The store is a
root-owned directory outside the source tree:

    /etc/ha-control/secrets/          HA_CONTROL_SSH_SECRET_DIR
      id_rsa                          the shared private key   0600
      id_rsa.pub                      the shared public key    0644
      initial_<node>.pass             an initial password      0600
      initial_<node>.key              an initial private key   0600
      onboarded/<node>                a marker: the node is on
                                      the shared key

The directory is 0700 and the files are 0600. The store never hands a
private key or a password back to the caller: it reports whether
something is set and what its fingerprint is, and nothing else.

An initial credential is for a node's *first* connection only. In the
default, ephemeral mode it is never kept on disk: the operator
supplies it to the bootstrap request, or has it in an environment
variable or a mounted secret file that the app reads and never copies.
A password is never written to disk at all; a bootstrap *key* has to
be, because ssh can only read a key from a file - it is written to a
temporary file with 0600 permissions, used, and deleted straight
after. In stored mode the console may keep the credential in the
secret directory, and the bootstrap deletes it as soon as the node is
onboarded.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

DEFAULT_SECRET_DIR = "/etc/ha-control/secrets"
SHARED_KEY_NAME = "id_rsa"
ONBOARDED_DIR = "onboarded"


class CredentialError(RuntimeError):
    """The credential store cannot do what was asked."""


def _env_flag(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    return default


def secret_dir() -> Path:
    return Path(os.environ.get("HA_CONTROL_SSH_SECRET_DIR",
                               DEFAULT_SECRET_DIR))


def ephemeral_initial() -> bool:
    """Is an initial credential forbidden from being written to disk?

    On by default: the initial credential is used for one connection
    and then forgotten.
    """
    from . import settings

    return settings.flag("HA_CONTROL_SSH_INITIAL_EPHEMERAL", True)


def public_key_fingerprint(public_key: str | None) -> str | None:
    """The OpenSSH fingerprint of a public key line.

    `ssh-keygen -lf` prints `SHA256:<base64 without padding>`; the
    same value is computed here so the app does not have to shell out
    to describe a key.
    """
    if not public_key:
        return None
    parts = public_key.strip().split()
    if len(parts) < 2:
        return None
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except (ValueError, TypeError):
        return None
    digest = hashlib.sha256(blob).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def looks_like_public_key(value: str) -> bool:
    """Is this a public key we can install?

    Only the key type and the base64 blob are kept; the comment is
    dropped, so nothing an operator typed can end up in a shell
    command.
    """
    parts = (value or "").strip().split()
    if len(parts) < 2:
        return False
    if not parts[0].startswith(("ssh-", "ecdsa-", "sk-")):
        return False
    try:
        base64.b64decode(parts[1], validate=True)
    except (ValueError, TypeError):
        return False
    return True


def normalise_public_key(value: str) -> str:
    """`ssh-ed25519 AAAA... comment` -> `ssh-ed25519 AAAA...`."""
    parts = (value or "").strip().split()
    if len(parts) < 2:
        return (value or "").strip()
    return f"{parts[0]} {parts[1]}"


def looks_like_private_key(value: str) -> bool:
    return "PRIVATE KEY" in (value or "")


def _env_credential(node: str) -> tuple[str, str] | None:
    """The initial credential for a node, from the environment.

    The operator can hand the credential to the app without it ever
    touching the disk:

        HA_CONTROL_INITIAL_CREDENTIAL_PRIMARY_1   one node
        HA_CONTROL_INITIAL_CREDENTIAL             whichever node is
                                                 being onboarded

    The node name is turned into the variable name in upper case, with
    anything that is not a letter or a digit turned into an
    underscore. A value that holds a private key is used as one; any
    other value is a password.
    """
    slug = "".join(c if c.isalnum() else "_" for c in node).upper()
    for name in (f"HA_CONTROL_INITIAL_CREDENTIAL_{slug}",
                 "HA_CONTROL_INITIAL_CREDENTIAL"):
        raw = os.environ.get(name, "")
        if raw:
            value = raw.rstrip("\n")
            kind = "key" if looks_like_private_key(value) else "password"
            return kind, value
    return None


class CredentialStore:
    """The root-owned directory that holds the secrets."""

    def __init__(self, directory: Path | str | None = None) -> None:
        self.dir = Path(directory) if directory else secret_dir()
        self.ephemeral = ephemeral_initial()

    # -- the directory ---------------------------------------------------

    def ensure_dir(self) -> Path:
        try:
            self.dir.mkdir(parents=True, exist_ok=True)
            os.chmod(self.dir, 0o700)
        except OSError as exc:
            raise CredentialError(
                f"the credential directory {self.dir} could not be created "
                f"or secured: {exc}"
            ) from exc
        return self.dir

    def _writable(self) -> Path:
        try:
            self.ensure_dir()
            if not os.access(self.dir, os.W_OK):
                raise CredentialError(
                    f"the credential directory {self.dir} is not writable by "
                    "this process"
                )
        except CredentialError:
            raise
        return self.dir

    # -- the shared key --------------------------------------------------

    @property
    def shared_key_path(self) -> Path:
        return self.dir / SHARED_KEY_NAME

    @property
    def shared_pubkey_path(self) -> Path:
        return self.dir / f"{SHARED_KEY_NAME}.pub"

    def has_shared_key(self) -> bool:
        return (self.shared_key_path.is_file()
                and self.shared_pubkey_path.is_file())

    def read_shared_private_key(self) -> str | None:
        try:
            return self.shared_key_path.read_text(encoding="utf-8")
        except OSError:
            return None

    def read_shared_public_key(self) -> str | None:
        try:
            return self.shared_pubkey_path.read_text(encoding="utf-8")
        except OSError:
            return None

    def shared_fingerprint(self) -> str | None:
        return public_key_fingerprint(self.read_shared_public_key())

    def write_shared_keys(self, private_key: str,
                          public_key: str | None = None) -> str:
        """Store the shared key pair. The private key is never returned.

        When only the private key is given, the public key is derived
        from it with `ssh-keygen -y`.
        """
        if not looks_like_private_key(private_key):
            raise CredentialError(
                "that is not a private key - it should start with "
                "'-----BEGIN OPENSSH PRIVATE KEY-----' or "
                "'-----BEGIN RSA PRIVATE KEY-----'"
            )
        d = self._writable()

        # Derive the public key from a copy, so the store is never left
        # with a private key and no public key.
        if not public_key:
            derived = self._derive_public_key(private_key)
            if not derived:
                raise CredentialError(
                    "the public key could not be derived from that private "
                    "key - paste the public key as well"
                )
            public_key = derived
        if not looks_like_public_key(public_key):
            raise CredentialError(
                "that is not a public key - it should look like "
                "'ssh-ed25519 AAAA...'"
            )

        key_path = d / SHARED_KEY_NAME
        pub_path = d / f"{SHARED_KEY_NAME}.pub"
        # Write the private key with its permissions already set, so
        # it is never briefly world-readable.
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(private_key if private_key.endswith("\n")
                     else private_key + "\n")
        os.chmod(key_path, 0o600)
        pub_path.write_text(normalise_public_key(public_key) + "\n",
                             encoding="utf-8")
        os.chmod(pub_path, 0o644)
        return self.shared_fingerprint() or ""

    def _derive_public_key(self, private_key: str) -> str | None:
        """The public key of a private key, via ssh-keygen."""
        fd, path = tempfile.mkstemp(prefix="ha-control-key-", suffix=".key")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(private_key if private_key.endswith("\n")
                         else private_key + "\n")
            os.chmod(path, 0o600)
            proc = subprocess.run(
                ["ssh-keygen", "-y", "-f", path],
                capture_output=True, text=True, timeout=30,
            )
            if proc.returncode != 0:
                return None
            return proc.stdout.strip()
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            return None
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass

    def generate_shared_key(self) -> str:
        """Generate a new shared key pair with ssh-keygen.

        The pair is written to a temporary name and moved into place, so
        an existing pair is replaced. Writing straight to the final
        name would make ssh-keygen stop and ask whether to overwrite -
        and with no terminal to answer, nothing would happen at all.
        """
        d = self._writable()
        tmp_dir = tempfile.mkdtemp(dir=str(d), prefix=".newkey-")
        tmp_key = Path(tmp_dir) / SHARED_KEY_NAME
        tmp_pub = Path(tmp_dir) / f"{SHARED_KEY_NAME}.pub"
        try:
            try:
                proc = subprocess.run(
                    ["ssh-keygen", "-t", "ed25519", "-N", "", "-q", "-C",
                     "ha-control shared key", "-f", str(tmp_key)],
                    capture_output=True, text=True, timeout=60,
                )
            except FileNotFoundError as exc:
                raise CredentialError(
                    "ssh-keygen is not installed, so a key pair cannot be "
                    "generated. Paste an existing key pair instead."
                ) from exc
            except subprocess.TimeoutExpired as exc:
                raise CredentialError(
                    "ssh-keygen did not finish in time"
                ) from exc
            if proc.returncode != 0:
                raise CredentialError(
                    "ssh-keygen could not create the key pair: "
                    f"{(proc.stderr or proc.stdout or '').strip()[:200]}"
                )
            os.chmod(tmp_key, 0o600)
            os.replace(tmp_key, d / SHARED_KEY_NAME)
            if tmp_pub.exists():
                os.chmod(tmp_pub, 0o644)
                os.replace(tmp_pub, d / f"{SHARED_KEY_NAME}.pub")
            else:
                # ssh-keygen always writes the public key next to the
                # private one. If it did not, derive it.
                derived = self._derive_public_key(str(d / SHARED_KEY_NAME))
                if not derived:
                    raise CredentialError(
                        "the public key could not be derived from the new "
                        "private key"
                    )
                (d / f"{SHARED_KEY_NAME}.pub").write_text(derived + "\n",
                                                           encoding="utf-8")
                os.chmod(d / f"{SHARED_KEY_NAME}.pub", 0o644)
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)
        return self.shared_fingerprint() or ""

    def derive_public_key(self) -> str | None:
        """Derive the public key from the stored private key."""
        if not self.shared_key_path.is_file():
            return None
        try:
            proc = subprocess.run(
                ["ssh-keygen", "-y", "-f", str(self.shared_key_path)],
                capture_output=True, text=True, timeout=30,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return None
        if proc.returncode != 0:
            return None
        return proc.stdout.strip()

    # -- the initial credential -----------------------------------------

    def initial_path(self, node: str) -> Path:
        safe = "".join(c for c in node if c.isalnum() or c in "-_.")
        return self.dir / f"initial_{safe}"

    def read_initial_credential(self, node: str) -> tuple[str, str] | None:
        """The initial credential for a node: `(kind, value)` or None.

        The environment comes first: the operator's own variable is
        the more specific instruction, and it never touches the disk.
        A staged file is the fallback.
        """
        from_env = _env_credential(node)
        if from_env is not None:
            return from_env
        base = self.initial_path(node)
        for suffix, kind in ((".pass", "password"), (".key", "key")):
            path = base.with_suffix(suffix)
            try:
                if path.is_file():
                    return kind, path.read_text(encoding="utf-8").strip()
            except OSError:
                continue
        return None

    def write_initial_credential(self, node: str, kind: str, value: str) -> None:
        """Store an initial credential.

        Refused in the default, ephemeral mode: the initial credential
        is for one connection and is not kept on disk.
        """
        if self.ephemeral:
            raise CredentialError(
                "initial credentials are not stored on disk in this "
                "instance (HA_CONTROL_SSH_INITIAL_EPHEMERAL is on). Supply "
                "the credential to the bootstrap request, or mount it as a "
                "secret file."
            )
        if kind not in ("password", "key"):
            raise CredentialError(
                "the initial credential has to be a password or a key"
            )
        if not value:
            raise CredentialError("the initial credential is empty")
        d = self._writable()
        suffix = ".pass" if kind == "password" else ".key"
        path = self.initial_path(node).with_suffix(suffix)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(value)
        os.chmod(path, 0o600)

    def delete_initial_credential(self, node: str) -> None:
        base = self.initial_path(node)
        for suffix in (".pass", ".key"):
            try:
                base.with_suffix(suffix).unlink(missing_ok=True)
            except OSError:
                pass

    # -- onboarding markers ----------------------------------------------

    def _onboarded_dir(self) -> Path:
        return self.dir / ONBOARDED_DIR

    def is_onboarded(self, node: str) -> bool:
        marker = self._onboarded_dir() / node
        try:
            return marker.is_file()
        except OSError:
            return False

    def mark_onboarded(self, node: str) -> None:
        d = self._onboarded_dir()
        try:
            d.mkdir(parents=True, exist_ok=True)
            os.chmod(d, 0o700)
        except OSError as exc:
            raise CredentialError(
                f"the onboarding marker for {node} could not be written: "
                f"{exc}"
            ) from exc
        marker = d / node
        marker.write_text(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                          encoding="utf-8")
        os.chmod(marker, 0o600)

    def clear_onboarded(self, node: str) -> None:
        try:
            (self._onboarded_dir() / node).unlink(missing_ok=True)
        except OSError:
            pass

    # -- the key to use for a connection ---------------------------------

    # -- servers onboarded by address -------------------------------------

    @property
    def accounts_path(self) -> Path:
        return self.dir / "accounts.json"

    def accounts(self) -> dict:
        """`{"user@host": {"mode", "sudo", "at"}}` - which account on
        which server holds the shared key. Not a secret, but it decides
        what runs as root, so it lives in the 0700 directory."""
        try:
            data = json.loads(self.accounts_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def record_account(self, host: str, user: str, mode: str,
                       sudo: bool) -> None:
        d = self._writable()
        data = self.accounts()
        data[f"{user}@{host}"] = {
            "mode": mode, "sudo": bool(sudo),
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        tmp = d / ".accounts.json.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=1, sort_keys=True)
        os.replace(tmp, self.accounts_path)

    def forget_account(self, host: str, user: str) -> None:
        data = self.accounts()
        if data.pop(f"{user}@{host}", None) is not None:
            d = self._writable()
            tmp = d / ".accounts.json.tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=1, sort_keys=True)
            os.replace(tmp, self.accounts_path)

    def forget_host(self, host: str) -> None:
        """An address that now is, or may become, somebody else's."""
        for key in self.accounts():
            user, _, h = key.partition("@")
            if h == host:
                self.forget_account(host, user)

    def account(self, user: str, host: str) -> dict | None:
        return self.accounts().get(f"{user}@{host}")

    def account_for_host(self, host: str) -> str | None:
        for key in self.accounts():
            u, _, h = key.partition("@")
            if h == host:
                return u
        return None

    def elevates(self, user: str, host: str) -> bool:
        """Do commands for this account run through `sudo -n`?"""
        if user == "root":
            return False
        rec = self.account(user, host)
        return bool(rec and rec.get("sudo"))

    def resolve_key(self, node) -> str | None:
        """The private key to use for an ordinary connection to a node.

        A node that has been onboarded is reached with the shared key
        and nothing else. A node that has not is reached with the key
        its configuration names.
        """
        name = getattr(node, "name", node)
        host = getattr(node, "host", None)
        user = getattr(node, "ssh_user", None)
        if host and user and self.account(str(user), str(host)):
            if not self.has_shared_key():
                raise CredentialError(
                    f"{user}@{host} is onboarded with the shared key, but "
                    "the shared key is not in the credential store any more")
            return str(self.shared_key_path)
        if self.is_onboarded(str(name)):
            if not self.has_shared_key():
                raise CredentialError(
                    f"{name} is onboarded with the shared key, but the "
                    "shared key is not in the credential store any more - "
                    "the node cannot be reached"
                )
            return str(self.shared_key_path)
        return getattr(node, "ssh_key", None)

    # -- what the console is allowed to see ------------------------------

    def state(self, node_names: list[str]) -> dict:
        """The credential state. Never a secret."""
        shared = {
            "set": self.has_shared_key(),
            "fingerprint": self.shared_fingerprint(),
            "public_key": self.read_shared_public_key(),
            "ephemeral_initial": self.ephemeral,
        }
        nodes = []
        for item in node_names:
            # A name, or a node: a node also counts as onboarded when its
            # account on its server holds the shared key (serveraccess).
            name = str(getattr(item, "name", item))
            host = getattr(item, "host", None)
            user = getattr(item, "ssh_user", None)
            by_account = bool(host and user and self.account(str(user),
                                                             str(host)))
            initial = self.read_initial_credential(name)
            nodes.append({
                "name": name,
                "onboarded": self.is_onboarded(name) or by_account,
                "initial_credential": "set" if initial else "not set",
                "initial_kind": initial[0] if initial else None,
            })
        return {"shared": shared, "nodes": nodes}


def get_store() -> CredentialStore:
    """The process-wide store."""
    return CredentialStore()


def resolve_key(node) -> str | None:
    """The private key for an ordinary connection to a node."""
    return get_store().resolve_key(node)


def quote_public_key(public_key: str) -> str:
    """A public key, quoted for a remote shell."""
    return shlex.quote(normalise_public_key(public_key))


# ---------------------------------------------------------------------------
# An uploaded private key
# ---------------------------------------------------------------------------

# Larger than any real private key file (an RSA 16384 key is ~12 KiB),
# small enough that a pasted file cannot be used to fill memory.
MAX_PRIVATE_KEY_BYTES = 32 * 1024
MIN_RSA_BITS = 2048


class ParsedKey:
    """A validated private key, re-encoded without a passphrase.

    `private_openssh` is the key in OpenSSH format, unencrypted: it is
    what goes into the vault (encrypted there) and what ssh reads for
    the one connection. It is never returned by the API, never logged,
    and `__repr__` leaves it out.
    """

    __slots__ = ("private_openssh", "public_key", "fingerprint", "kind",
                 "bits")

    def __init__(self, private_openssh: bytes, public_key: str,
                 fingerprint: str, kind: str, bits: int | None) -> None:
        self.private_openssh = private_openssh
        self.public_key = public_key
        self.fingerprint = fingerprint
        self.kind = kind
        self.bits = bits

    def __repr__(self) -> str:  # never the key itself
        return f"<ParsedKey {self.kind} {self.fingerprint}>"

    def view(self) -> dict:
        return {"type": self.kind, "bits": self.bits,
                "fingerprint": self.fingerprint,
                "public_key": self.public_key}


def parse_private_key(text: str | bytes,
                      passphrase: str | None = None) -> ParsedKey:
    """Parse, check and normalise an uploaded private key.

    Accepts the OpenSSH format and PEM (PKCS#1, PKCS#8, SEC1), with or
    without a passphrase. The passphrase is used to open the key here,
    once, and is not kept: the key is re-encoded unencrypted and the
    *vault* encrypts it from then on, so nothing has to remember the
    passphrase and nothing can leak it later.

    Refused: anything that is not a private key, DSA (broken), RSA
    under 2048 bits, and a key that needs a passphrase none was given
    for (the error says so, without echoing anything).
    """
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import (dsa, ec, ed25519,
                                                           rsa)

    raw = text.encode("utf-8") if isinstance(text, str) else bytes(text)
    if len(raw) > MAX_PRIVATE_KEY_BYTES:
        raise CredentialError("that file is too large to be a private key")
    raw = raw.replace(b"\r\n", b"\n").strip() + b"\n"
    if b"PRIVATE KEY" not in raw:
        if raw.startswith((b"ssh-", b"ecdsa-", b"sk-")):
            raise CredentialError(
                "that is a public key. Upload the private key - the file "
                "without .pub - so the control plane can sign in with it")
        if b"PuTTY-User-Key-File" in raw:
            raise CredentialError(
                "that is a PuTTY .ppk key. Export it in OpenSSH format "
                "(PuTTYgen: Conversions > Export OpenSSH key) and upload "
                "that")
        raise CredentialError(
            "that is not a private key - it should start with "
            "'-----BEGIN OPENSSH PRIVATE KEY-----' or "
            "'-----BEGIN ... PRIVATE KEY-----'")
    pw = passphrase.encode("utf-8") if passphrase else None
    loader = (serialization.load_ssh_private_key
              if b"OPENSSH PRIVATE KEY" in raw
              else serialization.load_pem_private_key)
    try:
        key = loader(raw, password=pw)
    except TypeError as exc:
        msg = str(exc).lower()
        if pw is None and ("encrypted" in msg or "protected" in msg):
            raise CredentialError(
                "that key is protected by a passphrase. Enter the "
                "passphrase to unlock it; it is used once here and never "
                "stored") from None
        if pw is not None and "not encrypted" in msg:
            # A passphrase for a key that has none: harmless, use it as is.
            return parse_private_key(raw, None)
        raise CredentialError("that private key could not be read") from None
    except ValueError as exc:
        if pw is not None:
            raise CredentialError(
                "the key could not be unlocked - the passphrase is wrong, "
                "or the file is damaged") from None
        raise CredentialError(
            "that private key could not be read - the file may be "
            "damaged or in a format that is not supported") from None
    except Exception:  # noqa: BLE001 - never leak parser internals
        raise CredentialError("that private key could not be read") from None

    bits = None
    if isinstance(key, ed25519.Ed25519PrivateKey):
        kind = "ed25519"
    elif isinstance(key, ec.EllipticCurvePrivateKey):
        kind = f"ecdsa-{key.curve.name}"
        bits = key.curve.key_size
    elif isinstance(key, rsa.RSAPrivateKey):
        kind = "rsa"
        bits = key.key_size
        if bits < MIN_RSA_BITS:
            raise CredentialError(
                f"that RSA key is {bits} bits; {MIN_RSA_BITS} is the "
                "minimum. Generate an ed25519 key instead")
    elif isinstance(key, dsa.DSAPrivateKey):
        raise CredentialError(
            "DSA keys are broken and OpenSSH no longer accepts them. Use "
            "an ed25519 key")
    else:
        raise CredentialError("that key type is not supported")

    private = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.OpenSSH,
        encryption_algorithm=serialization.NoEncryption())
    public = key.public_key().public_bytes(
        encoding=serialization.Encoding.OpenSSH,
        format=serialization.PublicFormat.OpenSSH).decode("ascii")
    return ParsedKey(private, normalise_public_key(public),
                     public_key_fingerprint(public) or "", kind, bits)
