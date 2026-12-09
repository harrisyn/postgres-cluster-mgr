"""Authentication and session handling for the management UI.

Every credential comes from the environment. Nothing about a credential
is ever written to `cluster.yaml`, to a URL, to a log line or to the
browser.

    HA_CONTROL_UI_USERNAME        the operator name (default "admin")
    HA_CONTROL_UI_PASSWORD        the password, in plain text
    HA_CONTROL_UI_PASSWORD_HASH   pbkdf2_sha256$<iters>$<salt>$<hash>
    HA_CONTROL_UI_PASSWORD_FILE   a file holding either of the two above
    HA_CONTROL_UI_SESSION_SECRET  HMAC key that signs the session cookie
    HA_CONTROL_UI_SESSION_TTL     session lifetime in seconds (3600)
    HA_CONTROL_UI_SECURE_COOKIE   force the Secure cookie flag on/off
    HA_CONTROL_UI_MAX_ATTEMPTS    failed sign-ins before a lockout (5)
    HA_CONTROL_UI_LOCKOUT_SECONDS how long a lockout lasts (900)

**Fail closed.** If no credential is configured the management API
answers `503` and refuses every management view and action. It never
falls back to anonymous access. `/healthz` is unaffected - the container
healthcheck must keep working whatever the UI is doing.

The session cookie holds a random identifier. The identifier is stored
server-side and the cookie is signed with an HMAC, so a stolen cookie
cannot be forged and a restart (which changes the in-memory store)
invalidates every session.

Passwords are compared with `hmac.compare_digest`, and a password that
is configured in plain text is never echoed back - not in the API, not
in an error message and not in a log line.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

SESSION_COOKIE = "ha_control_session"
DEFAULT_USERNAME = "admin"
DEFAULT_TTL = 3600
DEFAULT_MAX_ATTEMPTS = 5
DEFAULT_LOCKOUT = 900
PBKDF2_ROUNDS = 240_000

# A password shorter than this is accepted but reported loudly: it is
# a management plane that can promote a primary.
MIN_PASSWORD_LENGTH = 12


class AuthError(RuntimeError):
    """Something about the request was not acceptable."""


class NotConfigured(AuthError):
    """No credential is configured, so the UI cannot be opened at all."""


class NotAuthenticated(AuthError):
    """There is no valid session."""


class CsrfError(AuthError):
    """The CSRF token is missing or does not match the session."""


class RateLimited(AuthError):
    """Too many failed sign-in attempts."""

    def __init__(self, message: str, retry_after: int) -> None:
        super().__init__(message)
        self.retry_after = retry_after


@dataclass
class AuthConfig:
    """The credential configuration, read once from the environment."""

    username: str = DEFAULT_USERNAME
    password: str | None = None
    password_hash: str | None = None
    session_secret: bytes = b""
    session_ttl: int = DEFAULT_TTL
    secure_cookie: bool | None = None
    max_attempts: int = DEFAULT_MAX_ATTEMPTS
    lockout_seconds: int = DEFAULT_LOCKOUT
    warnings: list[str] = field(default_factory=list)

    @property
    def configured(self) -> bool:
        return bool(self.password or self.password_hash)

    @property
    def secret_key(self) -> bytes:
        return self.session_secret


def _env_int(name: str, default: int) -> int:
    """The environment, then the Settings page, then the default."""
    from . import settings

    raw = settings.raw(name, "").strip()
    if not raw:
        return default
    try:
        return int(float(raw))
    except ValueError:
        return default


def _env_bool(name: str) -> bool | None:
    raw = os.environ.get(name, "").strip().lower()
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    return None


def hash_password(password: str, rounds: int = PBKDF2_ROUNDS) -> str:
    """Hash a password into the format `HA_CONTROL_UI_PASSWORD_HASH` takes."""
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, rounds)
    return f"pbkdf2_sha256${rounds}${salt.hex()}${dk.hex()}"


def verify_hash(password: str, encoded: str) -> bool:
    """Check a password against a `pbkdf2_sha256$...` hash."""
    try:
        algo, rounds_s, salt_hex, hash_hex = encoded.split("$")
    except ValueError:
        return False
    if algo != "pbkdf2_sha256":
        return False
    try:
        rounds = int(rounds_s)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
    except ValueError:
        return False
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, rounds)
    return hmac.compare_digest(dk, expected)


def load_config() -> AuthConfig:
    """Read the credential configuration from the environment."""
    cfg = AuthConfig(
        username=os.environ.get("HA_CONTROL_UI_USERNAME", "").strip()
        or DEFAULT_USERNAME,
        session_ttl=max(60, _env_int("HA_CONTROL_UI_SESSION_TTL", DEFAULT_TTL)),
        secure_cookie=_env_bool("HA_CONTROL_UI_SECURE_COOKIE"),
        max_attempts=max(1, _env_int("HA_CONTROL_UI_MAX_ATTEMPTS",
                                     DEFAULT_MAX_ATTEMPTS)),
        lockout_seconds=max(1, _env_int("HA_CONTROL_UI_LOCKOUT_SECONDS",
                                        DEFAULT_LOCKOUT)),
    )

    # The password may come from a file - a mounted secret is better
    # than an environment variable on a system where either is visible
    # to other processes.
    raw = os.environ.get("HA_CONTROL_UI_PASSWORD", "")
    hashed = os.environ.get("HA_CONTROL_UI_PASSWORD_HASH", "")
    path = os.environ.get("HA_CONTROL_UI_PASSWORD_FILE", "").strip()
    if path:
        try:
            content = Path(path).read_text(encoding="utf-8").strip()
        except OSError as exc:
            cfg.warnings.append(
                f"HA_CONTROL_UI_PASSWORD_FILE could not be read: {exc}"
            )
        else:
            if content.startswith("pbkdf2_sha256$"):
                hashed = hashed or content
            else:
                raw = raw or content

    if raw:
        cfg.password = raw
        if len(raw) < MIN_PASSWORD_LENGTH:
            cfg.warnings.append(
                "the configured UI password is shorter than "
                f"{MIN_PASSWORD_LENGTH} characters - it should be, this "
                "console can promote a primary"
            )
    if hashed:
        cfg.password_hash = hashed

    # The environment, else a key generated once and kept in the vault,
    # so a restart no longer signs every operator out.
    from . import settings

    secret = settings.session_secret()
    if secret:
        cfg.session_secret = secret
    else:
        cfg.session_secret = secrets.token_bytes(32)
        cfg.warnings.append(
            "HA_CONTROL_UI_SESSION_SECRET is not set - a random key is used "
            "for this process, so every restart signs every operator out"
        )

    if not cfg.configured:
        cfg.warnings.append(
            "no UI credential is configured (set HA_CONTROL_UI_PASSWORD, "
            "HA_CONTROL_UI_PASSWORD_HASH or HA_CONTROL_UI_PASSWORD_FILE) - "
            "the management API stays closed"
        )
    return cfg


@dataclass
class Session:
    """One signed-in (or not yet signed-in) browser session."""

    sid: str
    csrf: str
    username: str | None = None
    created: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    authenticated: bool = False


class SessionStore:
    """The server-side session table.

    Sessions live in memory only. A restart signs everybody out, which
    is the safe direction: an old cookie cannot be replayed against a
    fresh process.
    """

    def __init__(self, secret: bytes, ttl: int = DEFAULT_TTL,
                 max_sessions: int = 512) -> None:
        self._secret = secret
        self._ttl = ttl
        self._max = max_sessions
        self._sessions: dict[str, Session] = {}
        self._lock = threading.Lock()

    # -- signing ---------------------------------------------------------

    def _sign(self, sid: str) -> str:
        mac = hmac.new(self._secret, sid.encode(), hashlib.sha256).digest()
        return base64.urlsafe_b64encode(mac).decode().rstrip("=")

    def cookie_value(self, sid: str) -> str:
        return f"{sid}.{self._sign(sid)}"

    def parse_cookie(self, value: str) -> str | None:
        """Return the session id if the cookie is authentic, else None."""
        if not value or "." not in value:
            return None
        sid, _, signature = value.rpartition(".")
        if not hmac.compare_digest(signature, self._sign(sid)):
            return None
        return sid

    # -- lifecycle -------------------------------------------------------

    def create(self, username: str | None = None) -> Session:
        """Create a session. With a username it is already signed in."""
        sess = Session(
            sid=secrets.token_urlsafe(32),
            csrf=secrets.token_urlsafe(24),
            username=username,
            authenticated=username is not None,
        )
        with self._lock:
            self._sessions[sess.sid] = sess
            # An anonymous session is created for every visitor, so the
            # table has to be bounded: the oldest one goes when the
            # table is full.
            while len(self._sessions) > self._max:
                oldest = min(self._sessions.values(), key=lambda s: s.created)
                self._sessions.pop(oldest.sid, None)
        return sess

    def rotate(self, sess: Session, username: str) -> Session:
        """Sign a session in, with a fresh id.

        A new id on sign-in closes the session-fixation hole: an id that
        was planted in the browser before the sign-in is worthless
        afterwards.
        """
        with self._lock:
            self._sessions.pop(sess.sid, None)
            new = Session(
                sid=secrets.token_urlsafe(32),
                csrf=secrets.token_urlsafe(24),
                username=username,
            )
            self._sessions[new.sid] = new
        return new

    def get(self, sid: str | None) -> Session | None:
        """Look a session up, if it exists and has not expired."""
        if not sid:
            return None
        with self._lock:
            sess = self._sessions.get(sid)
            if sess is None:
                return None
            if time.time() - sess.last_seen > self._ttl:
                self._sessions.pop(sid, None)
                return None
            sess.last_seen = time.time()
            return sess

    def destroy(self, sid: str) -> None:
        with self._lock:
            self._sessions.pop(sid, None)

    def count(self) -> int:
        with self._lock:
            return len(self._sessions)


class RateLimiter:
    """A crude lockout for failed sign-in attempts.

    Keyed on the client address and the username together, so one
    operator hammering a wrong password does not lock out the others,
    and one address guessing many usernames does not get a free pass.
    """

    def __init__(self, max_attempts: int = DEFAULT_MAX_ATTEMPTS,
                 lockout_seconds: int = DEFAULT_LOCKOUT) -> None:
        self._max = max_attempts
        self._lockout = lockout_seconds
        self._failures: dict[str, list[float]] = {}
        self._locked: dict[str, float] = {}
        self._lock = threading.Lock()

    def _key(self, address: str, username: str) -> str:
        return f"{address}|{username.lower()}"

    def check(self, address: str, username: str) -> None:
        """Raise RateLimited if this key is currently locked out."""
        key = self._key(address, username)
        with self._lock:
            until = self._locked.get(key)
            if until is None:
                return
            if time.time() >= until:
                self._locked.pop(key, None)
                self._failures.pop(key, None)
                return
            raise RateLimited(
                "too many failed sign-in attempts - try again later",
                retry_after=int(until - time.time()) + 1,
            )

    def fail(self, address: str, username: str) -> None:
        key = self._key(address, username)
        now = time.time()
        with self._lock:
            history = [t for t in self._failures.get(key, []) if now - t < 900]
            history.append(now)
            self._failures[key] = history
            if len(history) >= self._max:
                self._locked[key] = now + self._lockout
                self._failures.pop(key, None)
            # The table is keyed by address and user name, so a client
            # that guesses many names could grow it without bound.
            while len(self._failures) > 4096:
                oldest = min(self._failures.items(),
                             key=lambda kv: kv[1][-1] if kv[1] else 0)
                self._failures.pop(oldest[0], None)

    def success(self, address: str, username: str) -> None:
        key = self._key(address, username)
        with self._lock:
            self._failures.pop(key, None)
            self._locked.pop(key, None)


class Authenticator:
    """The object the HTTP layer talks to."""

    def __init__(self, config: AuthConfig | None = None) -> None:
        self.config = config or load_config()
        self.sessions = SessionStore(self.config.session_secret,
                                     self.config.session_ttl)
        self.limiter = RateLimiter(self.config.max_attempts,
                                   self.config.lockout_seconds)

    # -- credentials -----------------------------------------------------

    def check_password(self, password: str) -> bool:
        cfg = self.config
        if cfg.password_hash:
            return verify_hash(password, cfg.password_hash)
        if cfg.password is not None:
            return hmac.compare_digest(password.encode("utf-8"),
                                       cfg.password.encode("utf-8"))
        return False

    def sign_in(self, username: str, password: str,
                address: str) -> Session:
        """Authenticate an operator and start a session."""
        if not self.config.configured:
            raise NotConfigured(
                "no UI credential is configured, so sign-in is impossible"
            )
        self.limiter.check(address, username)
        if username != self.config.username:
            # Still count it, so a wrong username cannot be used to probe
            # the password rate limit.
            self.limiter.fail(address, username)
            raise NotAuthenticated("wrong user name or password")
        if not self.check_password(password):
            self.limiter.fail(address, username)
            raise NotAuthenticated("wrong user name or password")
        self.limiter.success(address, username)
        return self.sessions.create(username)

    def require_session(self, sid: str | None) -> Session:
        sess = self.sessions.get(sid)
        if sess is None or not sess.authenticated:
            raise NotAuthenticated("sign in to use the management API")
        return sess

    @staticmethod
    def check_csrf(sess: Session, token: str | None) -> None:
        if not token or not hmac.compare_digest(token, sess.csrf):
            raise CsrfError("missing or invalid CSRF token")

    # -- reporting -------------------------------------------------------

    def status(self) -> dict:
        """What the login page needs to know. Never a secret.

        The operator name is not included: it is half of the
        credential, and an anonymous caller has no business knowing
        it.
        """
        return {
            "configured": self.config.configured,
            "username": None,
            "warnings": list(self.config.warnings),
        }


def _main(argv: list[str] | None = None) -> int:
    """Print a password hash for HA_CONTROL_UI_PASSWORD_HASH."""
    import argparse

    parser = argparse.ArgumentParser(
        prog="python -m ha_control.auth",
        description="Hash a password for the console's "
                    "HA_CONTROL_UI_PASSWORD_HASH variable.",
    )
    parser.add_argument("password", nargs="?", help="the password to hash")
    parser.add_argument("--hash", action="store_true",
                        help="print a hash (the default action)")
    parser.add_argument("--rounds", type=int, default=PBKDF2_ROUNDS,
                        help=f"the number of iterations (default {PBKDF2_ROUNDS})")
    args = parser.parse_args(argv)

    password = args.password
    if not password:
        import getpass
        password = getpass.getpass("password: ")
        if password != getpass.getpass("again: "):
            print("the two passwords do not match", file=sys.stderr)
            return 2
    if len(password) < MIN_PASSWORD_LENGTH:
        print(f"warning: shorter than {MIN_PASSWORD_LENGTH} characters - this "
              "console can promote a primary", file=sys.stderr)
    print(hash_password(password, args.rounds))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
