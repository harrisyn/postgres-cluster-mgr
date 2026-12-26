"""The console's settings, kept in the encrypted store.

Most of what used to be environment variables lives here now and is
set from the Settings page. Only a small bootstrap set stays in the
environment (see `BOOTSTRAP_ENV`): what is needed before the store can
be opened, and the levers that protect the console itself.

The order, for every setting:

1. the environment variable, when it is set - so an existing
   deployment keeps working unchanged, and an operator can always pin
   a value the console cannot change;
2. the value saved from the Settings page;
3. the built-in default.

Secret settings (the webhook signing secret, the metrics token, the
session key) are kept in the vault (`ha_control/vault.py`), encrypted
a second time. The API reports whether one is set, never its value.
"""
from __future__ import annotations

import json
import os
import re
import secrets as _secrets
import threading
import time
import urllib.parse
from dataclasses import dataclass, field

from . import store as store_mod
from . import validate as v


class SettingsError(ValueError):
    """A setting cannot be saved as given."""


@dataclass(frozen=True)
class Setting:
    name: str                 # the environment variable it replaces
    label: str
    group: str
    kind: str                 # int | float | bool | text | url | path |
                              # fingerprint | user | secret
    default: str = ""
    help: str = ""
    minimum: float | None = None
    maximum: float | None = None
    # When it takes effect: "now", or "restart" for the few that are
    # read once at start-up.
    applies: str = "now"
    # Shown on the Settings page. The session key is managed, not set.
    visible: bool = True
    # Changing it weakens or redirects something security-relevant, so
    # the page says so next to it.
    sensitive: bool = False

    @property
    def secret(self) -> bool:
        return self.kind == "secret"


_S = Setting

SETTINGS: tuple[Setting, ...] = (
    # -- the console ------------------------------------------------------
    _S("HA_CONTROL_STATUS_TTL", "Status cache", "Console", "float", "5",
       "Seconds the cluster status is cached between refreshes.", 1, 300),
    _S("HA_CONTROL_SERVER_TTL", "Server status cache", "Console", "float",
       "30", "Seconds the per-server status (disk, memory, logs) is cached.",
       5, 3600),
    _S("HA_CONTROL_SERVER_TIMEOUT", "Server status deadline", "Console",
       "float", "45", "A server that does not answer in this many seconds "
       "is shown as timed out.", 5, 600),
    _S("HA_CONTROL_SSH_PROBE_TTL", "Fencing probe cache", "Console", "float",
       "60", "Seconds the SSH reachability probe used for fencing is cached.",
       5, 3600),
    _S("HA_CONTROL_UI_SESSION_TTL", "Session length", "Console", "int",
       "3600", "Seconds of inactivity before an operator is signed out.",
       60, 7 * 24 * 3600, applies="restart"),
    _S("HA_CONTROL_UI_MAX_ATTEMPTS", "Sign-in attempts", "Console", "int",
       "5", "Failed sign-ins before a lockout.", 1, 100, applies="restart",
       sensitive=True),
    _S("HA_CONTROL_UI_LOCKOUT_SECONDS", "Lockout", "Console", "int", "900",
       "Seconds a lockout lasts.", 1, 86400, applies="restart",
       sensitive=True),
    # -- monitoring and alerts -------------------------------------------
    _S("HA_CONTROL_MONITOR_INTERVAL", "Sample every", "Monitoring", "float",
       "30", "Seconds between background samples. 0 turns monitoring off.",
       0, 3600, applies="restart"),
    _S("HA_CONTROL_PERF_INTERVAL", "Query history every", "Monitoring", "float",
       "300", "Seconds between looks at the query statistics, for the "
       "Performance page's last hour, day and week. 0 turns it off.",
       0, 3600, applies="restart"),
    _S("HA_CONTROL_ALERT_WEBHOOK", "Alert webhook", "Monitoring", "url", "",
       "Signed alert events are POSTed here. https only.", sensitive=True),
    _S("HA_CONTROL_ALERT_WEBHOOK_SECRET", "Webhook signing secret",
       "Monitoring", "secret", "", "Signs each alert (HMAC-SHA256 over "
       "\"<timestamp>.<body>\"). Leave empty to keep the current one."),
    _S("HA_CONTROL_ALERT_EMAIL", "Send alerts to", "Monitoring", "emails", "",
       "Email addresses, separated by commas. Needs the mail server below."),
    _S("HA_CONTROL_SMTP_HOST", "Mail server", "Monitoring", "host", "",
       "For example smtp.example.com. It has to offer TLS."),
    _S("HA_CONTROL_SMTP_PORT", "Mail server port", "Monitoring", "int", "587",
       "587 (STARTTLS) or 465 (TLS).", 1, 65535),
    _S("HA_CONTROL_SMTP_USER", "Mail login", "Monitoring", "str", "",
       "The name to sign in to the mail server with."),
    _S("HA_CONTROL_SMTP_PASSWORD", "Mail password", "Monitoring", "secret", "",
       "Leave empty to keep the current one.", 1),
    _S("HA_CONTROL_SMTP_FROM", "Sender", "Monitoring", "emails", "",
       "The address alerts come from. Empty: the mail login."),
    _S("HA_CONTROL_METRICS_TOKEN", "Metrics token", "Monitoring", "secret",
       "", "Bearer token Prometheus sends to /metrics. Unset: no /metrics."),
    _S("HA_CONTROL_ALERT_LAG_BYTES", "Replica lag (bytes)", "Monitoring",
       "int", "", "Alert when a replica is this far behind. Empty: the "
       "cluster's max lag.", 1),
    _S("HA_CONTROL_ALERT_LAG_SECONDS", "Replica lag (seconds)", "Monitoring",
       "float", "60", "Alert when replay is this many seconds behind.", 1),
    _S("HA_CONTROL_ALERT_SLOT_BYTES", "Slot retention", "Monitoring", "int",
       str(8 * 1024 ** 3), "Alert when a replication slot holds this much WAL.",
       1),
    _S("HA_CONTROL_ALERT_DISK_WARN", "Disk warning (%)", "Monitoring", "int",
       "85", "", 1, 100),
    _S("HA_CONTROL_ALERT_DISK_CRIT", "Disk critical (%)", "Monitoring", "int",
       "95", "", 1, 100),
    _S("HA_CONTROL_ALERT_CONNECTIONS", "Connections (ratio)", "Monitoring",
       "float", "0.9", "Alert when this share of max_connections is in use.",
       0.1, 1),
    _S("HA_CONTROL_ALERT_CERT_DAYS", "Certificate warning (days)",
       "Monitoring", "int", "21", "", 1, 365),
    _S("HA_CONTROL_ALERT_FOR", "Fire after (samples)", "Monitoring", "int",
       "2", "A condition has to hold for this many samples in a row.", 1, 100),
    # -- the cluster -------------------------------------------------------
    _S("HA_CONTROL_MAX_LAG_BYTES", "Max lag for a switch", "Cluster", "int",
       "", "A replica further behind than this is not offered as a switch "
       "target. Empty: what the topology says (16 MiB by default).", 1),
    _S("HA_CONTROL_BACKUP_DIR", "Backup directory", "Cluster", "path", "",
       "Where the pre-switch backups go, on the primary. Empty: what the "
       "topology says."),
    # -- servers and SSH ---------------------------------------------------
    _S("HA_CONTROL_SERVICE_ACCOUNT", "Service account", "Servers", "user",
       "ha-control", "The account the control plane creates on a server "
       "when it installs the shared key with least privilege."),
    _S("HA_CONTROL_SSH_INITIAL_EPHEMERAL", "Forget initial passwords",
       "Servers", "bool", "1", "On: a password typed for a server's first "
       "connection is used once and never kept. Uploaded keys are always "
       "kept encrypted until you remove them.", sensitive=True),
    _S("HA_CONTROL_CONSOLE_COMMANDS", "Run commands from the console",
       "Servers", "bool", "1", "Lets an operator run a shell command on a "
       "server, after re-entering the console password. Every command is "
       "in the activity log.", sensitive=True),
    _S("HA_CONTROL_COMMAND_TIMEOUT", "Command time limit", "Servers", "int",
       "30", "Seconds a console command may run before it is stopped.", 1,
       300),
    _S("HA_CONTROL_CONSOLE_TERMINAL", "Terminal in the console", "Servers",
       "bool", "1", "Lets an operator open an interactive shell on a server "
       "in the browser, after re-entering the console password. Openings "
       "and closings are in the activity log; keystrokes are not recorded.",
       sensitive=True),
    _S("HA_CONTROL_TERMINAL_IDLE", "Terminal idle limit", "Servers", "int",
       "900", "Seconds without a keystroke before a terminal is closed.", 60,
       86400),
    _S("HA_CONTROL_TERMINAL_MAX", "Terminal session limit", "Servers", "int",
       "7200", "Seconds a terminal may stay open in all.", 300, 86400),
    # -- supply chain ------------------------------------------------------
    _S("HA_CONTROL_PGDG_FINGERPRINT", "PGDG signing key", "Supply chain",
       "fingerprint", "B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8",
       "The PostgreSQL apt repository key is checked against this "
       "fingerprint before anything is installed.", sensitive=True),
    _S("HA_CONTROL_TAILSCALE_FINGERPRINT", "Tailscale signing key",
       "Supply chain", "fingerprint",
       "2596A99EAAB33821893C0A79458CA832957F5868",
       "The Tailscale apt repository key is checked against this "
       "fingerprint before it is installed.", sensitive=True),
    # -- managed, never shown ---------------------------------------------
    _S("HA_CONTROL_UI_SESSION_SECRET", "Session key", "Console", "secret",
       "", "Signs the session cookie. Generated and kept in the vault.",
       visible=False, applies="restart"),
)

BY_NAME = {s.name: s for s in SETTINGS}

# Where each one sits inside its group on the Settings page.
_SECTIONS = {
    "How fresh the pages are": (
        "HA_CONTROL_STATUS_TTL", "HA_CONTROL_SERVER_TTL",
        "HA_CONTROL_SERVER_TIMEOUT", "HA_CONTROL_SSH_PROBE_TTL"),
    "Signing in": (
        "HA_CONTROL_UI_SESSION_TTL", "HA_CONTROL_UI_MAX_ATTEMPTS",
        "HA_CONTROL_UI_LOCKOUT_SECONDS"),
    "How often to look": (
        "HA_CONTROL_MONITOR_INTERVAL", "HA_CONTROL_PERF_INTERVAL"),
    "When to raise an alert": (
        "HA_CONTROL_ALERT_FOR", "HA_CONTROL_ALERT_LAG_BYTES",
        "HA_CONTROL_ALERT_LAG_SECONDS", "HA_CONTROL_ALERT_SLOT_BYTES",
        "HA_CONTROL_ALERT_DISK_WARN", "HA_CONTROL_ALERT_DISK_CRIT",
        "HA_CONTROL_ALERT_CONNECTIONS", "HA_CONTROL_ALERT_CERT_DAYS"),
    "Alerts by email": (
        "HA_CONTROL_ALERT_EMAIL", "HA_CONTROL_SMTP_HOST", "HA_CONTROL_SMTP_PORT",
        "HA_CONTROL_SMTP_USER", "HA_CONTROL_SMTP_PASSWORD", "HA_CONTROL_SMTP_FROM"),
    "Alerts to another system": (
        "HA_CONTROL_ALERT_WEBHOOK", "HA_CONTROL_ALERT_WEBHOOK_SECRET",
        "HA_CONTROL_METRICS_TOKEN"),
    "Switching": ("HA_CONTROL_MAX_LAG_BYTES", "HA_CONTROL_BACKUP_DIR"),
    "Signing in to servers": (
        "HA_CONTROL_SERVICE_ACCOUNT", "HA_CONTROL_SSH_INITIAL_EPHEMERAL"),
    "Commands and terminal": (
        "HA_CONTROL_CONSOLE_COMMANDS", "HA_CONTROL_COMMAND_TIMEOUT",
        "HA_CONTROL_CONSOLE_TERMINAL", "HA_CONTROL_TERMINAL_IDLE",
        "HA_CONTROL_TERMINAL_MAX"),
    "Package signing keys": (
        "HA_CONTROL_PGDG_FINGERPRINT", "HA_CONTROL_TAILSCALE_FINGERPRINT"),
}
SECTION_OF = {name: s for s, names in _SECTIONS.items() for name in names}

# What stays in the environment, and why. The Settings page and the
# README show this list.
BOOTSTRAP_ENV: tuple[tuple[str, str], ...] = (
    ("HA_CONTROL_STORE", "where the encrypted store is - needed to open it"),
    ("HA_CONTROL_STORE_KEY / _FILE", "the key the store is encrypted with; "
     "it cannot be inside the thing it unlocks"),
    ("HA_CONTROL_UI_USERNAME", "the console sign-in, needed before anything "
     "else can be read"),
    ("HA_CONTROL_UI_PASSWORD / _HASH / _FILE", "the console password, needed "
     "before anything else can be read"),
    ("HA_CONTROL_UI_READ_ONLY", "the break-glass lever: a stolen session "
     "must not be able to turn it off"),
    ("HA_CONTROL_TRUST_PROXY", "whether X-Forwarded-For is believed - a "
     "property of the deployment, and it feeds the sign-in lockout"),
    ("HA_CONTROL_UI_SECURE_COOKIE", "forces the cookie's Secure flag - a "
     "property of the deployment"),
    ("HA_CONTROL_API_PORT", "the port the process listens on"),
    ("HA_CONTROL_CONFIG", "the optional seed file for the topology"),
    ("HA_CONTROL_SSH_SECRET_DIR, HA_CONTROL_PKI_DIR, HA_CONTROL_KNOWN_HOSTS",
     "paths of mounted volumes"),
    ("HA_CONTROL_PGPASSFILE / _SEED", "the libpq passfile path and its seed"),
    ("HA_CONTROL_SSH_KEY", "an operator-mounted fallback SSH key path"),
    ("HA_CONTROL_INITIAL_CREDENTIAL[_<NODE>]", "a first-connection credential "
     "handed over without touching the disk"),
    ("HA_CONTROL_ALERT_WEBHOOK_SECRET_FILE", "a mounted file for the webhook "
     "secret, for deployments that use secret files"),
    ("HA_CONTROL_REVISION", "set by the image build"),
)

_SECRET_PREFIX = "setting:"
_FP_RE = re.compile(r"^[0-9A-F]{40}$")
_EMAIL_RE = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?")


# ---------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------

_cache_lock = threading.Lock()
_cache: dict = {"stamp": None, "values": {}, "secrets": {}}


def _stamp(st: store_mod.Store) -> tuple | None:
    try:
        s = st.path.stat()
    except OSError:
        return None
    return (str(st.path), s.st_mtime_ns, s.st_size)


def _load(st: store_mod.Store) -> tuple[dict, dict]:
    """The saved values, cached until the store file changes."""
    stamp = _stamp(st)
    with _cache_lock:
        if stamp is not None and _cache["stamp"] == stamp:
            return _cache["values"], _cache["secrets"]
    if stamp is None:
        return {}, {}
    from . import vault

    def read(conn):
        vals = {k: val for k, val in conn.execute(
            "SELECT key, value FROM settings")}
        names = [r[0] for r in conn.execute(
            "SELECT name FROM secrets WHERE name LIKE 'setting:%'")]
        return vals, names

    vals, names = st.read(read)
    secs = {}
    for n in names:
        try:
            secs[n[len(_SECRET_PREFIX):]] = vault.get_text(n, st) or ""
        except Exception:  # noqa: BLE001 - a broken secret reads as unset
            continue
    with _cache_lock:
        _cache.update(stamp=stamp, values=vals, secrets=secs)
    return vals, secs


def invalidate() -> None:
    with _cache_lock:
        _cache.update(stamp=None, values={}, secrets={})


def _stored(name: str) -> str | None:
    st = store_mod.get_store()
    if st is None:
        return None
    try:
        vals, secs = _load(st)
    except Exception:  # noqa: BLE001 - a store that cannot be read
        return None    # falls back to the default, like an unset value
    if BY_NAME.get(name) is not None and BY_NAME[name].secret:
        return secs.get(name) or None
    val = vals.get(name)
    return val if val not in (None, "") else None


def source(name: str) -> str:
    """Where the value comes from: env, store or default."""
    if os.environ.get(name, "").strip():
        return "env"
    if _stored(name) is not None:
        return "store"
    return "default"


def raw(name: str, default: str | None = None) -> str:
    """The setting as a string: the environment, the store, the default.

    A drop-in for `os.environ.get(name, default)`.
    """
    env = os.environ.get(name, "")
    if env.strip():
        return env
    stored = _stored(name)
    if stored is not None:
        return stored
    if default is not None:
        return default
    s = BY_NAME.get(name)
    return s.default if s else ""


def number(name: str, default: float) -> float:
    try:
        return float(raw(name, str(default)).strip() or default)
    except ValueError:
        return default


def flag(name: str, default: bool) -> bool:
    val = raw(name, "1" if default else "0").strip().lower()
    if val in ("1", "true", "yes", "on"):
        return True
    if val in ("0", "false", "no", "off"):
        return False
    return default


def session_secret() -> bytes | None:
    """The session-signing key: the environment, else the vault.

    Generated the first time and kept, so a restart no longer signs
    every operator out. None when there is no store to keep it in.
    """
    env = os.environ.get("HA_CONTROL_UI_SESSION_SECRET", "").strip()
    if env:
        return env.encode("utf-8")
    st = store_mod.get_store()
    if st is None:
        return None
    from . import vault

    name = _SECRET_PREFIX + "HA_CONTROL_UI_SESSION_SECRET"
    try:
        current = vault.get_text(name, st)
        if current:
            return current.encode("utf-8")
        fresh = _secrets.token_urlsafe(48)
        vault.put(name, fresh, {"generated": True}, st)
        invalidate()
        return fresh.encode("utf-8")
    except Exception:  # noqa: BLE001 - fall back to a per-process key
        return None


# ---------------------------------------------------------------------------
# Writing
# ---------------------------------------------------------------------------


def _check(s: Setting, value: str) -> str:
    """The value, checked and normalised. Empty means "use the default"."""
    value = value.strip()
    if value == "":
        return ""
    if s.kind in ("int", "float"):
        try:
            num = int(value) if s.kind == "int" else float(value)
        except ValueError:
            raise SettingsError(f"{s.label}: has to be a number") from None
        if s.minimum is not None and num < s.minimum:
            raise SettingsError(f"{s.label}: at least {s.minimum:g}")
        if s.maximum is not None and num > s.maximum:
            raise SettingsError(f"{s.label}: at most {s.maximum:g}")
        return str(num) if s.kind == "int" or num % 1 else str(int(num))
    if s.kind == "bool":
        low = value.lower()
        if low in ("1", "true", "yes", "on"):
            return "1"
        if low in ("0", "false", "no", "off"):
            return "0"
        raise SettingsError(f"{s.label}: on or off")
    if s.kind == "url":
        p = urllib.parse.urlparse(value)
        local = p.hostname in ("localhost", "127.0.0.1", "::1")
        if p.scheme != "https" and not (p.scheme == "http" and local):
            raise SettingsError(f"{s.label}: has to be an https:// URL")
        if p.username or p.password:
            raise SettingsError(f"{s.label}: put no credentials in the URL")
        if len(value) > 2048 or any(c in value for c in "\r\n\t "):
            raise SettingsError(f"{s.label}: not a valid URL")
        return value
    if s.kind == "fingerprint":
        fp = value.replace(" ", "").upper()
        if not _FP_RE.match(fp):
            raise SettingsError(f"{s.label}: a 40-character hex fingerprint")
        return fp
    if s.kind == "path":
        try:
            return v.safe_path(value, s.label)
        except v.ValidationError as exc:
            raise SettingsError(str(exc)) from None
    if s.kind == "user":
        try:
            user = v.unix_user(value)
        except v.ValidationError as exc:
            raise SettingsError(f"{s.label}: {exc}") from None
        if user == "root":
            raise SettingsError(f"{s.label}: has to be an account other "
                                "than root")
        return user
    if s.kind == "emails":
        found = [x.strip() for x in value.split(",") if x.strip()]
        for a in found:
            if not _EMAIL_RE.fullmatch(a) or len(a) > 254:
                raise SettingsError(f"{s.label}: {a[:80]!r} is not an email address")
        if not found or len(found) > 20:
            raise SettingsError(f"{s.label}: between 1 and 20 addresses")
        return ", ".join(found)
    if s.kind == "host":
        try:
            return v.host(value)
        except v.ValidationError as exc:
            raise SettingsError(f"{s.label}: {exc}") from None
    if s.kind == "secret":
        # A key we sign with has to be long. A mail account's password is
        # whatever the mail provider made it.
        least = int(s.minimum or 16)
        if len(value) < least:
            raise SettingsError(f"{s.label}: at least {least} characters")
        if len(value) > 4096 or any(c in value for c in "\r\n"):
            raise SettingsError(f"{s.label}: one line, at most 4096 "
                                "characters")
        return value
    if len(value) > 1024 or any(c in value for c in "\r\n"):
        raise SettingsError(f"{s.label}: one line, at most 1024 characters")
    return value


def save(changes: dict, clear: list | None = None) -> list[str]:
    """Save settings from the console. Returns the names changed.

    `changes` maps a setting to its new value; an empty value clears a
    plain setting back to its default, and is ignored for a secret (so
    a form that leaves the secret box empty keeps the secret). `clear`
    names secrets to remove.
    """
    st = store_mod.get_store()
    if st is None:
        raise SettingsError("settings are kept in the encrypted store, and "
                            "no store is configured")
    from . import vault

    plain: dict[str, str] = {}
    secret: dict[str, str] = {}
    for name, value in (changes or {}).items():
        s = BY_NAME.get(str(name))
        if s is None or not s.visible:
            raise SettingsError(f"{name!r} is not a setting")
        val = _check(s, "" if value is None else str(value))
        if s.secret:
            if val:
                secret[s.name] = val
        else:
            plain[s.name] = val
    gone = []
    for name in clear or []:
        s = BY_NAME.get(str(name))
        if s is None or not s.secret or not s.visible:
            raise SettingsError(f"{name!r} is not a secret setting")
        gone.append(s.name)

    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    def write(conn):
        for k, val in plain.items():
            if val == "":
                conn.execute("DELETE FROM settings WHERE key = ?", (k,))
            else:
                conn.execute(
                    "INSERT INTO settings (key, value, updated_at) VALUES "
                    "(?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = "
                    "excluded.value, updated_at = excluded.updated_at",
                    (k, val, now))

    if plain:
        st.transaction(write)
    for k, val in secret.items():
        vault.put(_SECRET_PREFIX + k, val, {"setting": k}, st)
    for k in gone:
        vault.delete(_SECRET_PREFIX + k, st)
    invalidate()
    return sorted(set(plain) | set(secret) | set(gone))


# ---------------------------------------------------------------------------
# What the console may see
# ---------------------------------------------------------------------------


def view() -> dict:
    """Every setting with its effective value and where it comes from.

    A secret's value is never included: only whether it is set, and
    where from.
    """
    st = store_mod.get_store()
    out = []
    for s in SETTINGS:
        if not s.visible:
            continue
        src = source(s.name)
        item = {
            "name": s.name, "label": s.label, "group": s.group,
            "section": SECTION_OF[s.name],
            "kind": s.kind, "help": s.help, "default": "" if s.secret
            else s.default, "applies": s.applies, "source": src,
            "sensitive": s.sensitive,
            "min": s.minimum, "max": s.maximum,
            # Set in the environment: the console cannot change it.
            "locked": src == "env",
        }
        if s.secret:
            item["set"] = src != "default"
            item["value"] = None
        else:
            item["value"] = raw(s.name)
            item["stored"] = _stored(s.name)
        out.append(item)
    return {
        "settings": out,
        "editable": st is not None,
        "bootstrap": [{"name": n, "why": w} for n, w in BOOTSTRAP_ENV],
    }


def export_json() -> str:  # pragma: no cover - debugging helper
    return json.dumps(view(), indent=2)
