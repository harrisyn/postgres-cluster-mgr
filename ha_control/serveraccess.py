"""Getting onto a server, and staying on it with least privilege.

Adding a server goes like this:

1. **Connect once** with what the operator already has: the shared key
   (if it is already installed), a password, or an **uploaded private
   key**. An uploaded key is parsed and checked
   (`sshkeys.parse_private_key`), its passphrase is used to open it and
   then dropped, and the key is kept **encrypted** in the vault. It is
   only ever decrypted into a 0600 file in a private in-memory
   directory for the length of one connection.

2. **Install the shared key** for the account the control plane will
   use from then on. Two ways, and the console shows exactly what each
   grants before anything runs:

   - ``service`` (recommended): a dedicated account (``ha-control`` by
     default, a setting) is created, its password is locked so it can
     only sign in with the shared key, the key is installed with
     ``restrict`` (no port, agent or X11 forwarding, no pty, no
     ~/.ssh/rc) and, when the control plane's addresses are known,
     ``from=`` those addresses. It gets passwordless sudo through
     ``/etc/sudoers.d/ha-control``, checked with ``visudo`` before it
     is put in place.

     Least privilege, honestly: installing PostgreSQL, PgDog and
     Tailscale, editing pg_hba.conf and fencing a primary needs root,
     and the control plane runs whole scripts, so a sudo rule limited
     to a list of commands would not hold - any one of ``apt-get``,
     ``systemctl`` or ``bash`` is root anyway. What the service account
     buys is everything around that: root never has to accept SSH
     logins, the account has no password to steal or guess, its key
     works only from the control plane and only for commands, every
     command it runs is in the server's sudo log under its own name,
     and removing one file takes the access away.

   - ``login``: the shared key is added to the account the operator
     connected with (root, typically), with the same ``restrict``
     options. Nothing else on the server changes. This is what the app
     did before.

3. **Prove it.** The control plane reconnects with the shared key and
   only then records the server as onboarded. If that fails, every
   change is rolled back with the first credential.

The record of which ``user@host`` is a service account lives in the
credential directory (``accounts.json``); `transport.ssh_exec` reads it
to run commands for that account through ``sudo -n``.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import shlex
import time
from dataclasses import dataclass, field
from typing import Callable

from . import settings
from . import sshkeys
from . import transport as t
from . import validate as v
from . import vault

MODES = ("service", "login")
_KEY_PREFIX = "loginkey:"
_KEY_ID_RE = re.compile(r"^[a-f0-9]{16}$")
# authorized_keys options for the shared key. `restrict` turns off
# every forwarding, the pty and ~/.ssh/rc; the control plane needs
# none of them.
KEY_OPTIONS = "restrict"


class AccessError(RuntimeError):
    """The server could not be reached or set up. The message says what
    state the server is in."""


# ---------------------------------------------------------------------------
# Uploaded login keys, in the vault
# ---------------------------------------------------------------------------


def save_login_key(text: str, passphrase: str | None = None,
                   label: str = "") -> dict:
    """Parse, check and keep an uploaded private key, encrypted.

    Returns what the console may see: an id, the type and fingerprint.
    """
    parsed = sshkeys.parse_private_key(text, passphrase)
    label = re.sub(r"[^\w .@-]", "", str(label or ""))[:60].strip()
    for kid in list_ids():
        m = vault.meta(_KEY_PREFIX + kid) or {}
        if m.get("fingerprint") == parsed.fingerprint:
            # The same key again: keep one copy.
            return _key_view(kid, m)
    kid = secrets.token_hex(8)
    meta = {"fingerprint": parsed.fingerprint, "type": parsed.kind,
            "bits": parsed.bits, "public_key": parsed.public_key,
            "label": label or parsed.kind,
            "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    vault.put(_KEY_PREFIX + kid, parsed.private_openssh, meta)
    return _key_view(kid, vault.meta(_KEY_PREFIX + kid) or meta)


def _key_view(kid: str, meta: dict) -> dict:
    return {"id": kid, "label": meta.get("label"), "type": meta.get("type"),
            "bits": meta.get("bits"), "fingerprint": meta.get("fingerprint"),
            "public_key": meta.get("public_key"),
            "created": meta.get("created"), "last_used": meta.get("last_used")}


def list_ids() -> list[str]:
    if not vault.available():
        return []
    return [n[len(_KEY_PREFIX):] for n in vault.names(_KEY_PREFIX)]


def list_login_keys() -> list[dict]:
    return [_key_view(kid, vault.meta(_KEY_PREFIX + kid) or {})
            for kid in list_ids()]


def _check_id(kid: str) -> str:
    kid = str(kid or "").strip()
    if not _KEY_ID_RE.match(kid):
        raise AccessError("that is not a key id")
    return kid


def delete_login_key(kid: str) -> bool:
    return vault.delete(_KEY_PREFIX + _check_id(kid))


def _login_key(kid: str) -> bytes:
    kid = _check_id(kid)
    data = vault.get(_KEY_PREFIX + kid)
    if data is None:
        raise AccessError("that uploaded key is not in the vault any more")
    return data


# ---------------------------------------------------------------------------
# A credential for one connection
# ---------------------------------------------------------------------------


@dataclass
class Credential:
    """How to reach a server for the first connection.

    kind: "shared" (the shared key is already there), "password", or
    "key" (an uploaded key, by id). The password is held only for the
    length of the request and never logged; `__repr__` hides it.
    """
    kind: str
    password: str | None = field(default=None, repr=False)
    key_id: str | None = None

    def scrub(self, text: str) -> str:
        text = str(text or "")
        if self.password and self.password in text:
            text = text.replace(self.password, "***")
        return text


class _Conn:
    """An open way to run commands with a credential (one key file)."""

    def __init__(self, host: str, user: str, cred: Credential,
                 store: sshkeys.CredentialStore) -> None:
        self.host, self.user, self.cred, self.store = host, user, cred, store
        self._ctx = None
        self.key: str | None = None

    def __enter__(self) -> "_Conn":
        if self.cred.kind == "key":
            self._ctx = vault.temp_key_file(_login_key(self.cred.key_id or ""))
            self.key = self._ctx.__enter__()
        elif self.cred.kind == "shared":
            if not self.store.has_shared_key():
                raise AccessError("there is no shared key yet - generate one "
                                  "on the Credentials page first")
            self.key = str(self.store.shared_key_path)
        elif self.cred.kind == "password":
            if not self.cred.password:
                raise AccessError("a password is needed")
        else:
            raise AccessError("connect with the shared key, a password or "
                              "an uploaded key")
        return self

    def __exit__(self, *exc) -> None:
        if self._ctx is not None:
            self._ctx.__exit__(*exc)

    def run(self, script: str, timeout: int = 60, input: str | None = None,
            elevate: bool = False) -> t.SSHResult:
        if elevate:
            if self.cred.kind == "password":
                # sudo may want the same password; -S reads it from the
                # first line of stdin, -p '' keeps the prompt out of the
                # output. With NOPASSWD sudo never reads it.
                script = ("sudo -S -p '' -H -- /bin/bash -c "
                          + shlex.quote(script))
                input = (self.cred.password or "") + "\n" + (input or "")
            else:
                script = "sudo -n -H -- /bin/bash -c " + shlex.quote(script)
        try:
            return t.ssh_exec(
                self.host, script, user=self.user, key=self.key,
                timeout=timeout, check=False, input=input,
                password=self.cred.password if self.cred.kind == "password"
                else None, elevate=False)
        except t.SSHError as exc:
            raise AccessError(self.cred.scrub(str(exc))) from None


# ---------------------------------------------------------------------------
# What a mode grants, shown before anything runs
# ---------------------------------------------------------------------------


def service_user() -> str:
    user = settings.raw("HA_CONTROL_SERVICE_ACCOUNT", "ha-control").strip()
    try:
        user = v.unix_user(user)
    except v.ValidationError:
        user = "ha-control"
    return "ha-control" if user == "root" else user


def _sudoers_name(user: str) -> str:
    # sudo skips files in sudoers.d whose name holds a dot or ends in ~.
    return "ha-control" if user == "ha-control" else f"ha-control-{user}"


def _from_option(cidrs: list[str]) -> str:
    good = []
    for c in cidrs or []:
        try:
            good.append(v.cidr(c))
        except v.ValidationError:
            continue
    return f',from="{",".join(good)}"' if good else ""


def authorized_line(public_key: str, cidrs: list[str] | None = None) -> str:
    key = sshkeys.normalise_public_key(public_key)
    if not sshkeys.looks_like_public_key(key):
        raise AccessError("the shared public key is not valid")
    return f"{KEY_OPTIONS}{_from_option(cidrs or [])} {key} ha-control"


def plan(mode: str, login_user: str, cidrs: list[str] | None = None) -> dict:
    """What a bootstrap will do and grant, in words. Nothing runs."""
    if mode not in MODES:
        raise AccessError("choose service (a dedicated account) or login")
    login_user = v.unix_user(login_user)
    restrict = ("the key only works from " + ", ".join(cidrs)
                if cidrs else "the key works from any address (set the "
                "control plane's networks in Setup to pin it)")
    if mode == "service":
        user = service_user()
        sudo_file = f"/etc/sudoers.d/{_sudoers_name(user)}"
        return {
            "mode": mode, "account": user, "elevation": "sudo",
            "grants": [
                f"create the account {user} (if it is not there), with its "
                "password locked: it can only sign in with the shared key",
                f"add the shared key to /home/{user}/.ssh/authorized_keys with "
                "'restrict': no port, agent or X11 forwarding, no terminal",
                restrict,
                f"{sudo_file}: '{user} ALL=(ALL:ALL) NOPASSWD: ALL', checked "
                "with visudo before it is put in place",
            ],
            "why": ("Installing PostgreSQL, PgDog and Tailscale, editing "
                    "pg_hba.conf and fencing a primary need root, and the "
                    "control plane runs whole scripts, so a sudo rule limited "
                    "to some commands would not hold. The account is still "
                    "safer than root: root never has to accept SSH logins, "
                    "there is no password to steal, the key only runs "
                    "commands, every command is in the server's sudo log "
                    "under this name, and deleting one file revokes it."),
            "needs": (f"{login_user} has to be root or able to use sudo for "
                      "this one connection"),
            "revoke": (f"rm {sudo_file} and remove the key from "
                       f"/home/{user}/.ssh/authorized_keys (or userdel -r "
                       f"{user})"),
        }
    return {
        "mode": mode, "account": login_user,
        "elevation": "none" if login_user == "root" else "none (no sudo)",
        "grants": [
            f"add the shared key to {login_user}'s authorized_keys with "
            "'restrict': no forwarding, no terminal",
            restrict,
            "nothing else on the server changes",
        ],
        "why": (f"The control plane will act as {login_user}. Installing and "
                "running PostgreSQL needs root, so this only works for "
                "everything when the account is root."
                if login_user != "root" else
                "The control plane will act as root over SSH. Root keeps "
                "accepting SSH key logins."),
        "needs": f"a way to sign in as {login_user} once",
        "revoke": f"remove the 'ha-control' line from {login_user}'s "
                  "authorized_keys",
    }


# ---------------------------------------------------------------------------
# The scripts
# ---------------------------------------------------------------------------

_PROBE = r"""
printf 'uid=%s\n' "$(id -u)"
if [ "$(id -u)" = 0 ]; then echo sudo=root
elif sudo -n true 2>/dev/null; then echo sudo=nopasswd
elif command -v sudo >/dev/null 2>&1; then echo sudo=password
else echo sudo=none; fi
printf 'os=%s\n' "$(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-unknown}")"
"""


def _service_script(user: str, line: str) -> str:
    u = shlex.quote(user)
    ln = shlex.quote(line)
    blob = shlex.quote(line.split()[-2])
    sudo_file = shlex.quote(f"/etc/sudoers.d/{_sudoers_name(user)}")
    rule = shlex.quote(
        "# Managed by HA Control: the control plane's service account.\n"
        "# Remove this file to take its root access away.\n"
        f"Defaults:{user} !requiretty\n"
        f"{user} ALL=(ALL:ALL) NOPASSWD: ALL\n")
    return f"""
set -eu
umask 077
U={u}
created=0
if ! id -u "$U" >/dev/null 2>&1; then
    useradd --create-home --shell /bin/bash --comment "HA Control service account" "$U"
    created=1
fi
passwd -l "$U" >/dev/null 2>&1 || usermod -L "$U"
H=$(getent passwd "$U" | cut -d: -f6)
G=$(id -gn "$U")
install -d -m 700 -o "$U" -g "$G" "$H/.ssh"
AK="$H/.ssh/authorized_keys"
[ -f "$AK" ] || install -m 600 -o "$U" -g "$G" /dev/null "$AK"
[ -f "$AK.ha-control.bak" ] || cp -a "$AK" "$AK.ha-control.bak"
TMP=$(mktemp)
grep -vF -- {blob} "$AK" > "$TMP" || true
printf '%s\\n' {ln} >> "$TMP"
install -m 600 -o "$U" -g "$G" "$TMP" "$AK"
rm -f "$TMP"
S={sudo_file}
STMP=$(mktemp)
printf '%s' {rule} > "$STMP"
visudo -cf "$STMP" >/dev/null
chmod 0440 "$STMP"
chown root:root "$STMP"
mv -f "$STMP" "$S"
echo "created=$created"
"""


def _service_rollback(user: str, created: bool) -> str:
    u = shlex.quote(user)
    sudo_file = shlex.quote(f"/etc/sudoers.d/{_sudoers_name(user)}")
    drop = 'userdel -r "$U" >/dev/null 2>&1 || userdel "$U" || true' \
        if created else ":"
    return f"""
set -u
U={u}
rm -f {sudo_file}
H=$(getent passwd "$U" | cut -d: -f6 || true)
if [ -n "$H" ] && [ -f "$H/.ssh/authorized_keys.ha-control.bak" ]; then
    cp -a "$H/.ssh/authorized_keys.ha-control.bak" "$H/.ssh/authorized_keys"
    rm -f "$H/.ssh/authorized_keys.ha-control.bak"
fi
{drop}
"""


def _login_script(line: str) -> str:
    ln = shlex.quote(line)
    blob = shlex.quote(line.split()[-2])
    return f"""
set -eu
umask 077
mkdir -p "$HOME/.ssh"
chmod 700 "$HOME/.ssh"
AK="$HOME/.ssh/authorized_keys"
touch "$AK"
[ -f "$AK.ha-control.bak" ] || cp -a "$AK" "$AK.ha-control.bak"
TMP=$(mktemp "$HOME/.ssh/.ak.XXXXXX")
grep -vF -- {blob} "$AK" > "$TMP" || true
printf '%s\\n' {ln} >> "$TMP"
chmod 600 "$TMP"
mv -f "$TMP" "$AK"
"""


_LOGIN_ROLLBACK = """
set -u
if [ -f "$HOME/.ssh/authorized_keys.ha-control.bak" ]; then
    cp -a "$HOME/.ssh/authorized_keys.ha-control.bak" "$HOME/.ssh/authorized_keys"
    rm -f "$HOME/.ssh/authorized_keys.ha-control.bak"
fi
"""


def _cleanup_backup(home_expr: str = "$HOME") -> str:
    return f'rm -f "{home_expr}/.ssh/authorized_keys.ha-control.bak"'


# ---------------------------------------------------------------------------
# Connect, and bootstrap
# ---------------------------------------------------------------------------


def _parse_kv(text: str) -> dict:
    out = {}
    for line in (text or "").splitlines():
        if "=" in line:
            k, _, val = line.partition("=")
            out[k.strip()] = val.strip()
    return out


def check(host: str, user: str, cred: Credential,
          store: sshkeys.CredentialStore | None = None) -> dict:
    """Connect once and say what the account can do. Changes nothing."""
    host = v.host(host)
    user = v.unix_user(user)
    store = store or sshkeys.get_store()
    with _Conn(host, user, cred, store) as c:
        res = c.run(_PROBE, timeout=30)
    if not res.ok:
        raise AccessError(
            f"could not sign in to {host} as {user}: "
            f"{cred.scrub((res.stderr or res.stdout or '').strip()[:300]) or 'refused'}")
    facts = _parse_kv(res.stdout)
    sudo = facts.get("sudo", "none")
    can_root = sudo in ("root", "nopasswd") or (
        sudo == "password" and cred.kind == "password")
    return {"host": host, "user": user, "uid": facts.get("uid"),
            "sudo": sudo, "os": facts.get("os"), "can_root": can_root,
            "onboarded_as": store.account_for_host(host)}


def bootstrap(host: str, login_user: str, cred: Credential, mode: str,
              cidrs: list[str] | None = None,
              store: sshkeys.CredentialStore | None = None,
              log: Callable[[str], None] = lambda m: None) -> dict:
    """Install the shared key on a server, prove it, record it.

    On any failure after the server was touched, it is rolled back with
    the first credential, and the error says whether that worked.
    """
    host = v.host(host)
    login_user = v.unix_user(login_user)
    store = store or sshkeys.get_store()
    if mode not in MODES:
        raise AccessError("choose service (a dedicated account) or login")
    if not store.has_shared_key():
        raise AccessError("there is no shared key yet - generate one on the "
                          "Credentials page first")
    public = store.read_shared_public_key() or ""
    line = authorized_line(public, cidrs)
    target = service_user() if mode == "service" else login_user
    steps: list[str] = []

    with _Conn(host, login_user, cred, store) as c:
        res = c.run(_PROBE, timeout=30)
        if not res.ok:
            raise AccessError(
                f"could not sign in to {host} as {login_user} "
                f"({cred.scrub((res.stderr or res.stdout or '').strip()[:300]) or 'refused'}). "
                "Nothing was changed.")
        facts = _parse_kv(res.stdout)
        steps.append(f"signed in to {host} as {login_user} "
                     f"({facts.get('os', 'unknown OS')})")
        log(steps[-1])
        sudo = facts.get("sudo", "none")
        elevate = sudo != "root"
        if mode == "service" and not (
                sudo in ("root", "nopasswd")
                or (sudo == "password" and cred.kind == "password")):
            raise AccessError(
                f"{login_user} on {host} is not root and cannot use sudo "
                + ("without a password; connect with the password so sudo "
                   "can use it" if sudo == "password" else "")
                + ". Nothing was changed.")

        created = False
        if mode == "service":
            res = c.run(_service_script(target, line), timeout=120,
                        elevate=elevate)
            if not res.ok:
                c.run(_service_rollback(target, False), timeout=60,
                      elevate=elevate)
                raise AccessError(
                    f"the service account could not be set up on {host}: "
                    f"{cred.scrub((res.stderr or res.stdout or '').strip()[:300])}. "
                    "The changes were rolled back.")
            created = _parse_kv(res.stdout).get("created") == "1"
            steps.append(("created" if created else "updated")
                         + f" the service account {target}, key restricted, "
                         "sudo rule checked with visudo")
        else:
            res = c.run(_login_script(line), timeout=60)
            if not res.ok:
                c.run(_LOGIN_ROLLBACK, timeout=60)
                raise AccessError(
                    f"the shared key could not be installed for {login_user}: "
                    f"{cred.scrub((res.stderr or res.stdout or '').strip()[:300])}. "
                    "The file was put back.")
            steps.append(f"added the shared key to {login_user}'s "
                         "authorized_keys (restricted)")
        log(steps[-1])

        # Prove it with the shared key alone.
        probe = "sudo -n id -u" if mode == "service" else "id -u"
        try:
            ok = t.ssh_exec(host, probe, user=target,
                            key=str(store.shared_key_path), timeout=30,
                            check=False, elevate=False)
            lines = ok.stdout.strip().splitlines()
            proved = ok.ok and (mode != "service" or lines[-1:] == ["0"])
            detail = (ok.stderr or ok.stdout or "").strip()[:200]
        except t.SSHError as exc:
            proved, detail = False, str(exc)
        if not proved:
            back = c.run(_service_rollback(target, created) if mode == "service"
                         else _LOGIN_ROLLBACK, timeout=60,
                         elevate=elevate if mode == "service" else False)
            state = ("The changes were rolled back." if back.ok else
                     "The rollback failed too, so the server may still hold "
                     "the shared key: check it by hand.")
            raise AccessError(
                f"the shared key did not work for {target}@{host} "
                f"({cred.scrub(detail) or 'refused'}). {state}")
        steps.append(f"signed back in as {target} with the shared key"
                     + (" and confirmed sudo gives root" if mode == "service"
                        else ""))
        log(steps[-1])
        # The backup has done its job.
        if mode == "service":
            c.run(_cleanup_backup(f"$(getent passwd {shlex.quote(target)} | cut -d: -f6)"),
                  timeout=30, elevate=elevate)
        else:
            c.run(_cleanup_backup(), timeout=30)

    store.record_account(host, target, mode=mode,
                         sudo=(mode == "service"))
    if cred.kind == "key" and cred.key_id:
        _touch_key(cred.key_id)
    steps.append(f"{host} is onboarded: the control plane signs in as "
                 f"{target} with the shared key")
    log(steps[-1])
    return {"host": host, "account": target, "mode": mode,
            "fingerprint": store.shared_fingerprint(), "steps": steps}


def _touch_key(kid: str) -> None:
    try:
        name = _KEY_PREFIX + _check_id(kid)
        data = vault.get(name)
        meta = vault.meta(name) or {}
        meta.pop("updated_at", None)
        meta["last_used"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        if data is not None:
            vault.put(name, data, meta)
    except Exception:  # noqa: BLE001 - bookkeeping only
        pass


# ---------------------------------------------------------------------------
# Running a command from the console
# ---------------------------------------------------------------------------

MAX_COMMAND = 4000
MAX_OUTPUT = 64 * 1024

_PGPASS_LINE = re.compile(r"(?m)^((?:[^:\s]+|\*):(?:\d+|\*):[^:\s]+:[^:\s]+:)\S+$")


def clean_output(text: str, secrets_: list[str] | None = None) -> tuple[str, bool]:
    """Output safe to show: capped, credentials removed."""
    from . import serverstatus

    text = text or ""
    cut = len(text.encode("utf-8", "replace")) > MAX_OUTPUT
    if cut:
        text = text.encode("utf-8", "replace")[:MAX_OUTPUT].decode(
            "utf-8", "ignore")
    text = serverstatus.redact_log(text)
    text = _PGPASS_LINE.sub(r"\1***", text)
    for s in secrets_ or []:
        if s and len(s) >= 8:
            text = text.replace(s, "***")
    return text, cut


def check_command(command: str) -> str:
    command = str(command or "")
    if not command.strip():
        raise AccessError("type a command")
    if len(command) > MAX_COMMAND:
        raise AccessError(f"the command is longer than {MAX_COMMAND} "
                          "characters")
    if "\x00" in command:
        raise AccessError("the command holds a NUL character")
    return command


def known_secrets() -> list[str]:
    """Values the control plane holds that must never be echoed back."""
    out = []
    for name in ("HA_CONTROL_ALERT_WEBHOOK_SECRET", "HA_CONTROL_METRICS_TOKEN",
                 "HA_CONTROL_STORE_KEY", "HA_CONTROL_UI_PASSWORD",
                 "HA_CONTROL_UI_SESSION_SECRET"):
        val = settings.raw(name, "") if name in settings.BY_NAME else \
            os.environ.get(name, "")
        if val.strip():
            out.append(val.strip())
    return out


def run_command(node, command: str, timeout: int) -> dict:
    """Run one command on a node, as the control plane's account."""
    command = check_command(command)
    timeout = max(1, min(int(timeout), 300))
    started = time.monotonic()
    # `timeout` on the server stops the command there too: killing the
    # local ssh alone can leave it running on the far side.
    remote = (f"timeout -k 5 {timeout} /bin/bash -c {shlex.quote(command)}"
              " </dev/null")
    try:
        res = t.ssh_exec(node.host, remote, user=node.ssh_user,
                         key=t._key_for(node), timeout=timeout + 15,
                         check=False)
    except t.SSHError as exc:
        msg = str(exc)
        if "timed out" in msg:
            return {"exit": None, "timed_out": True, "stdout": "",
                    "stderr": f"stopped after {timeout}s", "truncated": False,
                    "seconds": round(time.monotonic() - started, 2)}
        raise AccessError(msg) from None
    if res.returncode == 124:
        return {"exit": 124, "timed_out": True, "stdout": "",
                "stderr": f"stopped after {timeout}s", "truncated": False,
                "seconds": round(time.monotonic() - started, 2)}
    secrets_ = known_secrets()
    out, cut1 = clean_output(res.stdout, secrets_)
    err, cut2 = clean_output(res.stderr, secrets_)
    return {"exit": res.returncode, "timed_out": False, "stdout": out,
            "stderr": err, "truncated": cut1 or cut2,
            "seconds": round(time.monotonic() - started, 2),
            "as": node.ssh_user + (" (sudo)" if sshkeys.get_store().elevates(
                node.ssh_user, node.host) else "")}


def accounts_view() -> list[dict]:
    store = sshkeys.get_store()
    return [{"host": k.split("@", 1)[1], "account": k.split("@", 1)[0],
             **val} for k, val in sorted(store.accounts().items())]


def to_json(obj) -> str:  # pragma: no cover
    return json.dumps(obj)
