"""SQL and SSH transports.

Two separate paths, because PostgreSQL operations and filesystem
operations need different access:

- **SQL** over the private VLAN for anything PostgreSQL itself can do.
- **SSH** for the filesystem work: `standby.signal`, `primary_conninfo`,
  the data directory, and fencing a node.

Both are deliberately thin. The interesting logic lives in `ops.py`.
"""
from __future__ import annotations

import base64
import csv
import hmac
import io
import os
import re
import shlex
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path

from . import secrets as _secrets

# Where the host keys are recorded. It has to be somewhere the app can
# write: the compose mounts /root/.ssh read-only, so ssh cannot keep
# its own file there.
DEFAULT_KNOWN_HOSTS = "/etc/ha-control/secrets/known_hosts"

# One field can hold a whole answer: the Performance page reads the
# catalog as a single JSON value, and a database with a few hundred
# tables passes Python's default limit of 128 KB. psql has already
# handed over all of its output by the time it is parsed, so the limit
# protects nothing here. (2**31 - 1 is the most every platform accepts.)
csv.field_size_limit(2**31 - 1)

# Point libpq at the .pgpass file before any connection is made, so
# passwords never appear on a command line.
_secrets.ensure_env()


class SQLError(RuntimeError):
    """A query failed."""


class SSHError(RuntimeError):
    """A remote command failed."""


@dataclass
class SQLResult:
    columns: list[str]
    rows: list[tuple]

    def dicts(self) -> list[dict]:
        return [dict(zip(self.columns, r)) for r in self.rows]

    def scalar(self):
        if not self.rows or not self.rows[0]:
            return None
        return self.rows[0][0]


_REMARK = re.compile(r"^(?:psql:\S*:\d+: )?(?:WARNING|NOTICE):")
_REMARK_MORE = re.compile(r"^(?:DETAIL|HINT|CONTEXT|LOCATION):")


def error_text(text: str) -> str:
    """What failed, without the remarks PostgreSQL prints around it.

    A server can send a warning with every connection (a collation
    version mismatch is one), long enough to push the error itself out
    of whatever is shown. Text that is only remarks is left as it is.
    """
    text = (text or "").strip()
    kept, skipping = [], False
    for line in text.splitlines():
        if _REMARK.match(line):
            skipping = True
        elif not (skipping and (_REMARK_MORE.match(line) or line[:1].isspace())):
            skipping = False
            kept.append(line)
    return "\n".join(kept).strip() or text


def _psql(dsn: str, sql: str, timeout: int = 30,
          passfile: str | None = None) -> SQLResult:
    """Run a query with psql in a machine-readable format.

    Uses `-A -t -F` with a field separator that cannot appear in a
    value, and `--csv` for the header so the column names survive.
    """
    cmd = [
        # -w: never prompt for a password. A missing pgpass entry is an
        # error to report, not a prompt that hangs until the timeout.
        "psql", "-w", dsn,
        "-v", "ON_ERROR_STOP=1",
        "--csv",
        "-c", sql,
    ]
    env = None
    if passfile is not None:
        # A one-off passfile (a password being tested before it is
        # saved). Still a file, never an argument or PGPASSWORD.
        env = dict(os.environ, PGPASSFILE=passfile)
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            stdin=subprocess.DEVNULL, env=env,
        )
    except FileNotFoundError as exc:
        raise SQLError("psql is not installed on this host") from exc
    except subprocess.TimeoutExpired as exc:
        raise SQLError(f"query timed out after {timeout}s") from exc

    if proc.returncode != 0:
        raise SQLError(error_text(proc.stderr or proc.stdout or "query failed"))

    out = proc.stdout.strip()
    if not out:
        return SQLResult([], [])

    try:
        rows = list(csv.reader(io.StringIO(out)))
    except csv.Error as exc:
        raise SQLError(f"cannot read psql's answer: {exc}") from exc
    if not rows:
        return SQLResult([], [])
    header = [h.strip() for h in rows[0]]
    body = [tuple(r) for r in rows[1:] if r]
    return SQLResult(header, body)


def query(dsn: str, sql: str, timeout: int = 30,
          passfile: str | None = None) -> SQLResult:
    return _psql(dsn, sql, timeout, passfile=passfile)


def query_many(dsn: str, sqls: list[str], timeout: int = 10) -> list[SQLResult | None]:
    """Several read-only statements over one connection.

    The answers come back in order. A statement that fails ends the run,
    so it and the ones after it are None; when nothing at all came back
    the error is raised.
    """
    mark = "ha-control-next-answer"
    cmd = ["psql", "-w", dsn, "-v", "ON_ERROR_STOP=1", "--csv"]
    for sql in sqls:
        cmd += ["-c", f"\\echo {mark}", "-c", sql]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout, stdin=subprocess.DEVNULL)
    except FileNotFoundError as exc:
        raise SQLError("psql is not installed on this host") from exc
    except subprocess.TimeoutExpired as exc:
        raise SQLError(f"query timed out after {timeout}s") from exc
    parts = proc.stdout.split(mark + "\n")[1:]
    if proc.returncode != 0:
        parts = parts[:-1]          # the last one is the one that failed
        if not parts:
            raise SQLError((proc.stderr or proc.stdout or "query failed").strip())
    out: list[SQLResult | None] = []
    for part in parts:
        try:
            rows = list(csv.reader(io.StringIO(part.strip())))
        except csv.Error as exc:
            raise SQLError(f"cannot read psql's answer: {exc}") from exc
        out.append(SQLResult([h.strip() for h in rows[0]],
                             [tuple(r) for r in rows[1:] if r])
                   if rows else SQLResult([], []))
    return out + [None] * (len(sqls) - len(out))


def scalar(dsn: str, sql: str, timeout: int = 30):
    return _psql(dsn, sql, timeout).scalar()


def execute(dsn: str, sql: str, timeout: int = 60) -> str:
    """Run a statement that returns nothing. Returns stdout."""
    cmd = ["psql", "-w", dsn, "-v", "ON_ERROR_STOP=1", "-t", "-A", "-c", sql]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired as exc:
        raise SQLError(f"statement timed out after {timeout}s") from exc
    if proc.returncode != 0:
        raise SQLError(error_text(proc.stderr or proc.stdout or "statement failed"))
    return proc.stdout.strip()


def try_query(dsn: str, sql: str, timeout: int = 30) -> SQLResult | None:
    """Run a query, returning None instead of raising.

    Used for checks that are expected to fail on some nodes - a node
    that is down should not abort a whole status collection.
    """
    try:
        return _psql(dsn, sql, timeout)
    except SQLError:
        return None


# ---------------------------------------------------------------------------
# SSH
# ---------------------------------------------------------------------------


@dataclass
class SSHResult:
    stdout: str
    stderr: str
    returncode: int

    @property
    def ok(self) -> bool:
        return self.returncode == 0

    @property
    def out(self) -> str:
        return self.stdout.strip()


def known_hosts_path() -> str | None:
    """A writable file for the host keys, or None.

    The compose mounts `/root/.ssh` **read-only**, so ssh cannot write
    `~/.ssh/known_hosts`: with `StrictHostKeyChecking=accept-new` the
    host key is accepted for that one connection and then forgotten,
    and nothing notices when it changes later - the initial password
    would go to a host nobody has checked.

    The file lives in the credential store instead, which is a volume
    the app owns. `accept-new` then records the key on the first
    connection and refuses the host afterwards if the key changes.
    """
    raw = os.environ.get("HA_CONTROL_KNOWN_HOSTS", "").strip()
    path = Path(raw) if raw else Path(DEFAULT_KNOWN_HOSTS)
    try:
        if path.parent.is_dir() and os.access(path.parent, os.W_OK):
            return str(path)
    except OSError:
        pass
    return None


PINNED = "ha-control-pinned"
_hosts_lock = threading.Lock()


def _host_key_options(host: str = "") -> list[str]:
    """The options that make the host keys writable and recorded."""
    path = known_hosts_path()
    if not path:
        return []
    out = ["-o", f"UserKnownHostsFile={path}"]
    if host and _is_pinned(path, host):
        # We know this server's key from before it existed, so a first
        # answer with any other key, of any kind, is refused.
        out = ["-o", "StrictHostKeyChecking=yes",
               "-o", "HostKeyAlgorithms=ssh-ed25519", *out]
    return out


def _is_pinned(path: str, host: str) -> bool:
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return False
    return any(x.split()[:1] == [host] and x.split()[-1] == PINNED for x in lines)


def _names(line: str, host: str) -> bool:
    """Whether a known_hosts line is about this host, hashed or not."""
    first = (line.split() or [""])[0]
    if first.startswith("|1|"):
        try:
            salt, digest = (base64.b64decode(x) for x in first.split("|")[2:4])
        except ValueError:
            return False
        return hmac.compare_digest(hmac.new(salt, host.encode(), "sha1").digest(), digest)
    return host in first.split(",")


def pin_host(host: str, keys: list[str]) -> None:
    """Accept only these ed25519 host keys from a server. None forgets it."""
    from . import validate as v
    host = v.host(host)
    path = known_hosts_path()
    if not path:
        raise SSHError("there is no writable place to keep server identities")
    with _hosts_lock:
        p = Path(path)
        old = p.read_text(encoding="utf-8").splitlines() if p.exists() else []
        keep = [x for x in old if not _names(x, host)]
        for key in keys:
            kind, blob = key.split()[:2]
            if kind != "ssh-ed25519" or not re.fullmatch(r"[A-Za-z0-9+/=]+", blob):
                raise SSHError("that is not an ed25519 host key")
            keep.append(f"{host} {kind} {blob} {PINNED}")
        tmp = p.with_name(p.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("".join(f"{x}\n" for x in keep))
        os.replace(tmp, p)


def _destination(user: str, host: str) -> str:
    """`user@host`, refused when either part could be misread.

    The config is validated where it is loaded, so this only fires
    when a caller hands in something that never went through it.
    """
    from . import validate as v
    try:
        v.unix_user(user)
        h = v.host(host)
    except v.ValidationError as exc:
        raise SSHError(f"refusing to connect: {exc}") from None
    return f"{user}@{h}"


def ssh_argv(host: str, command: str, user: str = "root",
             key: str | None = None, password: str | None = None,
             elevate: bool | None = None) -> tuple[list[str], dict | None]:
    """The ssh command line (and environment) that runs `command` on
    `host`. Shared by `ssh_exec` and by the streaming console (the
    terminal and the log viewer), so both reach a server the same way:
    the same host key pinning, `--` before the destination, and the
    same elevation rule. See `ssh_exec` for the details.
    """
    if elevate is None:
        elevate = False
        if user != "root" and not password:
            try:
                from . import sshkeys
                elevate = sshkeys.get_store().elevates(user, host)
            except Exception:  # noqa: BLE001
                elevate = False
    if elevate:
        # sudo clears the environment; SSH_CONNECTION is carried over
        # (expanded by the login shell, before sudo) so a script can
        # still tell which address the control plane came from.
        command = ('sudo -n -H -- env SSH_CONNECTION="$SSH_CONNECTION" '
                   "/bin/bash -c " + shlex.quote(command))

    cmd = ["ssh"]
    if password:
        # sshpass reads the password from the environment and feeds it
        # to ssh's prompt. BatchMode has to go: it stops ssh asking
        # for a password at all, which is the one thing sshpass is
        # there to answer.
        cmd = ["sshpass", "-e", "ssh"]
        cmd += ["-o", "StrictHostKeyChecking=accept-new",
                "-o", "ConnectTimeout=10",
                "-o", "LogLevel=ERROR",
                "-o", "NumberOfPasswordPrompts=1",
                "-o", "PreferredAuthentications=password,keyboard-interactive"]
    else:
        cmd += ["-o", "BatchMode=yes",
                "-o", "StrictHostKeyChecking=accept-new",
                "-o", "ConnectTimeout=10",
                "-o", "LogLevel=ERROR"]
    # ssh keeps the first value it sees for an option.
    at = cmd.index("ssh") + 1
    cmd[at:at] = _host_key_options(host)
    if key:
        cmd += ["-i", key]
    # `--` ends ssh's options: whatever the destination holds, it can
    # never be read as one (`-oProxyCommand=...` runs a local command).
    # One argument, so the remote shell sees exactly this. It must not
    # be quoted - the remote shell would then treat it as a single word.
    cmd += ["--", _destination(user, host), command]

    env = None
    if password:
        env = dict(os.environ)
        env["SSHPASS"] = password

    return cmd, env


def ssh_exec(
    host: str,
    command: str,
    user: str = "root",
    key: str | None = None,
    timeout: int = 60,
    check: bool = True,
    password: str | None = None,
    input: str | None = None,
    elevate: bool | None = None,
) -> SSHResult:
    """Run a shell command on a remote host over SSH.

    `elevate`: run the command through `sudo -n` (as root). None, the
    default, decides from the credential store: an account the control
    plane created as its service account (`serveraccess`) is elevated,
    every other account runs as itself, as before. The command is
    quoted once for the remote shell, and stdin still reaches it.

    `input` is fed to the remote command's stdin. Anything secret - a
    private key, a password verifier - goes this way, never in
    `command`, which is visible in `ps` on both ends.

    The command must be passed to the remote shell as a **single**
    argument. Passing `["sh", "-c", command]` as separate argv elements
    does not work: ssh joins the remote command with spaces and the
    remote shell re-parses it, so `sh -c "a && b"` becomes
    `sh -c a && b` - the `&&` then applies to the wrong command. That
    silently breaks every command that uses `&&`, `||` or a redirect.

    Passing the whole command as one argument avoids the re-parse.
    It must NOT be `shlex.quote`d either - the remote shell then sees
    the literal quote characters and treats the whole thing as one
    word, so `test -f x && echo y` becomes a single argument and the
    `&&` never separates the commands.

    A `password` is only for a node's *first* connection, during the
    key bootstrap. It is handed to `sshpass` through the environment
    (`SSHPASS`), never on the command line and never written down, so
    it cannot show up in `ps` or in a log line. It *is* visible in
    `/proc/<pid>/environ` to root while the connection is open.
    """
    cmd, env = ssh_argv(host, command, user=user, key=key,
                        password=password, elevate=elevate)

    try:
        extra = {"input": input} if input is not None else {}
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, env=env,
            **extra,
        )
    except subprocess.TimeoutExpired as exc:
        raise SSHError(f"ssh to {host} timed out after {timeout}s") from exc
    except FileNotFoundError as exc:
        raise SSHError("ssh is not installed on this host") from exc

    res = SSHResult(proc.stdout, proc.stderr, proc.returncode)
    if check and not res.ok:
        raise SSHError(
            f"command failed on {host} (rc={res.returncode}): "
            f"{error_text(res.stderr or res.stdout)[:500]}"
        )
    return res


def ssh_reachable(host: str, user: str = "root", key: str | None = None,
                  timeout: int = 8, password: str | None = None) -> bool:
    """Can we open an SSH connection and run a trivial command?"""
    try:
        res = ssh_exec(
            host, "true", user=user, key=key, timeout=timeout, check=False,
            password=password,
        )
        return res.ok
    except SSHError:
        return False


def scp_to(local: str, remote: str, host: str, user: str = "root",
           key: str | None = None, timeout: int = 60) -> None:
    cmd = ["scp", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
           "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR"]
    # scp hands these to ssh, which keeps the first value it sees.
    cmd[1:1] = _host_key_options(host)
    if key:
        cmd += ["-i", key]
    dest = _destination(user, host)
    if ":" in host:  # scp needs an IPv6 address in brackets
        u, h = dest.split("@", 1)
        dest = f"{u}@[{h}]"
    cmd += ["--", local, f"{dest}:{remote}"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise SSHError(f"scp to {host} failed: {proc.stderr.strip()[:300]}")


def quote(s: str) -> str:
    return shlex.quote(s)


# ---------------------------------------------------------------------------
# Configuration changes that need the filesystem
# ---------------------------------------------------------------------------

# On PostgreSQL 17, `ALTER SYSTEM` is a superuser-only operation - the
# `pg_write_all_settings` role that was proposed for it was never
# implemented, so no role grants it. The control plane therefore edits
# postgresql.auto.conf over SSH (it needs SSH to fence a node anyway)
# and then calls pg_reload_conf().
#
# The file lives in the data directory, whose path differs between a
# host install and a container.

AUTO_CONF_LOCATIONS = (
    # Host paths for a Debian/Ubuntu host install.
    "/var/lib/postgresql/{major}/main/postgresql.auto.conf",
    # Host path for the the standby, which runs PostgreSQL in a
    # container with the data directory bind-mounted.
    "/srv/pg-replica/{major}-main/postgresql.auto.conf",
    # The path inside the container, for when the app runs the command
    # through `docker exec` rather than directly on the host.
    "/var/lib/postgresql/data/postgresql.auto.conf",
)


def _key_for(node) -> str | None:
    """The private key to use for an ordinary connection to a node.

    A node that has been onboarded with the shared key is reached with
    the shared key and nothing else; every other node is reached with
    the key its configuration names.
    """
    from . import sshkeys

    try:
        return sshkeys.resolve_key(node)
    except sshkeys.CredentialError as exc:
        raise SSHError(str(exc)) from exc


def find_auto_conf(node, major: int = 17) -> tuple[str, str] | None:
    """Locate postgresql.auto.conf on a node, over SSH.

    Returns `(prefix, path)`. The prefix is empty when the file is on
    the host, and `docker exec <container>` when it lives inside the
    container that runs PostgreSQL. A node that runs PostgreSQL in a
    container has the file at a different path on the host than inside
    the container, so each candidate is tried on the host first and
    then inside the container.
    """
    key = _key_for(node)
    user = node.ssh_user

    for tmpl in AUTO_CONF_LOCATIONS:
        path = tmpl.format(major=major)
        res = ssh_exec(
            node.host,
            f"test -f {path} && echo {path}",
            user=user, key=key, timeout=20, check=False,
        )
        if res.ok and res.out:
            return "", res.out.strip().splitlines()[-1]

    # Not on the host - look inside the container.
    if node.is_service:
        cmd = node.container_query()
        res = ssh_exec(node.host, cmd, user=user, key=key, timeout=20,
                       check=False)
        container = res.out.strip() if res.ok else ""
        if container:
            for tmpl in AUTO_CONF_LOCATIONS:
                path = tmpl.format(major=major)
                res = ssh_exec(
                    node.host,
                    f"docker exec {container} test -f {path} && echo {path}",
                    user=user, key=key, timeout=20, check=False,
                )
                if res.ok and res.out:
                    return f"docker exec -i {container}", path
    return None


def set_recovery_settings(node, settings: dict[str, str]) -> str:
    """Write settings into postgresql.auto.conf on a node.

    Values are written in the `key = 'value'` form that ALTER SYSTEM
    uses, so the file stays compatible with `ALTER SYSTEM RESET` and
    with `pg_file_settings`.

    A backup of the original file is kept alongside it. The file is
    edited in place with `sed` rather than rewritten, so a crash
    mid-edit cannot leave PostgreSQL with a truncated config.

    The path returned by `find_auto_conf` may be a `docker exec
    <container> <path>` command, in which case the edit runs inside
    the container.
    """
    for key in settings:
        if not re.fullmatch(r"[a-z_][a-z0-9_]*", key):
            raise SSHError(f"refusing to write the setting {key!r}")

    found = find_auto_conf(node)
    if not found:
        raise SSHError(
            f"could not find postgresql.auto.conf on {node.name} "
            f"({node.host}) - looked in "
            f"{', '.join(t.format(major=17) for t in AUTO_CONF_LOCATIONS)}"
        )
    prefix, file_path = found

    # Build the setting lines.
    lines = []
    for k, v in settings.items():
        escaped = str(v).replace("'", "''")
        lines.append(f"{k} = '{escaped}'")
    block = "\n".join(lines) + "\n"
    # The block travels base64-encoded, so nothing an operator typed -
    # a password with a quote in it, a `$(...)` in it - can change the
    # shape of the remote command.
    payload = base64.b64encode(block.encode("utf-8")).decode("ascii")
    keys = " ".join(settings.keys())

    # The script is built here, on the app side, so the remote shell
    # only ever sees a fixed shape.
    #
    # `-i` matters: without it `docker exec` does not attach stdin, so
    # the payload would never reach the file - and the `sed` above has
    # already deleted the old setting. The grep at the end is the
    # check that the write actually happened: a silent no-op has to be
    # a loud failure.
    script = f"""
set -e
F='{file_path}'
PRE='{prefix}'
run() {{ if [ -n "$PRE" ]; then $PRE "$@"; else "$@"; fi; }}
run cp -a "$F" "$F.ha-control.bak"
run touch "$F"
for K in {keys}; do
    run sed -i "/^[[:space:]]*$K[[:space:]]*=/d" "$F"
done
printf '%s' '{payload}' | base64 -d | run tee -a "$F" > /dev/null
for K in {keys}; do
    run grep -qE "^[[:space:]]*$K[[:space:]]*=" "$F" || {{
        echo "the setting $K was not written to $F" >&2
        exit 1
    }}
done
"""
    ssh_exec(
        node.host, script, user=node.ssh_user, key=_key_for(node),
        timeout=60, check=True,
    )
    return file_path
