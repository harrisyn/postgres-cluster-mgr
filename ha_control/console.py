"""A real terminal on a server, and live logs, in the browser.

Both run over a WebSocket on the console's own port, so they go through
the same reverse proxy, the same TLS and the same session as the rest
of the console. Nothing here listens anywhere else.

Terminal
    The browser runs xterm.js. Keystrokes go to `ssh` on the control
    plane, which runs a small relay on the server: it opens a
    pseudo-terminal there and starts a login shell for the control
    plane's SSH account. The shared key keeps its `restrict` option (no
    PTY from sshd): the PTY is made on the server by the relay, which is
    no more than the key could already do by running a command. Window
    size changes travel as a separate message, so `vim`, `htop` and
    `psql` draw at the right size.

    Opening one needs: a signed-in session, the CSRF token, the console
    password again (like "run a command" did), a WebSocket Origin that
    matches the console's own host, and "console commands" left on in
    Settings. Every session is in the activity log and the server log
    with who, where, when and how long; the keystrokes and the output
    are not recorded (they can hold passwords). A session ends after
    HA_CONTROL_TERMINAL_IDLE seconds without input (15 minutes),
    HA_CONTROL_TERMINAL_MAX seconds in all (2 hours), when the console
    session ends (sign-out or expiry), or when the tab closes.

Logs
    Read-only: a fixed command per source, chosen here from the node's
    runtime (Debian cluster log, `docker logs`, `docker service logs`,
    the journal), never anything the browser sends. The control
    plane's own log is kept in memory (`LogBuffer`) and streamed too.
"""
from __future__ import annotations

import base64
import collections
import hashlib
import json
import os
import re
import shlex
import socket
import struct
import subprocess
import sys
import threading
import time
from dataclasses import dataclass

from . import runtimes
from . import serverstatus
from . import transport as t
from . import validate as v

_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

OP_CONT, OP_TEXT, OP_BIN, OP_CLOSE, OP_PING, OP_PONG = 0x0, 0x1, 0x2, 0x8, 0x9, 0xA
MAX_FRAME = 1 << 20


class WSError(RuntimeError):
    pass


def accept_key(key: str) -> str:
    return base64.b64encode(hashlib.sha1((key + _GUID).encode()).digest()).decode()


def _hostport(value: str, scheme: str) -> str:
    v = value.strip().lower().rstrip("/")
    default = ":443" if scheme == "https" else ":80"
    return v[: -len(default)] if v.endswith(default) else v


def origin_ok(origin: str | None, host: str | None,
              forwarded_host: str | None = None,
              forwarded_proto: str | None = None) -> bool:
    """The page that opened the socket is this console.

    Browsers always send Origin on a WebSocket, and a page cannot forge
    it. A page on another site (or a sibling app on the same domain)
    has a different one; the cookie alone would let it in. That is
    cross-site WebSocket hijacking, and this is what stops it.
    """
    if not origin or not host:
        return False
    o = origin.strip().lower()
    if o.startswith("https://"):
        scheme, rest = "https", o[8:]
    elif o.startswith("http://"):
        scheme, rest = "http", o[7:]
    else:
        return False
    if "/" in rest:
        return False
    want = {_hostport(host, scheme)}
    if forwarded_host:
        want.add(_hostport(forwarded_host.split(",")[0], scheme))
    if forwarded_proto:
        want.add(_hostport(host, forwarded_proto.split(",")[0].strip().lower()))
    return _hostport(rest, scheme) in want


class WebSocket:
    """A server-side RFC 6455 connection over the handler's socket."""

    def __init__(self, rfile, wfile, sock) -> None:
        self.rfile, self.wfile, self.sock = rfile, wfile, sock
        self._send_lock = threading.Lock()
        self.closed = False

    def _read_exact(self, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = self.rfile.read(n - len(buf))
            if not chunk:
                raise WSError("the browser closed the connection")
            buf += chunk
        return buf

    def recv(self) -> tuple[int, bytes]:
        """One whole message: (opcode, payload). Control frames are
        answered here (ping) or returned (close)."""
        message, first_op = b"", None
        while True:
            b1, b2 = self._read_exact(2)
            fin, op = b1 & 0x80, b1 & 0x0F
            masked, n = b2 & 0x80, b2 & 0x7F
            if not masked:
                raise WSError("a browser frame must be masked")
            if n == 126:
                n = struct.unpack("!H", self._read_exact(2))[0]
            elif n == 127:
                n = struct.unpack("!Q", self._read_exact(8))[0]
            if n > MAX_FRAME:
                raise WSError("frame too large")
            mask = self._read_exact(4)
            data = bytearray(self._read_exact(n))
            for i in range(n):
                data[i] ^= mask[i % 4]
            data = bytes(data)
            if op == OP_PING:
                self._send(OP_PONG, data)
                continue
            if op == OP_PONG:
                continue
            if op == OP_CLOSE:
                return OP_CLOSE, data
            if op != OP_CONT:
                first_op = op
            message += data
            if len(message) > MAX_FRAME:
                raise WSError("message too large")
            if fin:
                return first_op or OP_BIN, message

    def _send(self, op: int, data: bytes) -> None:
        head = bytes([0x80 | op])
        n = len(data)
        if n < 126:
            head += bytes([n])
        elif n < 1 << 16:
            head += bytes([126]) + struct.pack("!H", n)
        else:
            head += bytes([127]) + struct.pack("!Q", n)
        with self._send_lock:
            if self.closed and op != OP_CLOSE:
                return
            self.wfile.write(head + data)
            self.wfile.flush()

    def send_text(self, obj) -> None:
        self._send(OP_TEXT, (obj if isinstance(obj, str) else json.dumps(obj)).encode())

    def send_bin(self, data: bytes) -> None:
        self._send(OP_BIN, data)

    def close(self, code: int = 1000, reason: str = "") -> None:
        if self.closed:
            return
        try:
            self._send(OP_CLOSE, struct.pack("!H", code) + reason.encode()[:120])
        except OSError:
            pass
        self.closed = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


# -- the terminal --------------------------------------------------------

# Runs on the server. Frames on stdin: 0x00 + len16 + keystrokes, or
# 0x01 + len16(4) + cols16 + rows16 for a resize. Output is the raw PTY.
RELAY = r'''
import os, pty, sys, select, struct, fcntl, termios, signal
cols, rows = int(sys.argv[1]), int(sys.argv[2])
cmd = sys.argv[3:]
pid, fd = pty.fork()
if pid == 0:
    os.environ["TERM"] = "xterm-256color"
    os.environ["HA_CONTROL_TERMINAL"] = "1"
    sh = "/bin/bash" if os.path.exists("/bin/bash") else (os.environ.get("SHELL") or "/bin/sh")
    os.chdir(os.path.expanduser("~"))
    if cmd:
        os.execvp(cmd[0], cmd)
    os.execvp(sh, [sh, "-l"])
def size(c, r):
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", r, c, 0, 0))
size(cols, rows)
inp, out, buf = sys.stdin.fileno(), sys.stdout.fileno(), b""
while True:
    try:
        r, _, _ = select.select([fd, inp], [], [])
    except InterruptedError:
        continue
    if fd in r:
        try:
            d = os.read(fd, 65536)
        except OSError:
            break
        if not d:
            break
        os.write(out, d)
    if inp in r:
        d = os.read(inp, 65536)
        if not d:
            break
        buf += d
        while len(buf) >= 3:
            n = struct.unpack(">H", buf[1:3])[0]
            if len(buf) < 3 + n:
                break
            kind, p, buf = buf[0], buf[3:3 + n], buf[3 + n:]
            if kind == 0:
                while p:
                    p = p[os.write(fd, p):]
            elif kind == 1 and n == 4:
                c, r2 = struct.unpack(">HH", p)
                size(c, r2)
                os.kill(pid, signal.SIGWINCH)
if cmd:
    # Docker leaves a command running in the container when its client
    # goes away, so the shell in there is asked to leave first.
    try:
        for keys in (b"\x03\x04", b"\x04"):      # psql first, then the shell
            os.write(fd, keys)
            select.select([], [], [], 0.3)
    except OSError:
        pass
try:
    os.kill(pid, signal.SIGHUP)
except OSError:
    pass
'''

NO_PYTHON = b"__ha_control_no_python3__"


# Without python3, `script` makes the PTY. It reports its device first
# (an OSC sequence a terminal ignores, stripped here anyway), so a
# resize can be applied to it from a second, short SSH command.
TTY_MARK = b"\x1b]777;ha-tty;"


def container_shell(place: dict, idle: int = 900) -> str:
    """A shell inside the container, with `psql` ready to use. It ends by
    itself too when it is left alone, should the connection just vanish."""
    inner = ('export TERM=xterm-256color PGUSER="${PGUSER:-${POSTGRES_USER:-postgres}}" '
             'PGDATABASE="${PGDATABASE:-postgres}"; '
             f"export TMOUT={int(idle) + 60}; "
             'cd "${PGDATA:-/}" 2>/dev/null; '
             "command -v bash >/dev/null 2>&1 && exec bash; exec sh")
    return (f"exec {place['docker']} exec -it {shlex.quote(v.service(place['container']))} "
            f"sh -c {shlex.quote(inner)}")


def remote_command(cols: int, rows: int, run: str | None = None) -> str:
    """The relay when python3 is there; `script` when it is not. `run`
    is what to run in it instead of the account's login shell."""
    cols, rows = max(10, min(int(cols), 500)), max(4, min(int(rows), 300))
    inner = ("printf '\\033]777;ha-tty;%s\\007' \"$(tty)\"; "
             f"stty cols {cols} rows {rows}; export TERM=xterm-256color; cd; "
             + (run or "exec /bin/bash -l"))
    cmd = f" /bin/sh -c {shlex.quote(run)}" if run else ""
    return (f"if command -v python3 >/dev/null 2>&1; then exec python3 -c {shlex.quote(RELAY)} "
            f"{cols} {rows}{cmd}; fi; echo {NO_PYTHON.decode()}; "
            f"exec script -qfc {shlex.quote(inner)} /dev/null")


def resize_command(tty: str, cols: int, rows: int) -> str:
    """Resize a `script` PTY from outside (the fallback)."""
    if not re.fullmatch(r"/dev/pts/\d{1,6}", tty):
        raise ValueError("not a pseudo-terminal")
    cols, rows = max(10, min(int(cols), 500)), max(4, min(int(rows), 300))
    return (f"stty -F {tty} cols {cols} rows {rows} && "
            f"pkill -WINCH -t {tty[5:]} 2>/dev/null; true")


def frame_input(data: bytes) -> bytes:
    out = b""
    for i in range(0, len(data), 60000):
        part = data[i:i + 60000]
        out += b"\x00" + struct.pack(">H", len(part)) + part
    return out


def frame_resize(cols: int, rows: int) -> bytes:
    cols, rows = max(10, min(int(cols), 500)), max(4, min(int(rows), 300))
    return b"\x01" + struct.pack(">H", 4) + struct.pack(">HH", cols, rows)


@dataclass
class Limits:
    idle: int = 900
    total: int = 7200


class Relay:
    """Pipes a WebSocket to a process: bytes both ways until either ends."""

    def __init__(self, ws: WebSocket, argv: list[str], env=None,
                 framed: bool = True, limits: Limits | None = None,
                 still_signed_in=None, read_only: bool = False,
                 resizer=None) -> None:
        self.ws, self.framed = ws, framed
        # resizer(tty, cols, rows): resize a `script` PTY (no python3).
        self.resizer = resizer
        self.tty: str | None = None
        self._size: tuple[int, int] | None = None
        self.limits = limits or Limits()
        self.still_signed_in = still_signed_in or (lambda: True)
        self.read_only = read_only
        self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, env=env, bufsize=0)
        self.started = time.monotonic()
        self.last_input = self.started
        self.bytes_in = self.bytes_out = 0
        self.reason = "closed"
        self._raw = not framed
        self._seen_output = False
        self._pending = b""

    def _pump_out(self) -> None:
        try:
            while True:
                d = self.proc.stdout.read1(65536) if hasattr(self.proc.stdout, "read1") \
                    else os.read(self.proc.stdout.fileno(), 65536)
                if not d:
                    break
                if not self._seen_output and self.framed:
                    self._seen_output = True
                    if d.startswith(NO_PYTHON):
                        # No python3 there: plain `script`, raw input.
                        self._raw = True
                        d = d[len(NO_PYTHON):].lstrip(b"\r\n")
                    if self._pending:
                        self._write(self._pending)
                        self._pending = b""
                if self._raw and self.tty is None and TTY_MARK in d:
                    i = d.index(TTY_MARK)
                    j = d.find(b"\x07", i)
                    if j > 0:
                        self.tty = d[i + len(TTY_MARK):j].decode(errors="replace")[:32]
                        d = d[:i] + d[j + 1:]
                        if self._size:
                            self._resize(*self._size)
                self.bytes_out += len(d)
                if d:
                    self.ws.send_bin(d)
        except (OSError, WSError, ValueError):
            pass
        finally:
            if self.reason == "closed":
                self.reason = "the shell ended"
            self.ws.close(1000, "ended")

    def _write(self, data: bytes) -> None:
        if self.proc.poll() is not None:
            return
        try:
            self.proc.stdin.write(data)
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError, ValueError):
            pass

    def _resize(self, cols: int, rows: int) -> None:
        if not (self.resizer and self.tty):
            return
        tty = self.tty
        threading.Thread(target=lambda: self._try_resize(tty, cols, rows),
                         daemon=True).start()

    def _try_resize(self, tty, cols, rows) -> None:
        try:
            self.resizer(tty, cols, rows)
        except Exception:  # noqa: BLE001 - a resize is best effort
            pass

    def _send_keys(self, data: bytes) -> None:
        if self.read_only:
            return
        if self.framed and not self._seen_output:
            self._pending += frame_input(data)  # decided once output starts
            return
        self._write(data if self._raw else frame_input(data))

    def _watchdog(self) -> None:
        while self.proc.poll() is None and not self.ws.closed:
            time.sleep(2)
            now = time.monotonic()
            if self.limits.idle and now - self.last_input > self.limits.idle:
                self.reason = f"no input for {self.limits.idle // 60} minutes"
            elif self.limits.total and now - self.started > self.limits.total:
                self.reason = f"the {self.limits.total // 60}-minute limit was reached"
            elif not self.still_signed_in():
                self.reason = "the console session ended"
            else:
                continue
            try:
                self.ws.send_text({"type": "closing", "reason": self.reason})
            except (OSError, WSError):
                pass
            self.stop()
            self.ws.close(1000, "limit")
            return

    def stop(self) -> None:
        if self.proc.poll() is None:
            try:
                self.proc.stdin.close()
            except OSError:
                pass
            try:
                self.proc.terminate()
                self.proc.wait(timeout=3)
            except (subprocess.TimeoutExpired, OSError):
                self.proc.kill()

    def run(self) -> None:
        out = threading.Thread(target=self._pump_out, daemon=True)
        out.start()
        threading.Thread(target=self._watchdog, daemon=True).start()
        try:
            while not self.ws.closed:
                op, data = self.ws.recv()
                if op == OP_CLOSE:
                    self.reason = "the browser closed it"
                    break
                if op == OP_BIN:
                    self.last_input = time.monotonic()
                    self.bytes_in += len(data)
                    self._send_keys(data)
                elif op == OP_TEXT:
                    try:
                        msg = json.loads(data.decode() or "{}")
                    except ValueError:
                        continue
                    if msg.get("type") == "resize" and self.framed:
                        try:
                            size = (int(msg.get("cols", 80)), int(msg.get("rows", 24)))
                        except (TypeError, ValueError):
                            continue
                        self._size = size
                        if not self._raw and self._seen_output:
                            self._write(frame_resize(*size))
                        elif not self._raw:
                            self._pending += frame_resize(*size)
                        else:
                            self._resize(*size)
                    elif msg.get("type") == "input" and isinstance(msg.get("data"), str):
                        self.last_input = time.monotonic()
                        b = msg["data"].encode()
                        self.bytes_in += len(b)
                        self._send_keys(b)
        except (WSError, OSError, ValueError):
            if self.reason == "closed":
                self.reason = "the connection dropped"
        finally:
            self.stop()
            self.ws.close()
            out.join(timeout=3)

    @property
    def seconds(self) -> int:
        return int(time.monotonic() - self.started)


def terminal_argv(node, cols: int, rows: int,
                  run: str | None = None) -> tuple[list[str], dict | None]:
    """ssh to the node as its SSH account, running the relay. Never
    elevated: the shell is the account's own; it can use sudo."""
    return t.ssh_argv(node.host, remote_command(cols, rows, run), user=node.ssh_user,
                      key=t._key_for(node), elevate=False)


def resizer_for(node):
    def resize(tty: str, cols: int, rows: int) -> None:
        t.ssh_exec(node.host, resize_command(tty, cols, rows), user=node.ssh_user,
                   key=t._key_for(node), timeout=10, check=False, elevate=False)
    return resize


# -- logs ----------------------------------------------------------------

LOG_LINES = 300


def log_sources(cluster, node) -> list[dict]:
    """What can be followed on a node, in the order it is offered."""
    out = []
    place = runtimes.last(node)
    if place["kind"] == "swarm":
        out.append({"id": "postgres", "label": f"PostgreSQL (Swarm service {place['service']})"})
    elif place["kind"] == "container":
        out.append({"id": "postgres", "label": f"PostgreSQL (container {place['service']})"})
    else:
        out.append({"id": "postgres", "label": "PostgreSQL"})
    dog, p = place.get("pgdog"), cluster.pooler
    if dog:
        how = {"swarm": f" (Swarm service {dog['service']})",
               "container": f" (container {dog['service']})"}.get(dog["kind"], "")
        out.append({"id": "pgdog", "label": f"PgDog{how}"})
    elif p is not None and p.host in (node.host, node.public_host, node.mesh_ip):
        out.append({"id": "pgdog", "label": "PgDog"})
    out.append({"id": "system", "label": "System journal"})
    out.append({"id": "auth", "label": "Sign-ins and sudo"})
    return out


class PoolerHost:
    """A server that runs PgDog and nothing else we know of. It has one
    log to follow, and is reached the way PgDog was installed there."""

    def __init__(self, cluster) -> None:
        from . import pgdog
        self.name = cluster.pooler.name
        self.host, self.ssh_user, self.key = pgdog._ssh_target(cluster)  # noqa: SLF001


def pooler_host(cluster) -> PoolerHost | None:
    """PgDog's own server, when we installed it on one that has no
    database of the cluster."""
    from . import pgdog
    if (cluster is None or not pgdog.is_managed(cluster)
            or not cluster.pooler.enabled
            or pgdog.pooler_node(cluster) is not None
            or cluster.has_node(cluster.pooler.name)):
        return None
    return PoolerHost(cluster)


def container_follow(place: dict, n: int, logfile: bool = True, only: str = "") -> str:
    """Follow a log in Docker (PostgreSQL's or PgDog's), across restarts and redeploys.

    A container's log ends when the container does, and a deploy puts a
    new one under a new name in its place. So the container is looked up
    again each time the log ends, by service or name, and followed from
    where it left off. While there is none, a byte that a terminal does
    not show is written now and then: that is what ends the script when
    nobody is listening any more. `only` is a pipe the lines go through.
    """
    d, name = place["docker"], v.service(place["service"])
    if place.get("elsewhere"):
        return (f"exec {d} service logs --raw -f --tail {n} {name} 2>&1{only}")
    flt = (f"label=com.docker.swarm.service.name={name}" if place["kind"] == "swarm"
           else f"name=^/{name}$")
    return "\n".join([
        f"q() {{ {d} ps $1 --filter {shlex.quote(flt)} --format '{{{{.Names}}}}' 2>/dev/null | head -n 1; }}",
        f'e=$({d} ps -q 2>&1 >/dev/null) || {{ echo "[docker did not answer: $e]"; exit 1; }}',
        "last=; at=; waiting=",
        "while :; do",
        "  c=$(q)",
        '  if [ -z "$last$c" ]; then',
        "    old=$(q -a)",
        f'    [ -z "$old" ] || {{ {d} logs --tail {n} "$old" 2>&1{only}; last=$old; at=$(date +%s); }}',
        "  fi",
        '  if [ -n "$c" ]; then',
        f'    if [ -z "$last" ]; then set -- --tail {n}',
        '    elif [ "$c" = "$last" ]; then set -- --since "$at"; echo "[$c is running again]"',
        '    else set -- --tail all; echo "[a new container: $c]"; fi',
        "    last=$c; waiting=",
        (f"    f=$({d} exec \"$c\" {serverstatus.CONTAINER_LOGFILE} 2>/dev/null | head -n 1)"
         if logfile else "    f="),
        '    if [ -n "$f" ]; then',
        '      echo "[PostgreSQL writes to $f in the container]"',
        f'      {d} exec "$c" tail -n {n} -F "$f" 2>&1',
        "    else",
        (f'      {{ {d} logs -f "$@" "$c" 2>&1 || {{ echo "[docker could not give the log of $c]"; sleep 30; }}; }}{only}'
         if only else
         f'      {d} logs -f "$@" "$c" 2>&1 || {{ echo "[docker could not give the log of $c]"; exit 1; }}'),
        "    fi",
        "    at=$(date +%s); sleep 1",
        "  else",
        f'    [ -n "$waiting" ] || echo "[{name} has no container running here; waiting for one]"',
        "    waiting=1; printf '\\000'; sleep 3",
        "  fi",
        "done"])


def log_command(cluster, node, source: str, lines: int = LOG_LINES,
                place: dict | None = None) -> str:
    """The fixed, read-only follow command for one source on one node."""
    n = int(max(10, min(int(lines), 2000)))
    if source == "postgres":
        place = place or runtimes.recorded(node)
        if place["kind"] != "host":
            return container_follow(place, n)
        port = int(node.port)
        # The Debian cluster on this port: its log file, or its unit.
        return (
            f"f=$(pg_lsclusters -h 2>/dev/null | awk '$3 == {port} {{print $7; exit}}'); "
            f"u=$(pg_lsclusters -h 2>/dev/null | awk '$3 == {port} {{print \"postgresql@\" $1 \"-\" $2; exit}}'); "
            f'if [ -n "$f" ] && [ -r "$f" ]; then exec tail -n {n} -F "$f"; '
            f'elif [ -n "$u" ] && command -v journalctl >/dev/null; then exec journalctl -u "$u" -n {n} -f --no-hostname -o short-iso; '
            f"else echo 'No log file was found for the PostgreSQL on port {port}.'; fi")
    if source == "pgdog":
        dog = (place or {}).get("pgdog")
        # The console signs in to read the traffic, every few seconds while
        # someone looks. That would drown everything else in this log.
        user = v.pg_ident(cluster.pooler.admin_user, "pooler admin user") if cluster.pooler else "admin"
        db = v.pg_ident(cluster.pooler.admin_db, "pooler admin database") if cluster.pooler else "admin"
        ours = f'client "{user}" (dis)?connected (to|from) database "{db}"'
        only = f" | grep -a --line-buffered -vE {shlex.quote(ours)}"
        note = "echo '[sign-ins to the admin database are left out]'; "
        if dog and dog["kind"] != "unit":
            return note + container_follow(dog, n, logfile=False, only=only)
        return note + (
            f"if systemctl list-unit-files pgdog.service >/dev/null 2>&1 && systemctl cat pgdog.service >/dev/null 2>&1; "
            f"then journalctl -u pgdog -n {n} -f --no-hostname -o short-iso{only}; exit; fi; "
            "c=$(docker ps --filter ancestor=ghcr.io/pgdogdev/pgdog --format '{{.Names}}' 2>/dev/null | head -n1); "
            "[ -n \"$c\" ] || c=$(docker ps --format '{{.Names}} {{.Image}}' 2>/dev/null | awk 'tolower($2) ~ /pgdog/ {print $1; exit}'); "
            f'if [ -n "$c" ]; then docker logs -f --tail {n} "$c" 2>&1{only}; exit; fi; '
            "echo 'PgDog was not found here as a service or a container.'")
    if source == "system":
        return (f"if command -v journalctl >/dev/null; then exec journalctl -n {n} -f --no-hostname -o short-iso; "
                f"else exec tail -n {n} -F /var/log/syslog /var/log/messages 2>/dev/null; fi")
    if source == "auth":
        return (f"if [ -r /var/log/auth.log ]; then exec tail -n {n} -F /var/log/auth.log; "
                f"elif command -v journalctl >/dev/null; then exec journalctl -n {n} -f --no-hostname -o short-iso _COMM=sshd + _COMM=sudo; "
                "else echo 'No sign-in log was found.'; fi")
    raise ValueError(f"unknown log source {source!r}")


def log_argv(cluster, node, source: str) -> tuple[list[str], dict | None]:
    # Reading the server's logs needs root on most systems: the service
    # account is elevated by the usual rule.
    if isinstance(node, PoolerHost):
        return t.ssh_argv(node.host, log_command(cluster, node, "pgdog"),
                          user=node.ssh_user, key=node.key)
    place = None
    if source in ("postgres", "pgdog"):
        try:
            place = runtimes.look(node)
        except t.SSHError:
            place = None        # the follow command will say why
    return t.ssh_argv(node.host, log_command(cluster, node, source, place=place),
                      user=node.ssh_user, key=t._key_for(node))


class LogBuffer:
    """The control plane's own output, kept in memory for the Logs page.

    Wraps stdout: every line still goes to the container log as before,
    and the last `limit` lines are kept here. Nothing secret is printed
    to begin with (see `api.redact`); this only keeps what was printed.
    """

    def __init__(self, stream, limit: int = 2000) -> None:
        self._stream = stream
        self.lines: collections.deque = collections.deque(maxlen=limit)
        self.seq = 0
        self._partial = ""
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)

    def write(self, s: str) -> int:
        n = self._stream.write(s)
        with self._cond:
            text = self._partial + s
            *done, self._partial = text.split("\n")
            stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            for line in done:
                if line.strip():
                    self.seq += 1
                    self.lines.append((self.seq, f"{stamp} {line}"))
            if done:
                self._cond.notify_all()
        return n

    def flush(self) -> None:
        self._stream.flush()

    def __getattr__(self, name):
        return getattr(self._stream, name)

    def since(self, seq: int, wait: float = 0) -> list[tuple[int, str]]:
        with self._cond:
            if wait and (not self.lines or self.lines[-1][0] <= seq):
                self._cond.wait(timeout=wait)
            return [x for x in self.lines if x[0] > seq]


_BUFFER: LogBuffer | None = None


def install_log_buffer() -> LogBuffer:
    global _BUFFER
    if _BUFFER is None:
        _BUFFER = LogBuffer(sys.stdout)
        sys.stdout = _BUFFER
    return _BUFFER


def log_buffer() -> LogBuffer | None:
    return _BUFFER


def stream_buffer(ws: WebSocket, lines: int = LOG_LINES, still_signed_in=None) -> None:
    """Follow the control plane's own log until the browser goes away."""
    buf = log_buffer()
    if buf is None:
        ws.send_bin(b"The control plane's log is not being kept in memory.\r\n")
        return
    stop = threading.Event()

    def reader():
        try:
            while True:
                op, _ = ws.recv()
                if op == OP_CLOSE:
                    break
        except (WSError, OSError):
            pass
        stop.set()
    threading.Thread(target=reader, daemon=True).start()
    backlog = list(buf.lines)[-lines:]
    seq = backlog[-1][0] if backlog else buf.seq
    if backlog:
        ws.send_bin(("\r\n".join(x[1] for x in backlog) + "\r\n").encode())
    checked = time.monotonic()
    while not stop.is_set() and not ws.closed:
        new = buf.since(seq, wait=1.0)
        if new:
            seq = new[-1][0]
            try:
                ws.send_bin(("\r\n".join(x[1] for x in new) + "\r\n").encode())
            except (OSError, WSError):
                break
        if still_signed_in and time.monotonic() - checked > 10:
            checked = time.monotonic()
            if not still_signed_in():
                break
    ws.close()
