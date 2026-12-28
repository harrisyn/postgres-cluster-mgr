"""The terminal and the log viewer: the WebSocket, who may open one,
and the relay between the browser and the server's shell."""
from __future__ import annotations

import base64
import json
import os
import socket
import struct
import sys
import threading
import time
from urllib.parse import urlparse

import pytest

from ha_control import console, runtimes
from ha_control import config as cfg


# -- a minimal browser-side WebSocket client -----------------------------

class WS:
    def __init__(self, base, path, cookie=None, origin="same"):
        u = urlparse(base)
        self.sock = socket.create_connection((u.hostname, u.port), timeout=10)
        key = base64.b64encode(os.urandom(16)).decode()
        host = f"{u.hostname}:{u.port}"
        hdr = [f"GET {path} HTTP/1.1", f"Host: {host}", "Upgrade: websocket",
               "Connection: Upgrade", f"Sec-WebSocket-Key: {key}",
               "Sec-WebSocket-Version: 13"]
        if origin == "same":
            hdr.append(f"Origin: http://{host}")
        elif origin:
            hdr.append(f"Origin: {origin}")
        if cookie:
            hdr.append(f"Cookie: {cookie}")
        self.sock.sendall(("\r\n".join(hdr) + "\r\n\r\n").encode())
        self.rf = self.sock.makefile("rb")
        status = self.rf.readline().decode()
        self.status = int(status.split()[1])
        self.headers = {}
        while True:
            line = self.rf.readline().decode().strip()
            if not line:
                break
            k, _, v = line.partition(":")
            self.headers[k.strip().lower()] = v.strip()
        if self.status == 101:
            assert self.headers["sec-websocket-accept"] == console.accept_key(key)

    def send(self, data, op=None):
        if isinstance(data, (dict, list)):
            data = json.dumps(data)
        if isinstance(data, str):
            data, op = data.encode(), op or 1
        op = op or 2
        mask = os.urandom(4)
        n = len(data)
        head = bytes([0x80 | op])
        if n < 126:
            head += bytes([0x80 | n])
        else:
            head += bytes([0x80 | 126]) + struct.pack("!H", n)
        body = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        self.sock.sendall(head + mask + body)

    def recv(self, timeout=10):
        self.sock.settimeout(timeout)
        b1, b2 = self.rf.read(2)
        n = b2 & 0x7F
        if n == 126:
            n = struct.unpack("!H", self.rf.read(2))[0]
        elif n == 127:
            n = struct.unpack("!Q", self.rf.read(8))[0]
        return b1 & 0x0F, self.rf.read(n)

    def messages(self, until=lambda ops: False, timeout=10):
        out, end = [], time.time() + timeout
        while time.time() < end:
            try:
                op, data = self.recv(timeout=max(0.1, end - time.time()))
            except (socket.timeout, ValueError, OSError):
                break
            out.append((op, data))
            if op == 8 or until(out):
                break
        return out

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def _cookie(client):
    return "; ".join(f"{c.name}={c.value}" for c in client.jar)


# -- unit ------------------------------------------------------------------

def test_the_accept_key_is_the_rfc_example():
    assert console.accept_key("dGhlIHNhbXBsZSBub25jZQ==") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="


@pytest.mark.parametrize("origin,host,fwd,ok", [
    ("https://pg.example.com", "pg.example.com", None, True),
    ("http://127.0.0.1:8080", "127.0.0.1:8080", None, True),
    ("https://pg.example.com", "ha-control:8080", "pg.example.com", True),
    ("https://pg.example.com:443", "pg.example.com", None, True),
    ("https://evil.example.com", "pg.example.com", None, False),
    ("https://pg.example.com.evil.io", "pg.example.com", None, False),
    ("null", "pg.example.com", None, False),
    (None, "pg.example.com", None, False),
    ("https://pg.example.com/x", "pg.example.com", None, False),
])
def test_only_the_console_itself_may_open_a_socket(origin, host, fwd, ok):
    assert console.origin_ok(origin, host, fwd) is ok


def test_log_commands_are_fixed_and_quoted():
    c = cfg.Cluster(primary="a", nodes=[
        cfg.Node(name="a", host="10.0.0.1", port=5433),
        cfg.Node(name="b", host="10.0.0.2", port=5432, service="pg_main", runtime="swarm"),
        cfg.Node(name="c", host="10.0.0.3", port=5432, service="pg-c", runtime="container"),
    ])
    assert "awk '$3 == 5433" in console.log_command(c, c.nodes[0], "postgres")
    swarm = console.log_command(c, c.nodes[1], "postgres")
    assert "label=com.docker.swarm.service.name=pg_main" in swarm and "docker logs -f" in swarm
    assert "'name=^/pg-c$'" in console.log_command(c, c.nodes[2], "postgres")
    away = runtimes.recorded(c.nodes[1]) | {"elsewhere": "other-server"}
    assert console.log_command(c, c.nodes[1], "postgres", place=away).startswith(
        "exec docker service logs --raw -f --tail 300 pg_main")
    with pytest.raises(ValueError):
        console.log_command(c, c.nodes[0], "rm -rf /")
    assert [s["id"] for s in console.log_sources(c, c.nodes[0])] == ["postgres", "system", "auth"]


def test_a_resize_only_touches_a_pseudo_terminal():
    assert console.resize_command("/dev/pts/3", 100, 40).startswith("stty -F /dev/pts/3 cols 100 rows 40")
    for bad in ("/dev/sda", "/dev/pts/3; rm -rf /", "../pts/1"):
        with pytest.raises(ValueError):
            console.resize_command(bad, 80, 24)


def test_the_relay_runs_a_real_pty_and_follows_resizes(tmp_path):
    """The relay that runs on the server, here on this machine."""
    import subprocess
    proc = subprocess.Popen([sys.executable, "-c", console.RELAY, "90", "30"],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            env=dict(os.environ, SHELL="/bin/sh", HOME=str(tmp_path)))
    import select as _select
    out = b""

    def wait_for(needle):
        nonlocal out
        end = time.time() + 15
        while needle not in out and time.time() < end:
            r, _, _ = _select.select([proc.stdout], [], [], 0.5)
            if r:
                chunk = os.read(proc.stdout.fileno(), 65536)
                if not chunk:
                    break
                out += chunk

    try:
        proc.stdin.write(console.frame_input(b"stty size; tty\n"))
        proc.stdin.flush()
        wait_for(b"30 90")
        proc.stdin.write(console.frame_resize(120, 40))
        proc.stdin.write(console.frame_input(b"stty size\n"))
        proc.stdin.flush()
        wait_for(b"40 120")
        proc.stdin.write(console.frame_input(b"exit\n"))
        proc.stdin.close()
        proc.wait(timeout=10)
    finally:
        if proc.poll() is None:
            proc.kill()
    text = out.decode(errors="replace")
    assert "30 90" in text and "40 120" in text
    assert "/dev/pts/" in text


class _Sock:
    """WebSocket over a socketpair, for the Relay."""

    def __init__(self):
        self.a, self.b = socket.socketpair()
        self.ws = console.WebSocket(self.a.makefile("rb"), self.a.makefile("wb"), self.a)

    def send_from_browser(self, payload: bytes, op=2):
        mask = b"\x01\x02\x03\x04"
        n = len(payload)
        head = bytes([0x80 | op, 0x80 | n]) if n < 126 else \
            bytes([0x80 | op, 0x80 | 126]) + struct.pack("!H", n)
        self.b.sendall(head + mask + bytes(x ^ mask[i % 4] for i, x in enumerate(payload)))

    def read_all(self, timeout=10):
        self.b.settimeout(timeout)
        buf = b""
        try:
            while True:
                d = self.b.recv(65536)
                if not d:
                    break
                buf += d
        except (socket.timeout, OSError):
            pass
        return buf


def test_a_log_relay_never_sends_keystrokes_to_the_command():
    s = _Sock()
    relay = console.Relay(s.ws, ["sh", "-c", "cat; echo cat-ended"], framed=False,
                          read_only=True, limits=console.Limits(idle=0, total=5))
    t = threading.Thread(target=relay.run)
    t.start()
    s.send_from_browser(b"echo pwned\n")
    time.sleep(0.5)
    s.send_from_browser(b"", op=8)
    t.join(timeout=10)
    out = s.read_all(timeout=2)
    assert b"pwned" not in out


def test_an_idle_terminal_is_closed():
    s = _Sock()
    relay = console.Relay(s.ws, ["sh", "-c", "sleep 30"], framed=False,
                          limits=console.Limits(idle=1, total=60))
    relay.limits.idle = 1
    t = threading.Thread(target=relay.run)
    t.start()
    t.join(timeout=15)
    assert not t.is_alive()
    assert "no input" in relay.reason
    assert relay.proc.poll() is not None


def test_the_control_planes_own_log_is_kept_and_still_printed(capsys):
    import io
    real = io.StringIO()
    buf = console.LogBuffer(real, limit=3)
    for i in range(5):
        buf.write(f"line {i}\n")
    buf.write("half")
    assert real.getvalue().count("line") == 5
    assert [x[1].split(" ", 1)[1] for x in buf.lines] == ["line 2", "line 3", "line 4"]
    assert buf.since(buf.seq - 1)[0][1].endswith("line 4")


# -- over HTTP ---------------------------------------------------------------

def test_a_socket_needs_a_session(server):
    base, _ = server
    ws = WS(base, "/api/ws/terminal")
    assert ws.status == 401
    ws.close()


def test_a_socket_from_another_site_is_refused(client, server):
    base, _ = server
    client.login()
    ws = WS(base, "/api/ws/terminal", cookie=_cookie(client), origin="https://evil.example")
    assert ws.status == 403
    ws.close()


def test_the_opening_message_needs_the_csrf_token(client, server, cluster_file, fake_cluster):
    base, _ = server
    client.login()
    ws = WS(base, "/api/ws/terminal", cookie=_cookie(client))
    assert ws.status == 101
    ws.send({"type": "open", "csrf": "wrong", "node": "primary-1", "password": "x"})
    msgs = ws.messages()
    assert any(b"CSRF" in d for op, d in msgs if op == 1)
    ws.close()


def test_a_terminal_asks_for_the_password_again(client, server, cluster_file, fake_cluster, monkeypatch):
    base, _ = server
    started = []
    monkeypatch.setattr(console, "terminal_argv",
                        lambda node, c, r: (started.append(node.name) or (["sh", "-c", "echo hello-from-shell"], None)))
    client.login()
    ws = WS(base, "/api/ws/terminal", cookie=_cookie(client))
    ws.send({"type": "open", "csrf": client.csrf, "node": "primary-1",
             "password": "not it", "cols": 80, "rows": 24})
    msgs = ws.messages()
    assert any(b"password is wrong" in d for op, d in msgs if op == 1)
    assert started == []
    ws.close()

    ws = WS(base, "/api/ws/terminal", cookie=_cookie(client))
    ws.send({"type": "open", "csrf": client.csrf, "node": "primary-1",
             "password": "correct horse battery", "cols": 80, "rows": 24})
    msgs = ws.messages(until=lambda m: any(b"hello-from-shell" in d for _, d in m))
    assert started == ["primary-1"]
    assert any(op == 1 and b'"ready"' in d for op, d in msgs)
    assert any(b"hello-from-shell" in d for _, d in msgs)
    ws.close()
    time.sleep(0.5)
    _, act = client.get("/api/activity")
    entries = [e for e in act["entries"] if e["action"] == "terminal -> primary-1"] \
        if isinstance(act, dict) else [e for e in act if e["action"] == "terminal -> primary-1"]
    assert entries and "correct horse" not in json.dumps(act)


def test_the_terminal_can_be_turned_off(client, server, cluster_file, fake_cluster, monkeypatch):
    base, _ = server
    monkeypatch.setenv("HA_CONTROL_CONSOLE_TERMINAL", "0")
    client.login()
    ws = WS(base, "/api/ws/terminal", cookie=_cookie(client))
    ws.send({"type": "open", "csrf": client.csrf, "node": "primary-1",
             "password": "correct horse battery"})
    msgs = ws.messages()
    assert any(b"turned off" in d for op, d in msgs if op == 1)
    ws.close()


def test_a_terminal_can_open_inside_the_container(client, server, cluster_file, fake_cluster, monkeypatch):
    base, _ = server
    ran, place = [], runtimes._place("container", service="pg", container="pg", running=True)
    monkeypatch.setattr(runtimes, "look", lambda n, timeout=25: place)
    monkeypatch.setattr(console, "terminal_argv", lambda node, c, r, run=None: (
        ran.append(run) or (["sh", "-c", "echo hello-from-inside"], None)))
    client.login()

    def ask():
        ws = WS(base, "/api/ws/terminal", cookie=_cookie(client))
        ws.send({"type": "open", "csrf": client.csrf, "node": "primary-1", "inside": True,
                 "container": "chosen-by-the-browser", "password": "correct horse battery"})
        return ws

    ws = ask()
    msgs = ws.messages(until=lambda m: any(b"hello-from-inside" in d for _, d in m))
    assert any(b"in the container pg" in d for _, d in msgs)
    assert len(ran) == 1 and ran[0].startswith("exec docker exec -it pg sh -c ")
    ws.close()

    place.update(container=None, problem="the container pg is not running (Exited (1))")
    ws = ask()
    assert any(b"is not running" in d for _, d in ws.messages())
    assert len(ran) == 1
    ws.close()


def test_a_log_source_is_chosen_by_the_server(client, server, cluster_file, fake_cluster, monkeypatch):
    base, _ = server
    ran = []
    monkeypatch.setattr(console, "log_argv",
                        lambda c, n, s: (ran.append((n.name, s)) or (["sh", "-c", "echo a-log-line"], None)))
    client.login()
    code, src = client.get("/api/logs/sources")
    assert code == 200
    assert {"node": "primary-1", "id": "postgres"}.items() <= next(
        s for s in src["sources"] if s["node"] == "primary-1").items()
    ws = WS(base, "/api/ws/logs", cookie=_cookie(client))
    ws.send({"type": "open", "csrf": client.csrf, "node": "primary-1", "source": "tail -f /etc/shadow"})
    msgs = ws.messages()
    assert ran == [] and any(b"has no log" in d for _, d in msgs)
    ws.close()
    ws = WS(base, "/api/ws/logs", cookie=_cookie(client))
    ws.send({"type": "open", "csrf": client.csrf, "node": "primary-1", "source": "postgres"})
    msgs = ws.messages(until=lambda m: any(b"a-log-line" in d for _, d in m))
    assert ran == [("primary-1", "postgres")]
    assert any(b"a-log-line" in d for _, d in msgs)
    ws.close()
