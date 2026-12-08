"""Shared fixtures.

The tests never talk to a real PostgreSQL or a real SSH host. The
transport layer is replaced with a small fake that describes the
cluster the tests care about: a primary that cannot be fenced over
SSH and a replica that is streaming.
"""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.cookiejar import CookieJar

import pytest

from ha_control import config as cfg
from ha_control import ops
from ha_control import transport as t
from ha_control.api import Handler, Server

PRIMARY = "primary-1"
REPLICA = "standby-1"


@pytest.fixture()
def cluster_file(tmp_path, monkeypatch):
    """A two-node cluster, written to a temporary file."""
    path = tmp_path / "cluster.yaml"
    path.write_text(
        """
primary: primary-1
max_lag_bytes: 16777216
backup_dir: {backup}

nodes:
  - name: primary-1
    host: 10.1.0.3
    port: 5432
    ssh_user: root
    ssh_key: /root/.ssh/id_rsa
    superuser: ha_monitor
    admin_user: ha_admin
    databases: [appdb]
    allowed_roles: [primary, replica]

  - name: standby-1
    host: 10.1.0.4
    port: 5432
    ssh_user: root
    ssh_key: /root/.ssh/id_rsa
    superuser: ha_monitor
    admin_user: ha_admin
    databases: [appdb]
    allowed_roles: [replica, primary]

pooler:
  name: pgdog
  host: 10.1.0.4
  port: 6545
  admin_db: pgdog_admin
  admin_user: pgdog_admin
  enabled: true
""".format(backup=str(tmp_path / "backups")),
        encoding="utf-8",
    )
    monkeypatch.setattr(cfg, "DEFAULT_CONFIG_PATH", path)
    return path


@pytest.fixture()
def fake_cluster(monkeypatch):
    """Replace the live inspection with a described cluster.

    The primary is out of recovery with `wal_log_hints` off, the
    replica is streaming, and SSH to the primary does not work - the
    condition the control plane refuses to switch through.
    """
    def inspect_node(node, deadline=None):
        st = ops.NodeStatus(name=node.name)
        if node.name == PRIMARY:
            st.reachable = True
            st.in_recovery = False
            st.is_primary = True
            st.version = "17.7"
            st.wal_log_hints = "off"
            st.data_checksums = False
            st.read_only = False
            st.databases = ["appdb", "postgres"]
        else:
            st.reachable = True
            st.in_recovery = True
            st.version = "17.7"
            st.wal_log_hints = "off"
            st.data_checksums = False
            st.read_only = False
            st.databases = ["appdb", "postgres"]
            st.replay_lsn = "0/16B3748"
        return st

    def lag_detail(node):
        return [{
            "application_name": REPLICA,
            "lag_bytes": 4096,
            "lag_seconds": 0.2,
        }]

    monkeypatch.setattr(ops, "inspect_node", inspect_node)
    monkeypatch.setattr(ops, "replication_lag_detail", lag_detail)
    monkeypatch.setattr(ops, "replication_lag", lambda node: (4096, 0.2))
    # A plain query answers, so the nodes count as reachable.
    monkeypatch.setattr(
        t, "try_query",
        lambda dsn, sql, timeout=30: t.SQLResult(["?column?"], [("1",)]),
    )
    monkeypatch.setattr(ops, "inspect_pooler", lambda cluster: {
        "name": "pgdog",
        "host": "10.1.0.4",
        "port": 6545,
        "reachable": True,
        "primary": "10.1.0.3:5432",
        "pools": [{
            "pool_id": 1,
            "database": "appdb",
            "user": "app",
            "host": "10.1.0.3",
            "port": 5432,
            "role": "primary",
        }],
        "error": None,
    })
    # SSH to the primary does not work.
    monkeypatch.setattr(t, "ssh_reachable", lambda *a, **kw: False)
    monkeypatch.setattr(
        ops.t, "ssh_reachable", lambda *a, **kw: False, raising=False
    )
    return PRIMARY, REPLICA


class Client:
    """A tiny HTTP client that keeps the session cookie."""

    def __init__(self, base: str) -> None:
        self.base = base
        self.jar = CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar)
        )
        self.csrf = None

    def request(self, method: str, path: str, body=None, headers=None):
        url = self.base + path
        data = None
        hdrs = dict(headers or {})
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        if self.csrf and method != "GET":
            hdrs.setdefault("X-CSRF-Token", self.csrf)
        req = urllib.request.Request(url, data=data, headers=hdrs,
                                     method=method)
        try:
            with self.opener.open(req) as res:
                raw = res.read()
                return res.status, _decode(raw)
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            return exc.code, _decode(raw)

    def get(self, path):
        return self.request("GET", path)

    def post(self, path, body=None):
        return self.request("POST", path, body)

    def delete(self, path):
        return self.request("DELETE", path)

    def login(self, username="admin", password="correct horse battery"):
        # The real console asks for a session (and its CSRF token)
        # before it signs in.
        _, session = self.get("/api/session")
        if session and session.get("csrf"):
            self.csrf = session["csrf"]
        status, body = self.post("/api/session",
                                  {"username": username, "password": password})
        if status == 200 and body.get("csrf"):
            self.csrf = body["csrf"]
        return status, body


def _decode(raw: bytes):
    if not raw:
        return None
    try:
        return json.loads(raw.decode())
    except (ValueError, UnicodeDecodeError):
        return raw.decode(errors="replace")


@pytest.fixture()
def server(monkeypatch):
    """A running API server on an ephemeral port."""
    from ha_control import auth as auth_mod

    monkeypatch.setenv("HA_CONTROL_UI_USERNAME", "admin")
    monkeypatch.setenv("HA_CONTROL_UI_PASSWORD", "correct horse battery")
    monkeypatch.setenv("HA_CONTROL_UI_SESSION_SECRET", "test-secret")

    authenticator = auth_mod.Authenticator(auth_mod.load_config())
    httpd = Server(("127.0.0.1", 0), Handler, authenticator)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    host, port = httpd.server_address[0], httpd.server_address[1]
    try:
        yield f"http://{host}:{port}", authenticator
    finally:
        httpd.shutdown()
        httpd.server_close()


@pytest.fixture()
def client(server):
    base, _ = server
    return Client(base)


@pytest.fixture()
def read_only_client(monkeypatch):
    """A client for a server that is in read-only mode.

    The mode is read when the server starts, so it cannot be turned on
    from a test that already has a server: this one builds its own.
    """
    from ha_control import auth as auth_mod
    from ha_control.api import Handler, Server

    monkeypatch.setenv("HA_CONTROL_UI_USERNAME", "admin")
    monkeypatch.setenv("HA_CONTROL_UI_PASSWORD", "correct horse battery")
    monkeypatch.setenv("HA_CONTROL_UI_SESSION_SECRET", "test-secret")
    monkeypatch.setenv("HA_CONTROL_UI_READ_ONLY", "1")

    authenticator = auth_mod.Authenticator(auth_mod.load_config())
    httpd = Server(("127.0.0.1", 0), Handler, authenticator)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    host, port = httpd.server_address[0], httpd.server_address[1]
    try:
        yield Client(f"http://{host}:{port}")
    finally:
        httpd.shutdown()
        httpd.server_close()
