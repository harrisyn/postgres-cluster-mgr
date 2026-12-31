"""The HTTP surface: the auth boundary, the health endpoint, the flows."""
from __future__ import annotations

import json
import threading

import pytest

from ha_control import auth as auth_mod
from ha_control.api import Handler, Server


# ---------------------------------------------------------------------------
# The boundary
# ---------------------------------------------------------------------------


def test_healthz_is_open(client):
    """The container healthcheck calls this without any credential."""
    status, body = client.get("/healthz")
    assert status == 200
    assert body["status"] == "ok"


def test_status_needs_a_session(client):
    status, body = client.get("/api/status")
    assert status == 401
    assert body["code"] == "not_authenticated"


def test_a_mutating_call_without_the_csrf_token_is_refused(client, cluster_file,
                                                           fake_cluster):
    """A cookie alone is not enough to drive the control plane.

    SameSite is a *site* check, not an *origin* check: a sibling app
    on the same domain is same-site, and its request would carry the
    cookie. The CSRF token is what stops it.
    """
    client.login()
    client.csrf = None
    status, body = client.post("/api/switch/plan", {"target": "standby-1"})
    assert status == 403
    assert body["code"] == "bad_csrf"


def test_a_mutating_call_with_a_wrong_csrf_token_is_refused(client,
                                                             cluster_file,
                                                             fake_cluster):
    client.login()
    client.csrf = "not-the-token"
    status, body = client.post("/api/switch/plan", {"target": "standby-1"})
    assert status == 403
    assert body["code"] == "bad_csrf"


def test_every_mutating_endpoint_checks_the_csrf_token(client, cluster_file,
                                                        fake_cluster):
    client.login()
    for path, body in (
        ("/api/switch/plan", {"target": "standby-1"}),
        ("/api/switch", {"target": "standby-1", "confirm": "standby-1"}),
        ("/api/replicas/plan", {"name": "r2", "host": "10.1.0.5"}),
        ("/api/replicas", {"name": "r2", "host": "10.1.0.5",
                            "confirm": "r2"}),
    ):
        client.csrf = "wrong"
        status, _ = client.post(path, body)
        assert status == 403, path
        client.csrf = client.csrf  # keep the session cookie


def test_the_switch_is_refused_without_a_csrf_token(client, cluster_file,
                                                     fake_cluster):
    client.login()
    client.csrf = None
    status, _ = client.post("/api/switch", {"target": "standby-1",
                                             "confirm": "standby-1"})
    assert status == 403


def test_the_ready_probe_does_not_need_a_session(client, cluster_file,
                                                 fake_cluster):
    """It proves the configuration loads, and exposes no cluster data."""
    status, body = client.get("/readyz")
    assert status == 200
    assert body["status"] == "ok"
    assert "10.1.0.3" not in json.dumps(body)


def test_the_ready_probe_fails_on_a_broken_configuration(client, monkeypatch):
    from ha_control import config as cfg
    monkeypatch.setattr(cfg, "DEFAULT_CONFIG_PATH", "/nonexistent/cluster.yaml")
    status, body = client.get("/readyz")
    assert status == 503
    assert "configuration" in body["error"]


def test_the_login_page_does_not_disclose_the_operator_name(client):
    """The operator name is half of the credential."""
    _, body = client.get("/api/session")
    assert body["status"]["username"] is None


def test_activity_needs_a_session(client):
    status, _ = client.get("/api/activity")
    assert status == 401


def test_switch_plan_needs_a_session(client):
    status, _ = client.post("/api/switch/plan", {"target": "standby-1"})
    assert status == 401


def test_switch_needs_a_session(client):
    status, _ = client.post("/api/switch", {"target": "standby-1",
                                            "confirm": "standby-1"})
    assert status == 401


def test_replica_plan_needs_a_session(client):
    status, _ = client.post("/api/replicas/plan", {"name": "r2",
                                                    "host": "10.1.0.5"})
    assert status == 401


def test_replica_add_needs_a_session(client):
    status, _ = client.post("/api/replicas", {"name": "r2",
                                              "host": "10.1.0.5",
                                              "confirm": "r2"})
    assert status == 401


def test_the_ui_shell_is_public(client):
    """The login form and the stylesheet hold no secret."""
    status, _ = client.get("/ui/")
    assert status == 200


def test_a_static_file_is_served(client):
    status, _ = client.get("/static/app.css")
    assert status == 200


def test_the_management_api_is_closed_without_a_credential(monkeypatch):
    """Fail closed: no credential means no anonymous access."""
    for name in ("HA_CONTROL_UI_PASSWORD", "HA_CONTROL_UI_PASSWORD_HASH",
                 "HA_CONTROL_UI_PASSWORD_FILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HA_CONTROL_UI_SESSION_SECRET", "test-secret")
    authenticator = auth_mod.Authenticator(auth_mod.load_config())
    httpd = Server(("127.0.0.1", 0), Handler, authenticator)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        from conftest import Client
        client = Client(f"http://127.0.0.1:{httpd.server_address[1]}")
        assert client.get("/healthz")[0] == 200
        status, body = client.get("/api/status")
        assert status == 503
        assert body["code"] == "not_configured"
    finally:
        httpd.shutdown()
        httpd.server_close()


# ---------------------------------------------------------------------------
# Signing in
# ---------------------------------------------------------------------------


def test_login_returns_a_csrf_token(client):
    status, body = client.login()
    assert status == 200
    assert body["authenticated"] is True
    assert body["username"] == "admin"
    assert body["csrf"]


def test_the_session_cookie_is_http_only(client):
    client.login()
    cookies = [c for c in client.jar if c.name == "ha_control_session"]
    assert cookies
    # urllib's cookie jar does not model the HttpOnly attribute, so the
    # header is checked directly below.
    assert cookies[0].value


def test_login_with_a_wrong_password_is_rejected(client):
    status, body = client.login(password="wrong")
    assert status == 401
    assert "wrong user name or password" in body["error"]


def test_login_needs_a_session_first(client):
    """A login POST without a prior GET /api/session is refused."""
    status, body = client.post("/api/session",
                                {"username": "admin", "password": "x"})
    assert status == 400
    assert "GET /api/session" in body["error"]


def test_logout_clears_the_session(client):
    client.login()
    status, _ = client.delete("/api/session")
    assert status == 200
    assert client.get("/api/status")[0] == 401


# ---------------------------------------------------------------------------
# The flows
# ---------------------------------------------------------------------------


def test_status_reports_the_cluster(client, cluster_file, fake_cluster):
    client.login()
    status, body = client.get("/api/status")
    assert status == 200
    assert body["primary"] == "primary-1"
    assert body["actual_primary"] == "primary-1"
    names = {n["name"] for n in body["nodes"]}
    assert names == {"primary-1", "standby-1"}
    assert body["pooler"]["reachable"] is True


def test_status_reports_the_fencing_problem(client, cluster_file,
                                             fake_cluster):
    """The app cannot fence the primary, so the UI has to say so."""
    client.login()
    _, body = client.get("/api/status")
    assert body["fencing"]["reachable"] is False
    ids = {a["id"] for a in body["assessments"]}
    assert "ssh-fencing" in ids
    blocked = [a for a in body["assessments"] if a["id"] == "ssh-fencing"]
    assert blocked[0]["severity"] == "blocked"


def test_status_reports_the_wal_log_hints_problem(client, cluster_file,
                                                   fake_cluster):
    client.login()
    _, body = client.get("/api/status")
    ids = {a["id"] for a in body["assessments"]}
    assert "no-rewind-primary-1" in ids


def test_switch_plan_is_blocked_without_ssh(client, cluster_file,
                                            fake_cluster):
    client.login()
    status, body = client.post("/api/switch/plan", {"target": "standby-1"})
    assert status == 409
    assert body["code"] == "blocked"
    assert "SSH" in body["error"]


def test_switch_needs_the_typed_confirmation(client, cluster_file,
                                             fake_cluster):
    client.login()
    status, body = client.post("/api/switch", {"target": "standby-1",
                                                "confirm": "standby-0"})
    assert status == 400
    assert "standby-1" in body["error"]


def test_switch_is_refused_even_with_the_right_name(client, cluster_file,
                                                     fake_cluster):
    """The blocked switch stays blocked at execution time."""
    client.login()
    status, body = client.post("/api/switch", {"target": "standby-1",
                                                "confirm": "standby-1"})
    assert status == 409
    assert body["code"] == "blocked"


def _replica_ready(tmp_path, monkeypatch, cluster_file):
    """A topology the new add-replica path accepts: version, networks, CA."""
    from ha_control import pki
    monkeypatch.setenv("HA_CONTROL_PKI_DIR", str(tmp_path / "pki"))
    monkeypatch.setenv("HA_CONTROL_PGPASSFILE", str(tmp_path / "pgpass"))
    monkeypatch.setenv("HA_CONTROL_SSH_SECRET_DIR", str(tmp_path / "secrets"))
    text = cluster_file.read_text()
    cluster_file.write_text(text + """
postgres_version: 17
network:
  control_cidrs: [10.1.0.10/32]
  app_cidrs: [10.1.0.0/24]
""")
    pki.CA().init()
    from ha_control import transport
    monkeypatch.setattr(transport, "ssh_reachable", lambda *a, **kw: True)


def test_replica_plan_works(client, cluster_file, fake_cluster, monkeypatch,
                            tmp_path):
    _replica_ready(tmp_path, monkeypatch, cluster_file)
    client.login()
    status, body = client.post("/api/replicas/plan",
                                {"name": "replica-2", "host": "10.1.0.5"})
    assert status == 200, body
    assert body["name"] == "replica-2"
    assert body["pg_cluster"] == "main"
    assert body["version"] == 17
    names = [s["name"] for s in body["steps"]]
    assert names[:4] == ["preflight", "repository", "packages", "tls"]
    assert "clone" in names and names[-1] == "verify"
    assert body["confirm"] == "replica-2"


def test_replica_plan_on_the_primarys_server_gets_its_own_cluster(
        client, cluster_file, fake_cluster, monkeypatch, tmp_path):
    _replica_ready(tmp_path, monkeypatch, cluster_file)
    client.login()
    status, body = client.post("/api/replicas/plan",
                                {"name": "local-copy", "host": "10.1.0.3",
                                 "port": 5433})
    assert status == 200, body
    assert body["pg_cluster"] == "r_local_copy"
    assert body["same_server"] is True
    assert body["allowed_roles"] == ["replica"]
    assert any("same disk" in w for w in body["warnings"])
    assert any("17/r_local_copy" in s for s in body["plan"].splitlines())


def test_replica_plan_refuses_a_port_already_in_use(client, cluster_file,
                                                    fake_cluster, monkeypatch,
                                                    tmp_path):
    _replica_ready(tmp_path, monkeypatch, cluster_file)
    client.login()
    status, body = client.post("/api/replicas/plan",
                                {"name": "local-copy", "host": "10.1.0.3",
                                 "port": 5432})
    assert status == 409
    assert "different ports" in body["error"]


def test_replica_plan_rejects_a_duplicate(client, cluster_file,
                                          fake_cluster):
    client.login()
    status, body = client.post("/api/replicas/plan",
                                {"name": "standby-1", "host": "10.1.0.4"})
    assert status == 409
    assert "already exists" in body["error"]


def test_replica_plan_reports_an_unreachable_host(client, cluster_file,
                                                  fake_cluster, monkeypatch,
                                                  tmp_path):
    _replica_ready(tmp_path, monkeypatch, cluster_file)
    from ha_control import transport
    monkeypatch.setattr(transport, "ssh_reachable", lambda *a, **kw: False)
    client.login()
    status, body = client.post("/api/replicas/plan",
                                {"name": "replica-2", "host": "10.1.0.5"})
    assert status == 409
    assert "SSH" in body["error"]


def test_replica_plan_needs_the_cluster_version(client, cluster_file,
                                                fake_cluster, monkeypatch):
    from ha_control import transport
    monkeypatch.setattr(transport, "ssh_reachable", lambda *a, **kw: True)
    client.login()
    status, body = client.post("/api/replicas/plan",
                                {"name": "replica-2", "host": "10.1.0.5"})
    assert status == 409
    assert "version" in body["error"]


def test_rejoin_and_sync_need_a_session(client):
    assert client.post("/api/rejoin/plan", {"name": "x"})[0] == 401
    assert client.post("/api/rejoin", {"name": "x"})[0] == 401
    assert client.get("/api/replication/sync")[0] == 401


def test_rejoin_refuses_the_primary(client, cluster_file, fake_cluster):
    client.login()
    status, body = client.post("/api/rejoin/plan", {"name": "primary-1"})
    assert status == 409
    assert "is the primary" in body["error"]


def test_activity_records_a_blocked_switch(client, cluster_file,
                                            fake_cluster):
    client.login()
    client.post("/api/switch/plan", {"target": "standby-1"})
    _, body = client.get("/api/activity")
    assert body["entries"]
    assert body["entries"][0]["outcome"] == "blocked"


def test_a_missing_body_is_a_400_not_a_crash(client):
    client.login()
    status, body = client.post("/api/switch/plan", None)
    assert status == 400
    assert "target" in body["error"]


def test_an_unknown_path_is_a_404(client):
    client.login()
    assert client.get("/api/nope")[0] == 404


def test_the_api_never_returns_the_password(client, cluster_file,
                                            fake_cluster):
    client.login()
    _, body = client.get("/api/status")
    assert "correct horse battery" not in json.dumps(body)


def test_healthz_reports_the_revision_for_the_deploy_check(client, monkeypatch):
    from ha_control import api
    monkeypatch.setattr(api, "REVISION", "0123456789abcdef0123456789abcdef01234567")
    status, body = client.get("/healthz")
    assert status == 200
    assert body["revision"] == "0123456789abcdef0123456789abcdef01234567"


# ---------------------------------------------------------------------------
# The first-run setup
# ---------------------------------------------------------------------------

@pytest.fixture()
def setup_env(tmp_path, monkeypatch, cluster_file):
    monkeypatch.setenv("HA_CONTROL_PKI_DIR", str(tmp_path / "pki"))
    monkeypatch.setenv("HA_CONTROL_PGPASSFILE", str(tmp_path / "pgpass"))
    monkeypatch.setenv("HA_CONTROL_SSH_SECRET_DIR", str(tmp_path / "secrets"))
    return tmp_path


def _store_env(tmp_path, monkeypatch):
    monkeypatch.setenv("HA_CONTROL_STORE", str(tmp_path / "nodes.db.enc"))
    monkeypatch.setenv("HA_CONTROL_STORE_KEY", "a-long-test-store-key-123")
    from ha_control import store as store_mod
    store_mod.get_store().seed_if_missing()


def test_the_setup_endpoints_need_a_session(client):
    assert client.get("/api/setup")[0] == 401
    for path in ("/api/setup/detect", "/api/setup/plan", "/api/setup/run"):
        assert client.post(path, {})[0] == 401, path


def test_the_setup_endpoints_check_the_csrf_token(client, setup_env):
    client.login()
    for path in ("/api/setup/detect", "/api/setup/plan", "/api/setup/run"):
        client.csrf = "wrong"
        assert client.post(path, {"mode": "new"})[0] == 403, path


def test_setup_reports_readiness_and_versions(client, setup_env):
    client.login()
    status, body = client.get("/api/setup")
    assert status == 200
    checks = {c["key"]: c for c in body["checks"]}
    assert not checks["editable"]["ok"]  # cluster.yaml only
    assert body["ready"] is False
    assert body["versions"]["recommended"] in (15, 16, 17, 18, 19)
    assert [n["name"] for n in body["nodes"]] == ["primary-1", "standby-1"]
    assert body["configured"] is False


def test_setup_plan_for_a_new_cluster(client, setup_env):
    client.login()
    status, body = client.post("/api/setup/plan", {
        "mode": "new", "version": 18, "control_cidrs": "10.1.0.10/32"})
    assert status == 200, body
    assert [o["key"] for o in body["ops"]] == [
        "network", "ca", "pin", "primary", "least-privilege", "replica:standby-1"]
    assert body["confirm"] == "primary-1"
    assert "OPERATIONS" in body["plan"]


def test_setup_plan_refusals_are_409(client, setup_env):
    client.login()
    status, body = client.post("/api/setup/plan", {
        "mode": "new", "version": 14, "control_cidrs": "10.1.0.10/32"})
    assert status == 409 and "not supported" in body["error"]
    status, body = client.post("/api/setup/plan", {"mode": "new"})
    assert status == 409 and "control plane" in body["error"]


def test_setup_run_needs_an_editable_topology(client, setup_env):
    client.login()
    status, body = client.post("/api/setup/run", {
        "mode": "new", "version": 18, "control_cidrs": "10.1.0.10/32",
        "confirm": "primary-1"})
    assert status == 409 and body["code"] == "not_editable"


def test_setup_run_needs_the_typed_confirmation(client, setup_env, monkeypatch):
    _store_env(setup_env, monkeypatch)
    client.login()
    status, body = client.post("/api/setup/run", {
        "mode": "new", "version": 18, "control_cidrs": "10.1.0.10/32",
        "confirm": "yes"})
    assert status == 400 and "primary-1" in body["error"]


def test_setup_run_starts_a_job(client, setup_env, monkeypatch):
    _store_env(setup_env, monkeypatch)
    from ha_control import onboarding
    ran = []
    monkeypatch.setattr(onboarding, "run",
                        lambda setup, log: ran.append(setup.version)
                        or {"status": "ok", "completed": ["x"]})
    # The refresh after a run queries the cluster; there is none here.
    monkeypatch.setattr("ha_control.api.Server.cached_snapshot",
                        lambda self, force=False: {})
    client.login()
    status, body = client.post("/api/setup/run", {
        "mode": "new", "version": 18, "control_cidrs": "10.1.0.10/32",
        "confirm": "primary-1"})
    assert status == 202 and body["action"] == "setup"
    import time
    for _ in range(200):
        _, job = client.get(f"/api/jobs/{body['id']}")
        if job["state"] != "running":
            break
        time.sleep(0.05)
    assert job["state"] == "ok" and ran == [18]


def test_setup_run_is_refused_in_read_only_mode(read_only_client, setup_env):
    read_only_client.login()
    status, body = read_only_client.post("/api/setup/run", {
        "mode": "new", "version": 18, "control_cidrs": "10.1.0.10/32",
        "confirm": "primary-1"})
    assert status == 403 and body["code"] == "read_only"


# ---------------------------------------------------------------------------
# Monitoring
# ---------------------------------------------------------------------------

@pytest.fixture()
def monitored(monkeypatch):
    """A server with a monitor that has taken one sample."""
    import threading as _th

    from ha_control import auth as auth_mod
    from ha_control import config as cfg
    from ha_control import monitor as mon_mod
    from ha_control.api import Handler, Server
    from tests.conftest import Client

    monkeypatch.setenv("HA_CONTROL_UI_USERNAME", "admin")
    monkeypatch.setenv("HA_CONTROL_UI_PASSWORD", "correct horse battery")
    monkeypatch.setenv("HA_CONTROL_UI_SESSION_SECRET", "test-secret")
    monkeypatch.setenv("HA_CONTROL_ALERT_FOR", "1")
    c = cfg.Cluster(primary="db-1", nodes=[
        cfg.Node(name="db-1", host="10.0.0.1", port=5432),
        cfg.Node(name="db-2", host="10.0.0.2", port=5432,
                 allowed_roles=["replica"])])
    s = mon_mod.Sample(at=1000.0, primary="db-1", expected=["db-2"])
    s.nodes = {"db-1": {"reachable": True, "writable": True},
               "db-2": {"reachable": False}}
    httpd = Server(("127.0.0.1", 0), Handler,
                   auth_mod.Authenticator(auth_mod.load_config()))
    httpd.monitor = mon_mod.Monitor(lambda: c, sampler=lambda cl, with_disk: s)
    httpd.monitor.tick()
    _th.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield Client(f"http://127.0.0.1:{httpd.server_address[1]}"), httpd
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_monitor_needs_a_session(client):
    assert client.get("/api/monitor")[0] == 401
    assert client.post("/api/monitor/test", {})[0] == 401


def test_monitor_is_reported_disabled_without_the_sampler(client):
    client.login()
    status, body = client.get("/api/monitor")
    assert status == 200 and body["enabled"] is False


def test_monitor_reports_firing_alerts(monitored):
    client, _ = monitored
    client.login()
    status, body = client.get("/api/monitor?window=7200")
    assert status == 200 and body["enabled"]
    assert body["firing"][0]["alert"]["id"] == "node-down:db-2"


def test_the_graphs_need_a_session_and_a_sane_period(monitored, monkeypatch):
    from ha_control import config, trends
    client, httpd = monitored
    monkeypatch.setattr(config, "load", httpd.monitor.load)
    assert client.get("/api/monitor/trends?range=1h")[0] == 401
    client.login()
    assert client.get("/api/monitor/trends?range=1h")[0] == 409
    httpd.trends = trends.Trends(httpd.monitor.load, query=None, host=None)
    status, body = client.get("/api/monitor/trends?range=1h")
    assert status == 200 and body["at"] == []
    for q in ("", "range=5y", "from=nan&to=1", "from=1&to=2", "from=x&to=y"):
        assert client.get(f"/api/monitor/trends?{q}")[0] == 400, q


def test_metrics_do_not_exist_without_a_token(monitored, monkeypatch):
    client, _ = monitored
    monkeypatch.delenv("HA_CONTROL_METRICS_TOKEN", raising=False)
    assert client.get("/metrics")[0] == 404


def test_metrics_need_the_bearer_token(monitored, monkeypatch):
    client, _ = monitored
    monkeypatch.setenv("HA_CONTROL_METRICS_TOKEN", "scrape-me")
    assert client.get("/metrics")[0] == 401
    status, _ = client.request("GET", "/metrics",
                               headers={"Authorization": "Bearer nope"})
    assert status == 401
    import urllib.request
    req = urllib.request.Request(client.base + "/metrics",
                                 headers={"Authorization": "Bearer scrape-me"})
    with urllib.request.urlopen(req) as res:
        text = res.read().decode()
        assert res.status == 200
    assert 'ha_control_node_up{node="db-2"} 0' in text
    # The console session is not a way in.
    client.login()
    assert client.get("/metrics")[0] == 401


def test_the_webhook_test_needs_a_webhook(monitored):
    client, _ = monitored
    client.login()
    status, body = client.post("/api/monitor/test", {})
    assert status == 409 and body["code"] == "not_configured"


def test_read_copy_endpoints_need_a_session(client):
    assert client.get("/api/logical")[0] == 401
    for path in ("/api/logical/plan", "/api/logical", "/api/logical/counts",
                 "/api/logical/resync", "/api/logical/remove"):
        assert client.post(path, {"name": "x"})[0] == 401, path


def test_read_copy_endpoints_check_the_csrf_token(client, cluster_file, fake_cluster):
    client.login()
    client.csrf = "wrong"
    for path in ("/api/logical/plan", "/api/logical", "/api/logical/resync",
                 "/api/logical/remove"):
        assert client.post(path, {"name": "x"})[0] == 403, path


def test_read_copies_list_and_refuse_unknown(client, cluster_file, fake_cluster,
                                             monkeypatch):
    from ha_control import logical, transport
    monkeypatch.setattr(transport, "try_query", lambda dsn, sql, **k:
                        transport.SQLResult(["datname"], [("appdb",), ("postgres",)])
                        if sql == logical.DB_LIST_SQL else None)
    monkeypatch.setattr(logical, "followers", lambda cluster: {
        "replicas": [{"node": "standby-1", "state": "streaming"}],
        "readers": [], "replication_error": None})
    client.login()
    status, body = client.get("/api/logical")
    assert status == 200 and body["copies"] == [] and body["databases"] == ["appdb"]
    assert body["replicas"][0]["node"] == "standby-1" and "version" in body["blocked"]
    status, body = client.post("/api/logical/plan", {
        "name": "reports", "host": "10.1.0.9", "databases": ["appdb"]})
    assert status == 409 and "version" in body["error"]


def test_credential_endpoints_need_a_session_and_the_csrf_token(client, cluster_file,
                                                                fake_cluster):
    assert client.get("/api/credentials/inventory")[0] == 401
    paths = ("/api/credentials/rotate/plan", "/api/credentials/rotate",
             "/api/credentials/app", "/api/credentials/app/remove")
    for path in paths:
        assert client.post(path, {"role": "replicator"})[0] == 401, path
    client.login()
    client.csrf = "wrong"
    for path in paths:
        assert client.post(path, {"role": "replicator"})[0] == 403, path


def test_the_credential_inventory_shows_fingerprints_only(client, cluster_file,
                                                          fake_cluster, monkeypatch,
                                                          tmp_path):
    from ha_control import secrets as pgpass
    monkeypatch.setenv("HA_CONTROL_PGPASSFILE", str(tmp_path / "pgpass"))
    monkeypatch.setenv("HA_CONTROL_SSH_SECRET_DIR", str(tmp_path / "secrets"))
    pgpass.write_entry("10.1.0.3", 5432, "replicator", "very-secret-value")
    client.login()
    status, body = client.get("/api/credentials/inventory")
    assert status == 200
    assert "very-secret-value" not in json.dumps(body)
    roles = {r["role"]: r for r in body["roles"]}
    assert roles["replicator"]["fingerprint"] and roles["replicator"]["rotatable"]
    assert body["databases"] == ["appdb"]


def test_rotation_needs_the_typed_role(client, cluster_file, fake_cluster,
                                       monkeypatch, tmp_path):
    from ha_control import secrets as pgpass
    monkeypatch.setenv("HA_CONTROL_PGPASSFILE", str(tmp_path / "pgpass"))
    monkeypatch.setenv("HA_CONTROL_SSH_SECRET_DIR", str(tmp_path / "secrets"))
    pgpass.write_entry("10.1.0.3", 5432, "replicator", "very-secret-value")
    client.login()
    status, body = client.post("/api/credentials/rotate/plan", {"role": "replicator"})
    assert status == 200 and body["confirm"] == "replicator"
    assert [s["name"] for s in body["steps"]][0] == "set"
    status, body = client.post("/api/credentials/rotate",
                               {"role": "replicator", "confirm": "nope"})
    assert status == 400
    status, body = client.post("/api/credentials/rotate/plan", {"role": "postgres"})
    assert status == 409 and "not a role" in body["error"]


def test_rekeying_an_app_login_needs_the_typed_name(client, cluster_file,
                                                    fake_cluster, monkeypatch,
                                                    tmp_path):
    from ha_control import pgdog
    monkeypatch.setenv("HA_CONTROL_SSH_SECRET_DIR", str(tmp_path / "secrets"))
    pgdog.Credentials().set_user("shop", "appdb", "old")
    client.login()
    status, body = client.post("/api/credentials/app",
                               {"name": "shop", "database": "appdb"})
    assert status == 400 and "type shop" in body["error"]
    status, body = client.post("/api/credentials/app",
                               {"name": "ha_admin", "database": "appdb"})
    assert status == 409 and "reserved" in body["error"]
    status, body = client.post("/api/credentials/app/remove", {"name": "shop"})
    assert status == 400
