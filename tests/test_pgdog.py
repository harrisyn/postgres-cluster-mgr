"""PgDog: the generated config, the service, the logins and the plan."""
from __future__ import annotations

import base64
import tomllib

import pytest

from ha_control import config as cfg
from ha_control import pgdog
from ha_control import pki
from ha_control import transport as t


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("HA_CONTROL_PKI_DIR", str(tmp_path / "pki"))
    monkeypatch.setenv("HA_CONTROL_PGPASSFILE", str(tmp_path / "pgpass"))
    pki.CA().init()
    return tmp_path


def _cluster():
    c = cfg.Cluster(
        primary="db-1",
        nodes=[cfg.Node(name="db-1", host="10.0.0.1", port=5432,
                        databases=["appdb", "billing"],
                        allowed_roles=["primary", "replica"]),
               cfg.Node(name="db-2", host="10.0.0.2", port=5433,
                        databases=["appdb", "billing"],
                        allowed_roles=["replica", "primary"])],
        pooler=cfg.Pooler(name="pgdog", host="10.0.0.2", port=6432),
    )
    return c


def _creds(tmp_path, users=True):
    c = pgdog.Credentials(tmp_path / "creds")
    if users:
        c.set_user("app", "appdb", "app-password-123")
    return c


def test_the_config_is_valid_toml_with_every_backend_on_auto():
    doc = tomllib.loads(pgdog.render_pgdog_toml(_cluster(), "admin-pw"))
    dbs = doc["databases"]
    assert len(dbs) == 4  # 2 databases x 2 nodes
    assert {d["role"] for d in dbs} == {"auto"}
    assert {(d["name"], d["host"], d["port"]) for d in dbs} == {
        ("appdb", "10.0.0.1", 5432), ("appdb", "10.0.0.2", 5433),
        ("billing", "10.0.0.1", 5432), ("billing", "10.0.0.2", 5433)}


def test_the_config_requires_tls_both_ways():
    g = tomllib.loads(pgdog.render_pgdog_toml(_cluster(), "x"))["general"]
    assert g["tls_client_required"] is True
    assert g["tls_verify"] == "verify_full"
    assert g["tls_server_ca_certificate"].endswith("/tls/ca.crt")
    assert g["auth_type"] == "scram"
    assert g["host"] == "10.0.0.2"  # never 0.0.0.0


def test_pgdog_looks_for_the_primary_itself():
    # Without a delay PgDog leaves role detection off, and writes fail.
    doc = tomllib.loads(pgdog.render_pgdog_toml(_cluster(), "x"))
    assert {d["role"] for d in doc["databases"]} == {"auto"}
    assert doc["general"]["lsn_check_delay"] == 0
    assert doc["general"]["lsn_check_interval"] == 1000


def test_metrics_bind_to_the_pooler_address():
    g = tomllib.loads(pgdog.render_pgdog_toml(_cluster(), "x", 9930))["general"]
    assert (g["openmetrics_port"], g["openmetrics_host"]) == (9930, "10.0.0.2")


def test_a_password_cannot_break_out_of_the_toml():
    doc = tomllib.loads(pgdog.render_pgdog_toml(_cluster(), 'a"\nb = 1'))
    assert doc["admin"]["password"] == 'a"\nb = 1'
    users = tomllib.loads(pgdog.render_users_toml(
        {"app": {"database": "appdb", "password": 'p"\\x\n[[users]]'}}))
    assert users["users"] == [{"name": "app", "database": "appdb",
                               "password": 'p"\\x\n[[users]]'}]


def test_no_databases_means_nothing_to_pool():
    c = _cluster()
    for n in c.nodes:
        n.databases = []
    with pytest.raises(pgdog.PgDogError):
        pgdog.render_pgdog_toml(c, "x")


@pytest.mark.parametrize("image", [
    "ghcr.io/pgdogdev/pgdog:main", "ghcr.io/pgdogdev/pgdog:latest",
    "ghcr.io/pgdogdev/pgdog", "ghcr.io/pgdogdev/pgdog:v1; rm -rf /",
    "--privileged ghcr.io/pgdogdev/pgdog:v0.1.65",
])
def test_floating_or_unsafe_images_are_refused(image):
    with pytest.raises(pgdog.PgDogError):
        pgdog.check_image(image)


@pytest.mark.parametrize("image", [
    "ghcr.io/pgdogdev/pgdog:v0.1.65", "ghcr.io/pgdogdev/pgdog:0.2.0",
    "ghcr.io/pgdogdev/pgdog@sha256:" + "a" * 64,
])
def test_pinned_images_pass(image):
    assert pgdog.check_image(image) == image


def test_the_service_is_locked_down():
    unit = pgdog.render_unit("ghcr.io/pgdogdev/pgdog:v0.1.65")
    for want in ("--read-only", "--cap-drop ALL", "no-new-privileges",
                 "--user ${PGDOG_UID}:${PGDOG_GID}", "/etc/pgdog:/etc/pgdog:ro"):
        assert want in unit
    assert "--privileged" not in unit


def test_credentials_are_private(tmp_path):
    c = _creds(tmp_path)
    pw = c.admin_password()
    assert c.admin_password() == pw  # stable
    for p in (c.dir / "admin.pass", c.dir / "users.json"):
        assert p.stat().st_mode & 0o077 == 0
    assert c.dir.stat().st_mode & 0o077 == 0
    assert c.remove_user("app") and not c.remove_user("app")


def test_user_sql_has_only_a_verifier_and_least_privilege():
    sql = pgdog.user_sql("app", "appdb", "SCRAM-SHA-256$4096:a$b:c")
    assert "NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION" in sql
    assert "GRANT CONNECT ON DATABASE appdb TO app" in sql


@pytest.mark.parametrize("name", ["postgres", "ha_admin", "replicator",
                                  "x; DROP ROLE y"])
def test_reserved_or_unsafe_logins_are_refused(name):
    with pytest.raises(Exception):
        pgdog.user_sql(name, "appdb", "SCRAM-SHA-256$1:a$b:c")


def test_adding_a_user_sends_only_a_verifier(env, monkeypatch):
    sent = {}
    monkeypatch.setattr(t, "_key_for", lambda n: None)
    monkeypatch.setattr(t, "ssh_exec",
                        lambda host, cmd, **k: sent.update(k, cmd=cmd, host=host)
                        or t.SSHResult("", "", 0))
    creds = pgdog.Credentials(env / "creds")
    pw = pgdog.add_user(_cluster(), "app", "appdb", creds)
    assert sent["host"] == "10.0.0.1"  # the primary
    assert pw not in sent["input"] and pw not in sent["cmd"]
    assert "SCRAM-SHA-256$" in sent["input"]
    assert creds.users()["app"]["password"] == pw


def test_a_user_for_an_unknown_database_is_refused(env):
    with pytest.raises(pgdog.PgDogError):
        pgdog.add_user(_cluster(), "app", "nope", pgdog.Credentials(env / "c"))


def test_deploy_needs_a_login_first(env):
    with pytest.raises(pgdog.PgDogError, match="user add"):
        pgdog.plan_deploy(_cluster(), "ghcr.io/pgdogdev/pgdog:v0.1.65",
                          _creds(env, users=False))


def test_deploy_plan_and_the_files_it_writes(env, monkeypatch):
    creds = _creds(env)
    p = pgdog.plan_deploy(_cluster(), "ghcr.io/pgdogdev/pgdog:v0.1.65", creds)
    assert [s.name for s in p.steps] == ["preflight", "files", "service", "verify"]
    script, stdin, after = p.steps[1].local()
    blobs = [base64.b64decode(x).decode() for x in stdin.split()]
    assert any("[[databases]]" in b for b in blobs)
    assert any("app-password-123" in b for b in blobs)   # users.toml, via stdin
    assert "app-password-123" not in script
    assert "PRIVATE KEY" not in script
    assert "chmod 0600 /etc/pgdog/users.toml.tmp" in script
    assert "chmod 0600 /etc/pgdog/tls/server.key.tmp" in script
    after()
    line = (env / "pgpass").read_text().strip()
    assert line.startswith("10.0.0.2:6432:*:pgdog_admin:")


def test_the_pooler_host_is_reached_with_the_matching_node_key(env, monkeypatch):
    monkeypatch.setattr(t, "_key_for", lambda n: f"/keys/{n.name}")
    c = _cluster()
    c.nodes[1].ssh_user = "admin"
    assert pgdog._ssh_target(c) == ("10.0.0.2", "admin", "/keys/db-2")


def test_execute_stops_and_reports(env, monkeypatch):
    monkeypatch.setattr(t, "_key_for", lambda n: None)

    def ssh(host, cmd, **k):
        if "docker version" in cmd:
            raise t.SSHError("docker: command not found")
        return t.SSHResult("", "", 0)
    monkeypatch.setattr(t, "ssh_exec", ssh)
    p = pgdog.plan_deploy(_cluster(), "ghcr.io/pgdogdev/pgdog:v0.1.65",
                          _creds(env))
    with pytest.raises(pgdog.PgDogError, match=r"step 1 \(preflight\)"):
        pgdog.execute(_cluster(), p, log=lambda m: None)
