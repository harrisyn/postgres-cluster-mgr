"""Passwords typed into the console for a database's own logins.

A wrong password is never saved, a right one is saved for every server
in the cluster (and, with the store, encrypted in the vault), nothing
sends it back, and the psql that tests it reads it from a one-off file,
never from its arguments or environment."""
from __future__ import annotations

import json
import os

import pytest

from ha_control import config as cfg
from ha_control import credentials as cr
from ha_control import secrets as pgpass
from ha_control import store as store_mod
from ha_control import transport as t
from ha_control import vault

PW = "Corr3ct:horse\\battery"


def _cluster():
    nodes = [cfg.Node(name=f"db-{i}", host=f"10.0.0.{i}", port=5432,
                      superuser="postgres", databases=[],
                      allowed_roles=["primary", "replica"]) for i in (1, 2)]
    return cfg.Cluster(primary="db-1", nodes=nodes, sslmode="require")


class FakePG:
    """A server that knows one password and records how psql was run."""

    def __init__(self, password=PW, reachable=True):
        self.password, self.reachable, self.calls = password, reachable, []

    def __call__(self, dsn, sql, timeout=30, passfile=None):
        assert passfile and os.path.exists(passfile)
        assert oct(os.stat(passfile).st_mode & 0o777) == "0o600"
        text = open(passfile).read()
        self.calls.append({"dsn": dsn, "passfile": passfile})
        assert PW not in dsn and "password" not in dsn
        if not self.reachable:
            raise t.SQLError('psql: error: connection to server at "10.0.0.1", '
                             'port 5432 failed: Connection refused')
        stored = pgpass._unescape(pgpass._split(text.strip())[4])
        if stored != self.password:
            raise t.SQLError('psql: error: connection to server failed: FATAL:  '
                             'password authentication failed for user "postgres"\n'
                             f'password retrieved from file "{passfile}"')
        return t.SQLResult(["datname"], [("appdb",), ("postgres",)])


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("HA_CONTROL_PGPASSFILE", str(tmp_path / "pgpass"))
    monkeypatch.setenv("HA_CONTROL_SSH_SECRET_DIR", str(tmp_path / "secrets"))
    monkeypatch.delenv("HA_CONTROL_STORE", raising=False)
    store_mod._STORE_CACHE.clear()
    yield tmp_path
    store_mod._STORE_CACHE.clear()


def test_a_right_password_is_saved_for_every_server(env, monkeypatch):
    pg = FakePG()
    monkeypatch.setattr(t, "query", pg)
    out = cr.save_login(_cluster(), "postgres", PW)
    assert out["saved"] and out["tested"] and out["servers"] == ["db-1", "db-2"]
    assert out["databases"] == ["appdb", "postgres"]
    assert PW not in json.dumps(out)
    for host in ("10.0.0.1", "10.0.0.2"):
        assert pgpass.read_entry(host, 5432, "postgres") == PW
    # The one-off passfile is gone.
    assert not os.path.exists(pg.calls[0]["passfile"])


def test_a_wrong_password_is_never_saved(env, monkeypatch):
    monkeypatch.setattr(t, "query", FakePG())
    out = cr.save_login(_cluster(), "postgres", "not-it")
    assert not out["saved"] and out["problem"] == "wrong_password"
    assert "retrieved from file" not in out["detail"]
    assert not (env / "pgpass").exists()
    # Even when asked to skip the test: only an unreachable server may.
    out = cr.save_login(_cluster(), "postgres", "not-it", save_untested=True)
    assert not out["saved"]


def test_an_unreachable_server_saves_only_when_told(env, monkeypatch):
    monkeypatch.setattr(t, "query", FakePG(reachable=False))
    out = cr.save_login(_cluster(), "postgres", PW)
    assert not out["saved"] and out["problem"] == "unreachable"
    out = cr.save_login(_cluster(), "postgres", PW, save_untested=True)
    assert out["saved"] and not out["tested"]
    assert pgpass.read_entry("10.0.0.1", 5432, "postgres") == PW


@pytest.mark.parametrize("bad", ["", "a\nb", "x" * 1025])
def test_bad_passwords_and_logins_are_refused(env, monkeypatch, bad):
    monkeypatch.setattr(t, "query", FakePG())
    with pytest.raises(cr.CredentialError):
        cr.save_login(_cluster(), "postgres", bad)


def test_a_login_name_cannot_inject(env, monkeypatch):
    monkeypatch.setattr(t, "query", FakePG())
    with pytest.raises(ValueError):
        cr.save_login(_cluster(), "postgres sslmode=disable", PW)


def test_the_logins_list_puts_the_sign_in_login_first(env, monkeypatch):
    monkeypatch.setattr(t, "query", FakePG())
    c = _cluster()
    rows = cr.logins(c)
    assert rows[0]["login"] == "postgres" and rows[0]["kind"] == "connect"
    assert not rows[0]["stored"]
    assert {r["login"] for r in rows if r["kind"] == "managed"} == {
        "ha_monitor", "ha_admin", "replicator"}
    cr.save_login(c, "postgres", PW)
    row = cr.logins(c)[0]
    assert row["stored"] and row["fingerprint"] == cr.fingerprint(PW)
    assert row["servers"] == ["db-1", "db-2"] and not row["missing_on"]
    assert PW not in json.dumps(cr.logins(c))


def test_the_vault_keeps_an_encrypted_copy_and_restores_it(env, monkeypatch):
    monkeypatch.setenv("HA_CONTROL_STORE", str(env / "store.enc"))
    monkeypatch.setenv("HA_CONTROL_STORE_KEY", "test-store-key-0123456789")
    store_mod._STORE_CACHE.clear()
    monkeypatch.setattr(t, "query", FakePG())
    c = _cluster()
    out = cr.save_login(c, "postgres", PW)
    assert out["encrypted_copy"]
    assert vault.get_text("dblogin:postgres") == PW
    # The store file holds no clear copy.
    assert PW.encode() not in (env / "store.enc").read_bytes()
    # A lost passfile comes back at start-up.
    (env / "pgpass").unlink()
    assert cr.restore_saved_logins(c) == 2
    assert pgpass.read_entry("10.0.0.2", 5432, "postgres") == PW
    # An entry that is already there is never overwritten.
    pgpass.write_entry("10.0.0.1", 5432, "postgres", "newer")
    assert cr.restore_saved_logins(c) == 0
    assert pgpass.read_entry("10.0.0.1", 5432, "postgres") == "newer"


def test_the_api_saves_and_never_answers_with_the_password(
        client, cluster_file, fake_cluster, monkeypatch, tmp_path):
    monkeypatch.setenv("HA_CONTROL_PGPASSFILE", str(tmp_path / "pgpass"))
    monkeypatch.setenv("HA_CONTROL_SSH_SECRET_DIR", str(tmp_path / "secrets"))
    pg = FakePG()
    monkeypatch.setattr(t, "query", pg)
    client.login()
    status, body = client.post("/api/credentials/login",
                               {"login": "ha_admin", "password": "nope"})
    assert status == 200 and not body["saved"]
    status, body = client.post("/api/credentials/login",
                               {"login": "ha_admin", "password": PW,
                                "server": "standby-1"})
    assert status == 200 and body["saved"] and body["tested_on"] == "standby-1"
    assert PW not in json.dumps(body)
    assert pgpass.read_entry("10.1.0.3", 5432, "ha_admin") == PW
    status, inv = client.get("/api/credentials/inventory")
    assert status == 200 and PW not in json.dumps(inv)
    admin = next(r for r in inv["logins"] if r["login"] == "ha_admin")
    assert admin["stored"] and admin["kind"] == "connect"
    status, body = client.post("/api/credentials/login",
                               {"login": "ha_admin", "password": PW,
                                "server": "nope"})
    assert status == 409
    _, acts = client.get("/api/activity")
    assert PW not in json.dumps(acts)


def test_a_new_username_replaces_the_old_one_everywhere(
        client, cluster_file, fake_cluster, monkeypatch, tmp_path):
    monkeypatch.setenv("HA_CONTROL_PGPASSFILE", str(tmp_path / "pgpass"))
    monkeypatch.setenv("HA_CONTROL_SSH_SECRET_DIR", str(tmp_path / "secrets"))
    monkeypatch.setenv("HA_CONTROL_STORE", str(tmp_path / "store.enc"))
    monkeypatch.setenv("HA_CONTROL_STORE_KEY", "test-store-key-0123456789")
    store_mod._STORE_CACHE.clear()
    store_mod.get_store().seed_if_missing()
    monkeypatch.setattr(t, "query", FakePG())
    client.login()
    # A wrong password changes nothing, not even the username.
    status, body = client.post("/api/credentials/login",
                               {"login": "ops_admin", "password": "nope",
                                "replaces": "ha_admin"})
    assert status == 200 and not body["saved"], body
    assert all(n.admin_user == "ha_admin" for n in cfg.load().nodes)
    status, body = client.post("/api/credentials/login",
                               {"login": "ops_admin", "password": PW,
                                "replaces": "ha_admin"})
    assert status == 200 and body["saved"] and body["signs_in_as"] == "ops_admin"
    nodes = cfg.load().nodes
    assert all(n.admin_user == "ops_admin" for n in nodes)
    assert all(n.superuser == "ha_monitor" for n in nodes)  # untouched
    status, body = client.post("/api/credentials/login",
                               {"login": "x", "password": PW,
                                "replaces": "bad name;"})
    assert status == 400
    store_mod._STORE_CACHE.clear()


# -- PgDog -------------------------------------------------------------------

def _pooled(managed=True):
    c = _cluster()
    for n in c.nodes:
        n.databases = ["appdb"]
    c.pooler = cfg.Pooler(name="pgdog", host="10.0.0.9", port=6432,
                          managed=managed)
    return c


def test_the_pgdog_admin_password_is_tested_then_kept_for_deploys(env, monkeypatch):
    from ha_control import pgdog
    pg = FakePG()
    monkeypatch.setattr(t, "query", pg)
    c = _pooled()
    out = cr.save_pooler_admin(c, "pgdog_admin", "nope")
    assert not out["saved"] and not (env / "pgpass").exists()
    out = cr.save_pooler_admin(c, "pgdog_admin", PW)
    assert out["saved"] and PW not in json.dumps(out)
    assert "dbname=pgdog_admin" in pg.calls[-1]["dsn"] and "6432" in pg.calls[-1]["dsn"]
    assert pgpass.read_entry("10.0.0.9", 6432, "pgdog_admin") == PW
    # A deploy writes the same password, not a new random one.
    assert pgdog.Credentials().admin_password(create=False) == PW
    inv = cr.inventory(c)
    assert inv["pooler_admin"]["stored"] and inv["pooler_admin"]["login"] == "pgdog_admin"
    assert PW not in json.dumps(inv)


def test_an_existing_app_login_is_tested_and_never_changed(env, monkeypatch):
    from ha_control import pgdog
    pg = FakePG()
    monkeypatch.setattr(t, "query", pg)
    monkeypatch.setattr(t, "ssh_exec", lambda *a, **k: pytest.fail("no change on the database"))
    c = _pooled()
    out = cr.adopt_app_login(c, "shop_api", "appdb", "nope")
    assert not out["saved"] and pgdog.Credentials().users() == {}
    out = cr.adopt_app_login(c, "shop_api", "appdb", PW)
    assert out["saved"] and "dbname=appdb" in pg.calls[-1]["dsn"]
    assert "user=shop_api" in pg.calls[-1]["dsn"]
    assert pgdog.Credentials().users() == {"shop_api": {"database": "appdb", "password": PW}}
    with pytest.raises(cr.CredentialError):
        cr.adopt_app_login(c, "ha_admin", "appdb", PW)


def test_an_app_login_can_get_the_operators_own_password(env, monkeypatch):
    from ha_control import pgdog
    sent = {}
    monkeypatch.setattr(t, "ssh_exec", lambda host, script, **k: sent.update(sql=k["input"]))
    monkeypatch.setattr(t, "_key_for", lambda node: None)
    c = _pooled()
    c.pooler = None
    pw = cr.app_login(c, "shop_api", "appdb", password=PW)
    assert pw == PW
    assert PW not in sent["sql"] and "SCRAM-SHA-256$" in sent["sql"]
    assert pgdog.Credentials().users()["shop_api"]["password"] == PW


def test_a_connected_pgdog_keeps_its_own_files(env, monkeypatch):
    """A PgDog the control plane did not install is never rewritten: not
    by a password change, not by a new app login, not by a re-apply."""
    from ha_control import pgdog
    monkeypatch.setattr(t, "query", FakePG())
    monkeypatch.setattr(t, "ssh_exec", lambda host, script, **k: None)
    monkeypatch.setattr(t, "_key_for", lambda node: None)
    called = []
    monkeypatch.setattr(pgdog, "execute", lambda *a, **k: called.append(a))
    c = _pooled(managed=False)
    assert not pgdog.is_managed(c)
    assert cr.save_pooler_admin(c, "pgdog_admin", PW)["saved"]
    assert pgdog.Credentials().admin_password(create=False) is None
    cr.app_login(c, "shop_api", "appdb", password=PW)
    assert called == []
    with pytest.raises(pgdog.PgDogError, match="connected as it was"):
        pgdog.plan_apply(c)
    # An older topology that did not record it: only an install has a
    # certificate from the control plane's CA.
    c.pooler.managed = None
    assert not pgdog.is_managed(c)
