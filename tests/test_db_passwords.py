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
