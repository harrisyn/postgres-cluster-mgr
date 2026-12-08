"""Database credentials: the inventory shows fingerprints, never secrets,
and rotation rolls a new password out everywhere it is used."""
from __future__ import annotations

import base64
import json
import subprocess

import pytest

from ha_control import config as cfg
from ha_control import credentials as cr
from ha_control import pgdog
from ha_control import provision as pv
from ha_control import secrets as pgpass
from ha_control import transport as t

PW = "s3cret-the-old-replicator-password"


def _cluster(copies=False):
    nodes = [cfg.Node(name=f"db-{i}", host=f"10.0.0.{i}", port=5432,
                      superuser="ha_monitor", admin_user="ha_admin",
                      databases=["appdb"], allowed_roles=["primary", "replica"])
             for i in (1, 2)]
    c = cfg.Cluster(primary="db-1", nodes=nodes, pg_version=16,
                    control_cidrs=["10.0.0.100/32"], sslmode="verify-full",
                    ssl_root_cert="/x/ca.crt")
    if copies:
        c.logical.append(cfg.LogicalCopy(name="reports", host="10.0.0.9",
                                         databases=["appdb"]))
    return c


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("HA_CONTROL_PGPASSFILE", str(tmp_path / "pgpass"))
    monkeypatch.setenv("HA_CONTROL_SSH_SECRET_DIR", str(tmp_path / "secrets"))
    monkeypatch.setattr(t, "_key_for", lambda node: None)
    for n in ("10.0.0.1", "10.0.0.2"):
        pgpass.write_entry(n, 5432, "replicator", PW)
        pgpass.write_entry(n, 5432, "ha_monitor", "monitor-pw")
    return tmp_path


def _syntax_ok(script):
    p = subprocess.run(["bash", "-n"], input=script, text=True, capture_output=True)
    assert p.returncode == 0, p.stderr


def test_the_fingerprint_is_short_stable_and_not_the_secret():
    fp = cr.fingerprint(PW)
    assert fp == cr.fingerprint(PW) and len(fp) == 12
    assert PW not in fp and cr.fingerprint(None) is None
    assert cr.fingerprint("other") != fp


def test_the_inventory_never_holds_a_password(env):
    pgdog.Credentials().set_user("shop", "appdb", "app-password-123")
    inv = cr.inventory(_cluster())
    text = json.dumps(inv)
    for secret in (PW, "monitor-pw", "app-password-123"):
        assert secret not in text
    roles = {r["role"]: r for r in inv["roles"]}
    assert roles["replicator"]["stored"] and roles["replicator"]["rotatable"]
    assert roles["replicator"]["fingerprint"] == cr.fingerprint(PW)
    assert roles["replicator"]["nodes"] == ["db-1", "db-2"]
    assert not roles["ha_admin"]["stored"] and not roles["ha_admin"]["rotatable"]
    assert "ha_logical" not in roles  # no read copies, so no such role
    assert inv["apps"] == [{"name": "shop", "database": "appdb",
                            "fingerprint": cr.fingerprint("app-password-123"),
                            "set_at": None}]


def test_the_logical_role_shows_up_with_read_copies(env):
    roles = [r["role"] for r in cr.inventory(_cluster(copies=True))["roles"]]
    assert "ha_logical" in roles


def test_only_managed_roles_can_be_rotated(env):
    with pytest.raises(cr.CredentialError, match="not a role"):
        cr.plan_rotate(_cluster(), "postgres")
    with pytest.raises(cr.CredentialError, match="did not create it"):
        cr.plan_rotate(_cluster(), "ha_admin")


def test_rotating_the_replicator_updates_every_passfile(env, monkeypatch):
    c = _cluster()
    p = cr.plan_rotate(c, "replicator")
    names = [s.name for s in p.steps]
    assert names == ["set", "passfile: db-1", "passfile: db-2", "verify"]

    sent = []
    monkeypatch.setattr(t, "ssh_exec", lambda host, script, **kw:
                        sent.append((host, script, kw.get("input"))) or
                        t.SSHResult("ok", "", 0))
    monkeypatch.setattr("ha_control.replication.sync_check", lambda c, wait: {
        "replicas": [{"name": "db-2", "state": "streaming"}]})
    monkeypatch.setattr(cr.time, "sleep", lambda s: None)
    cr.rotate(c, p, log=lambda m: None)

    new = pgpass.read_entry("10.0.0.1", 5432, "replicator")
    assert new and new != PW
    assert pgpass.read_entry("10.0.0.2", 5432, "replicator") == new
    # The primary gets a SCRAM verifier, never the password itself.
    host, script, sql = sent[0]
    assert host == "10.0.0.1" and "ALTER ROLE replicator PASSWORD 'SCRAM-SHA-256$" in sql
    assert new not in sql and new not in script
    # The passfile travels base64 on stdin, never on the command line.
    for host, script, body in sent[1:]:
        _syntax_ok(script)
        assert new not in script
        assert new in base64.b64decode(body).decode()
        assert pv.REPL_PASSFILE in script and "chmod 0600" in script
    assert "role:replicator" in json.loads(
        (env / "secrets" / "rotations.json").read_text())


def test_a_failed_rotation_says_where(env, monkeypatch):
    def boom(*a, **k):
        raise t.SSHError("connection refused")
    monkeypatch.setattr(t, "ssh_exec", boom)
    c = _cluster()
    with pytest.raises(cr.CredentialError, match="step 1"):
        cr.rotate(c, cr.plan_rotate(c, "replicator"), log=lambda m: None)
    # Nothing was set, so the old password is still the saved one.
    assert pgpass.read_entry("10.0.0.1", 5432, "replicator") == PW


def test_app_logins_cannot_take_a_control_plane_name(env):
    for name in ("replicator", "ha_admin", "postgres"):
        with pytest.raises(cr.CredentialError, match="reserved"):
            cr.app_login(_cluster(), name, "appdb")
    with pytest.raises(ValueError):
        cr.app_login(_cluster(), "bad name; drop", "appdb")


def test_removing_an_unknown_login_is_refused(env):
    with pytest.raises(cr.CredentialError, match="not an application login"):
        cr.remove_app_login(_cluster(), "ghost")


def test_a_new_replica_gets_the_primarys_logins(env):
    c = _cluster()
    new = cfg.Node(name="db-3", host="10.0.0.3", port=5433)
    assert pv.copy_logins(c.primary_node, new) == ["ha_monitor", "replicator"]
    assert pgpass.read_entry("10.0.0.3", 5433, "replicator") == PW
    assert pv.copy_logins(c.primary_node, new) == []  # never overwrites


def test_psql_never_prompts_for_a_password(monkeypatch):
    seen = {}

    def run(cmd, **kw):
        seen.update(cmd=cmd, stdin=kw.get("stdin"))
        return subprocess.CompletedProcess(cmd, 0, "", "")
    monkeypatch.setattr(t.subprocess, "run", run)
    t.query("host=x", "select 1")
    assert "-w" in seen["cmd"] and seen["stdin"] is subprocess.DEVNULL
    t.execute("host=x", "select 1")
    assert "-w" in seen["cmd"]


def test_removing_a_login_revokes_its_grants_first(env, monkeypatch):
    pgdog.Credentials().set_user("shop", "appdb", "pw")
    sent = []
    monkeypatch.setattr(t, "ssh_exec", lambda host, script, **kw:
                        sent.append(kw.get("input")) or t.SSHResult("", "", 0))
    cr.remove_app_login(_cluster(), "shop")
    sql = sent[0]
    assert sql.index("REVOKE ALL ON DATABASE appdb FROM shop") < sql.index("DROP ROLE shop")
    assert "DROP OWNED" not in sql
    assert "shop" not in pgdog.Credentials().users()
