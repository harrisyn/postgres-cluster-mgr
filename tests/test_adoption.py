"""Finishing the adoption of a cluster that already existed.

Run end to end against PostgreSQL 17 with a streaming replica in Docker
that somebody else set up. These tests pin what must not be broken: the
operator's own rules, and that nothing runs without being allowed.
"""
from __future__ import annotations

import subprocess

import pytest

from ha_control import accessrules, adoption, config as cfg, fixes, logical, perf, pki
from ha_control import transport as t

OWN = "# mine\nlocal all all peer\nhost all all 0.0.0.0/0 md5\n"


def _cluster(**setup):
    nodes = [cfg.Node(name=n, host=h, port=5432, superuser="postgres",
                      admin_user="postgres", allowed_roles=["primary", "replica"])
             for n, h in (("db-1", "10.0.0.1"), ("db-2", "10.0.0.2"))]
    return cfg.Cluster(primary="db-1", nodes=nodes, pg_version=17,
                       setup={"adopted": True, **setup})


def _edit(tmp_path, text, block):
    f = tmp_path / "pg_hba.conf"
    f.write_text(text)
    p = subprocess.run(["sh", "-c", accessrules._EDIT, "sh", str(f), str(tmp_path / "bak")],
                       input=block, text=True, capture_output=True)
    return p, f.read_text()


def test_our_block_goes_on_top_and_every_other_rule_stays(tmp_path):
    c = _cluster()
    p, text = _edit(tmp_path, OWN, accessrules.block(c))
    assert p.stdout.strip() == "changed" and text == accessrules.block(c) + OWN
    assert (tmp_path / "bak").read_text() == OWN
    # Again: nothing to do. With a copy: only the block changes.
    assert _edit(tmp_path, text, accessrules.block(c))[0].stdout.strip() == "same"
    c.logical.append(cfg.LogicalCopy(name="r", host="10.0.0.9", databases=["shop"]))
    _, more = _edit(tmp_path, text, accessrules.block(c))
    assert more.endswith(accessrules.END + "\n" + OWN) and more.count(accessrules.BEGIN) == 1


def test_a_block_edited_by_hand_is_left_alone(tmp_path):
    broken = accessrules.BEGIN + "\n" + OWN     # the last line is gone
    p, text = _edit(tmp_path, broken, accessrules.block(_cluster()))
    assert p.returncode == 9 and text == broken


def test_the_block_only_ever_names_our_own_login():
    c = _cluster()
    c.logical.append(cfg.LogicalCopy(name="r", host="10.0.0.9", databases=["shop"]))
    rules = [x.split() for x in accessrules.block(c).splitlines() if not x.startswith("#")]
    assert rules == [["hostssl", "shop", "ha_logical", "10.0.0.9/32", "scram-sha-256"]]


@pytest.mark.parametrize("service", [None, "pg"])
def test_the_scripts_are_valid_shell(service):
    n = _cluster().primary_node
    n.service, n.runtime = service, "container" if service else None
    for s in (accessrules.script(n), logical._psql_as_postgres(n, "shop"),
              logical._counts_script(n, "shop"),
              logical._free_script(cfg.LogicalCopy(name="r", host="h", version=17))):
        p = subprocess.run(["bash", "-n"], input=s, text=True, capture_output=True)
        assert p.returncode == 0, p.stderr


def _settings(**over):
    base = {"wal_level": "replica", "wal_log_hints": "off", "data_checksums": "off",
            "max_replication_slots": "10", "max_wal_senders": "10"} | over
    return {k: {"setting": x, "fixed": False} for k, x in base.items()}


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("HA_CONTROL_PKI_DIR", str(tmp_path / "pki"))
    monkeypatch.setattr(t, "_key_for", lambda n: None)
    monkeypatch.setattr(t, "ssh_reachable", lambda *a, **k: True)
    monkeypatch.setattr(t, "try_query", lambda *a, **k: None)
    monkeypatch.setattr(perf, "runtime_steps", lambda nodes: [])
    monkeypatch.setattr(perf, "_rows", lambda *a, **k: [{"slots": 1, "senders": 1}])
    now = {"db-1": _settings(), "db-2": _settings()}
    monkeypatch.setattr(fixes, "_settings", lambda n, names: {
        k: x for k, x in now[n.name].items() if k in names})
    return now


def test_settings_go_standby_first_and_are_confirmed(env):
    p, confirm = adoption.plan_settings(_cluster())
    assert [s.name for s in p.steps] == ["settings on db-2", "settings on db-1"]
    assert confirm == "db-1" and "wal_level = logical" in p.steps[1].description


def test_a_setting_is_never_lowered_on_a_standby(env, monkeypatch):
    # A standby with fewer senders than its primary does not start.
    monkeypatch.setattr(perf, "_rows", lambda *a, **k: [{"slots": 9, "senders": 1}])
    env["db-2"] = _settings(max_replication_slots="50")
    p, _ = adoption.plan_settings(_cluster())
    assert "max_replication_slots" not in p.steps[0].description
    assert "max_replication_slots = 19" in p.steps[1].description


def test_a_start_command_wins_on_the_primary(env):
    env["db-1"]["wal_level"]["fixed"] = True
    with pytest.raises(fixes.FixError, match="start command"):
        adoption.plan_settings(_cluster())


def test_a_replica_with_a_fixed_setting_is_left_as_it_is(env):
    env["db-2"]["wal_level"]["fixed"] = True
    p, _ = adoption.plan_settings(_cluster())
    assert "wal_level" not in p.steps[0].description
    assert any("db-2" in w for w in p.warnings)


def test_a_read_copy_waits_for_the_adoption(env, monkeypatch):
    c = _cluster()
    assert "access rules" in logical.blocked(c)
    pki.CA().init()
    c.sslmode, c.setup = "verify-full", {"adopted": True, "tls_only": True, "access": True}
    assert "logical decoding" in logical.blocked(c)
    monkeypatch.setattr(logical, "_wal_level", lambda n: "logical")
    assert logical.blocked(c) is None


def test_only_an_adopted_cluster_has_the_list():
    assert adoption.applies(_cluster())
    c = _cluster()
    c.setup = {}
    assert adoption.view(c) == {"applies": False, "checks": []}


def test_who_may_read_is_checked():
    assert logical._nets("10.0.0.8, 10.0.1.0/24") == ["10.0.0.8/32", "10.0.1.0/24"]
    for bad in ("0.0.0.0/0", "x"):
        with pytest.raises(logical.LogicalError):
            logical._nets(bad)


@pytest.mark.parametrize("seen,net", [
    ("client=10.0.0.5\nnet=eth0 10.0.0.1/24", "10.0.0.5/32"),
    # The console runs in a container on that server: its address changes.
    ("client=172.20.0.7\nnet=br-1 172.20.0.1/16", "172.20.0.0/16")])
def test_the_console_is_let_in_as_the_server_sees_it(monkeypatch, seen, net):
    monkeypatch.setattr(logical, "_run", lambda *a, **k: seen)
    assert logical._console_nets(_cluster().primary_node) == [net]


def test_the_list_needs_a_session(client):
    assert client.get("/api/adoption")[0] == 401


def _in_place(monkeypatch, block=True):
    from ha_control import runtimes
    pki.CA().init()
    monkeypatch.setattr(perf, "_ssh_ok", lambda n: True)
    monkeypatch.setattr(runtimes, "find", lambda n: None)
    monkeypatch.setattr(fixes, "_verifies", lambda n, root: None)
    monkeypatch.setattr(adoption, "_wanted", lambda c: {})
    monkeypatch.setattr(accessrules, "present", lambda n: block)
    c = _cluster(tls_only=True, access=True)
    c.sslmode = "verify-full"
    return {r["id"]: r for r in adoption.checks(c)}


def test_the_list_shows_what_was_just_put_in_place(env, monkeypatch):
    assert {r["state"] for r in _in_place(monkeypatch).values()} == {"ok"}


def test_a_block_that_was_taken_out_is_missing_again(env, monkeypatch):
    monkeypatch.setattr(adoption, "plan_access", lambda c, f="": (None, None))
    row = _in_place(monkeypatch, block=False)["access"]
    assert row["state"] == "todo" and row["fix"]["label"] == "Put it back"


def test_a_block_that_cannot_be_looked_for_is_not_called_missing(env, monkeypatch):
    assert _in_place(monkeypatch, block=None)["access"]["state"] == "ok"
