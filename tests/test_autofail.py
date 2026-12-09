"""Automatic failover: off by default, grace period, witnesses, cooldown."""
from __future__ import annotations

import subprocess

import pytest

from ha_control import autofail as af
from ha_control import config as cfg
from ha_control import failover as fo
from ha_control import monitor as mon
from ha_control import transport as t


def _cluster(**auto):
    nodes = [cfg.Node(name=f"db-{i}", host=f"10.0.0.{i}", port=5432,
                      superuser="ha_monitor", admin_user="ha_admin",
                      databases=["appdb"], allowed_roles=["primary", "replica"])
             for i in (1, 2, 3)]
    return cfg.Cluster(primary="db-1", nodes=nodes, pg_version=16,
                       control_cidrs=["10.0.0.100/32"], auto_failover=auto)


def _sample(primary_up: bool, down: str = "db-1"):
    nodes = {"db-1": {"reachable": True}, "db-2": {"reachable": True},
             "db-3": {"reachable": True}}
    nodes[down] = {"reachable": primary_up}
    return mon.Sample(at=0, nodes=nodes)


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture()
def rig(monkeypatch):
    clock = Clock()
    log, saved, notes = [], [], []
    a = af.AutoFailover(lambda fn: saved.append(fn), clock=clock,
                        activity=lambda *x: log.append(x), notify=notes.append)
    votes = {"db-2": "down", "db-3": "down"}
    monkeypatch.setattr(af, "witness_votes", lambda c: dict(votes))
    plan = fo.FailoverPlan(old_primary="db-1", target="db-2", ssh_fence=True)
    monkeypatch.setattr(fo, "plan", lambda c, target=None: plan)
    ran = []
    monkeypatch.setattr(fo, "execute", lambda c, p, **k: ran.append(p.target) or
                        {"seconds": 0.4, "position": "0/9"})
    return a, clock, log, saved, notes, votes, plan, ran


def test_it_is_off_unless_turned_on(rig):
    a, clock, log, saved, notes, votes, plan, ran = rig
    c = _cluster()
    a.observe(c, _sample(False))
    clock.now += 600
    a.observe(c, _sample(False))
    assert ran == [] and af.settings(c)["enabled"] is False


def test_the_grace_period_is_respected_and_never_below_15s(rig):
    a, clock, log, saved, notes, votes, plan, ran = rig
    c = _cluster(enabled=True, grace=5)
    assert af.settings(c)["grace"] == af.MIN_GRACE
    a.observe(c, _sample(False))
    clock.now += 10
    a.observe(c, _sample(False))
    assert ran == []
    clock.now += 6
    a.observe(c, _sample(False))
    assert ran == ["db-2"]


def test_a_blip_resets_the_clock(rig):
    a, clock, log, saved, notes, votes, plan, ran = rig
    c = _cluster(enabled=True, grace=30)
    a.observe(c, _sample(False))
    clock.now += 20
    a.observe(c, _sample(True))
    clock.now += 20
    a.observe(c, _sample(False))
    assert ran == [] and a.down_since == clock.now


def test_the_witnesses_must_agree(rig):
    a, clock, log, saved, notes, votes, plan, ran = rig
    c = _cluster(enabled=True, grace=15)
    votes["db-3"] = "up"
    a.observe(c, _sample(False))
    clock.now += 20
    a.observe(c, _sample(False))
    assert ran == []
    assert "db-3 can still reach the primary" in a.last_decision
    votes.update({"db-2": "unreachable", "db-3": "unreachable"})
    clock.now += 20
    a.observe(c, _sample(False))
    assert ran == [] and "no witness answered" in a.last_decision


def test_an_unreachable_old_server_waits_for_a_person_unless_allowed(rig):
    a, clock, log, saved, notes, votes, plan, ran = rig
    plan.ssh_fence = False
    c = _cluster(enabled=True, grace=15)
    a.observe(c, _sample(False))
    clock.now += 20
    a.observe(c, _sample(False))
    assert ran == [] and "wait for a person" in a.last_decision
    c.auto_failover["unfenced_ok"] = True
    clock.now += 5
    a.observe(c, _sample(False))
    assert ran == ["db-2"]


def test_a_failover_is_recorded_notified_and_not_repeated(rig):
    a, clock, log, saved, notes, votes, plan, ran = rig
    c = _cluster(enabled=True, grace=15)
    a.observe(c, _sample(False))
    clock.now += 20
    a.observe(c, _sample(False))
    assert ran == ["db-2"] and len(saved) == 1
    topo = _cluster()
    saved[0](topo)
    assert topo.primary == "db-2" and topo.fenced == ["db-1"]
    assert notes[0]["automatic"] and notes[0]["new_primary"] == "db-2"
    assert any(x[2] == "ok" and "the primary is now db-2" in x[3] for x in log)
    # The new primary dies too, within the cooldown: no second automatic one.
    c.primary = "db-2"
    a.observe(c, _sample(False, "db-2"))
    clock.now += 60
    a.observe(c, _sample(False, "db-2"))
    assert ran == ["db-2"] and "less than 10 minutes" in a.last_decision


def test_the_failover_checks_still_apply(rig, monkeypatch):
    a, clock, log, saved, notes, votes, plan, ran = rig

    def refuse(c, target=None):
        raise fo.FailoverError("db-2 is still streaming from db-1")
    monkeypatch.setattr(fo, "plan", refuse)
    c = _cluster(enabled=True, grace=15)
    a.observe(c, _sample(False))
    clock.now += 20
    a.observe(c, _sample(False))
    assert ran == [] and "still streaming" in a.last_decision


def test_the_witness_script(monkeypatch):
    s = af.witness_script("100.64.0.1", 5432)
    p = subprocess.run(["bash", "-n"], input=s, text=True, capture_output=True)
    assert p.returncode == 0
    assert "pg_isready -q -h 100.64.0.1 -p 5432" in s
    sent = []
    monkeypatch.setattr(t, "_key_for", lambda n: None)
    monkeypatch.setattr(t, "ssh_exec", lambda host, script, **k: sent.append(host)
                        or t.SSHResult("vote=down\n", "", 0))
    c = _cluster()
    c.fenced = ["db-3"]
    assert af.witness_votes(c) == {"db-2": "down"}  # fenced nodes do not vote
    assert sent == ["10.0.0.2"]


def test_quorum():
    assert af.quorum({"a": "down", "b": "down", "c": "up"})[0]
    assert not af.quorum({"a": "down", "b": "up"})[0]
    assert af.quorum({"a": "down", "b": "unreachable"})[0]
    assert not af.quorum({})[0]


def test_the_witness_script_votes_on_each_exit_code(tmp_path):
    # Run the real script with a stand-in pg_isready: the script uses
    # set -e, and a failing check must still produce a vote.
    s = af.witness_script("10.0.0.1", 5432)
    for code, vote in ((0, "up"), (1, "up"), (2, "down"), (3, "down")):
        stub = tmp_path / "pg_isready"
        stub.write_text(f"#!/bin/sh\nexit {code}\n")
        stub.chmod(0o755)
        env = {"PATH": f"{tmp_path}:/usr/bin:/bin"}
        p = subprocess.run(["bash"], input=s, text=True, capture_output=True, env=env)
        assert p.returncode == 0 and p.stdout.strip().endswith(f"vote={vote}"), (code, p)


def test_a_repeated_reason_is_logged_once(rig):
    a, clock, log, saved, notes, votes, plan, ran = rig
    votes.update({"db-2": "up", "db-3": "up"})
    c = _cluster(enabled=True, grace=15)
    for _ in range(6):
        a.observe(c, _sample(False))
        clock.now += 5
    blocked = [x for x in log if x[2] == "blocked"]
    assert len(blocked) == 1 and "can still reach" in blocked[0][3]


def test_a_failed_attempt_is_not_retried_in_a_loop(rig, monkeypatch):
    a, clock, log, saved, notes, votes, plan, ran = rig
    calls = []

    def broken(c, p, **k):
        calls.append(1)
        raise fo.FailoverError("could not fence db-1")
    monkeypatch.setattr(fo, "execute", broken)
    c = _cluster(enabled=True, grace=15)
    for _ in range(10):
        a.observe(c, _sample(False))
        clock.now += 5
    assert len(calls) == 1 and saved == []
    assert "less than 10 minutes" in a.last_decision
