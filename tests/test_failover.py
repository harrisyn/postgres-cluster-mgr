"""Emergency failover, the fencing guard, and switch progress."""
from __future__ import annotations

import pytest

from ha_control import config as cfg
from ha_control import failover as fo
from ha_control import monitor as mon
from ha_control import pgdog
from ha_control import transport as t


def _cluster(n=3):
    nodes = [cfg.Node(name=f"db-{i}", host=f"10.0.0.{i}", port=5432,
                      superuser="ha_monitor", admin_user="ha_admin",
                      databases=["appdb"], allowed_roles=["primary", "replica"])
             for i in range(1, n + 1)]
    return cfg.Cluster(primary="db-1", nodes=nodes, pg_version=16,
                       control_cidrs=["10.0.0.100/32"])


def _fake(monkeypatch, rows, ssh=False, primary_up=False):
    """rows: node name -> (rec, received, replayed, receiver) or None (down)."""
    def try_query(dsn, sql, **k):
        if "10.0.0.1 " in dsn + " " and primary_up:
            return t.SQLResult(["?column?"], [("1",)])
        return None

    def query(dsn, sql, **k):
        for name, row in rows.items():
            host = f"10.0.0.{name.split('-')[1]}"
            if f"host={host} " in dsn:
                if row is None:
                    raise t.SQLError("connection refused")
                rec, rx, rp, recv = row
                return t.SQLResult(["rec", "received", "replayed", "receiver"],
                                   [(rec, rx, rp, recv)])
        raise t.SQLError("connection refused")
    monkeypatch.setattr(t, "try_query", try_query)
    monkeypatch.setattr(t, "query", query)
    monkeypatch.setattr(t, "_key_for", lambda n: None)
    monkeypatch.setattr(t, "ssh_reachable", lambda *a, **k: ssh)


def test_a_live_primary_is_not_failed_over(monkeypatch):
    _fake(monkeypatch, {"db-2": ("t", "0/5", "0/5", "streaming")}, primary_up=True)
    with pytest.raises(fo.FailoverError, match="planned switch"):
        fo.plan(_cluster(2))


def test_a_replica_still_streaming_proves_the_primary_is_alive(monkeypatch):
    _fake(monkeypatch, {"db-2": ("t", "0/5", "0/5", "streaming"),
                        "db-3": ("t", "0/5", "0/5", None)})
    with pytest.raises(fo.FailoverError, match="still streaming"):
        fo.plan(_cluster())


def test_the_most_advanced_replica_is_chosen(monkeypatch):
    _fake(monkeypatch, {"db-2": ("t", "0/3000000", "0/3000000", "waiting"),
                        "db-3": ("t", "0/3000100", "0/3000000", "waiting")})
    p = fo.plan(_cluster())
    assert p.target == "db-3"
    assert not p.ssh_fence and p.confirm == "db-1 is down"
    assert any("powered off" in w for w in p.warnings)
    # Naming the less advanced one is allowed, with the loss spelled out.
    p = fo.plan(_cluster(), "db-2")
    assert p.target == "db-2" and any("loses that difference" in w for w in p.warnings)


def test_with_ssh_the_old_primary_is_fenced_and_confirmed_by_name(monkeypatch):
    _fake(monkeypatch, {"db-2": ("t", "0/10", "0/10", None)}, ssh=True)
    p = fo.plan(_cluster(2))
    assert p.ssh_fence and p.confirm == "db-2"


def test_fenced_and_disallowed_nodes_are_not_candidates(monkeypatch):
    _fake(monkeypatch, {"db-2": ("t", "0/90", "0/90", None),
                        "db-3": ("t", "0/10", "0/10", None)})
    c = _cluster()
    c.fenced = ["db-2"]
    assert fo.plan(c).target == "db-3"
    c.fenced = []
    c.node("db-3").allowed_roles = ["replica"]
    c.node("db-2").allowed_roles = ["replica"]
    with pytest.raises(fo.FailoverError, match="no reachable replica"):
        fo.plan(c)


def test_the_failover_runs_and_records(monkeypatch):
    rows = {"db-2": ("t", "0/90", "0/80", None), "db-3": ("t", "0/50", "0/50", None)}
    _fake(monkeypatch, rows)
    promoted = []

    def execute(dsn, sql, **k):
        promoted.append((dsn, sql))
        rows["db-2"] = ("f", None, None, None)
        return ""
    monkeypatch.setattr(t, "execute", execute)
    monkeypatch.setattr(fo.time, "sleep", lambda s: rows.__setitem__(
        "db-2", ("t", "0/90", "0/90", None)) if rows["db-2"][0] == "t" else None)
    monkeypatch.setattr(fo.replication, "ensure_slot", lambda n, name: "s")
    monkeypatch.setattr(fo.replication, "run_on", lambda n, *a, **k: "ok")
    monkeypatch.setattr(fo.replication, "repoint_script",
                        lambda c, o, tg: ("true", None))
    c = _cluster()
    p = fo.plan(c)
    seen = []
    r = fo.execute(c, p, progress=lambda *a: seen.append(a), log=lambda m: None)
    assert any("pg_promote" in sql and "10.0.0.2" in dsn for dsn, sql in promoted)
    assert c.primary == "db-2" and c.fenced == ["db-1"]
    assert r["new_primary"] == "db-2" and r["position"] == "0/90"
    done = [a[0] for a in seen if a[1] != "running"]
    assert done == ["check", "fence", "catch-up", "promote", "writable",
                    "repoint", "record"]
    assert [a[1] for a in seen if a[0] == "fence" and a[1] != "running"] == ["skipped"]


def test_pgdog_never_routes_to_a_fenced_node():
    c = _cluster(2)
    c.pooler = cfg.Pooler(name="pgdog", host="10.0.0.9", port=6432)
    c.fenced = ["db-2"]
    toml = pgdog.render_pgdog_toml(c, "admin-pw")
    assert "10.0.0.1" in toml and "10.0.0.2" not in toml


def test_a_fenced_node_that_comes_back_writable_is_stopped(monkeypatch):
    c = _cluster(2)
    c.primary = "db-2"
    c.fenced = ["db-1"]
    stopped = []
    monkeypatch.setattr(fo.replication, "run_on",
                        lambda n, script, *a, **k: stopped.append(n.name) or "ok")
    logs = []
    assert fo.fence_strays(c, ["db-1", "db-2"], log=lambda *a: logs.append(a)) == ["db-1"]
    assert stopped == ["db-1"] and logs[0][1] == "ok"
    # A node the control plane did not take out is never touched.
    c.fenced = []
    assert fo.fence_strays(c, ["db-1", "db-2"]) == []


def test_the_monitor_runs_the_guard_only_when_something_is_fenced():
    calls = []
    c = _cluster(2)
    s = mon.Sample(at=0, nodes={"db-1": {"reachable": True, "writable": True},
                                "db-2": {"reachable": True, "writable": True}})
    m = mon.Monitor(lambda: c, sampler=lambda cl, with_disk=False: s,
                    guard=lambda cl, w: calls.append(w))
    m.tick()
    assert calls == []
    c.fenced = ["db-2"]
    c.primary = "db-1"
    m.tick()
    assert calls == [["db-1", "db-2"]]


def test_the_primary_cannot_be_fenced():
    c = _cluster(2)
    c.fenced = ["db-1"]
    with pytest.raises(cfg.ConfigError, match="fenced"):
        c.validate()
