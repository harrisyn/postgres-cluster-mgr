"""The graphs on the Monitoring page: rates, keeping, periods, failures."""
from __future__ import annotations

import types

import pytest

from ha_control import config as cfg
from ha_control import history, monitor, store, trends

T0 = 1_800_000_000


def _cluster():
    return cfg.Cluster(primary="db-1", nodes=[
        cfg.Node(name="db-1", host="10.0.0.1", port=5432),
        cfg.Node(name="db-2", host="10.0.0.2", port=5432)])


def _stats(xacts=0, hit=0, read=0, connections=5, active=1):
    return {"connections": connections, "max_connections": 100, "active": active,
            "waiting": 0, "longest": 0.5, "xacts": xacts, "changed": 0,
            "hit": hit, "read": read}


class Fake:
    """Answers queries and SSH from what the test sets."""

    def __init__(self):
        self.stats = _stats()
        self.cpu = (0, 0)
        self.sizes = 0
        self.ssh_calls = 0
        self.down = set()
        self.no_ssh = False

    def query(self, node, sql):
        if node.name in self.down:
            raise RuntimeError("no answer")
        if sql is trends.SIZE_SQL:
            self.sizes += 1
            return {"size": 1000}
        return self.stats

    def host(self, node):
        self.ssh_calls += 1
        if self.no_ssh:
            raise RuntimeError("refused")
        return {"cpu": self.cpu, "memory": 40.0, "disk": 50.0, "cores": 4}


@pytest.fixture
def made(monkeypatch):
    monkeypatch.setattr(store, "get_store", lambda: None)
    f = Fake()
    return f, trends.Trends(_cluster, query=f.query, host=f.host)


def test_counters_become_rates_and_a_reset_is_not_a_drop(made):
    f, tr = made
    f.stats, f.cpu = _stats(1000, 900, 100), (1000, 800)
    tr.tick(T0)
    f.stats, f.cpu = _stats(1600, 990, 110), (2000, 1300)
    tr.tick(T0 + 60)
    f.stats = _stats(50)                # the server restarted
    tr.tick(T0 + 120)
    v = tr.view(T0 - 600, T0 + 180, _cluster(), now=T0 + 180)
    s = v["nodes"]["db-1"]
    assert v["at"] == [T0, T0 + 60, T0 + 120]
    assert s["tps"]["avg"] == [None, 10.0, None]
    assert s["hit"]["avg"] == [None, 90.0, None]
    assert s["cpu"]["avg"][:2] == [None, 50.0]
    assert v["now"]["db-1"]["connections"] == 5
    assert v["facts"]["db-1"]["cores"] == 4


def test_unknown_is_left_out_and_never_zero(made):
    f, tr = made
    f.stats = _stats(active=None)       # no right to see other sessions
    tr.tick(T0)
    assert "active" not in tr.view(T0 - 600, T0 + 60, now=T0 + 60)["nodes"]["db-1"]


def test_a_server_that_is_down_does_not_hide_the_other(made):
    f, tr = made
    f.down, f.no_ssh = {"db-2"}, True
    for i in range(3):
        tr.tick(T0 + 60 * i)
    v = tr.view(T0 - 600, T0 + 180, _cluster(), now=T0 + 180)
    assert v["nodes"]["db-2"] == {} and "connections" in v["nodes"]["db-1"]
    assert f.ssh_calls == 2             # refused once each, then left alone
    assert v["facts"]["db-1"]["host"] is False
    tr.tick(T0 + 400)
    assert f.ssh_calls == 4


def test_the_size_is_not_added_up_every_minute(made):
    f, tr = made
    for i in range(5):
        tr.tick(T0 + 60 * i)
    assert f.sizes == 2                 # once per server


def test_lag_comes_from_the_alert_monitor_with_its_highest(made):
    f, tr = made
    tr.monitor = monitor.Monitor(_cluster, sampler=None)
    for at, lag in ((T0 + 5, 0), (T0 + 35, 900)):
        s = monitor.Sample(at=at, nodes={"db-2": {"reachable": True}})
        s.replication = {"db-2": {"state": "streaming", "lag_bytes": lag, "lag_seconds": 0.1}}
        tr.monitor.history.append(s)
    tr.tick(T0 + 50)
    tr.tick(T0 + 110)                   # the same samples do not count twice
    v = tr.view(T0 - 600, T0 + 120, _cluster(), now=T0 + 120)
    assert v["nodes"]["db-2"]["lag"] == {"avg": [450.0, None], "max": [900, None]}


def test_a_long_period_is_coarser_and_keeps_the_spike(made):
    f, tr = made
    for i in range(40):
        f.stats = _stats(connections=90 if i == 7 else 10)
        tr.tick(T0 + 60 * i)
    v = tr.view(T0 - 29 * 86400, T0 + 2400, _cluster(), now=T0 + 2400)
    c = v["nodes"]["db-1"]["connections"]
    assert v["step"] >= 600 and max(c["max"]) == 90 and max(c["avg"]) < 30
    assert len(v["at"]) <= trends.POINTS


def test_minutes_go_after_a_day_and_the_rest_after_a_month(made):
    f, tr = made
    tr.tick(T0)
    tr.tick(T0 + 2 * 86400)
    steps = tr.db.read("SELECT step, count(*) FROM point GROUP BY step ORDER BY step")
    assert steps == [(60, 2), (600, 4)]
    tr.tick(T0 + 31 * 86400)
    assert tr.db.read("SELECT min(at) FROM point")[0][0] > T0


def test_a_period_has_to_make_sense(made):
    _, tr = made
    with pytest.raises(ValueError):
        tr.view(T0, T0 + 10, now=T0 + 10)
    with pytest.raises(ValueError):
        tr.view(T0 + 9000, T0 + 18000, now=T0)


def test_a_removed_server_is_not_drawn(made):
    _, tr = made
    tr.tick(T0)
    one = cfg.Cluster(primary="db-1", nodes=_cluster().nodes[:1])
    assert list(tr.view(T0 - 600, T0 + 60, one, now=T0 + 60)["nodes"]) == ["db-1"]


def test_the_history_survives_a_restart(tmp_path):
    f = Fake()
    st = store.Store(tmp_path / "nodes.db.enc", "a-long-enough-passphrase")

    def db():
        return history.SealedDB("trends.db.enc", trends.SCHEMA, store=st)
    tr = trends.Trends(_cluster, db=db(), query=f.query, host=f.host)
    tr._flushed = 0
    tr.tick(T0)
    again = trends.Trends(_cluster, db=db(), query=f.query, host=f.host)
    assert again.view(T0 - 600, T0 + 60, now=T0 + 60)["at"] == [T0]
    assert b"db-1" not in (tmp_path / "trends.db.enc").read_bytes()


def test_what_a_server_says_about_itself():
    got = trends.parse_host(
        "cpu  100 0 50 800 50 0 0 0 0 0\nmem 1000 250\ncores 8\n"
        "/dev/sda1 1000 400 600 41% /\n")
    assert got["cpu"] == (1000, 850)
    assert got["memory"] == 75.0 and got["cores"] == 8
    assert got["disk"] == 41.0 and got["disk_free"] == 600 * 1024
    assert trends.parse_host("bash: awk: not found\nmem  \ncpu x y\n") == {}


def test_a_topology_that_can_not_be_read_is_said_not_raised(made):
    _, tr = made
    tr.load = lambda: (_ for _ in ()).throw(RuntimeError("locked"))
    tr.tick(T0)
    assert "locked" in tr.error
    tr.load = lambda: types.SimpleNamespace(is_empty=True)
    tr.tick(T0)
