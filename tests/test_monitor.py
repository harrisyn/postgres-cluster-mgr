"""Monitoring: the rules, the firing/resolving state, the webhook, /metrics."""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json

import pytest

from ha_control import config as cfg
from ha_control import monitor as m

TODAY = dt.date(2026, 12, 8)


def _sample(**kw) -> m.Sample:
    s = m.Sample(at=kw.pop("at", 1000.0), primary="db-1",
                 expected=["db-2", "db-3"])
    s.nodes = kw.pop("nodes", {
        "db-1": {"reachable": True, "writable": True, "connections": 10,
                 "max_connections": 100},
        "db-2": {"reachable": True, "writable": False},
        "db-3": {"reachable": True, "writable": False},
    })
    s.replication = kw.pop("replication", {
        "db-2": {"state": "streaming", "lag_bytes": 0, "lag_seconds": 0.1},
        "db-3": {"state": "streaming", "lag_bytes": 0, "lag_seconds": 0.1},
    })
    for k, v in kw.items():
        setattr(s, k, v)
    return s


def _ids(alerts):
    return sorted(a.id for a in alerts)


def test_a_healthy_cluster_raises_nothing():
    assert m.evaluate(_sample(), m.Thresholds(), today=TODAY) == []


def test_no_writer_is_critical():
    s = _sample(nodes={"db-1": {"reachable": False},
                       "db-2": {"reachable": True, "writable": False},
                       "db-3": {"reachable": True, "writable": False}},
                replication={})
    alerts = {a.id: a for a in m.evaluate(s, m.Thresholds(), today=TODAY)}
    assert alerts["primary-down"].severity == "critical"
    assert alerts["node-down:db-1"].severity == "critical"
    # With no primary there is nothing to stream from: no noise per replica.
    assert not any(i.startswith("not-streaming") for i in alerts)


def test_two_writers_is_split_brain():
    s = _sample()
    s.nodes["db-2"]["writable"] = True
    assert "split-brain" in _ids(m.evaluate(s, m.Thresholds(), today=TODAY))


def test_a_replica_down_is_a_warning():
    s = _sample()
    s.nodes["db-3"] = {"reachable": False}
    del s.replication["db-3"]
    alerts = m.evaluate(s, m.Thresholds(), today=TODAY)
    assert [(a.id, a.severity) for a in alerts] == [("node-down:db-3", "warning")]


def test_a_reachable_replica_that_is_not_streaming():
    s = _sample()
    del s.replication["db-2"]
    s.replication["db-3"]["state"] = "catchup"
    ids = _ids(m.evaluate(s, m.Thresholds(), today=TODAY))
    assert ids == ["not-streaming:db-2", "not-streaming:db-3"]


def test_lag_over_either_limit():
    s = _sample()
    s.replication["db-2"]["lag_bytes"] = 64 * 1024 ** 2
    s.replication["db-3"]["lag_seconds"] = 120
    th = m.Thresholds(lag_bytes=16 * 1024 ** 2, lag_seconds=60)
    alerts = {a.id: a for a in m.evaluate(s, th, today=TODAY)}
    assert set(alerts) == {"lag:db-2", "lag:db-3"}
    assert "64 MB" in alerts["lag:db-2"].detail


def test_slots():
    s = _sample(slots={
        "busy": {"active": True, "retained_bytes": 50 * 1024 ** 3,
                 "wal_status": "reserved", "keep_limit": None},
        "idle": {"active": False, "retained_bytes": 9 * 1024 ** 3,
                 "wal_status": "extended", "keep_limit": None},
        "near": {"active": False, "retained_bytes": 17 * 1024 ** 3,
                 "wal_status": "unreserved", "keep_limit": 20 * 1024 ** 3},
        "gone": {"active": False, "retained_bytes": 0, "wal_status": "lost",
                 "keep_limit": 20 * 1024 ** 3},
    })
    alerts = {a.id: a for a in m.evaluate(s, m.Thresholds(), today=TODAY)}
    assert "slot-wal:busy" not in alerts  # an active slot is a lagging replica
    assert alerts["slot-wal:idle"].severity == "warning"
    assert "fill the disk" in alerts["slot-wal:idle"].detail
    assert alerts["slot-wal:near"].severity == "critical"
    assert alerts["slot-lost:gone"].severity == "critical"


def test_disk_connections_certificates_and_end_of_life():
    s = _sample(disk={"db-1": 90, "db-2": 97, "db-3": 40},
                certs={"(ca)": 3000, "db-1": 20, "db-2": 3},
                eol={"major": 14, "eol": "2026-11-12", "supported": False})
    s.nodes["db-1"]["connections"] = 95
    alerts = {a.id: a.severity for a in m.evaluate(s, m.Thresholds(), today=TODAY)}
    assert alerts == {"disk:db-1": "warning", "disk:db-2": "critical",
                      "connections:db-1": "warning", "cert:db-1": "warning",
                      "cert:db-2": "critical", "eol": "critical"}


def test_end_of_life_soon_is_a_warning():
    s = _sample(eol={"major": 15, "eol": "2027-11-11", "supported": True})
    alerts = m.evaluate(s, m.Thresholds(), today=dt.date(2027, 9, 1))
    assert [(a.id, a.severity) for a in alerts] == [("eol", "warning")]


@pytest.mark.parametrize("setting, expected", [
    ("-1", None), ("20GB", 20 * 1024 ** 3), ("512MB", 512 * 1024 ** 2),
    ("1024", 1024 * 1024 ** 2), ("junk", None)])
def test_slot_keep_size_parsing(setting, expected):
    assert m._size_bytes(setting) == expected


# ---------------------------------------------------------------------------
# Firing and resolving
# ---------------------------------------------------------------------------

def _monitor(samples, notifier=None, activity=None):
    it = iter(samples)
    c = cfg.Cluster(primary="db-1", nodes=[
        cfg.Node(name="db-1", host="10.0.0.1", port=5432),
        cfg.Node(name="db-2", host="10.0.0.2", port=5432,
                 allowed_roles=["replica"]),
        cfg.Node(name="db-3", host="10.0.0.3", port=5432,
                 allowed_roles=["replica"])])
    return m.Monitor(lambda: c, interval=30, notifier=notifier,
                     sampler=lambda cl, with_disk: next(it), activity=activity)


def _down(at):
    s = _sample(at=at)
    s.nodes["db-3"] = {"reachable": False}
    del s.replication["db-3"]
    return s


def test_an_alert_fires_after_two_samples_and_resolves_on_one(monkeypatch):
    monkeypatch.delenv("HA_CONTROL_ALERT_FOR", raising=False)
    log = []
    mon = _monitor([_down(1), _down(2), _down(3), _sample(at=4)],
                   activity=lambda *a: log.append(a))
    mon.tick()
    assert mon.firing == {}  # one bad sample is not enough
    mon.tick()
    assert list(mon.firing) == ["node-down:db-3"]
    assert mon.firing["node-down:db-3"]["since"] == 2
    mon.tick()
    assert len(mon.events) == 1  # still firing, not re-sent
    mon.tick()
    assert mon.firing == {}
    assert [e["event"] for e in mon.events] == ["firing", "resolved"]
    assert [a[1] for a in log] == ["alert firing -> node-down:db-3",
                                   "alert resolved -> node-down:db-3"]


def test_a_flap_does_not_fire(monkeypatch):
    monkeypatch.delenv("HA_CONTROL_ALERT_FOR", raising=False)
    mon = _monitor([_down(1), _sample(at=2), _down(3), _sample(at=4)])
    for _ in range(4):
        mon.tick()
    assert mon.firing == {} and len(mon.events) == 0


def test_the_view_has_a_lag_series_and_the_firing_alerts(monkeypatch):
    monkeypatch.setenv("HA_CONTROL_ALERT_FOR", "1")
    import time
    now = time.time()
    mon = _monitor([_sample(at=now - 60), _down(now)])
    mon.tick()
    mon.tick()
    v = mon.view()
    assert [len(v["lag_series"]["db-2"]), len(v["lag_series"]["db-3"])] == [2, 1]
    assert v["firing"][0]["alert"]["id"] == "node-down:db-3"
    assert v["webhook"] is False


def test_a_failing_sampler_is_reported_not_raised():
    def boom(cluster, with_disk):
        raise RuntimeError("no route")
    c = cfg.Cluster(primary="db-1", nodes=[cfg.Node(name="db-1", host="h", port=1)])
    mon = m.Monitor(lambda: c, sampler=boom)
    assert mon.tick() is None and "no route" in mon.last_error


def test_disk_is_sampled_every_n_rounds_and_carried_between():
    calls = []

    def sampler(cluster, with_disk):
        calls.append(with_disk)
        return _sample(disk={"db-1": 50} if with_disk else {})
    c = cfg.Cluster(primary="db-1", nodes=[cfg.Node(name="db-1", host="h", port=1)])
    mon = m.Monitor(lambda: c, sampler=sampler, disk_every=3)
    for _ in range(4):
        mon.tick()
    assert calls == [True, False, False, True]
    assert all(s.disk == {"db-1": 50} for s in mon.history)


# ---------------------------------------------------------------------------
# The webhook
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("url", ["http://alerts.example.com/hook",
                                 "https://user:pw@alerts.example.com/hook",
                                 "ftp://x"])
def test_the_webhook_url_must_be_https_without_credentials(url):
    with pytest.raises(ValueError):
        m.Webhook(url, "s")


def test_the_webhook_is_signed_over_timestamp_and_body():
    sent = {}

    class Resp:
        status = 204

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def opener(req, timeout):
        sent["req"] = req
        return Resp()
    hook = m.Webhook("https://alerts.example.com/hook", "s3cret", opener=opener)
    assert hook.send({"event": "firing"})
    req = sent["req"]
    ts = req.get_header("X-ha-control-timestamp")
    sig = req.get_header("X-ha-control-signature")
    want = hmac.new(b"s3cret", f"{ts}.".encode() + req.data,
                    hashlib.sha256).hexdigest()
    assert sig == f"sha256={want}"
    assert json.loads(req.data) == {"event": "firing"}


def test_the_webhook_retries_then_gives_up(monkeypatch):
    monkeypatch.setattr(m.time, "sleep", lambda s: None)
    calls = []

    def opener(req, timeout):
        calls.append(1)
        raise OSError("refused")
    hook = m.Webhook("https://alerts.example.com/hook", "", opener=opener)
    assert hook.send({"x": 1}, attempts=3) is False and len(calls) == 3


def test_webhook_from_env(monkeypatch, tmp_path):
    monkeypatch.delenv("HA_CONTROL_ALERT_WEBHOOK", raising=False)
    assert m.Webhook.from_env() is None
    f = tmp_path / "secret"
    f.write_text("from-file\n")
    monkeypatch.setenv("HA_CONTROL_ALERT_WEBHOOK", "https://a.example/h")
    monkeypatch.setenv("HA_CONTROL_ALERT_WEBHOOK_SECRET_FILE", str(f))
    monkeypatch.delenv("HA_CONTROL_ALERT_WEBHOOK_SECRET", raising=False)
    assert m.Webhook.from_env().secret == "from-file"


# ---------------------------------------------------------------------------
# Prometheus
# ---------------------------------------------------------------------------

def test_metrics_text(monkeypatch):
    monkeypatch.setenv("HA_CONTROL_ALERT_FOR", "1")
    s = _down(1)
    s.slots = {"db_2_slot": {"active": True, "retained_bytes": 123}}
    s.disk = {"db-1": 42}
    mon = _monitor([s])
    mon.tick()
    text = m.metrics_text(mon)
    assert 'ha_control_node_up{node="db-3"} 0' in text
    assert 'ha_control_node_writable{node="db-1"} 1' in text
    assert 'ha_control_replication_lag_bytes{node="db-2"} 0' in text
    assert 'ha_control_slot_retained_bytes{slot="db_2_slot"} 123' in text
    assert 'ha_control_disk_used_percent{node="db-1"} 42' in text
    assert 'ha_control_alerts_firing{severity="warning"} 1' in text
    assert "# TYPE ha_control_node_up gauge" in text


def test_metric_labels_are_escaped():
    assert m._label('a"b\\c\nd') == 'a\\"b\\\\c\\nd'
