"""Finding the replication a primary already has."""
from __future__ import annotations

import pytest

from ha_control import config as cfg
from ha_control import replfind
from ha_control import transport as t

SENDER = {"app": "walreceiver", "login": "repl", "addr": "10.1.0.4",
          "state": "streaming", "sync": "async", "lag_bytes": "0",
          "slot": "", "type": "physical", "db": "", "plugin": ""}
MAIN = {"in_recovery": False, "system": "77"}
STANDBY = {"in_recovery": True, "system": "77"}


@pytest.fixture()
def ask(cluster_file, monkeypatch):
    def run(senders=(), idle=(), subs=(), live=None, access="t"):
        def result(rows):
            rows = list(rows)
            head = list(rows[0]) if rows else []
            return t.SQLResult(head, [[r[h] for h in head] for r in rows])

        def query(dsn, sql, timeout=30, passfile=None):
            if sql == replfind.SENDERS_SQL:
                return result(senders)
            return result(idle if sql == replfind.IDLE_SLOTS_SQL else subs)
        monkeypatch.setattr(t, "scalar", lambda *a, **k: access)
        monkeypatch.setattr(t, "query", query)
        return replfind.find(cfg.load(), live or {"primary-1": MAIN})
    return run


def test_none(ask):
    assert ask()["state"] == "none"


def test_a_login_that_may_not_look_is_not_none(ask):
    f = ask(access="f")
    assert f["state"] == "unknown" and "pg_monitor" in f["error"]


def test_a_primary_that_does_not_answer_is_not_none(ask, monkeypatch, cluster_file):
    def boom(*a, **k):
        raise t.SQLError("connection refused")
    monkeypatch.setattr(t, "scalar", boom)
    f = replfind.find(cfg.load(), {})
    assert f["state"] == "unknown" and "refused" in f["error"]


def test_a_streaming_copy_is_placed_by_its_address(ask):
    (c,) = ask([SENDER])["copies"]
    assert c["node"] == "standby-1" and c["sync"] == "async" and c["lag_bytes"] == 0


def test_a_copy_behind_nat_is_placed_by_what_its_database_says(ask):
    f = ask([SENDER | {"addr": "172.18.0.1"}],
            live={"primary-1": MAIN, "standby-1": STANDBY})
    assert [c["node"] for c in f["copies"]] == ["standby-1"]


def test_a_copy_on_a_server_not_added_is_still_found(ask):
    (c,) = ask([SENDER | {"addr": "10.9.9.9"}])["copies"]
    assert c["node"] is None and c["addr"] == "10.9.9.9"


def test_a_standby_that_lost_its_primary_is_named(ask):
    (c,) = ask(live={"primary-1": MAIN, "standby-1": STANDBY})["copies"]
    assert c["node"] == "standby-1" and c["state"] == "disconnected"


def test_logical_readers_and_idle_slots(ask):
    f = ask([SENDER | {"app": "cdc", "type": "logical", "db": "shop", "plugin": "pgoutput"}],
            [{"slot": "old", "type": "physical", "db": "", "plugin": "", "kept_bytes": "4096"}])
    assert f["copies"] == [] and f["readers"][0]["db"] == "shop"
    assert f["idle_slots"][0]["kept_bytes"] == 4096
    assert len(replfind.names(f)) == 2
