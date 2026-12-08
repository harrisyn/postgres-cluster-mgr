"""Release data, adopting an existing server, and the side-by-side upgrade."""
from __future__ import annotations

import datetime as dt
import json

import pytest

from ha_control import config as cfg
from ha_control import provision as pv
from ha_control import transport as t
from ha_control import upgrade as up
from ha_control import versions

TODAY = dt.date(2026, 12, 8)


# ---------------------------------------------------------------------------
# Release data
# ---------------------------------------------------------------------------

def test_assessing_a_supported_but_old_server():
    a = versions.assess(160004, today=TODAY)
    assert (a.major, a.minor, a.latest_major) == (16, 4, 19)
    assert a.minors_behind == 12 and a.majors_behind == 3
    assert a.supported
    assert "3 major version(s) behind 19" in a.summary()


def test_assessing_an_end_of_life_server():
    a = versions.assess(140010, today=TODAY)
    assert not a.supported
    assert "past end of life" in a.summary()


def test_the_current_release_is_not_behind():
    a = versions.assess(190000, today=TODAY)
    assert a.majors_behind == 0 and a.minors_behind == 0


def test_supported_majors_track_the_dates():
    assert versions.supported_majors(TODAY) == [15, 16, 17, 18, 19]
    assert 15 not in versions.supported_majors(dt.date(2028, 1, 1))


def test_the_live_file_is_parsed_strictly():
    raw = json.dumps([
        {"major": "19", "latestMinor": "1", "eolDate": "2031-11-19"},
        {"major": "9.6", "latestMinor": "24", "eolDate": "2021-11-11"},
    ])
    assert versions.parse(raw) == {19: (1, "2031-11-19")}
    for bad in ('{"a": 1}', "[]", json.dumps([{"major": "19"}]),
                json.dumps([{"major": "19", "latestMinor": "x",
                             "eolDate": "2031-11-19"}])):
        with pytest.raises(Exception):
            versions.parse(bad)


def test_an_unreachable_site_falls_back_to_the_snapshot(monkeypatch):
    def boom(*a, **k):
        raise OSError("no network")
    monkeypatch.setattr(versions.urllib.request, "urlopen", boom)
    versions._live.update(table=None, at=0.0)
    assert versions.refresh().startswith("snapshot")
    assert versions.table()[0] == versions.SNAPSHOT


# ---------------------------------------------------------------------------
# Adopting
# ---------------------------------------------------------------------------

def _row(**kw):
    row = {"version_num": "160004", "version": "16.4", "checksums": "off",
           "wal_log_hints": "on", "ssl": "on", "in_recovery": "f",
           "databases": "appdb,postgres", "extensions": "plpgsql 1.0,pgcrypto 1.3",
           "size": "48 GB"}
    row.update(kw)
    return t.SQLResult(list(row), [tuple(row.values())])


def _cluster(replicas=True, **kw):
    nodes = [cfg.Node(name="db-1", host="10.0.0.1", port=5432,
                      superuser="ha_monitor", admin_user="ha_admin",
                      allowed_roles=["primary", "replica"])]
    if replicas:
        nodes.append(cfg.Node(name="db-2", host="10.0.0.2", port=5432,
                              allowed_roles=["replica"]))
    return cfg.Cluster(primary="db-1", nodes=nodes, **kw)


def test_detect_reads_the_server(monkeypatch):
    monkeypatch.setattr(t, "query", lambda dsn, q, **k: _row())
    d = up.detect(_cluster().nodes[0], refresh=False)
    assert d.version_num == 160004 and d.databases == ["appdb", "postgres"]
    assert d.assessment.majors_behind >= 3
    assert d.view()["major"] == 16


def test_detect_flags_what_matters(monkeypatch):
    monkeypatch.setattr(t, "query", lambda dsn, q, **k: _row(
        ssl="off", checksums="off", wal_log_hints="off", in_recovery="t"))
    notes = " ".join(up.detect(_cluster().nodes[0], refresh=False).notes)
    assert "replica" in notes and "TLS is off" in notes and "rewound" in notes


def test_detect_explains_a_connection_failure(monkeypatch):
    def fail(*a, **k):
        raise t.SQLError("password authentication failed")
    monkeypatch.setattr(t, "query", fail)
    with pytest.raises(up.UpgradeError, match="cannot connect to db-1"):
        up.detect(_cluster().nodes[0], refresh=False)


def test_maintaining_pins_the_version_and_provisioning_honours_it(
        monkeypatch, tmp_path):
    monkeypatch.setattr(t, "query", lambda dsn, q, **k: _row())
    c = _cluster()
    up.maintain(c, up.detect(c.nodes[0], refresh=False))
    assert c.pg_version == 16
    monkeypatch.setenv("HA_CONTROL_PKI_DIR", str(tmp_path / "pki"))
    with pytest.raises(pv.ProvisionError, match="runs PostgreSQL 16"):
        pv.plan(c, "db-2", 17, ["10.0.0.10/32"])


def test_the_pinned_version_survives_yaml_and_the_store(tmp_path, monkeypatch):
    from ha_control import store as store_mod
    monkeypatch.setattr("ha_control.store.get_store", lambda: None)
    c = _cluster(pg_version=16)
    cfg.dump(c, tmp_path / "c.yaml")
    assert cfg.load_yaml(tmp_path / "c.yaml").pg_version == 16
    st = store_mod.Store(tmp_path / "s.db.enc", "a-long-test-store-key-123")
    st.save(c)
    assert st.load().pg_version == 16


def test_a_nonsense_version_is_refused(tmp_path):
    with pytest.raises(cfg.ConfigError):
        _cluster(pg_version=7).validate()


# ---------------------------------------------------------------------------
# The upgrade plan
# ---------------------------------------------------------------------------

def _detected(**kw):
    return up.Detected(node="db-1", version_num=kw.get("num", 160004),
                       version="16.4", checksums="on", wal_log_hints="on",
                       ssl="on", in_recovery=kw.get("rec", False),
                       databases=["appdb"],
                       extensions=kw.get("ext", ["plpgsql 1.0"]),
                       size="48 GB", assessment=versions.assess(160004, TODAY))


def test_the_plan_has_every_step_in_order():
    p = up.plan(_cluster(replicas=False), "db-1", 18, detected=_detected())
    assert [s.name for s in p.steps] == [
        "preflight", "repository", "packages", "snapshot", "upgrade",
        "configuration", "verify", "analyze"]
    assert (p.old, p.new) == (16, 18)
    upg = next(s for s in p.steps if s.name == "upgrade").script
    assert "pg_upgradecluster -v 18 -m upgrade 16 main" in upg
    assert "--link" not in upg


def test_link_mode_is_refused():
    with pytest.raises(up.UpgradeError, match="rollback"):
        up.plan(_cluster(replicas=False), "db-1", 18, method="link",
                detected=_detected())


def test_clone_mode_passes_clone():
    p = up.plan(_cluster(replicas=False), "db-1", 18, method="clone",
                detected=_detected())
    assert "-m upgrade --clone" in next(s for s in p.steps
                                        if s.name == "upgrade").script


def test_replicas_have_to_be_detached_on_purpose():
    with pytest.raises(up.UpgradeError, match="--detach-replicas"):
        up.plan(_cluster(), "db-1", 18, detected=_detected())
    p = up.plan(_cluster(), "db-1", 18, detach_replicas=True,
                detected=_detected())
    assert any("db-2 will stop replicating" in w for w in p.warnings)


@pytest.mark.parametrize("to,num", [(16, 160004), (15, 160004), (20, 160004)])
def test_downgrades_sideways_and_unknown_targets_are_refused(to, num):
    with pytest.raises(up.UpgradeError):
        up.plan(_cluster(replicas=False), "db-1", to, detected=_detected(num=num))


def test_a_replica_is_not_upgraded_directly():
    with pytest.raises(up.UpgradeError, match="replica"):
        up.plan(_cluster(replicas=False), "db-1", 18,
                detected=_detected(rec=True))


def test_extensions_are_called_out_but_plpgsql_is_not():
    p = up.plan(_cluster(replicas=False), "db-1", 18,
                detected=_detected(ext=["plpgsql 1.0"]))
    assert not any("extensions" in w for w in p.warnings)
    p = up.plan(_cluster(replicas=False), "db-1", 18,
                detected=_detected(ext=["plpgsql 1.0", "postgis 3.4"]))
    assert any("postgis 3.4" in w for w in p.warnings)


def test_the_preflight_checks_room_for_a_copy():
    s = up._cluster_script(16)
    assert "not enough free space" in s and "du -sk" in s


# ---------------------------------------------------------------------------
# Running it
# ---------------------------------------------------------------------------

def _fake_run(monkeypatch, fail_at=None, after_rows=None):
    ran = []

    def ssh(host, cmd, **k):
        ran.append(cmd)
        if fail_at and fail_at in cmd:
            raise t.SSHError("boom")
        if "datistemplate" in cmd and "psql" in cmd:
            return t.SSHResult("db:appdb\nrole:app\next:plpgsql\n", "", 0)
        return t.SSHResult("", "", 0)
    monkeypatch.setattr(t, "ssh_exec", ssh)
    monkeypatch.setattr(t, "_key_for", lambda n: None)

    def query(dsn, q, **k):
        if "server_version_num" in q:
            return t.SQLResult(["major", "ssl"], [("18", "t")])
        rows = after_rows if after_rows is not None else [
            ("db:appdb",), ("role:app",), ("ext:plpgsql",)]
        return t.SQLResult(["x"], rows)
    monkeypatch.setattr(t, "query", query)
    return ran


def test_a_successful_upgrade_records_the_new_version(monkeypatch):
    _fake_run(monkeypatch)
    c = _cluster(replicas=False)
    out = up.execute(c, up.plan(c, "db-1", 18, detected=_detected()),
                     log=lambda m: None)
    assert out["to"] == 18 and c.pg_version == 18
    assert "upgrade-finalize" in out["next"]


def test_verify_notices_something_missing(monkeypatch):
    _fake_run(monkeypatch, after_rows=[("db:appdb",), ("ext:plpgsql",)])
    c = _cluster(replicas=False)
    with pytest.raises(up.UpgradeError, match="role:app") as exc:
        up.execute(c, up.plan(c, "db-1", 18, detected=_detected()),
                   log=lambda m: None)
    assert "upgrade-rollback" in str(exc.value)  # the way back is named


def test_a_failure_before_the_upgrade_says_nothing_changed(monkeypatch):
    _fake_run(monkeypatch, fail_at="apt.postgresql.org")
    c = _cluster(replicas=False)
    with pytest.raises(up.UpgradeError, match="has not been changed"):
        up.execute(c, up.plan(c, "db-1", 18, detected=_detected()),
                   log=lambda m: None)
    assert c.pg_version is None


def test_rollback_swaps_the_ports_and_restores_autostart():
    s = up.rollback_script(16, 18)
    assert s.index("pg_ctlcluster 18 main stop") < s.index("pg_ctlcluster 16 main start")
    assert 'pg_conftool 18 main set port "$oldport"' in s
    assert 'pg_conftool 16 main set port "$newport"' in s
    assert "echo auto > /etc/postgresql/16/main/start.conf" in s


def test_finalize_refuses_unless_the_new_cluster_is_online():
    s = up.finalize_script(16, 18)
    assert s.index("grep -qx online") < s.index("pg_dropcluster --stop 16 main")


def test_cluster_names_in_scripts_are_validated():
    with pytest.raises(Exception):
        up.rollback_script(16, 18, old_name="main; rm -rf /")
