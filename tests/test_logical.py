"""Read copies of chosen databases (logical replication).

Run end to end against real PostgreSQL 16 (a copy of one database out
of two, live changes, row counts, resync, remove). These tests pin the
safety properties.
"""
from __future__ import annotations

import base64
import subprocess

import pytest

from ha_control import config as cfg
from ha_control import logical as lg
from ha_control import pki
from ha_control import secrets as pgpass
from ha_control import security
from ha_control import store as store_mod
from ha_control import transport as t


def _cluster():
    nodes = [cfg.Node(name="db-1", host="10.0.0.1", port=5432, superuser="ha_monitor",
                      admin_user="ha_admin", databases=["appdb", "billing"],
                      allowed_roles=["primary", "replica"]),
             cfg.Node(name="db-2", host="10.0.0.2", port=5432, superuser="ha_monitor",
                      admin_user="ha_admin", databases=["appdb", "billing"],
                      allowed_roles=["primary", "replica"])]
    return cfg.Cluster(primary="db-1", nodes=nodes, pg_version=16,
                       control_cidrs=["10.0.0.100/32"], sslmode="verify-full",
                       ssl_root_cert="/x/ca.crt")


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("HA_CONTROL_PKI_DIR", str(tmp_path / "pki"))
    monkeypatch.setenv("HA_CONTROL_PGPASSFILE", str(tmp_path / "pgpass"))
    monkeypatch.setenv("HA_CONTROL_SSH_SECRET_DIR", str(tmp_path / "secrets"))
    pki.CA().init()
    monkeypatch.setattr(t, "_key_for", lambda node: None)
    monkeypatch.setattr(t, "ssh_reachable", lambda *a, **k: True)
    return tmp_path


def _wal(monkeypatch, level):
    monkeypatch.setattr(t, "try_query", lambda dsn, sql, **k:
                        t.SQLResult(["x"], [(level,)]) if "wal_level" in sql else None)


def _syntax_ok(script):
    p = subprocess.run(["bash", "-n"], input=script, text=True, capture_output=True)
    assert p.returncode == 0, p.stderr


def test_a_copy_is_never_a_node():
    c = _cluster()
    c.logical.append(cfg.LogicalCopy(name="reports", host="10.0.0.9",
                                     databases=["appdb"]))
    c.validate()
    assert [n.name for n in c.nodes] == ["db-1", "db-2"]
    assert "reports" not in [n.name for n in c.replicas]


def test_copy_names_and_addresses_are_unique():
    c = _cluster()
    c.logical.append(cfg.LogicalCopy(name="db-2", host="10.0.0.9", databases=["appdb"]))
    with pytest.raises(cfg.ConfigError, match="used twice"):
        c.validate()
    c.logical = [cfg.LogicalCopy(name="r", host="10.0.0.1", databases=["appdb"])]
    with pytest.raises(cfg.ConfigError, match="both use"):
        c.validate()


def test_the_store_keeps_copies(tmp_path, monkeypatch):
    monkeypatch.setenv("HA_CONTROL_STORE", str(tmp_path / "s.enc"))
    monkeypatch.setenv("HA_CONTROL_STORE_KEY", "a-long-test-store-key-123")
    c = _cluster()
    c.logical.append(cfg.LogicalCopy(name="reports", host="10.0.0.9", port=5440,
                                     databases=["appdb"], pg_cluster="c_reports",
                                     version=16, source="db-1"))
    s = store_mod.get_store()
    s.save(c)
    back = s.load().logical[0]
    assert (back.name, back.port, back.databases, back.source) == (
        "reports", 5440, ["appdb"], "db-1")


def test_pg_hba_lets_the_copy_in_to_its_databases_only():
    c = _cluster()
    c.logical.append(cfg.LogicalCopy(name="reports", host="10.0.0.9",
                                     databases=["appdb"]))
    hba = security.hba_conf(c, ["10.0.0.100/32"])
    rows = [line for line in hba.splitlines() if "ha_logical" in line]
    assert rows == [rows[0]] and "appdb" in rows[0] and "10.0.0.9/32" in rows[0]
    assert rows[0].startswith("hostssl") and "billing" not in rows[0]


def test_turning_on_logical_decoding_needs_consent(env, monkeypatch):
    _wal(monkeypatch, "replica")
    with pytest.raises(lg.LogicalError, match="restart"):
        lg.plan_create(_cluster(), {"name": "reports", "host": "10.0.0.9",
                                    "databases": ["appdb"]})
    _, _, _, p = lg.plan_create(_cluster(), {"name": "reports", "host": "10.0.0.9",
                                             "databases": ["appdb"], "restart_ok": True})
    restarts = [s.name for s in p.steps if s.name.startswith("logical decoding")]
    assert restarts == ["logical decoding: db-2", "logical decoding: db-1"]  # primary last


def test_the_plan(env, monkeypatch):
    _wal(monkeypatch, "logical")
    trial, lc, solo, p = lg.plan_create(_cluster(), {
        "name": "reports", "host": "10.0.0.9", "databases": ["appdb"]})
    names = [s.name for s in p.steps]
    assert names[:5] == ["preflight", "repository", "packages", "cluster", "tls"]
    assert "logical role" in names and "publish appdb" in names
    assert names[-3:] == ["schema appdb", "subscribe appdb", "verify"]
    assert not any("billing" in n for n in names)
    assert lc.source == "db-1" and lc.version == 16
    assert any("DDL" in w for w in p.warnings)


@pytest.mark.parametrize("data,match", [
    ({"databases": []}, "at least one"),
    ({"databases": ["nope"]}, "not one of the primary"),
    ({"databases": ["appdb; DROP"]}, "appdb; DROP"),
    ({"databases": ["appdb"], "version": 15}, "or newer"),
    ({"databases": ["appdb"], "name": "db-2"}, "already in use"),
])
def test_bad_requests_are_refused(env, monkeypatch, data, match):
    _wal(monkeypatch, "logical")
    req = {"name": "reports", "host": "10.0.0.9"} | data
    with pytest.raises(lg.LogicalError, match=match):
        lg.plan_create(_cluster(), req)


def test_the_role_reads_and_replicates_nothing_more(env):
    script, sql, after = lg._role_bundle(_cluster(), _cluster().primary_node)
    assert "LOGIN REPLICATION" in sql and "GRANT pg_read_all_data" in sql
    assert "NOSUPERUSER" in sql and "pg_write_all_data" not in sql
    assert "SCRAM-SHA-256$" in sql  # a verifier, not the password
    after()
    pw = pgpass.read_entry("10.0.0.2", 5432, "ha_logical")
    assert pw and pw not in sql
    # Run again: the password is kept, not rotated behind the copy's back.
    _, sql2, _ = lg._role_bundle(_cluster(), _cluster().primary_node)
    assert "PASSWORD" not in sql2


def test_the_subscription_keeps_the_password_out(env):
    c = _cluster()
    for n in c.nodes:
        pgpass.write_entry(n.host, n.port, "ha_logical", "logical-secret-pw")
    target = cfg.LogicalCopy(name="reports", host="10.0.0.9", databases=["appdb"]).as_node()
    script, stdin = lg._subscribe_bundle(c, c.primary_node, target, "reports", "appdb")
    _syntax_ok(script)
    passfile, sql = [base64.b64decode(x).decode() for x in stdin.strip().split("\n")]
    assert "logical-secret-pw" in passfile and passfile.count("\n") == 2
    assert "logical-secret-pw" not in sql and "logical-secret-pw" not in script
    assert "sslmode=verify-full" in sql and "passfile=" in sql
    assert "slot_name = 'ha_reports_appdb'" in sql


def test_the_schema_restore_never_drops_a_database_it_did_not_create(env, monkeypatch):
    monkeypatch.setattr(t, "ssh_exec", lambda *a, **k: t.SSHResult("CREATE TABLE x();", "", 0))
    c = _cluster()
    target = cfg.LogicalCopy(name="reports", host="10.0.0.9", databases=["appdb"]).as_node()
    script, dump = lg._schema_bundle(c.primary_node, target, "reports", "appdb")
    _syntax_ok(script)
    assert dump == "CREATE TABLE x();"
    assert "refusing: appdb already exists" in script
    assert lg.COPY_COMMENT in script


def test_status_flags_a_copy_fed_by_an_old_primary(env, monkeypatch):
    c = _cluster()
    c.logical.append(cfg.LogicalCopy(name="reports", host="10.0.0.9",
                                     databases=["appdb"], source="db-2"))

    def try_query(dsn, sql, **k):
        if "pg_subscription s" in sql:
            return t.SQLResult([], [("t", "t", "3", "0")])
        if "pg_replication_slots" in sql:
            return t.SQLResult([], [("0", "t")])
        return None
    monkeypatch.setattr(t, "try_query", try_query)
    row = lg.status(c)[0]
    assert row["databases"][0]["state"] == "streaming"
    assert row["in_sync"] is False
    assert "no longer the primary" in row["problems"][0]


def test_resync_and_remove_scripts(env):
    c = _cluster()
    c.logical.append(cfg.LogicalCopy(name="reports", host="10.0.0.9",
                                     databases=["appdb"], source="db-1"))
    p = lg.plan_resync(c, "reports")
    assert [s.name for s in p.steps] == ["detach appdb", "slot appdb", "publish appdb",
                                         "subscribe appdb", "verify"]
    assert "SET (slot_name = NONE)" in p.steps[0].stdin
    assert "TRUNCATE" in p.steps[0].stdin
    r = lg.plan_remove(c, "reports")
    assert [s.name for s in r.steps] == ["unsubscribe appdb", "slot appdb"]
    assert "TRUNCATE" not in r.steps[0].stdin  # removing keeps the data
    assert any("left in place" in w for w in r.warnings)
    _syntax_ok(lg._logical_decoding_script(c.primary_node))


def _answers(monkeypatch, dbs):
    """The primary answers the database list (None: it does not answer)."""
    monkeypatch.setattr(t, "try_query", lambda dsn, sql, **k:
                        t.SQLResult(["datname"], [(d,) for d in dbs])
                        if dbs is not None and sql == lg.DB_LIST_SQL else None)


def test_the_databases_come_from_the_primary_itself(monkeypatch):
    # An adopted cluster routes nothing, so Node.databases is empty.
    c = _cluster()
    c.primary_node.databases = []
    _answers(monkeypatch, ["metabasedb", "nyaho", "postgres"])
    assert lg.databases(c.primary_node) == (["metabasedb", "nyaho"], True)
    _answers(monkeypatch, None)
    assert lg.databases(c.primary_node) == ([], False)
    assert lg.databases(_cluster().primary_node) == (["appdb", "billing"], False)


def test_a_database_only_the_primary_knows_of_can_be_copied(env, monkeypatch):
    c = _cluster()
    c.primary_node.databases = []
    monkeypatch.setattr(t, "try_query", lambda dsn, sql, **k: t.SQLResult(
        ["x"], [("logical",)] if "wal_level" in sql else [("shop",)]))
    _, lc, _, _ = lg.plan_create(c, {"name": "reports", "host": "10.0.0.9",
                                     "databases": ["shop"]})
    assert lc.databases == ["shop"]


def test_an_adopted_cluster_says_why_it_cannot_have_one(env):
    c = _cluster()
    assert lg.blocked(c) is None
    c.control_cidrs, c.setup = [], {"adopted": True}
    assert "pg_hba.conf" in lg.blocked(c)
    with pytest.raises(lg.LogicalError, match="pg_hba.conf"):
        lg.plan_create(c, {"name": "r", "host": "10.0.0.9", "databases": ["appdb"]})


def test_existing_replicas_are_listed_apart_from_our_copies(monkeypatch):
    from ha_control import journey, replfind
    c = _cluster()
    c.logical.append(cfg.LogicalCopy(name="reports", host="10.0.0.9",
                                     databases=["appdb"]))
    live = {"db-1": {"in_recovery": False, "system": "7"},
            "db-2": {"in_recovery": True, "system": "7"}}
    found = {"state": "found", "error": None,
             "copies": [{"node": "db-2", "state": "streaming"}],
             "readers": [{"slot": lg.sub_name("reports", "appdb")}, {"slot": "cdc"}]}
    monkeypatch.setattr(journey, "ask_databases", lambda cluster: live)
    monkeypatch.setattr(replfind, "find", lambda cluster, live: found)
    out = lg.followers(c)
    assert [(r["node"], r["address"]) for r in out["replicas"]] == [
        ("db-2", "10.0.0.2:5432")]
    assert [r["slot"] for r in out["readers"]] == ["cdc"]
    # A login that may not see replication still shows the standby itself.
    found.update(state="unknown", copies=[], readers=[], error="may not look")
    out = lg.followers(c)
    assert [r["node"] for r in out["replicas"]] == ["db-2"]
    assert out["replicas"][0]["state"] is None and out["replication_error"]
