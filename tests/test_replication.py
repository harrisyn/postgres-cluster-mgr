"""Same-server replicas, safe fencing, the TLS repoint, rejoin, in sync.

The scripts were run end to end against real PostgreSQL 16 clusters
(a same-server replica, two switches, a pg_rewind rejoin and a fresh
clone rejoin). These tests pin the properties that made that safe.
"""
from __future__ import annotations

import base64
import subprocess

import pytest

from ha_control import config as cfg
from ha_control import ops, pki
from ha_control import provision as pv
from ha_control import replication as rp
from ha_control import secrets as pgpass
from ha_control import store as store_mod
from ha_control import transport as t


def _node(name, host="10.0.0.1", port=5432, pg_cluster="main", **kw):
    return cfg.Node(name=name, host=host, port=port, pg_cluster=pg_cluster,
                    superuser="ha_monitor", admin_user="ha_admin",
                    databases=["appdb"], allowed_roles=["primary", "replica"],
                    **kw)


def _cluster(*nodes, primary="db-1"):
    nodes = list(nodes) or [_node("db-1"), _node("db-2", host="10.0.0.2")]
    return cfg.Cluster(primary=primary, nodes=nodes, pg_version=16,
                       control_cidrs=["10.0.0.100/32"], app_cidrs=[],
                       sslmode="verify-full", ssl_root_cert="/x/ca.crt")


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("HA_CONTROL_PKI_DIR", str(tmp_path / "pki"))
    monkeypatch.setenv("HA_CONTROL_PGPASSFILE", str(tmp_path / "pgpass"))
    monkeypatch.setenv("HA_CONTROL_SSH_SECRET_DIR", str(tmp_path / "secrets"))
    pki.CA().init()
    for port in (5432, 5433):
        for host in ("10.0.0.1", "10.0.0.2"):
            pgpass.write_entry(host, port, "replicator", "s3cret-repl-pw")
    monkeypatch.setattr(t, "_key_for", lambda node: None)
    return tmp_path


def _syntax_ok(script: str) -> None:
    proc = subprocess.run(["bash", "-n"], input=script, text=True,
                          capture_output=True)
    assert proc.returncode == 0, proc.stderr


# --------------------------------------------------------------- config --

def test_two_nodes_cannot_share_a_host_and_port():
    c = _cluster(_node("db-1"), _node("db-2", pg_cluster="r2"))
    with pytest.raises(cfg.ConfigError, match="different ports"):
        c.validate()


def test_two_nodes_on_one_server_need_different_cluster_names():
    c = _cluster(_node("db-1"), _node("db-2", port=5433))
    with pytest.raises(cfg.ConfigError, match="own cluster name"):
        c.validate()
    _cluster(_node("db-1"), _node("db-2", port=5433, pg_cluster="r2")).validate()


@pytest.mark.parametrize("bad", ["Main", "main; reboot", "../x", "a" * 40, ""])
def test_cluster_names_are_allow_listed(bad):
    c = _cluster(_node("db-1"), _node("db-2", host="10.0.0.2", pg_cluster=bad))
    with pytest.raises(cfg.ConfigError):
        c.validate()


def test_networks_are_checked():
    c = _cluster()
    c.control_cidrs = ["0.0.0.0/0"]
    with pytest.raises(cfg.ConfigError, match="every address"):
        c.validate()


def test_the_store_keeps_cluster_names_and_networks(tmp_path, monkeypatch):
    monkeypatch.setenv("HA_CONTROL_STORE", str(tmp_path / "s.enc"))
    monkeypatch.setenv("HA_CONTROL_STORE_KEY", "a-long-test-store-key-123")
    s = store_mod.get_store()
    s.save(_cluster(_node("db-1"), _node("db-2", port=5433, pg_cluster="r_db_2")))
    back = s.load()
    assert back.node("db-2").pg_cluster == "r_db_2"
    assert back.node("db-1").pg_cluster == "main"
    assert back.control_cidrs == ["10.0.0.100/32"]


def test_an_old_store_gets_the_cluster_name_column(tmp_path, monkeypatch):
    import sqlite3
    monkeypatch.setenv("HA_CONTROL_STORE", str(tmp_path / "s.enc"))
    monkeypatch.setenv("HA_CONTROL_STORE_KEY", "a-long-test-store-key-123")
    s = store_mod.get_store()
    conn = sqlite3.connect(":memory:")
    s._schema(conn)  # the schema before pg_cluster existed
    conn.execute("INSERT INTO meta VALUES ('primary', 'db-1')")
    conn.execute("INSERT INTO nodes (name, host) VALUES ('db-1', '10.0.0.1')")
    conn.commit()
    s._write(conn.serialize())
    assert s.load().node("db-1").pg_cluster == "main"


# ------------------------------------------------------------ provision --

def test_a_second_cluster_gets_its_own_paths(env):
    c = _cluster(_node("db-1"), _node("db-2", port=5433, pg_cluster="r_db_2"))
    p = pv.plan(c, "db-2", 16, role="replica")
    text = p.render()
    assert "16/r_db_2" in text
    assert any("same disk" in w for w in p.warnings)
    conf = pv.render_conf(c.node("db-2"), 16)
    assert "/etc/postgresql-tls/r_db_2/server.key" in conf
    assert "port = 5433" in conf
    restart = next(s for s in p.steps if s.name == "restart").script
    assert "postgresql@16-r_db_2" in restart
    assert "postgresql@16-main" not in restart


def test_provision_uses_the_saved_networks(env):
    c = _cluster()
    c.control_cidrs = []
    with pytest.raises(pv.ProvisionError, match="network"):
        pv.plan(c, "db-2", 16, role="replica")


# ---------------------------------------------------------------- fence --

def test_fencing_stops_only_the_cluster_on_the_port():
    script = rp.fence_script(_node("db-1", port=5433))
    _syntax_ok(script)
    assert "$3 == p" in script and "p=5433" in script
    assert 'pg_ctlcluster "$1" "$2" stop' in script
    assert "echo manual >" in script
    # A primary that already crashed counts as fenced, not as a failure.
    assert 'pg_ctlcluster "$1" "$2" status' in script and "already stopped" in script
    # The service-wide stop is only the fallback without postgresql-common.
    before, after = script.split("else", 1)
    assert "systemctl stop postgresql" not in before


# --------------------------------------------------------------- repoint --

def test_repoint_uses_verify_full_and_keeps_the_password_out(env):
    c = _cluster(_node("db-1"), _node("db-2", host="10.0.0.2"),
                 _node("db-3", host="10.0.0.3"))
    script, stdin = rp.repoint_script(c, c.node("db-3"), c.node("db-2"))
    _syntax_ok(script)
    ca, passfile, block = [base64.b64decode(x).decode()
                           for x in stdin.strip().split("\n")]
    assert "BEGIN CERTIFICATE" in ca
    assert "s3cret-repl-pw" in passfile
    assert "s3cret-repl-pw" not in block and "s3cret-repl-pw" not in script
    assert "host=10.0.0.2 port=5432 user=replicator sslmode=verify-full" in block
    assert "passfile=/var/lib/postgresql/.ha-control-replication.pgpass" in block
    assert "primary_slot_name = 'db_3_slot'" in block
    assert "runuser -u postgres -- sed -i" in script  # keeps the file's owner


def test_repoint_needs_the_ca(env, tmp_path, monkeypatch):
    monkeypatch.setenv("HA_CONTROL_PKI_DIR", str(tmp_path / "nopki"))
    c = _cluster()
    with pytest.raises(rp.ReplicationError, match="CA"):
        rp.repoint_script(c, c.node("db-2"), c.node("db-1"))


def test_setting_names_are_allow_listed():
    with pytest.raises(rp.ReplicationError):
        rp.settings_script(_node("db-1"), {"x' ; reboot": "1"})


def test_every_generated_script_parses(env):
    c = _cluster()
    n = c.node("db-2")
    _syntax_ok(rp.settings_script(n, {"default_transaction_read_only": "on"})[0])
    _syntax_ok(rp._rewind_script(c, c.node("db-1"), n)[0])
    _syntax_ok(rp._set_aside_script(n))
    _syntax_ok(rp._start_script(n))
    _syntax_ok(rp._rewind_access(c, c.node("db-1"), 16)[0])


# ---------------------------------------------------------------- switch --

def test_the_switch_backs_up_on_the_primary_as_postgres(monkeypatch):
    ran = []

    def ssh_exec(host, command, **kw):
        ran.append(command)
        return t.SSHResult("appdb 1234 bytes\n", "", 0)
    monkeypatch.setattr(t, "ssh_exec", ssh_exec)
    monkeypatch.setattr(ops, "_key_for", lambda n: None)
    out = ops._backup_on_node(_node("db-1"))
    assert "runuser -u postgres -- pg_dump -p 5432 -Fc -d appdb" in ran[0]
    assert "install -d -m 0700" in ran[0]
    assert out[0].startswith("backup appdb 1234 bytes -> db-1:/var/backups/ha-control/")


def test_a_failed_backup_blocks_the_switch(monkeypatch):
    def ssh_exec(host, command, **kw):
        raise t.SSHError("permission denied")
    monkeypatch.setattr(t, "ssh_exec", ssh_exec)
    monkeypatch.setattr(ops, "_key_for", lambda n: None)
    with pytest.raises(ops.SwitchBlocked, match="Nothing was changed"):
        ops._backup_on_node(_node("db-1"))


# ---------------------------------------------------------------- rejoin --

def _queries(monkeypatch, answers):
    def try_query(dsn, sql, **kw):
        for key, rows in answers.items():
            if key in sql and (key != "pg_is_in_recovery" or "port=" in dsn):
                return t.SQLResult(["x"], rows) if rows is not None else None
        return None
    monkeypatch.setattr(t, "try_query", try_query)


def test_rejoin_refuses_the_primary(env):
    with pytest.raises(rp.ReplicationError, match="is the primary"):
        rp.plan_rejoin(_cluster(), "db-1")


def test_rejoin_refuses_a_node_that_accepts_writes(env, monkeypatch):
    _queries(monkeypatch, {"pg_is_in_recovery": [("f",)]})
    with pytest.raises(rp.ReplicationError, match="accepting writes"):
        rp.plan_rejoin(_cluster(), "db-2")


def test_rejoin_refuses_a_node_that_already_streams(env, monkeypatch):
    _queries(monkeypatch, {"pg_stat_replication": [("1",)],
                           "pg_is_in_recovery": [("t",)]})
    with pytest.raises(rp.ReplicationError, match="already streaming"):
        rp.plan_rejoin(_cluster(), "db-2")


def test_rewind_needs_hints_or_checksums(env, monkeypatch):
    _queries(monkeypatch, {"wal_log_hints": [("off", "off")]})
    with pytest.raises(rp.ReplicationError, match="reclone"):
        rp.plan_rejoin(_cluster(), "db-2", "rewind")


def test_a_stopped_old_primary_can_be_rewound(env, monkeypatch):
    _queries(monkeypatch, {})
    plan = rp.plan_rejoin(_cluster(), "db-2", "rewind")
    assert [s.name for s in plan.steps] == [
        "rewind access", "slot", "rewind", "start", "verify"]
    assert plan.view()["confirm"] == "db-2"
    script, stdin = plan.steps[2].local()
    assert "pg_rewind" in script and "--source-server=" in script
    assert "dbname=postgres" in script and "sslmode=verify-full" in script
    assert "s3cret-repl-pw" not in script
    assert "standby.signal" in script


def test_a_reclone_keeps_the_old_data(env, monkeypatch):
    _queries(monkeypatch, {})
    plan = rp.plan_rejoin(_cluster(), "db-2", "reclone")
    assert [s.name for s in plan.steps] == [
        "rewind access", "slot", "set aside", "clone", "start", "verify"]
    aside = plan.steps[2].script
    assert 'mv "$data" "$data.ha-control-' in aside
    assert "rm " not in aside and "-delete" not in aside


def test_rewind_access_grants_only_file_reads_to_the_replicator(env):
    c = _cluster()
    script, stdin = rp._rewind_access(c, c.node("db-1"), 16)
    lines = stdin.strip().split("\n")
    hba = base64.b64decode(lines[0]).decode()
    grants = base64.b64decode(lines[1]).decode()
    assert "hostssl    postgres       replicator" in hba
    assert grants.count("GRANT EXECUTE ON FUNCTION pg_catalog.") == 4
    assert "SUPERUSER" not in grants.upper().replace("NOSUPERUSER", "")


# --------------------------------------------------------------- in sync --

def test_in_sync_when_the_replica_has_replayed_to_the_primary(monkeypatch):
    c = _cluster()
    primary_dsn = c.node("db-1").dsn()

    def try_query(dsn, sql, **kw):
        p = dsn == primary_dsn
        if "pg_current_wal_lsn" in sql:
            return t.SQLResult([], [("7001", "0/3000000", "2", "f")])
        if "pg_database" in sql:
            return t.SQLResult([], [("appdb",), ("postgres",)])
        if "pg_stat_replication" in sql:
            return t.SQLResult([], [("db-2", "streaming", "async")])
        if "pg_stat_wal_receiver" in sql and not p:
            return t.SQLResult([], [("7001", "t", "2", "streaming")])
        if "pg_last_wal_replay_lsn" in sql:
            return t.SQLResult([], [("0/3000000",)])
        if "pg_wal_lsn_diff" in sql:
            return t.SQLResult([], [("0",)])
        return None
    monkeypatch.setattr(t, "try_query", try_query)
    r = rp.sync_check(c, wait=0)
    assert r["all_in_sync"] is True
    assert r["replicas"][0]["behind_bytes"] == 0


def test_not_in_sync_when_it_is_another_cluster_or_behind(monkeypatch):
    c = _cluster()
    primary_dsn = c.node("db-1").dsn()

    def try_query(dsn, sql, **kw):
        p = dsn == primary_dsn
        if "pg_current_wal_lsn" in sql:
            return t.SQLResult([], [("7001", "0/3000000", "2", "f")])
        if "pg_database" in sql:
            return t.SQLResult([], [("appdb",)] if p else [])
        if "pg_stat_replication" in sql:
            return t.SQLResult([], [])
        if "pg_stat_wal_receiver" in sql and not p:
            return t.SQLResult([], [("9999", "t", "1", None)])
        if "pg_last_wal_replay_lsn" in sql:
            return t.SQLResult([], [("0/2000000",)])
        if "pg_wal_lsn_diff" in sql:
            return t.SQLResult([], [("16777216",)])
        return None
    monkeypatch.setattr(t, "try_query", try_query)
    r = rp.sync_check(c, wait=0)
    row = r["replicas"][0]
    assert r["all_in_sync"] is False
    text = "; ".join(row["problems"])
    assert "different cluster" in text
    assert "timeline 1" in text
    assert "not streaming" in text
    assert "16777216 bytes short" in text
    assert "missing databases: appdb" in text


# ------------------------------------------------------------ add replica --

def test_a_replica_on_the_primarys_server_is_named_and_not_promotable(env):
    node = rp.new_replica_node(_cluster(), {"name": "copy", "host": "10.0.0.1",
                                            "port": 5433})
    assert node.pg_cluster == "r_copy"
    assert node.allowed_roles == ["replica"]
    other = rp.new_replica_node(_cluster(), {"name": "r3", "host": "10.0.0.3"})
    assert other.pg_cluster == "main"
    assert other.allowed_roles == ["replica", "primary"]
    assert other.databases == ["appdb"]
