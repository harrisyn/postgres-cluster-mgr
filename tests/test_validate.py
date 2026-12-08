"""Operator input never reaches a shell, a DSN or SQL unchecked."""
from __future__ import annotations

import subprocess

import pytest

from ha_control import config as cfg
from ha_control import replicas
from ha_control import transport as t
from ha_control import validate as v


# ---------------------------------------------------------------------------
# The validators themselves
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("value", [
    "primary-1", "standby_2", "db.dc2", "a", "N0de",
])
def test_good_node_names_pass(value):
    assert v.node_name(value) == value


@pytest.mark.parametrize("value", [
    "", "-oProxyCommand=x", "a b", "a;rm -rf /", "a'b", "a$(id)", "a`id`",
    ".hidden", "x" * 64, "a\nb",
])
def test_bad_node_names_are_refused(value):
    with pytest.raises(v.ValidationError):
        v.node_name(value)


@pytest.mark.parametrize("value", [
    "10.0.0.1", "db1.example.com", "localhost", "::1", "fd00::5",
])
def test_good_hosts_pass(value):
    v.host(value)


@pytest.mark.parametrize("value", [
    "", "-oProxyCommand=touch /tmp/x", "10.0.0.1 sslmode=disable",
    "host;id", "a..b", "-leading.example.com", "a_b.example.com",
    "$(id).example.com", "x" * 300,
])
def test_bad_hosts_are_refused(value):
    with pytest.raises(v.ValidationError):
        v.host(value)


@pytest.mark.parametrize("value", [0, 65536, "abc", None, -1])
def test_bad_ports_are_refused(value):
    with pytest.raises(v.ValidationError):
        v.port(value)


@pytest.mark.parametrize("value", ["-oProxyCommand=x", "Root", "a b", ""])
def test_bad_unix_users_are_refused(value):
    with pytest.raises(v.ValidationError):
        v.unix_user(value)


@pytest.mark.parametrize("value", ['app"; DROP', "a b", "1abc", "a-b", ""])
def test_bad_pg_identifiers_are_refused(value):
    with pytest.raises(v.ValidationError):
        v.pg_ident(value)


@pytest.mark.parametrize("value", ["relative/key", "/a/../etc/shadow",
                                   "/root/.ssh/id rsa", "/x;id"])
def test_bad_paths_are_refused(value):
    with pytest.raises(v.ValidationError):
        v.safe_path(value)


def test_slot_names_only_hold_what_postgres_allows():
    assert v.slot_name("standby-1") == "standby_1_slot"
    assert v.slot_name("DB.dc2") == "db_dc2_slot"


# ---------------------------------------------------------------------------
# The config refuses unsafe values wherever it is loaded from
# ---------------------------------------------------------------------------

def _write(tmp_path, node_extra: str) -> str:
    p = tmp_path / "c.yaml"
    p.write_text(
        "primary: a\n"
        "nodes:\n"
        f"  - {{name: a, host: 10.0.0.1, allowed_roles: [primary]{node_extra}}}\n",
        encoding="utf-8",
    )
    return str(p)


@pytest.mark.parametrize("extra", [
    ", ssh_user: '-oProxyCommand=id'",
    ", superuser: 'x sslmode=disable'",
    ", service: 'svc; reboot'",
    ", databases: ['app\"db']",
    ", public_host: '1.1.1.1 x'",
    ", ssh_key: 'key with space'",
])
def test_the_config_refuses_unsafe_fields(tmp_path, extra):
    with pytest.raises(cfg.ConfigError):
        cfg.load_yaml(_write(tmp_path, extra)).validate()


def test_the_config_refuses_an_unsafe_host(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text(
        "primary: a\nnodes:\n"
        "  - {name: a, host: '10.0.0.1 sslmode=disable', "
        "allowed_roles: [primary]}\n",
        encoding="utf-8",
    )
    with pytest.raises(cfg.ConfigError):
        cfg.load_yaml(str(p)).validate()


def test_the_shipped_configs_are_still_valid():
    cfg.load_yaml("cluster.yaml").validate()
    cfg.load_yaml("tools/mock-cluster.yaml").validate()


# ---------------------------------------------------------------------------
# The SSH transport cannot be handed an option as a destination
# ---------------------------------------------------------------------------

def _capture(monkeypatch):
    seen = {}

    def run(cmd, **kw):
        seen["cmd"] = cmd
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(t.subprocess, "run", run)
    return seen


def test_ssh_ends_its_options_before_the_destination(monkeypatch):
    seen = _capture(monkeypatch)
    t.ssh_exec("10.0.0.1", "true", user="root")
    cmd = seen["cmd"]
    i = cmd.index("--")
    assert cmd[i + 1] == "root@10.0.0.1"
    assert cmd[i + 2] == "true"


@pytest.mark.parametrize("user,host", [
    ("-oProxyCommand=id", "10.0.0.1"),
    ("root", "-oProxyCommand=id"),
    ("root", "10.0.0.1 -v"),
])
def test_ssh_refuses_a_destination_that_could_be_an_option(monkeypatch,
                                                           user, host):
    _capture(monkeypatch)
    with pytest.raises(t.SSHError):
        t.ssh_exec(host, "true", user=user)


def test_scp_brackets_an_ipv6_address(monkeypatch):
    seen = _capture(monkeypatch)
    t.scp_to("/tmp/f", "/tmp/g", "fd00::5")
    assert seen["cmd"][-1] == "root@[fd00::5]:/tmp/g"
    assert seen["cmd"][-3] == "--"


# ---------------------------------------------------------------------------
# Adding a replica
# ---------------------------------------------------------------------------

def _cluster():
    return cfg.Cluster(
        primary="p1",
        nodes=[cfg.Node(name="p1", host="10.0.0.1", port=5432,
                        superuser="ha_monitor", admin_user="ha_admin",
                        allowed_roles=["primary", "replica"])],
    )


@pytest.mark.parametrize("name,host", [
    ("x'; DROP TABLE t; --", "10.0.0.9"),
    ("good", "-oProxyCommand=id"),
    ("good", "10.0.0.9; reboot"),
])
def test_add_replica_refuses_unsafe_input_before_touching_anything(
        monkeypatch, name, host):
    def boom(*a, **k):
        raise AssertionError("nothing may run for unsafe input")
    monkeypatch.setattr(t, "try_query", boom)
    monkeypatch.setattr(t, "execute", boom)
    monkeypatch.setattr(t, "ssh_exec", boom)
    with pytest.raises(replicas.ReplicaError):
        replicas.execute_add_replica(_cluster(), name, host, dry_run=False)


def test_add_replica_lets_pg_basebackup_write_the_standby_config(monkeypatch):
    sql, ssh = [], []
    monkeypatch.setattr(t, "ssh_reachable", lambda *a, **k: True)
    monkeypatch.setattr(t, "execute", lambda dsn, q, **k: sql.append(q) or "")

    def try_query(dsn, q, **k):
        if "pg_stat_replication" in q:
            return t.SQLResult(["application_name"], [("standby-9",)])
        return t.SQLResult(["?column?"], [("1",)])
    monkeypatch.setattr(t, "try_query", try_query)

    def ssh_exec(host, command, **k):
        ssh.append(command)
        return t.SSHResult("", "", 0)
    monkeypatch.setattr(t, "ssh_exec", ssh_exec)

    out = replicas.execute_add_replica(_cluster(), "standby-9", "10.0.0.9",
                                       dry_run=False)
    assert out["streaming"] is True
    # A valid slot name, created before the clone.
    assert "standby_9_slot" in sql[0]
    clone = next(c for c in ssh if "pg_basebackup" in c)
    assert "runuser -u postgres -- pg_basebackup" in clone
    assert " -R " in clone and "-S standby_9_slot" in clone
    assert "application_name=standby-9" in clone
    # Nothing hand-writes postgresql.auto.conf any more.
    assert not any("postgresql.auto.conf" in c for c in ssh)
    start = next(c for c in ssh if "pg_ctl" in c)
    assert "runuser -u postgres --" in start


def test_a_failed_clone_drops_the_slot(monkeypatch):
    sql = []
    monkeypatch.setattr(t, "ssh_reachable", lambda *a, **k: True)
    monkeypatch.setattr(t, "execute", lambda dsn, q, **k: sql.append(q) or "")
    monkeypatch.setattr(t, "try_query",
                        lambda *a, **k: t.SQLResult(["x"], [("1",)]))

    def ssh_exec(host, command, **k):
        if "pg_basebackup" in command:
            raise t.SSHError("clone failed")
        return t.SSHResult("", "", 0)
    monkeypatch.setattr(t, "ssh_exec", ssh_exec)

    with pytest.raises(t.SSHError):
        replicas.execute_add_replica(_cluster(), "r2", "10.0.0.9",
                                     dry_run=False)
    assert "pg_drop_replication_slot('r2_slot')" in sql[-1]


def test_add_database_never_writes_to_a_replica(monkeypatch):
    c = _cluster()
    c.nodes.append(cfg.Node(name="r1", host="10.0.0.2", port=5432,
                            allowed_roles=["replica"]))
    monkeypatch.setattr(t, "execute", lambda *a, **k: (_ for _ in ()).throw(
        AssertionError("a replica is read-only")))
    monkeypatch.setattr(t, "try_query",
                        lambda dsn, q, **k: t.SQLResult(["x"], [("1",)]))
    out = replicas.add_database(c, "appdb", dry_run=False)
    assert out["steps"] == ["r1 has appdb"]


def test_add_database_refuses_an_unsafe_name():
    with pytest.raises(replicas.ReplicaError):
        replicas.add_database(_cluster(), "x'; DROP DATABASE y; --")


def test_ssh_feeds_secrets_through_stdin(monkeypatch):
    seen = {}

    def run(cmd, **kw):
        seen.update(kw, cmd=cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")
    monkeypatch.setattr(t.subprocess, "run", run)
    t.ssh_exec("10.0.0.1", "cat > /tmp/x", input="SECRET")
    assert seen["input"] == "SECRET"
    assert not any("SECRET" in part for part in seen["cmd"])
