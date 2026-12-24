"""The guided setup: reading every server, telling the primary apart,
PgDog, blank servers, and choosing the primary before the build."""
from __future__ import annotations

import pytest

from ha_control import config as cfg
from ha_control import discover
from ha_control import journey
from ha_control import store as store_mod
from ha_control import transport as t


@pytest.fixture()
def env(tmp_path, cluster_file, monkeypatch):
    monkeypatch.setenv("HA_CONTROL_PKI_DIR", str(tmp_path / "pki"))
    monkeypatch.setenv("HA_CONTROL_PGPASSFILE", str(tmp_path / "pgpass"))
    monkeypatch.setenv("HA_CONTROL_SSH_SECRET_DIR", str(tmp_path / "secrets"))
    monkeypatch.setenv("HA_CONTROL_STORE", str(tmp_path / "nodes.db.enc"))
    monkeypatch.setenv("HA_CONTROL_STORE_KEY", "a-long-test-store-key-123")
    store_mod.get_store().seed_if_missing(cluster_file)
    return tmp_path


BASE = """hostname={host}
os=Ubuntu 24.04.1 LTS
addr=eth0 inet {ip}/24
client=10.1.0.10 52344
"""
PRIMARY = "pg=16 main 5432 online postgres /var/lib/postgresql/16/main /var/log/x.log\npg_installed=16\nlisten=0.0.0.0:5432\n"
STANDBY = "pg=16 main 5432 online,recovery postgres /var/lib/postgresql/16/main /var/log/x.log\npg_installed=16\n"
PGDOG = "pgdog_proc=yes\npgdog_unit=present\nlisten=0.0.0.0:6432\n"


def facts(host, ip, extra=""):
    return discover.parse(BASE.format(host=host, ip=ip) + extra, target=ip)


def two(primary_extra="", standby_extra=""):
    cluster = cfg.load()
    return cluster, {"primary-1": facts("db-1", "10.1.0.3", primary_extra),
                     "standby-1": facts("db-2", "10.1.0.4", standby_extra)}


# ---------------------------------------------------------------------------
# What discovery reads
# ---------------------------------------------------------------------------

def test_pgdog_a_hand_started_postgres_and_the_callers_address_are_read():
    f = discover.parse(
        "pg_proc=/usr/local/pgsql/bin/postgres -D /data/pg -c port=5432\n"
        "pg_proc=postgres -D ../../etc\n"
        "pgdog_proc=yes\nlisten=0.0.0.0:6432\n"
        "client=203.0.113.5 50000\n"
        "container=bouncer|ghcr.io/pgdogdev/pgdog:v0.1.20|0.0.0.0:7432->6432/tcp|\n")
    assert f["pg_processes"] == [{"data_dir": "/data/pg"}]
    assert f["client_ip"] == "203.0.113.5"
    assert f["pgdog"]["running"] is True
    assert f["pgdog"]["how"] == "container"
    assert f["pgdog"]["port"] == 7432
    # A PgDog container is not mistaken for PostgreSQL.
    assert f["containers"] == []


def test_a_bad_client_address_is_ignored():
    assert discover.parse("client=$(reboot)\n")["client_ip"] is None


def test_the_script_stays_read_only():
    for word in ("systemctl", "apt", "rm ", "tailscale up", "> /", "kill"):
        assert word not in discover.SCRIPT


# ---------------------------------------------------------------------------
# The survey
# ---------------------------------------------------------------------------

def test_the_one_server_that_accepts_writes_is_the_primary(env):
    cluster, res = two(PRIMARY, STANDBY)
    s = journey.survey(cluster, res)
    assert s["state"] == "found_primary"
    assert s["mode"] == "existing"
    assert s["primary"]["node"] == "primary-1"
    assert s["primary_needs_update"] is False
    assert [x["node"] for x in s["standbys"]] == ["standby-1"]
    assert s["suggested_control_cidr"] == "10.1.0.10/32"
    assert "accepts writes" in s["summary"]


def test_a_primary_on_another_server_is_offered_as_the_primary(env):
    cluster, res = two(STANDBY, PRIMARY)
    s = journey.survey(cluster, res)
    assert s["primary"]["node"] == "standby-1"
    assert s["primary_needs_update"] is True


def test_blank_servers_lead_to_an_install(env):
    cluster, res = two()
    s = journey.survey(cluster, res)
    assert s["state"] == "none"
    assert s["mode"] == "new"
    assert s["blank"] == ["primary-1", "standby-1"]
    assert "installs it for you" in s["summary"]


def test_a_container_is_asked_about_not_guessed(env):
    cluster, res = two("container=pg|postgres:16|0.0.0.0:5433->5432/tcp|\n")
    s = journey.survey(cluster, res)
    assert s["state"] == "ask_which"
    assert s["mode"] is None
    (c,) = s["candidates"]
    assert c["where"] == "container" and c["port"] == 5433 and c["role"] == "unknown"


def test_something_on_the_port_is_asked_about(env):
    cluster, res = two("listen=0.0.0.0:5432\n")
    s = journey.survey(cluster, res)
    assert s["state"] == "ask_which"
    assert s["candidates"][0]["where"] == "port"


def test_two_writable_servers_are_asked_about(env):
    cluster, res = two(PRIMARY, PRIMARY)
    s = journey.survey(cluster, res)
    assert s["state"] == "ask_which"
    assert len(s["candidates"]) == 2


def test_only_standbys_means_the_primary_is_elsewhere(env):
    cluster, res = two(STANDBY, STANDBY)
    assert journey.survey(cluster, res)["state"] == "only_replicas"


def test_unreachable_servers_are_named(env):
    cluster = cfg.load()
    s = journey.survey(cluster, {"primary-1": "permission denied",
                                 "standby-1": "timed out"})
    assert s["state"] == "unreachable"
    assert s["unreachable"] == ["primary-1", "standby-1"]
    assert s["servers"][0]["error"] == "permission denied"


def test_a_running_pgdog_is_found(env):
    cluster, res = two(PRIMARY, PGDOG)
    s = journey.survey(cluster, res)
    (p,) = s["pgdog"]
    assert p["node"] == "standby-1" and p["port"] == 6432 and p["how"] == "service"
    assert "standby-1" not in s["blank"]


def test_an_installed_but_stopped_pgdog_is_not_offered(env):
    cluster, res = two(PRIMARY, "pgdog_bin=yes\n")
    assert journey.survey(cluster, res)["pgdog"] == []


# ---------------------------------------------------------------------------
# Choosing the primary
# ---------------------------------------------------------------------------

def test_the_primary_can_be_moved_before_the_build(env):
    cluster = cfg.load()
    journey.choose_primary(cluster, "standby-1", 5433)
    assert cluster.primary == "standby-1"
    assert cluster.node("standby-1").port == 5433
    assert "primary" in cluster.node("standby-1").allowed_roles
    cluster.validate()


def test_the_primary_cannot_be_moved_once_built(env):
    cluster = cfg.load()
    cluster.pg_version = 17
    cluster.sslmode = "verify-full"
    with pytest.raises(ValueError, match="switchover"):
        journey.choose_primary(cluster, "standby-1")


def test_a_port_clash_is_refused(env):
    cluster = cfg.load()
    cluster.node("standby-1").host = "10.1.0.3"
    with pytest.raises(ValueError, match="already uses"):
        journey.choose_primary(cluster, "standby-1", 5432)


# ---------------------------------------------------------------------------
# Over the API
# ---------------------------------------------------------------------------

def test_scan_needs_a_session_and_reads_every_server(client, env, monkeypatch):
    assert client.post("/api/setup/scan", {})[0] in (401, 403)
    seen = []

    def fake_ssh(host, command, user="root", key=None, timeout=60, check=True, **kw):
        seen.append(host)
        if host == "10.1.0.4":
            return t.SSHResult("", "Permission denied (publickey)", 255)
        return t.SSHResult(BASE.format(host="db-1", ip=host) + PRIMARY, "", 0)
    monkeypatch.setattr(t, "ssh_exec", fake_ssh)
    client.login()
    code, body = client.post("/api/setup/scan", {})
    assert code == 200, body
    assert sorted(seen) == ["10.1.0.3", "10.1.0.4"]
    assert body["state"] == "found_primary"
    assert body["unreachable"] == ["standby-1"]
    assert "Permission denied" in body["servers"][1]["error"]


def test_choosing_the_primary_over_the_api(client, env):
    client.login()
    code, body = client.post("/api/setup/primary", {"node": "standby-1", "port": 5433})
    assert code == 200, body
    assert body == {"primary": "standby-1", "port": 5433}
    assert cfg.load().primary == "standby-1"
    assert client.post("/api/setup/primary", {"node": "nope"})[0] == 404
    assert client.post("/api/setup/primary", {"node": "bad name!"})[0] == 400
    assert client.post("/api/setup/primary", {"node": "standby-1", "port": "x"})[0] == 400


def test_choosing_the_primary_is_refused_read_only(read_only_client):
    read_only_client.login()
    code, _ = read_only_client.post("/api/setup/primary", {"node": "primary-1"})
    assert code in (403, 409)


# ---------------------------------------------------------------------------
# Testing the connection with the shared key remembers the account
# ---------------------------------------------------------------------------

def _fake_check(sudo):
    def check(host, user, cred, store=None):
        return {"host": host, "user": user, "uid": "1001", "sudo": sudo,
                "os": "Ubuntu", "can_root": sudo != "none", "onboarded_as": None}
    return check


def test_a_shared_key_test_remembers_the_account(client, env, monkeypatch):
    from ha_control import serveraccess as sa
    from ha_control import sshkeys
    monkeypatch.setattr(sa, "check", _fake_check("nopasswd"))
    client.login()
    code, body = client.post("/api/servers/check", {
        "host": "10.1.0.9", "user": "ubuntu", "auth": {"kind": "shared"}})
    assert code == 200, body
    assert body["recorded"] is True
    acct = sshkeys.get_store().account("ubuntu", "10.1.0.9")
    assert acct["sudo"] is True and acct["mode"] == "login"


def test_a_password_test_does_not_remember_the_account(client, env, monkeypatch):
    from ha_control import serveraccess as sa
    from ha_control import sshkeys
    monkeypatch.setattr(sa, "check", _fake_check("password"))
    client.login()
    code, body = client.post("/api/servers/check", {
        "host": "10.1.0.9", "user": "ubuntu",
        "auth": {"kind": "password", "password": "hunter2-long-enough"}})
    assert code == 200, body
    assert "recorded" not in body
    assert sshkeys.get_store().account("ubuntu", "10.1.0.9") is None


def test_a_container_on_the_chosen_primary_and_port_is_taken_as_the_primary(env):
    cluster, res = two("container=pg|postgres:16|0.0.0.0:5433->5432/tcp|\n")
    journey.choose_primary(cluster, "primary-1", 5433)
    s = journey.survey(cluster, res)
    assert s["state"] == "found_primary"
    assert s["primary"]["assumed"] is True
    assert s["primary_needs_update"] is False
    assert "we check it" in s["summary"].lower()


# ---------------------------------------------------------------------------
# The answer sticks, and a replica that already runs is recognised
# ---------------------------------------------------------------------------

BESIDE = ("container=shop-postgres-1|postgres:17||\n"
          "container=pg-replica|postgres:17|0.0.0.0:5432->5432/tcp|pg-replica\n")
LIVE = {"primary-1": {"in_recovery": False, "system": "77"},
        "standby-1": {"in_recovery": True, "system": "77"}}


def test_the_chosen_database_is_not_asked_about_again(env):
    cluster, res = two(PRIMARY, BESIDE)
    assert journey.survey(cluster, res)["state"] == "ask_which"
    journey.choose_primary(cluster, "primary-1", 5432)
    store_mod.save_cluster(cluster)
    s = journey.survey(cfg.load(), res)
    assert s["state"] == "found_primary"
    assert s["primary"]["node"] == "primary-1" and s["primary"]["chosen"]
    assert s["primary_needs_update"] is False
    assert len(s["candidates"]) == 3        # still there to choose differently


def test_one_of_two_containers_can_be_chosen(env):
    cluster, res = two("", BESIDE)
    journey.choose_primary(cluster, "standby-1", None,
                           {"node": "standby-1", "port": None, "name": "shop-postgres-1"})
    s = journey.survey(cluster, res)
    assert s["state"] == "found_primary"
    assert s["primary"]["name"] == "shop-postgres-1"


def test_a_live_replica_in_a_container_is_recognised(env):
    cluster, res = two(PRIMARY, BESIDE)
    s = journey.survey(cluster, res, LIVE)
    assert s["state"] == "found_primary"
    assert s["standing"] == ["standby-1"]
    assert [x["name"] for x in s["standbys"]] == ["pg-replica"]


def test_a_standby_of_another_database_is_not_our_copy(env):
    cluster, res = two(PRIMARY, BESIDE)
    other = LIVE | {"standby-1": {"in_recovery": True, "system": "99"}}
    s = journey.survey(cluster, res, other)
    assert s["standing"] == []
    assert s["state"] == "ask_which"


def test_an_adopted_cluster_is_set_up_and_can_be_reopened(client, env):
    c = cfg.load()
    c.pg_version, c.setup = 17, {"adopted": True}
    store_mod.save_cluster(c)
    client.login()
    _, info = client.get("/api/setup")
    assert info["configured"] and info["adopted"]
    assert client.post("/api/setup/primary", {"node": "standby-1"})[0] == 400
    assert client.post("/api/setup/reopen", {})[0] == 200
    assert client.get("/api/setup")[1]["configured"] is False
