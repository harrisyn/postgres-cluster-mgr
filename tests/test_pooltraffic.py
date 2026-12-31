"""What flows through PgDog, which server an address is, and its log."""
from __future__ import annotations

import pytest

from ha_control import config as cfg
from ha_control import console, pooltraffic, runtimes, topology
from ha_control import transport as t


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    pooltraffic._PROVEN.clear()
    runtimes._PLACES.clear()
    monkeypatch.setattr(pooltraffic.time, "sleep", lambda s: None)
    yield
    pooltraffic._PROVEN.clear()
    runtimes._PLACES.clear()


def cluster(**pool):
    return cfg.Cluster(
        primary="a", nodes=[
            cfg.Node(name="a", host="10.0.0.1", port=5432, databases=["appdb"]),
            cfg.Node(name="b", host="10.0.0.2", port=6544, databases=["appdb"],
                     service="pg-replica", runtime="swarm")],
        pooler=cfg.Pooler(name="pgdog", host="pgdog", port=6432, admin_db="admin",
                          admin_user="admin", enabled=True, managed=False, **pool))


class Dog:
    """A PgDog whose counters the test moves."""

    def __init__(self, monkeypatch, split=True, mode="transaction"):
        self.now, self.split, self.mode = 1000.0, split, mode
        self.rows = {("10.0.0.1", 5432): ["primary", 100, 50, 900],
                     ("pg-replica", 5432): ["replica", 300, 0, 800]}
        self.clients = [("1", "shop", "172.18.0.9", "active", 10)]
        self.down, self.asked = False, 0
        monkeypatch.setattr(pooltraffic.time, "time", lambda: self.now)
        monkeypatch.setattr(t, "query_many", self.query_many)
        monkeypatch.setattr(t, "try_query", self.try_query)
        self.wal, self.config = 0, {}

    def query_many(self, dsn, sqls, timeout=10):
        self.asked += 1
        self.now += 1
        if self.down:
            raise t.SQLError("connection refused")
        cols = ["database", "user", "addr", "port", "role", "total_xact_count",
                "total_errors", "total_xact_time"] + (
                    ["total_reads", "total_writes"] if self.split else [])
        stats = t.SQLResult(cols, [
            ("appdb", "app", h, str(p), role, str(x), "0", str(x * 2),
             *((str(r), str(w)) if self.split else ()))
            for (h, p), (role, r, w, x) in self.rows.items()])
        pools = t.SQLResult(
            ["database", "user", "addr", "port", "role", "sv_active", "sv_idle",
             "cl_waiting", "pool_mode", "banned", "healthy"],
            [("appdb", "app", h, str(p), v[0], "1", "2", "0", self.mode, "f", "t")
             for (h, p), v in self.rows.items()])
        clients = t.SQLResult(
            ["id", "user", "database", "addr", "state", "transactions", "application_name"],
            [(i, "app", "appdb", addr, state, str(n), app)
             for i, app, addr, state, n in self.clients]
            + [("9", "admin", "admin", "172.18.0.2", "active", "4", "ha-control")])
        return [stats, pools, clients, t.SQLResult(["name", "value"], list(self.config.items()))]

    def try_query(self, dsn, sql, timeout=30):
        return t.SQLResult(["x"], [(str(self.wal),)]) if "wal_lsn" in sql else None

    def add(self, addr, reads=0, writes=0):
        row = self.rows[addr]
        row[1] += reads
        row[2] += writes
        row[3] += reads + writes


A, B = ("10.0.0.1", 5432), ("pg-replica", 5432)


def by_node(out):
    return {s["node"]: (s["reads"], s["writes"]) for s in out["servers"]}


def test_traffic_is_what_moved_between_two_looks(monkeypatch):
    dog, m, c = Dog(monkeypatch), pooltraffic.Meter(), cluster()
    first = m.read(c)
    # The first answer already has a measure, and old totals are not traffic.
    assert first["measured"] and by_node(first) == {"a": (0, 0), "b": (0, 0)}
    assert first["feed"] == []
    dog.now += 3
    dog.add(A, reads=8, writes=4)
    dog.add(B, reads=40)
    dog.clients[0] = ("1", "shop", "172.18.0.9", "active", 62)
    dog.wal = 40960
    out = m.read(c)
    assert by_node(out) == {"a": (2, 1), "b": (10, 0)}
    assert (out["totals"]["reads"], out["totals"]["writes"]) == (12, 1)
    assert out["writes_to"] == "a" and out["wal_bps"] == 10240
    assert [(f["to"], f["reads"], f["writes"]) for f in out["feed"]] == [
        ("a", 8, 4), ("b", 40, 0)]
    # Our own admin connection is not an application.
    assert [(a["app"], a["clients"], a["rate"]) for a in out["apps"]] == [("shop", 1, 13)]


def test_pgdogs_own_checks_are_not_traffic(monkeypatch):
    dog, m, c = Dog(monkeypatch), pooltraffic.Meter(), cluster()
    dog.config = {"lsn_check_delay": "0ms", "lsn_check_interval": "1s",
                  "idle_healthcheck_interval": "30s"}
    m.read(c)
    for early in (1, 0, -1, 0, 1, -1):      # a look just before or after a check
        dog.now += 2                        # and one second for the look itself
        dog.add(A, writes=3 + early)
        dog.add(B, writes=3 - early)
        out = m.read(c)
        assert by_node(out) == {"a": (0, 0), "b": (0, 0)}
    dog.now += 2
    dog.add(A, writes=3 + 30)
    dog.add(B, writes=3)
    out = m.read(c)
    assert 9 <= by_node(out)["a"][1] <= 10 and by_node(out)["b"][1] == 0


def test_durations_as_pgdog_prints_them():
    assert [pooltraffic._seconds(x) for x in ("1s", "500ms", "5m", "never", None)] == [
        1, .5, 300, None, None]


def test_everyone_watching_shares_one_look(monkeypatch):
    dog, m, c = Dog(monkeypatch), pooltraffic.Meter(), cluster()
    m.read(c)
    n = dog.asked
    m.read(c)
    m.read(c)
    assert dog.asked == n


def test_a_reset_counter_is_not_negative_traffic(monkeypatch):
    dog, m, c = Dog(monkeypatch), pooltraffic.Meter(), cluster()
    m.read(c)
    dog.now += 3
    dog.rows[A][1:] = [4, 0, 4]
    out = m.read(c)
    assert by_node(out)["a"] == (1, 0)


def test_when_the_primary_moves_the_writes_are_seen_moving(monkeypatch):
    dog, m, c = Dog(monkeypatch), pooltraffic.Meter(), cluster()
    m.read(c)
    dog.now += 3
    dog.rows[A][0], dog.rows[B][0] = "replica", "primary"
    dog.add(B, writes=12)
    out = m.read(c)
    assert out["writes_to"] == "b" and by_node(out)["b"] == (0, 3)
    assert {"kind": "primary", "from": "a", "to": "b"}.items() <= out["feed"][-1].items()


def test_a_pgdog_without_a_primary_is_pointed_out(monkeypatch):
    dog, m, c = Dog(monkeypatch), pooltraffic.Meter(), cluster()
    dog.rows[A][0] = "replica"
    out = m.read(c)
    assert out["writes_to"] is None and not out["no_primary"]    # it may be starting
    dog.now += 16
    assert m.read(c)["no_primary"]
    dog.rows[A][0], dog.now = "primary", dog.now + 3
    out = m.read(c)
    assert out["writes_to"] == "a" and not out["no_primary"]


@pytest.mark.parametrize("split, mode", [(False, "transaction"), (True, "session")])
def test_without_read_and_write_counts_the_role_decides(monkeypatch, split, mode):
    dog, m, c = Dog(monkeypatch, split, mode), pooltraffic.Meter(), cluster()
    m.read(c)
    dog.now += 3
    dog.rows[A][3] += 8
    dog.rows[B][3] += 4
    out = m.read(c)
    assert out["split"] is False
    assert by_node(out) == {"a": (0, 2), "b": (1, 0)}


def test_a_silent_pgdog_is_said_plainly_and_recovers(monkeypatch):
    dog, m, c = Dog(monkeypatch), pooltraffic.Meter(), cluster()
    m.read(c)
    dog.now += 3
    dog.down = True
    out = m.read(c)
    assert not out["reachable"] and out["error"] and out["servers"] == []
    dog.now, dog.down = dog.now + 3, False
    assert m.read(c)["reachable"]


# -- which server an address is --------------------------------------------

def test_an_address_is_known_by_address_or_docker_name():
    c = cluster()
    assert pooltraffic.identify(c, "10.0.0.1", "5432") == "a"
    assert pooltraffic.identify(c, "pg-replica", 5432) == "b"      # an inside port
    assert pooltraffic.identify(c, "tasks.pg-replica", 5432) == "b"
    assert pooltraffic.identify(c, "10.0.0.1", 9999) is None


def ask_servers(monkeypatch, held, activity):
    def try_query(dsn, sql, timeout=30):
        if sql == "SHOW SERVERS":
            return t.SQLResult(["addr", "port", "remote_pid", "database", "user"], held)
        for host, rows in activity.items():
            if f"host={host} " in dsn:
                return t.SQLResult(["pid", "datname", "usename"], rows)
        return None
    monkeypatch.setattr(t, "try_query", try_query)


def test_an_unknown_address_is_proven_by_pgdogs_own_connections(monkeypatch):
    c = cluster()
    held = [("db-new", "5432", "71", "appdb", "app"), ("db-new", "5432", "72", "appdb", "app")]
    ask_servers(monkeypatch, held, {
        "10.0.0.1": [("71", "other", "app"), ("900", "appdb", "app")],
        "10.0.0.2": [("71", "appdb", "app"), ("72", "appdb", "app"), ("5", "postgres", "x")]})
    pooltraffic.prove(c, [("db-new", 5432)])
    assert pooltraffic.identify(c, "db-new", 5432) == "b"


def test_an_address_that_fits_two_servers_is_not_guessed(monkeypatch):
    c = cluster()
    same = [("71", "appdb", "app")]
    ask_servers(monkeypatch, [("db-new", "5432", "71", "appdb", "app")],
                {"10.0.0.1": same, "10.0.0.2": same})
    pooltraffic.prove(c, [("db-new", 5432)])
    assert pooltraffic.identify(c, "db-new", 5432) is None


def test_the_drawing_uses_docker_names_too():
    snap = {"nodes": [], "pooler": {"reachable": True, "pools": [
        {"host": "10.0.0.1", "port": "5432", "role": "replica"},
        {"host": "pg-replica", "port": "5432", "role": "primary"}]}}
    out = topology.build(cluster(), snap)
    assert out["routing"] == {"source": "pgdog", "writes": ["b"], "reads": ["a", "b"]}


# -- the endpoint -------------------------------------------------------------

def test_the_endpoint_needs_a_session_and_names_the_primary(
        client, cluster_file, fake_cluster, monkeypatch):
    assert client.get("/api/pooler/traffic")[0] == 401
    client.login()
    row = ("appdb", "app", "10.1.0.4", "5432", "primary", "1", "1", "0")
    monkeypatch.setattr(t, "query_many", lambda dsn, sqls, timeout=10: [
        t.SQLResult(["database", "user", "addr", "port", "role", "total_xact_count",
                     "total_reads", "total_writes"], [row]), None, None, None])
    code, out = client.get("/api/pooler/traffic")
    assert code == 200 and out["reachable"]
    # PgDog says standby-1; the servers say primary-1. A switch in progress
    # is not a fault yet.
    assert (out["writes_to"], out["primary"], out["astray"]) == (
        "standby-1", "primary-1", False)
    assert "password" not in str(out).lower()


# -- PgDog's log -----------------------------------------------------------

UNIT = "g|active\nd|docker\n"
BOX = "d|sudo -n docker\nc|app-pgdog-1||running|Up 2 hours|ghcr.io/pgdogdev/pgdog:v0.1.65|6432/tcp\n"
SWARM = "d|docker\nc|dog.1.abc|dog|running|Up|ghcr.io/pgdogdev/pgdog:main|\n"
STOPPED = "d|docker\nc|pgdog||exited|Exited (1) 2 minutes ago|mine/pooler:3|\n"
AWAY = "d|docker\nm|manager\ns|stack_pgdog|*:6432->6432/tcp\n"


@pytest.mark.parametrize("said, kind, service, running", [
    (UNIT, "unit", "pgdog.service", True),
    (BOX, "container", "app-pgdog-1", True),
    (SWARM, "swarm", "dog", True),
    (STOPPED + BOX, "container", "app-pgdog-1", True),
    (STOPPED, "container", "pgdog", False),
    (AWAY, "swarm", "stack_pgdog", None),
])
def test_pgdog_is_found_however_it_runs(monkeypatch, said, kind, service, running):
    monkeypatch.setattr(t, "_key_for", lambda n: None)
    monkeypatch.setattr(t, "ssh_exec", lambda host, cmd, **k: t.SSHResult(said, "", 0))
    c = cluster()
    n = c.nodes[0]
    dog = runtimes.look(n)["pgdog"]
    assert (dog["kind"], dog["service"], dog["running"]) == (kind, service, running)
    # Its log is offered although the pooler's address is no server's.
    assert "pgdog" in [s["id"] for s in console.log_sources(c, n)]
    cmd = console.log_command(c, n, "pgdog", place=runtimes.last(n))
    assert ("journalctl -u pgdog" in cmd) == (kind == "unit")
    if kind != "unit":
        assert service in cmd and "psql" not in cmd
        assert 'client "admin" (dis)?connected' in cmd
    if said is AWAY:
        assert "service logs" in cmd


def test_no_pgdog_no_log_offered():
    c = cluster()
    assert "pgdog" not in [s["id"] for s in console.log_sources(c, c.nodes[0])]


def test_a_pgdog_on_its_own_server_has_a_log_too(monkeypatch):
    c = cluster()
    assert console.pooler_host(c) is None           # not ours: no way to sign in
    c.pooler.managed, c.pooler.host = True, "10.0.0.9"
    alone = console.pooler_host(c)
    assert (alone.name, alone.host) == ("pgdog", "10.0.0.9")
    seen = {}
    monkeypatch.setattr(t, "ssh_argv", lambda host, cmd, **k: (
        seen.update(host=host, cmd=cmd) or (["true"], None)))
    console.log_argv(c, alone, "pgdog")
    assert seen["host"] == "10.0.0.9" and "journalctl -u pgdog" in seen["cmd"]


def test_several_answers_over_one_connection(monkeypatch):
    class P:
        returncode, stderr = 0, ""
        stdout = ("ha-control-next-answer\na,b\n1,\"x\ny\"\n"
                  "ha-control-next-answer\nha\n")
    monkeypatch.setattr(t.subprocess, "run", lambda cmd, **k: P)
    one, two = t.query_many("host=x", ["SHOW A", "SHOW B"])
    assert one.dicts() == [{"a": "1", "b": "x\ny"}] and two.rows == []
    P.returncode, P.stderr = 3, "ERROR: no such command"
    one, two = t.query_many("host=x", ["SHOW A", "SHOW B"])
    assert one.rows and two is None
    P.stdout = "ha-control-next-answer\n"
    with pytest.raises(t.SQLError, match="no such command"):
        t.query_many("host=x", ["SHOW A"])
