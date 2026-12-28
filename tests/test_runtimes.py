"""Where PostgreSQL runs right now: what `runtimes.look` makes of a server."""
from __future__ import annotations

import pytest

from ha_control import config as cfg
from ha_control import runtimes, serverstatus
from ha_control import transport as t

TASK = "pg-replica.1.new111"
UP = f"d|docker\nc|{TASK}|pg-replica|running|Up 3 hours|postgres:17|0.0.0.0:6544->5432/tcp\n"
OTHER = "c|shop-postgres-1||running|Up 9 days|postgres:16|5432/tcp\n"


@pytest.fixture(autouse=True)
def quiet(monkeypatch):
    runtimes._PLACES.clear()
    runtimes._SEEN.clear()
    monkeypatch.setattr(t, "_key_for", lambda n: None)
    monkeypatch.setattr(runtimes, "prove", lambda n, timeout=40: None)
    monkeypatch.setattr(serverstatus, "_key_for", lambda n: None)
    monkeypatch.setattr(t, "scalar", lambda *a, **k: None)
    yield
    runtimes._PLACES.clear()
    runtimes._SEEN.clear()


def node(service=None, runtime=None, port=6544):
    return cfg.Node(name="b", host="10.0.0.2", port=port, service=service,
                    runtime=runtime, ssh_user="ha-control")


def answers(monkeypatch, looked, tasks="", log=""):
    ran = []

    def ssh(host, command, **k):
        ran.append(command)
        if "docker ps -a" in command or "$D ps -a" in command:
            return t.SSHResult(looked, "", 0)
        if "service ps" in command:
            return t.SSHResult(tasks, "", 0)
        return t.SSHResult(log, "", 0)
    monkeypatch.setattr(t, "ssh_exec", ssh)
    return ran


@pytest.mark.parametrize("service, runtime, right", [
    ("pg-replica", "swarm", True),
    ("pg-replica", None, True),
    ("pg-replica.1.old000", "container", False),     # replaced by a deploy
    ("renamed-since", "container", False),           # found by its port
    (None, None, False),
])
def test_the_container_is_found_however_it_was_recorded(monkeypatch, service, runtime, right):
    answers(monkeypatch, UP + OTHER)
    p = runtimes.look(node(service, runtime))
    assert (p["kind"], p["service"], p["container"], p["running"]) == (
        "swarm", "pg-replica", TASK, True)
    assert p["recorded"] is right


def test_the_port_of_a_swarm_service_counts_too(monkeypatch):
    answers(monkeypatch, UP.replace("0.0.0.0:6544->", "") + OTHER
            + "m|manager\ns|pg-replica|*:6544->5432/tcp\n")
    assert runtimes.look(node())["container"] == TASK


def test_another_container_is_not_taken_for_ours(monkeypatch):
    answers(monkeypatch, "p|running\nd|docker\n" + OTHER)
    p = runtimes.look(node())
    assert p["kind"] == "host" and p["container"] is None
    p = runtimes.look(node("pg-replica", "swarm"))
    assert p["running"] is False and "no service pg-replica" in p["problem"]


def test_postgresql_on_the_server_wins_over_docker(monkeypatch):
    answers(monkeypatch, "h|online|/var/log/postgresql/x.log\np|running\nd|docker\n" + OTHER)
    p = runtimes.look(node())
    assert (p["kind"], p["running"], p["logfile"]) == ("host", True, "/var/log/postgresql/x.log")


def test_docker_refusing_is_not_postgresql_being_down(monkeypatch):
    answers(monkeypatch, "x|permission denied while trying to connect to the docker API\n")
    p = runtimes.look(node("pg-replica", "swarm"))
    assert p["running"] is None
    assert "ha-control: permission denied" in p["problem"]


def test_a_task_on_another_server_is_named(monkeypatch):
    answers(monkeypatch, "d|docker\nm|manager\ns|pg-replica|\n",
            tasks="dedi-3|Running 2 hours ago|\n")
    p = runtimes.look(node("pg-replica", "swarm"))
    assert p["running"] is True and p["elsewhere"] == "dedi-3" and p["container"] is None


def test_a_name_a_shell_would_read_is_never_used(monkeypatch):
    answers(monkeypatch, "d|docker\nc|$(reboot)||running|Up|postgres|0.0.0.0:6544->5432/tcp\n")
    assert runtimes.look(node())["container"] is None


def test_a_database_that_answers_is_never_shown_as_down(monkeypatch):
    monkeypatch.setattr(t, "ssh_reachable", lambda *a, **k: True)
    for looked in ("d|docker\n", "x|permission denied\n"):
        answers(monkeypatch, looked)
        s = serverstatus.server_status(node("pg-replica", "swarm"),
                                       {"in_recovery": True, "version": "17.12"})
        assert s["postgres"]["running"] is True


def test_a_container_log_never_becomes_the_servers_journal(monkeypatch):
    ran = answers(monkeypatch, "d|docker\n", log="")
    n = node("pg-replica", "container")
    log = serverstatus.recent_log(n, place=runtimes.look(n))
    assert log["available"] is False and "no container pg-replica" in log["reason"]
    assert not [c for c in ran if "journalctl" in c]


def test_the_log_a_container_keeps_inside_is_named(monkeypatch):
    answers(monkeypatch, UP, log="/data/log/pg.log\n2026 LOG:  ready password=hunter2\n")
    n = node("pg-replica", "swarm")
    log = serverstatus.recent_log(n, place=runtimes.look(n))
    assert log["source"] == f"/data/log/pg.log in {TASK}"
    assert log["lines"][0] == "2026 LOG:  ready password=***"
