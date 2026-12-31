"""One way to add a node, and a cluster with a name."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from ha_control import config as cfg
from ha_control import discover
from ha_control import store as store_mod
from ha_control import transport as t

STATIC = Path(cfg.__file__).parent / "static"


@pytest.fixture()
def env(tmp_path, cluster_file, monkeypatch):
    monkeypatch.setenv("HA_CONTROL_STORE", str(tmp_path / "nodes.db.enc"))
    monkeypatch.setenv("HA_CONTROL_STORE_KEY", "a-long-test-store-key-123")
    monkeypatch.setenv("HA_CONTROL_PGPASSFILE", str(tmp_path / "pgpass"))
    store_mod.get_store().seed_if_missing(cluster_file)
    return tmp_path


# -- the cluster's name ------------------------------------------------------

@pytest.mark.parametrize("names, want", [
    (["Serenity-DB", "Serenity-Dedi-2"], "Serenity"),
    (["Serenity-DB"], "Serenity"),
    (["shop-prod-db1", "shop-prod-db2"], "shop-prod"),
    # Nothing in common, or only words that say what a server does.
    (["primary-1", "standby-1"], "primary-1 cluster"),
    (["db-1", "db-2"], "db-1 cluster"),
    ([], ""),
])
def test_a_name_is_worked_out_from_the_servers(names, want):
    assert cfg.suggest_name(names, names[0] if names else "") == want


def test_a_name_that_was_set_wins_and_is_kept(client, env, fake_cluster):
    client.login()
    _, before = client.get("/api/topology")
    assert before["cluster"]["chosen"] is False
    code, out = client.post("/api/cluster/name", {"name": "  Clinic   production "})
    assert (code, out["name"], out["chosen"]) == (200, "Clinic production", True)
    # Another change to the topology does not lose it.
    store_mod.get_store().mutate(lambda c: setattr(c, "pg_version", 17))
    assert cfg.load().title == "Clinic production"
    assert client.get("/api/status")[1]["cluster"]["name"] == "Clinic production"
    # Emptied: worked out again.
    _, out = client.post("/api/cluster/name", {"name": ""})
    assert out["chosen"] is False and out["name"] == before["cluster"]["name"]


@pytest.mark.parametrize("bad", ["x" * 61, "a\x00b"])
def test_a_name_that_cannot_be_shown_is_refused(client, env, fake_cluster, bad):
    client.login()
    assert client.post("/api/cluster/name", {"name": bad})[0] == 400


def test_the_name_survives_the_yaml_file(tmp_path, cluster_file):
    c = cfg.load_yaml(cluster_file)
    c.name = "Clinic"
    assert cfg.load_yaml(cfg.dump(c, tmp_path / "out.yaml")).title == "Clinic"


# -- which PostgreSQL on a server is ours ------------------------------------

FOUND = """hostname=db-3
addr=eth0 inet 10.1.0.9/24
pg=17 main 5432 online postgres /d /l
pg=17 follower 5433 online,recovery postgres /d /l
pgid=17 main 999
pgid=17 follower 7300
docker=yes
container=shop|postgres:16|0.0.0.0:5440->5432/tcp|||running|Up|
container=copy|postgres:17|0.0.0.0:5441->5432/tcp|||running|Up|
cid=copy 7300
"""


def _placed(monkeypatch, answer, change=lambda c: None):
    cluster = cfg.load()
    cluster.pg_version = 17
    cluster.setup["adopted"] = True
    change(cluster)
    monkeypatch.setattr(t, "try_query", lambda *a, **k: answer)
    facts = discover.parse(FOUND, target="10.1.0.9")
    discover.place(facts, cluster)
    rows = facts["postgres"] + facts["docker_containers"]
    return [(r["belongs"], r["node"]) for r in rows]


def test_a_copy_is_told_from_a_separate_database(env, monkeypatch):
    ours = t.SQLResult(["x"], [("7300",)])
    # The container that did not say is unknown, never "not ours".
    assert _placed(monkeypatch, ours) == [
        (False, None), (True, None), (None, None), (True, None)]


def test_a_primary_that_does_not_answer_rules_nothing_out(env, monkeypatch):
    assert {b for b, _ in _placed(monkeypatch, None)} == {None}


def test_a_database_that_is_already_here_is_named(env, monkeypatch):
    def add(c):
        c.nodes.append(cfg.Node(name="follower-1", host="10.1.0.9", port=5433,
                                pg_cluster="follower"))
    rows = _placed(monkeypatch, None, add)
    assert [n for _, n in rows] == [None, "follower-1", None, None]


def test_the_suggested_name_ignores_case(env):
    c = cfg.load()
    c.nodes[0].name = "DB-3"
    f = discover.parse(FOUND, target="10.1.0.9")
    assert discover.suggest(f, c)["name"] == "db-3-2"


# -- one form, one page ------------------------------------------------------

def test_every_add_button_opens_the_same_drawer():
    html = (STATIC / "index.html").read_text()
    assert set(re.findall(r'data-arch-add="(\w+)"', html)) == {"replica", "copy"}
    app = (STATIC / "app.js").read_text()
    for path in ("/api/replicas", "'/api/logical'", "/api/logical/plan"):
        assert f"post({path}" not in app
    assert "/api/replicas" not in app and "/api/logical/plan" not in app


def test_read_copies_is_a_tab_and_no_link_points_at_the_old_page():
    html = (STATIC / "index.html").read_text()
    assert 'data-page="copies"' not in html
    assert set(re.findall(r'data-repl-tab="(\w+)"', html)) == {
        "replicas", "copies", "switch"}
    root = Path(cfg.__file__).parent
    for f in [*root.glob("*.py"), *STATIC.glob("*.js"), STATIC / "index.html"]:
        assert '"#/copies' not in f.read_text() and "'#/copies" not in f.read_text(), f
