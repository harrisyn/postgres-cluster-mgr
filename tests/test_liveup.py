"""Upgrading to a newer major version: the checks, the state, the scripts
and the description of the container that takes over.

Real upgrades (servers, containers, Swarm) are run by hand against real
PostgreSQL versions; docs/development.md says how."""
from __future__ import annotations

import json
import subprocess

import pytest

from ha_control import autofail, liveup, ops, recreate
from ha_control import config as cfg
from ha_control import liveup_sh as sh
from ha_control import transport as t

GB = 1024 ** 3
DATA = "/var/lib/postgresql/data"


def facts(**change):
    f = {"old": 16, "image": None, "inspect": {}, "old_image": {}, "service": {},
         "server": {"version_num": 160016, "version": "16.16 (Debian)", "replica": False,
                    "su": "postgres", "port": 5432, "socket": "/var/run/postgresql",
                    "data_dir": "/var/lib/postgresql/16/main", "hba": "/etc/x", "wal_level": "logical",
                    "max_slots": 20, "max_senders": 20, "slots": 1, "senders": 1,
                    "logical_slots": 0, "shared_buffers": GB, "prepared": 0, "tablespaces": 0,
                    "bytes": 10 * GB, "dbs": [{"name": "shop", "open": True}]},
         "host": {"mem": str(8 * GB), "cores": "4", "load": "0.5", "root": "0", "debian": "1",
                  "free": str(100 * GB), "usr": str(20 * GB), "hba_rw": "1"},
         "dbs": {"shop": {"tables": 5, "nokey": 0, "nokey_names": [], "nokey_bad": [], "lobs": 0,
                          "unlogged": 0, "matviews": 0, "subs": 0, "always": 0,
                          "exts": ["plpgsql"]}}}
    for path, value in change.items():
        where, key = path.split("__")
        (f["dbs"]["shop"] if where == "db" else f[where])[key] = value
    return f


@pytest.fixture()
def cluster(cluster_file):
    return cfg.load_yaml(cluster_file)


def assess(cluster, to=18, **change):
    return liveup.assess(cluster, cluster.primary_node, facts(**change), to)


def blocked(r):
    return [i["title"] for i in r["items"] if i["level"] == "block"]


# -- the checks -------------------------------------------------------------

def test_a_healthy_server_can_be_upgraded_live(cluster):
    r = assess(cluster)
    assert blocked(r) == [] and r["best"] == "live" and not r["restart"]
    assert "standby-1 will be rebuilt after the switch" in [i["title"] for i in r["items"]]


@pytest.mark.parametrize("change,says", [
    ({"host__free": str(5 * GB)}, "disk space"), ({"host__usr": str(GB // 2)}, "new version itself"),
    ({"host__mem": str(GB // 5)}, "memory"), ({"host__root": "1000"}, "root"),
    ({"host__debian": ""}, "Debian"), ({"server__replica": True}, "standby"),
    ({"host__cluster_1": "18/main/5433"}, "already a PostgreSQL 18"),
    ({"server__dbs": [{"name": "shop", "open": True}, {"name": "x; rm", "open": True}]}, "characters"),
])
def test_what_is_missing_stops_it_before_anything_is_touched(cluster, change, says):
    r = assess(cluster, **change)
    assert r["best"] is None
    assert any(says in x for x in blocked(r)), blocked(r)
    with pytest.raises(liveup.LiveUpError, match="can not start yet"):
        liveup.plan_prepare(cluster, 18, None, None, lambda fn: None, facts(**change))


@pytest.mark.parametrize("change", [
    {"db__lobs": 3}, {"db__exts": ["timescaledb"]}, {"db__subs": 1}, {"db__nokey_bad": ["logs"]}])
def test_what_a_live_copy_can_not_carry_leaves_the_other_way(cluster, change):
    r = assess(cluster, **change)
    assert not r["ways"]["live"]["ok"] and r["ways"]["live"]["why"]
    assert r["best"] == "pause" and blocked(r) == []


def test_a_way_with_a_pause_does_not_warn_about_the_live_one(cluster):
    p = liveup.plan_prepare(cluster, 18, "pause", None, lambda fn: None,
                            facts(server__wal_level="replica"))
    assert not any("restart" in w for w in p.warnings)
    assert "restart once" not in [s.name for s in p.steps]


def test_standbys_get_the_higher_limit_before_the_primary(cluster):
    p = liveup.plan_prepare(cluster, 18, "live", None, lambda fn: None,
                            facts(server__max_senders=2))
    names = [s.name for s in p.steps]
    assert names.index("prepare standby-1") < names.index("restart once")


@pytest.mark.parametrize("bad", ["postgres:18; rm -rf /", "--privileged", "a b", "$(id)", ""])
def test_an_image_name_can_not_carry_anything_else(bad):
    with pytest.raises(liveup.LiveUpError):
        liveup.check_image(bad)


# -- how far it is ----------------------------------------------------------

@pytest.fixture()
def world(cluster):
    class World:
        c = cluster

        def save(self, fn):
            fn(self.c)
            return self.c
    w = World()
    w.c.pg_version = 16
    w.c.upgrade = {"node": "primary-1", "old": 16, "new": 18, "method": "live", "runtime": "host",
                   "phase": "switching", "going": "over", "copying": True, "dir": "/var/b/u",
                   "port": 5432, "inner_port": 5432, "databases": ["shop"], "su": "postgres"}
    return w


def test_the_state_survives_the_store_and_the_yaml_file(cluster, tmp_path, world):
    from ha_control import store
    st = store.Store(tmp_path / "c.db.enc", "a long enough store key")
    st.save(world.c)
    assert st.load().upgrade == world.c.upgrade
    cfg.dump(world.c, tmp_path / "c.yaml")
    assert cfg.load_yaml(tmp_path / "c.yaml").upgrade == world.c.upgrade


def ended(monkeypatch, text, rc=0, err=""):
    monkeypatch.setattr(liveup, "_outcome", lambda node, u: t.SSHResult(text, err, rc))
    monkeypatch.setattr(t, "try_query", lambda *a, **k: t.SQLResult(["a", "b"], [("18.7", "f")]))


def test_a_restart_of_the_console_during_the_switch_is_picked_up(world, monkeypatch):
    ended(monkeypatch, "seconds=3.2\ncounted=5\nof=5\nrows=100\n")
    p, word = liveup.plan(world.c, "resume", {}, world.save)
    assert word is None
    p.steps[0].local()
    assert world.c.upgrade["phase"] == "switched" and world.c.pg_version == 18
    # Nobody may read from, or fail over to, a standby of the old version.
    assert world.c.fenced == ["standby-1"]


@pytest.mark.parametrize("stopped,phase", [("start", "ready"), ("frozen", "ready"),
                                           ("swapping", "failed")])
def test_a_switch_that_stopped_leaves_the_old_version_recorded(world, monkeypatch, stopped, phase):
    ended(monkeypatch, f"stopped={stopped}\n", 5, "the copy is not the same")
    p, _ = liveup.plan(world.c, "resume", {}, world.save)
    with pytest.raises(liveup.LiveUpError, match="in use as before"):
        p.steps[0].local()
    assert world.c.upgrade["phase"] == phase and world.c.pg_version == 16
    assert not world.c.fenced


def test_only_what_fits_the_phase_can_be_asked_for(world):
    for act in ("switch", "back", "finish", "cancel"):
        with pytest.raises(liveup.LiveUpError):
            liveup.plan(world.c, act, {}, world.save)
    world.c.upgrade |= {"phase": "switched", "standbys": {"standby-1": {"state": "stopped"}}}
    with pytest.raises(liveup.LiveUpError, match="rebuild standby-1"):
        liveup.plan(world.c, "finish", {}, world.save)
    with pytest.raises(liveup.LiveUpError, match="another upgrade"):
        liveup.plan(world.c, "prepare", {"to": 19}, world.save)


def test_the_primary_is_not_moved_away_during_an_upgrade(world):
    with pytest.raises(ops.SwitchBlocked, match="being upgraded"):
        ops.plan_switch(world.c, "standby-1")


def test_an_automatic_failover_does_not_cut_into_the_switch(world):
    import inspect
    assert '"switching"' in inspect.getsource(autofail)


# -- the scripts ------------------------------------------------------------

def ctx(rt):
    c = {"runtime": rt, "dir": "/var/b/u", "old": 16, "new": 18, "port": 5432, "inner_port": 5432,
         "new_port": 5433, "databases": ["shop", "my-db.2"], "method": "live"}
    if rt != "host":
        c |= {"service": "db", "stage": "db-pg18-copy", "retired": "db-pg16-retired",
              "volume": "v-pg18", "find": "docker ps", "image": "postgres:18",
              "target": "/var/lib/postgresql"}
    return c


ALL = [v for k, v in vars(sh).items() if k.isupper() and isinstance(v, str)
       and k not in ("COMMON", "HOST", "DOCKER", "TABLES", "NO_KEY", "NAMES_SQL", "BODIES_SQL",
                     "PORT_SQL")]


@pytest.mark.parametrize("rt", ["host", "container", "swarm"])
def test_every_script_is_valid_shell(rt):
    for part in ALL:
        for text in (sh.script(ctx(rt), part), sh.guarded("switch", ctx(rt), part)):
            r = subprocess.run(["bash", "-n"], input=text, capture_output=True, text=True)
            assert r.returncode == 0, r.stderr


def test_a_failed_step_stops_a_script_that_survives_the_connection(tmp_path):
    """`( ... ) && a || b` switches `set -e` off inside the brackets: a dump
    that failed was once passed over that way."""
    c = ctx("host") | {"dir": str(tmp_path / "up")}
    (tmp_path / "up").mkdir()
    r = subprocess.run(["bash", "-c", sh.guarded("switch", c, "false\necho went on\n")],
                       capture_output=True, text=True)
    assert r.returncode != 0 and "went on" not in r.stdout


@pytest.mark.parametrize("fails,state", [("freeze", "frozen"), ("swap", "swapping")])
def test_whatever_breaks_the_switch_the_old_version_comes_back(tmp_path, fails, state):
    c = ctx("host") | {"dir": str(tmp_path / "up"), "method": "pause"}
    (tmp_path / "up").mkdir()
    fakes = "\n".join([
        "oldp() { case \"$*\" in *count*) echo 0 ;; esac; }", "newp() { :; }", "up() { :; }",
        "freeze() { echo froze; }", "thaw() { echo thawed; }", "swap() { echo swapped; }",
        "swap_back() { echo swapped back; }", "shape() { echo x; }",
        f"{fails}() {{ false; echo went on; }}"])
    r = subprocess.run(["bash", "-c", sh.guarded("switch", c, fakes, sh.SWITCH, CATCHUP=1,
                                                 BUDGET=1, NAMES="x")], capture_output=True, text=True)
    assert r.returncode != 0 and "went on" not in r.stdout
    assert f"stopped={state}" in r.stdout and "thawed" in r.stdout
    assert ("swapped back" in r.stdout) == (state == "swapping")


def test_values_are_quoted():
    text = sh.script(ctx("host") | {"databases": ["a$(id)"], "dir": "/x/'; id; '"}, "")
    assert "DBS='a$(id)'" in text and "D='/x/'\"'\"'; id; '\"'\"''" in text


def test_our_access_rules_are_put_first_and_taken_out_again(tmp_path):
    hba = tmp_path / "pg_hba.conf"
    hba.write_text("local all all peer\n")
    c = ctx("host") | {"dir": str(tmp_path / "up")}
    (tmp_path / "up").mkdir()
    (tmp_path / "up/hba.path").write_text(str(hba))
    fake = 'oldsh() { s=$1; shift; sh -c "$s" sh "$@"; }\n'

    def run(line):
        subprocess.run(["bash", "-c", sh.script(c, sh.HBA, fake, line)], check=True)
    run('echo "host all all all reject" | hba_block')
    run('echo "host all all all reject" | hba_block')
    assert hba.read_text().count("reject") == 1
    assert hba.read_text().startswith("# ha-control upgrade begin\nhost all all all reject\n")
    run("printf '' | hba_block")
    assert hba.read_text() == "local all all peer\n"


# -- the container that takes over ------------------------------------------

def inspected(**host):
    return {"Id": "abcdef123456789", "Name": "/db", "Image": "sha256:1",
            "Config": {"Image": "postgres:16", "Hostname": "abcdef123456",
                       "Env": ["PG_MAJOR=16", "PGDATA=" + DATA, "POSTGRES_PASSWORD=pw", "TZ=UTC"],
                       "Cmd": ["postgres", "-c", "max_connections=150"],
                       "Entrypoint": ["docker-entrypoint.sh"],
                       "Labels": {"com.docker.compose.project": "shop", "mine": "yes"},
                       "ExposedPorts": {"5432/tcp": {}}},
            "HostConfig": {"NetworkMode": "shop_default", "Binds": ["pg:" + DATA, "/etc/x:/x:ro"],
                           "PortBindings": {"5432/tcp": [{"HostPort": "5432"}]},
                           "RestartPolicy": {"Name": "always"}, "Memory": 1024} | host,
            "Mounts": [{"Type": "volume", "Name": "pg", "Source": "/v/pg", "Destination": DATA},
                       {"Type": "bind", "Source": "/etc/x", "Destination": "/x"}],
            "NetworkSettings": {"Networks": {
                "shop_default": {"Aliases": ["db", "abcdef123456"]},
                "other": {"Aliases": ["db2"]}}}}


OLD_IMAGE = {"Config": {"Env": ["PG_MAJOR=16", "PGDATA=" + DATA], "Cmd": ["postgres"],
                        "Entrypoint": ["docker-entrypoint.sh"]}}


def test_the_new_container_keeps_everything_but_the_version_and_the_data():
    body, connect = recreate.final_body(inspected(), OLD_IMAGE, "postgres:18", data_dir=DATA,
                                        source="pg-pg18", target="/var/lib/postgresql")
    h = body["HostConfig"]
    assert h["Binds"] == ["pg-pg18:/var/lib/postgresql", "/etc/x:/x:ro"]
    assert h["PortBindings"] and h["Memory"] == 1024 and h["RestartPolicy"]["Name"] == "always"
    assert body["Cmd"] == ["postgres", "-c", "max_connections=150"]
    assert "TZ=UTC" in body["Env"] and not any(e.startswith("PG") for e in body["Env"])
    assert body["Labels"] == {"mine": "yes"} and "Hostname" not in body
    assert body["NetworkingConfig"]["EndpointsConfig"]["shop_default"]["Aliases"] == ["db"]
    assert connect == ["--alias db2 other"]


def test_the_copy_is_made_where_nobody_else_can_reach_it():
    body = recreate.stage_body(inspected(), OLD_IMAGE, "postgres:18", container_id="abc",
                               data_dir=DATA, source="pg-pg18", target="/var/lib/postgresql",
                               superuser="boss", password="s3cret", initdb=["--encoding=UTF8"],
                               port=5433, options={})
    assert body["HostConfig"]["NetworkMode"] == "container:abc"
    assert "PortBindings" not in body["HostConfig"]
    assert "listen_addresses=127.0.0.1" in body["Cmd"] and "POSTGRES_PASSWORD=pw" not in body["Env"]


@pytest.mark.parametrize("ref,want", [
    ("postgres:16", "postgres:18"), ("postgres:16.4-alpine3.19", "postgres:18-alpine"),
    ("postgres:latest", "postgres:18"), ("pgvector/pgvector:pg16", "pgvector/pgvector:pg18"),
    ("postgres:16-bookworm@sha256:" + "0" * 64, "postgres:18-bookworm"),
    ("registry:5000/me/db", None), ("me/db:prod", None)])
def test_the_image_for_the_new_version_is_only_guessed_where_it_is_clear(ref, want):
    assert recreate.suggest_image(ref, 16, 18) == want


def test_a_container_that_would_be_lost_is_refused():
    assert "--rm" in recreate.problems(inspected(AutoRemove=True), DATA)[0]
    assert recreate.problems(inspected(), DATA) == []


def test_a_second_upgrade_does_not_pile_up_names():
    x = inspected()
    x["Mounts"][0] |= {"Name": "pg-pg16"}
    assert recreate.names(x, "db", "container", DATA, 16, 18)["volume"] == "pg-pg18"


# -- the routes -------------------------------------------------------------

ROUTES = ["/api/upgrade/check", "/api/upgrade/plan", "/api/upgrade"]


def test_the_routes_need_a_session_and_its_token(client, cluster_file, fake_cluster):
    assert client.get("/api/upgrade")[0] == 401
    for path in ROUTES:
        assert client.post(path, {})[0] == 401
    client.login()
    client.csrf = "wrong"
    for path in ROUTES:
        assert client.post(path, {})[1]["code"] == "bad_csrf"


def test_read_only_changes_nothing(read_only_client, cluster_file, fake_cluster):
    read_only_client.login()
    assert read_only_client.post("/api/upgrade", {"act": "switch"})[0] == 403


def test_the_switch_needs_the_name_and_an_interruption_shows(client, tmp_path, monkeypatch,
                                                             fake_cluster, world):
    monkeypatch.setenv("HA_CONTROL_STORE", str(tmp_path / "c.db.enc"))
    monkeypatch.setenv("HA_CONTROL_STORE_KEY", "a long enough store key")
    from ha_control import store
    store.save_cluster(world.c)
    client.login()
    status, body = client.get("/api/upgrade")
    assert status == 200 and body["upgrade"]["interrupted"] and body["job"] is None
    assert "password" not in json.dumps(body)
    store.get_store().mutate(lambda c: c.upgrade.update(phase="switched"))
    status, body = client.post("/api/upgrade/plan", {"act": "back"})
    assert status == 200 and body["confirm"] == "primary-1"
    assert client.post("/api/upgrade", {"act": "back", "confirm": "yes"})[0] == 400
    assert cfg.load().upgrade["phase"] == "switched"
