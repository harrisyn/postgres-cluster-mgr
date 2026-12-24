"""The first-run setup: answers, the plan it builds, and running it."""
from __future__ import annotations

import datetime as dt

import pytest

from ha_control import config as cfg
from ha_control import onboarding as ob
from ha_control import pki
from ha_control import provision as pv
from ha_control import secrets as pgpass
from ha_control import transport as t
from ha_control import upgrade as up
from ha_control import versions

TODAY = dt.date(2026, 12, 8)
IMAGE = "ghcr.io/pgdogdev/pgdog:v0.1.20"


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("HA_CONTROL_PKI_DIR", str(tmp_path / "pki"))
    monkeypatch.setenv("HA_CONTROL_PGPASSFILE", str(tmp_path / "pgpass"))
    monkeypatch.setenv("HA_CONTROL_SSH_SECRET_DIR", str(tmp_path / "secrets"))
    return tmp_path


def _cluster(service=None, replicas=("db-2",)):
    nodes = [cfg.Node(name="db-1", host="10.0.0.1", port=5432,
                      allowed_roles=["primary", "replica"], service=service)]
    for i, r in enumerate(replicas, 2):
        nodes.append(cfg.Node(name=r, host=f"10.0.0.{i}", port=5432,
                              allowed_roles=["replica"]))
    return cfg.Cluster(primary="db-1", nodes=nodes)


def _detected(num=160004, rec=False, dbs=("appdb",)):
    return up.Detected(node="db-1", version_num=num, version=str(num),
                       checksums="on", wal_log_hints="on", ssl="off",
                       in_recovery=rec, databases=list(dbs),
                       extensions=["plpgsql 1.0"], size="2 GB",
                       assessment=versions.assess(num, TODAY))


def _new(**kw):
    data = {"mode": "new", "version": 19, "control_cidrs": ["10.0.0.10/32"]}
    data.update(kw)
    return ob.choices_from(data)


# ---------------------------------------------------------------------------
# The answers
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("data, match", [
    ({}, "new cluster or an existing"),
    ({"mode": "new"}, "control plane connects from"),
    ({"mode": "new", "control_cidrs": "0.0.0.0/0"}, "every address"),
    ({"mode": "new", "control_cidrs": "10.0.0.10/32"}, "choose the PostgreSQL"),
    ({"mode": "new", "control_cidrs": "nope", "version": 19}, "not a network"),
    ({"mode": "existing", "control_cidrs": "10.0.0.0/24", "action": "x"},
     "maintain or upgrade"),
    ({"mode": "existing", "control_cidrs": "10.0.0.0/24",
      "action": "upgrade", "upgrade_method": "link"}, "upgrade_method"),
    ({"mode": "new", "version": 19, "control_cidrs": "10.0.0.0/24",
      "replicas": ["db 2"]}, "node name"),
])
def test_bad_answers_are_refused(data, match):
    with pytest.raises(ob.SetupError, match=match):
        ob.choices_from(data)


def test_a_pooler_needs_a_pinned_image_and_a_login():
    base = {"mode": "new", "version": 19, "control_cidrs": "10.0.0.0/24"}
    with pytest.raises(ob.SetupError):
        ob.choices_from({**base, "pooler": {"host": "10.0.0.9",
                                             "image": "pgdog:latest",
                                             "app_user": "app",
                                             "app_database": "app"}})
    with pytest.raises(ob.SetupError, match="application login"):
        ob.choices_from({**base, "pooler": {"host": "10.0.0.9", "image": IMAGE}})
    with pytest.raises(ob.SetupError, match="reserved"):
        ob.choices_from({**base, "pooler": {"host": "10.0.0.9", "image": IMAGE,
                                             "app_user": "replicator",
                                             "app_database": "app"}})
    with pytest.raises(ob.SetupError):
        ob.choices_from({**base, "pooler": {"host": "10.0.0.9", "image": IMAGE,
                                             "app_user": "app; drop",
                                             "app_database": "app"}})


def test_cidrs_can_be_typed_as_one_string():
    c = ob.choices_from({"mode": "new", "version": 19,
                         "control_cidrs": "10.0.0.10/32, 10.0.1.0/24"})
    assert c.control_cidrs == ["10.0.0.10/32", "10.0.1.0/24"]


# ---------------------------------------------------------------------------
# Planning a new cluster
# ---------------------------------------------------------------------------

def test_a_new_cluster_plan_in_order(env):
    s = ob.build(_cluster(), _new(), persist=lambda c: None)
    assert [o.key for o in s.ops] == ["network", "ca", "pin", "primary", "least-privilege",
                                      "replica:db-2"]
    assert s.version == 19


def test_with_a_ca_already_there_it_is_not_recreated(env):
    pki.CA().init()
    s = ob.build(_cluster(), _new(), persist=lambda c: None)
    assert s.ops[1].key == "pin"
    # The dry-run plans fill in the steps the review screen shows.
    prim = next(o for o in s.ops if o.key == "primary")
    assert any("pg_hba" in st for st in prim.steps)
    rep = next(o for o in s.ops if o.key == "replica:db-2")
    assert any("base backup" in st for st in rep.steps)


def test_a_pooler_adds_the_login_and_pgdog_and_its_address(env):
    c = _new(pooler={"host": "10.0.0.9", "image": IMAGE, "app_user": "app",
                     "app_database": "app"})
    s = ob.build(_cluster(), c, persist=lambda c: None)
    assert [o.key for o in s.ops][-2:] == ["app", "pgdog"]


def test_replicas_can_be_chosen_and_must_exist(env):
    s = ob.build(_cluster(replicas=("db-2", "db-3")), _new(replicas=["db-3"]),
                 persist=lambda c: None)
    assert [o.key for o in s.ops if o.key.startswith("replica")] == ["replica:db-3"]
    with pytest.raises(ob.SetupError, match="not a non-primary node"):
        ob.build(_cluster(), _new(replicas=["db-1"]), persist=lambda c: None)


def test_an_unsupported_or_conflicting_version_is_refused(env):
    with pytest.raises(ob.SetupError, match="not supported"):
        ob.build(_cluster(), _new(version=14), persist=lambda c: None)
    c = _cluster()
    c.pg_version = 17
    with pytest.raises(ob.SetupError, match="already pinned"):
        ob.build(c, _new(version=19), persist=lambda c: None)


def test_a_container_primary_cannot_be_a_new_cluster(env):
    with pytest.raises(ob.SetupError, match="container"):
        ob.build(_cluster(service="pg"), _new(), persist=lambda c: None)


# ---------------------------------------------------------------------------
# Planning from an existing primary
# ---------------------------------------------------------------------------

def _existing(**kw):
    data = {"mode": "existing", "control_cidrs": ["10.0.0.10/32"]}
    data.update(kw)
    return ob.choices_from(data)


def test_keeping_an_existing_version(env):
    s = ob.build(_cluster(), _existing(action="maintain"), persist=lambda c: None,
                 detected=_detected(160004))
    assert s.version == 16
    assert [o.key for o in s.ops] == ["network", "ca", "pin", "primary", "least-privilege",
                                      "replica:db-2"]
    assert s.ops[3].title.startswith("Harden")
    assert any("keeping 16" in w for w in s.warnings)
    assert s.detected["major"] == 16


def test_keeping_an_end_of_life_version_cannot_grow_the_cluster(env):
    with pytest.raises(ob.SetupError, match="past end of life"):
        ob.build(_cluster(), _existing(action="maintain"),
                 persist=lambda c: None, detected=_detected(140015))


def test_upgrading_an_existing_primary(env):
    s = ob.build(_cluster(), _existing(action="upgrade", upgrade_to=18),
                 persist=lambda c: None, detected=_detected(160004))
    assert s.version == 18
    keys = [o.key for o in s.ops]
    assert keys == ["network", "ca", "upgrade", "primary", "least-privilege", "replica:db-2"]
    assert "pg_upgradecluster" in s.ops[2].steps[4]


def test_upgrade_defaults_to_the_newest_installable(env):
    s = ob.build(_cluster(), _existing(action="upgrade"), persist=lambda c: None,
                 detected=_detected(160004))
    assert s.version == max(pv.SUPPORTED_VERSIONS)


def test_a_replica_cannot_be_the_existing_primary(env):
    with pytest.raises(ob.SetupError, match="in recovery"):
        ob.build(_cluster(), _existing(), persist=lambda c: None,
                 detected=_detected(rec=True))


def test_a_container_primary_is_adopted_but_not_hardened(env):
    s = ob.build(_cluster(service="pg", replicas=()), _existing(),
                 persist=lambda c: None, detected=_detected())
    assert [o.key for o in s.ops] == ["network", "ca", "pin"]
    assert any("container" in w for w in s.warnings)
    with pytest.raises(ob.SetupError, match="container"):
        ob.build(_cluster(service="pg"), _existing(), persist=lambda c: None,
                 detected=_detected())


def test_a_missing_application_database_is_announced(env):
    c = _existing(pooler={"host": "10.0.0.9", "image": IMAGE,
                          "app_user": "app", "app_database": "shop"})
    s = ob.build(_cluster(), c, persist=lambda c: None, detected=_detected())
    assert any("shop does not exist" in w for w in s.warnings)


# ---------------------------------------------------------------------------
# Running
# ---------------------------------------------------------------------------

def test_least_privilege_points_every_node_at_the_roles(env):
    pki.CA().init()
    c = _cluster()
    ob._least_privilege(c)
    assert {n.superuser for n in c.nodes} == {"ha_monitor"}
    assert {n.admin_user for n in c.nodes} == {"ha_admin"}
    assert c.sslmode == "verify-full"
    assert c.ssl_root_cert == str(pki.CA().cert_path)
    assert "sslmode=verify-full" in c.primary_node.dsn()


def test_run_stops_at_the_first_failure_and_says_what_completed(env):
    calls = []

    def ok(log):
        calls.append("ok")
        return "fine"

    def boom(log):
        raise RuntimeError("no route to host")
    s = ob.Setup(choices=_new(), version=19, ops=[
        ob.Op("a", "First", "", ok), ob.Op("b", "Second", "", boom),
        ob.Op("c", "Third", "", ok)])
    logs = []
    with pytest.raises(ob.SetupError) as exc:
        ob.run(s, log=logs.append)
    assert "stopped at 2/3 (Second): no route to host" in str(exc.value)
    assert "Completed: First" in str(exc.value)
    assert calls == ["ok"]


def test_pin_persists_the_version(env):
    pki.CA().init()
    saved = []
    c = _cluster(replicas=())
    s = ob.build(c, _new(), persist=lambda cl: saved.append(cl.pg_version))
    pin = next(o for o in s.ops if o.key == "pin")
    pin.run(lambda m: None)
    assert c.pg_version == 19 and saved == [19]


def test_the_app_database_is_created_and_owned_only_when_new(env, monkeypatch):
    pki.CA().init()
    c = _cluster(replicas=())
    ch = _new(pooler={"host": "10.0.0.9", "image": IMAGE, "app_user": "app",
                      "app_database": "shop"})
    s = ob.build(c, ch, persist=lambda cl: None)
    sent = []

    class R:
        def __init__(self, out):
            self.out = out

    def fake_ssh(host, script, **kw):
        sent.append(kw.get("input") or "")
        return R("0\n" if "count(*)" in (kw.get("input") or "") else "")
    monkeypatch.setattr(t, "ssh_exec", fake_ssh)
    monkeypatch.setattr(t, "_key_for", lambda n: None)
    app = next(o for o in s.ops if o.key == "app")
    out = app.run(lambda m: None)
    assert "owns it" in out
    assert any("CREATE DATABASE shop" in x for x in sent)
    assert any("REVOKE ALL ON DATABASE shop FROM PUBLIC" in x for x in sent)
    assert any("ALTER DATABASE shop OWNER TO app" in x for x in sent)
    assert "shop" in c.primary_node.databases and c.pooler.host == "10.0.0.9"
    # The generated password went to the credential store, not the SQL.
    pw = __import__("ha_control.pgdog", fromlist=["x"]).Credentials().users()
    assert "app" in pw
    assert not any(pw["app"]["password"] in x for x in sent)


def test_an_existing_database_keeps_its_owner(env, monkeypatch):
    pki.CA().init()
    c = _cluster(replicas=())
    c.primary_node.databases = ["shop"]
    ch = _new(pooler={"host": "10.0.0.9", "image": IMAGE, "app_user": "app",
                      "app_database": "shop"})
    s = ob.build(c, ch, persist=lambda cl: None)
    sent = []

    class R:
        out = "1\n"
    monkeypatch.setattr(t, "ssh_exec",
                        lambda h, sc, **kw: sent.append(kw.get("input")) or R())
    monkeypatch.setattr(t, "_key_for", lambda n: None)
    out = next(o for o in s.ops if o.key == "app").run(lambda m: None)
    assert "grant it the table privileges" in out
    assert not any("OWNER TO" in (x or "") for x in sent)


# ---------------------------------------------------------------------------
# Readiness
# ---------------------------------------------------------------------------

def test_readiness_names_what_is_missing(env):
    checks = {c.key: c for c in ob.readiness(_cluster(), editable=False)}
    assert not checks["editable"].ok and checks["editable"].blocking
    assert not checks["ssh"].ok and "db-1" in checks["ssh"].detail
    assert not checks["ssh"].blocking
    assert checks["pgpass"].ok
    assert not checks["ca"].ok and not checks["ca"].blocking


def test_versions_offered_are_installable_and_newest_first():
    view = ob.versions_view()
    majors = [r["major"] for r in view["versions"]]
    assert majors == sorted(majors, reverse=True)
    assert set(majors) <= set(pv.SUPPORTED_VERSIONS)
    assert view["recommended"] == majors[0]


def test_readiness_says_the_store_key_is_missing(env, monkeypatch):
    monkeypatch.setenv("HA_CONTROL_STORE", str(env / "cluster.db.enc"))
    monkeypatch.delenv("HA_CONTROL_STORE_KEY", raising=False)
    monkeypatch.delenv("HA_CONTROL_STORE_KEY_FILE", raising=False)
    checks = {c.key: c for c in ob.readiness(_cluster(), editable=False)}
    assert "HA_CONTROL_STORE_KEY" in checks["editable"].detail
    assert "is set but" in checks["editable"].detail


def test_readiness_asks_for_the_store_when_none_is_set(env, monkeypatch):
    monkeypatch.delenv("HA_CONTROL_STORE", raising=False)
    checks = {c.key: c for c in ob.readiness(_cluster(), editable=False)}
    assert checks["editable"].detail.startswith("set HA_CONTROL_STORE")


def test_readiness_says_whether_the_shared_key_exists(env):
    checks = {c.key: c for c in ob.readiness(_cluster(), editable=True)}
    assert not checks["shared_key"].ok and not checks["shared_key"].blocking
    assert "create it" in checks["shared_key"].detail


# ---------------------------------------------------------------------------
# Keeping everything as it is
# ---------------------------------------------------------------------------

COPY = {"node": "db-2", "app": "walreceiver", "state": "streaming"}


def _found(state="found", **kw):
    return {"state": state, "copies": [], "readers": [], "idle_slots": [],
            "subscriptions": [], "error": None} | kw


def test_adopting_changes_only_what_is_recorded_here(env, monkeypatch):
    def no_server(*a, **k):
        raise AssertionError("adopting must not touch a server")
    monkeypatch.setattr(t, "ssh_exec", no_server)
    c, saved = _cluster(), []
    s = ob.build(c, _existing(action="adopt", control_cidrs=[]),
                 persist=saved.append, detected=_detected(170007),
                 replication=lambda c: _found(copies=[COPY]))
    assert [o.key for o in s.ops] == ["adopt"]
    ob.run(s, log=lambda m: None)
    assert saved and c.is_set_up and c.pg_version == 17
    assert c.sslmode != "verify-full"
    # Nothing can rewrite pg_hba.conf until the networks are named.
    with pytest.raises(pv.ProvisionError, match="network is not known"):
        pv.plan(c, "db-2", 17, role="replica")


def test_adopting_makes_no_replicas(env):
    with pytest.raises(ob.SetupError, match="cannot make new standby"):
        ob.build(_cluster(), _existing(action="adopt", replicas=["db-2"]),
                 persist=lambda c: None, detected=_detected())


@pytest.mark.parametrize("action", ["maintain", "upgrade"])
def test_a_replica_we_did_not_build_is_never_cut_off(env, action):
    with pytest.raises(ob.SetupError, match="would cut that off"):
        ob.build(_cluster(), _existing(action=action, replicas=[]),
                 persist=lambda c: None, detected=_detected(),
                 replication=lambda c: _found(copies=[COPY]))


def test_a_logical_reader_or_an_idle_slot_counts_as_replication(env):
    for found in (_found(readers=[{"app": "cdc", "slot": "cdc", "db": "app"}]),
                  _found(idle_slots=[{"slot": "old", "type": "physical"}])):
        with pytest.raises(ob.SetupError, match="already has replication"):
            ob.build(_cluster(), _existing(action="maintain"),
                     persist=lambda c: None, detected=_detected(),
                     replication=lambda c, f=found: f)


def test_not_knowing_is_not_taken_as_none(env):
    with pytest.raises(ob.SetupError, match="could not tell"):
        ob.build(_cluster(), _existing(action="maintain"),
                 persist=lambda c: None, detected=_detected(),
                 replication=lambda c: _found("unknown", error="no access"))


def test_a_copy_is_set_up_only_where_there_is_none(env):
    s = ob.build(_cluster(), _existing(action="maintain"), persist=lambda c: None,
                 detected=_detected(), replication=lambda c: _found("none"))
    assert "replica:db-2" in [o.key for o in s.ops]
    c = _cluster(replicas=("db-2", "db-3"))
    c.sslmode = "verify-full"
    s = ob.build(c, _existing(action="maintain"), persist=lambda c: None,
                 detected=_detected(), replication=lambda c: _found(copies=[COPY]))
    assert [o.key for o in s.ops if o.key.startswith("replica")] == ["replica:db-3"]
