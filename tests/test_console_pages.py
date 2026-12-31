"""What the console's pages stand on: an honest result, a fix for each
warning, an activity log that can be searched, and settings in sections."""
from __future__ import annotations

import time

import pytest

from ha_control import config as cfg
from ha_control import fixes, history, monitor, perf, runtimes, settings, store, syncrep
from ha_control import provision as pv
from ha_control import replication as repl
from ha_control import transport as t
from ha_control.advisor import Finding
from ha_control.api import ActivityLog


@pytest.fixture()
def cluster(cluster_file):
    c = cfg.load(cluster_file)
    c.pg_version = 17
    c.setup["adopted"] = True
    return c


@pytest.fixture(autouse=True)
def forget_runtimes():
    runtimes._SEEN.clear()
    yield
    runtimes._SEEN.clear()


def _plan(*steps):
    return pv.Plan(node="primary-1", host="10.1.0.3", version=17, role="x",
                   steps=[pv.Step(n, n, local=f) for n, f in steps])


def _fail(exc):
    def go():
        raise exc
    return go


# -- a run that says "done" is done ------------------------------------------

def test_a_step_that_did_not_work_is_never_reported_as_done():
    seen = []
    out = perf.execute(_plan(("a", lambda: "ok"), ("b", _fail(perf.Unfinished("no"))),
                             ("c", lambda: "ok")),
                       log=lambda *_: None, progress=lambda n, s, *_: seen.append((n, s)))
    assert out["unfinished"] == ["no"] and out["steps"] == ["a", "c"]
    assert ("b", "warn") in seen and ("b", "ok") not in seen


def test_a_run_in_which_nothing_worked_is_a_failure():
    with pytest.raises(perf.PerfError, match="no"):
        perf.execute(_plan(("b", _fail(perf.Unfinished("no")))), log=lambda *_: None)


def _tracking(**over):
    row = {"reachable": True, "loaded": True, "available": True,
           "preload": "pg_stat_statements", "fixed": False, "version": "170000"}
    return {"state": "on", "schema": "public", "problems": [],
            "databases": [{"name": "appdb", "ready": True}],
            "nodes": [row | {"name": "primary-1", "primary": True, "utility": "off"},
                      row | {"name": "standby-1", "primary": False, "utility": "on"}],
            "unfinished": ["standby-1"]} | over


def test_one_setting_left_can_be_finished_without_a_restart(cluster, monkeypatch):
    monkeypatch.setattr(perf, "tracking", lambda c: _tracking())
    monkeypatch.setattr(perf, "_sql_super", lambda n: True)
    names = [s.name for s in perf.plan_enable(cluster).steps]
    assert "keep passwords out on standby-1" in names
    assert not [n for n in names if n.startswith("load on") or "primary-1" in n]


def test_a_refused_setting_is_told_with_the_reason(cluster, monkeypatch):
    monkeypatch.setattr(perf, "tracking", lambda c: _tracking())
    monkeypatch.setattr(perf, "_sql_super", lambda n: True)
    monkeypatch.setattr(perf, "run_super", _raise_ssh)
    step = next(s for s in perf.plan_enable(cluster).steps if "passwords" in s.name)
    with pytest.raises(perf.Unfinished, match="standby-1.*no postgres user"):
        step.local()


def _raise_ssh(*_a, **_k):
    raise t.SSHError("command failed (rc=1): runuser: user postgres does not exist")


# -- how PostgreSQL runs is proven, not guessed -------------------------------

@pytest.mark.parametrize("out, want", [
    ("c|other|x_other|99 1\nc|pg.1.abc|shop_pg|42 1700\n",
     {"runtime": "swarm", "service": "shop_pg"}),
    ("c|pg-main||42 1700\n", {"runtime": "container", "service": "pg-main"}),
    ("c|other||42 1701\n", None),               # same cluster, another instance
    ("host\n", None),
    ("c|$(reboot)||42 1700\n", None),
])
def test_the_container_is_the_one_that_gives_the_same_answer(
        cluster, monkeypatch, out, want):
    monkeypatch.setattr(t, "try_query", lambda *a, **k: t.SQLResult(["x"], [("42 1700",)]))
    monkeypatch.setattr(t, "ssh_exec", lambda *a, **k: t.SSHResult(out, "", 0))
    monkeypatch.setattr(t, "_key_for", lambda n: None)
    assert runtimes.find(cluster.node("standby-1")) == want


# -- fixes for the warnings on the Overview ----------------------------------

def test_each_warning_has_a_fix_or_a_place_to_go(cluster):
    ids = ["security-hba-unreadable-primary-1", "no-rewind-primary-1",
           "security-tls-prefer", "security-ssl-old-primary-1",
           "security-pwenc-primary-1", "security-hba-primary-1-3",
           "unreachable-standby-1", "pooler-down"]
    out = {a["id"]: a for a in fixes.annotate(
        cluster, [{"id": i, "node": "primary-1"} for i in ids], set())}
    assert all(("fix" in a) != ("link" in a) for a in out.values())
    # The access rules are the operator's: shown where to go, never rewritten.
    assert out["security-hba-primary-1-3"]["link"]["href"] == "#/terminal?node=primary-1"
    assert out["no-rewind-primary-1"]["fix"]["kind"] == "rewind"


def test_an_unknown_warning_has_no_plan(cluster):
    for fid in ("", "security-hba-primary-1-3", "'; drop table x; --"):
        with pytest.raises(fixes.FixError):
            fixes.plan(cluster, fid)


def test_the_rewind_fix_restarts_the_primary_last_and_wants_its_name(cluster, monkeypatch):
    off = {"setting": "off", "fixed": False}
    monkeypatch.setattr(fixes, "_settings", lambda n, names: {k: off for k in names})
    monkeypatch.setattr(perf, "_ssh_ok", lambda n: True)
    monkeypatch.setattr(perf, "runtime_steps", lambda nodes: [])
    p, confirm = fixes.plan(cluster, "no-rewind-primary-1")
    assert confirm == "primary-1"
    assert [s.name for s in p.steps] == ["turn it on for standby-1", "turn it on for primary-1"]


def test_the_fix_routes_are_guarded(client, cluster_file, fake_cluster):
    for path in ("/api/fix/plan", "/api/fix/run"):
        assert client.post(path, {"id": "no-rewind-primary-1"})[0] == 401
    client.login()
    good, client.csrf = client.csrf, "wrong"
    for path in ("/api/fix/plan", "/api/fix/run"):
        assert client.post(path, {"id": "no-rewind-primary-1"})[0] == 403
    client.csrf = good
    status, body = client.post("/api/fix/run", {"id": "x", "sql": "drop table x"})
    assert status == 409 and "nothing to run" in body["error"]


def test_read_only_runs_no_fix(read_only_client, cluster_file, fake_cluster):
    read_only_client.login()
    assert read_only_client.post("/api/fix/run", {"id": "no-rewind-primary-1"})[0] == 403


def test_a_fix_with_a_restart_does_not_run_unconfirmed(client, cluster_file, fake_cluster,
                                                       monkeypatch):
    ran = []
    monkeypatch.setattr(fixes, "plan", lambda c, fid: (
        _plan(("restart", lambda: ran.append(fid) or "ok")), "primary-1"))
    client.login()
    assert client.post("/api/fix/run", {"id": "no-rewind-primary-1", "confirm": "yes"})[0] == 400
    assert ran == []
    status, job = client.post("/api/fix/run", {"id": "no-rewind-primary-1",
                                               "confirm": "primary-1"})
    assert status == 202
    for _ in range(100):
        if client.get(f"/api/jobs/{job['id']}")[1]["state"] != "running":
            break
        time.sleep(0.05)
    assert ran == ["no-rewind-primary-1"]


def test_our_certificates_alone_do_not_make_a_cluster_ours(cluster):
    cluster.sslmode = "verify-full"
    assert cluster.hardened
    cluster.setup["tls_only"] = True
    assert not cluster.hardened and cluster.is_set_up


# -- several recommendations at once -----------------------------------------

@pytest.fixture()
def advice(monkeypatch):
    def make(title, kind, target, action):
        return Finding(kind, "soon", title, "", db="appdb", sql=[f"sql {title}"],
                       target=target, action=action)
    found = {"a": make("a", "duplicate-index", {"drop": ["public", "x"]}, {"label": "go"}),
             "b": make("b", "duplicate-index", {"drop": ["public", "y"]}, {"label": "go"}),
             "c": make("c", "partitioning", {}, None)}
    monkeypatch.setattr(perf, "current", lambda c, db, past=None: list(found.values()))
    return lambda *names: [found[n].id if n in found else n for n in names]


def test_dropping_several_has_to_be_typed(cluster, advice):
    p, confirm = perf.plan_batch(cluster, "appdb", advice("a", "b", "a"))
    assert confirm == "drop 2" and len(p.steps) == 2


@pytest.mark.parametrize("ids", [[], ["a", "gone"], ["a", "c"], [str(i) for i in range(99)]])
def test_a_batch_takes_only_what_is_on_the_list(cluster, advice, ids):
    with pytest.raises(perf.PerfError):
        perf.plan_batch(cluster, "appdb", advice(*ids))


def test_each_of_a_batch_is_looked_at_again_before_its_turn(cluster, advice, monkeypatch):
    monkeypatch.setattr(perf, "find", _fail_find)
    p, _ = perf.plan_batch(cluster, "appdb", advice("a"))
    assert "skipped" in p.steps[0].local()


def _fail_find(*_a):
    raise perf.PerfError("this recommendation no longer applies")


# -- a standby under another name --------------------------------------------

def _sample(cluster, rows, receiving="1", monkeypatch=None):
    monkeypatch.setattr(t, "try_query", lambda *a, **k: t.SQLResult(["n"], [(receiving,)]))
    s = monitor.Sample(at=0, primary="primary-1", expected=["standby-1"], nodes={
        "primary-1": {"reachable": True, "writable": True, "in_recovery": False},
        "standby-1": {"reachable": True, "writable": False, "in_recovery": True}})
    s.replication = monitor._place(cluster, s, "primary-1", rows)
    return s


@pytest.mark.parametrize("rows, receiving, found", [
    ([("standby-1", "streaming", "0", "0", "10.9.9.9", "f")], "1", True),
    ([("walreceiver", "streaming", "0", "0", "10.1.0.4", "f")], "0", True),
    ([("walreceiver", "streaming", "0", "0", "172.18.0.1", "f")], "1", True),
    # It fetches nothing: the stream is somebody else's.
    ([("walreceiver", "streaming", "0", "0", "172.18.0.1", "f")], "0", False),
    # Two streams and no way to tell which is ours.
    ([("walreceiver", "streaming", "0", "0", "172.18.0.1", "f"),
      ("other", "streaming", "0", "0", "172.18.0.2", "f")], "1", False),
    # A subscriber on the standby's server is not the standby.
    ([("sub", "streaming", "0", "0", "10.1.0.4", "t")], "1", False),
])
def test_a_standby_is_known_by_its_name_address_or_by_elimination(
        cluster, monkeypatch, rows, receiving, found):
    s = _sample(cluster, rows, receiving, monkeypatch)
    alerts = [a.id for a in monitor.evaluate(s, monitor.Thresholds())]
    assert ("not-streaming:standby-1" not in alerts) == found


def test_only_a_standby_that_says_its_name_guards_the_writes(cluster, monkeypatch):
    # PostgreSQL would wait for ever for a name that never comes.
    cluster.sync = {"enabled": True}
    s = _sample(cluster, [("walreceiver", "streaming", "0", "0", "10.1.0.4", "f")],
                monkeypatch=monkeypatch)
    assert syncrep.wanted(cluster, s)["primary-1"] == ""
    s = _sample(cluster, [("standby-1", "streaming", "0", "0", "10.1.0.4", "f")],
                monkeypatch=monkeypatch)
    assert "standby-1" in syncrep.wanted(cluster, s)["primary-1"]


@pytest.mark.parametrize("sender, ok", [("walreceiver", True), (None, False)])
def test_the_sync_check_accepts_a_standby_under_another_name(
        cluster, monkeypatch, sender, ok):
    def answer(dsn, sql, timeout=30):
        if "pg_current_wal_lsn" in sql:
            row = ("7", "0/10", "1", "f")
        elif "received_tli" in sql:
            row = ("7", "t", "1", "streaming")
        elif "pg_stat_replication" in sql:
            return t.SQLResult([], [(sender, "streaming", "async")] if sender else [])
        elif "replay_lsn" in sql:
            row = ("0/10",)
        elif "lsn_diff" in sql:
            row = ("0",)
        else:
            row = ("appdb",)
        return t.SQLResult([], [row])
    monkeypatch.setattr(t, "try_query", answer)
    assert repl.sync_check(cluster, wait=0)["all_in_sync"] is ok


# -- the activity log --------------------------------------------------------

@pytest.fixture(params=["memory", "store"])
def log(request, tmp_path):
    db = None
    if request.param == "store":
        st = store.Store(tmp_path / "cluster.db.enc", "a long enough store key")
        db = history.SealedDB("x.db.enc", history.AUDIT_SCHEMA, st)
    out = ActivityLog(db=db)
    out.add("dana", "sign-in", "ok")
    out.add("dana", "switch -> standby-1", "failed", "it's <b>refused</b> 100%")
    out.add("monitor", "alert firing -> lag:standby-1", "warning", "standby-1 is lagging")
    for _ in range(30):
        out.add("lee", "query tracking -> on", "ok")
    return out


def test_the_log_is_filtered_and_paged(log):
    first = log.search(size=25)
    assert (first["total"], first["pages"], len(first["entries"])) == (33, 2, 25)
    assert log.search(page=99)["page"] == 2
    assert first["counts"]["performance"] == 30 and first["counts"]["alerts"] == 1
    assert sorted(first["actors"]) == ["dana", "lee", "monitor"]
    bad = log.search(result="bad")
    assert [e["action"] for e in bad["entries"]] == ["switch -> standby-1"]
    assert log.search(kind="alerts")["total"] == 1
    assert log.search(actor="dana")["total"] == 2
    # What is typed is text, not a pattern and not SQL.
    assert log.search(text="100%")["total"] == 1
    assert log.search(text="IT'S <B>")["total"] == 1
    assert log.search(text="' or 1=1 --")["total"] == 0
    assert log.search(since="2999-01-01")["total"] == 0


def test_the_activity_route_survives_odd_input(client, cluster_file, fake_cluster):
    client.login()
    for q in ("page=x", "page=-4&size=0", "size=99999999", "days=abc", "kind=nope&result=nope"):
        status, _ = client.get(f"/api/activity?page=1&{q}")
        assert status in (200, 400), q


# -- settings ----------------------------------------------------------------

def test_every_setting_belongs_to_a_section():
    assert all(s.get("section") for s in settings.view()["settings"])


@pytest.mark.parametrize("typed, kept", [("7", "7"), ("7.0", "7"), ("0.5", "0.5")])
def test_a_whole_number_is_kept_without_a_fraction(typed, kept):
    assert settings._check(settings.BY_NAME["HA_CONTROL_ALERT_CONNECTIONS"]
                           if kept == "0.5" else
                           settings.BY_NAME["HA_CONTROL_STATUS_TTL"], typed) == kept


# -- what is shown right after something was changed --------------------------

def test_a_job_forgets_old_answers_before_it_says_done():
    import threading
    import time

    from ha_control import api
    seen, go, box = [], threading.Event(), []
    reg = api.JobRegistry(lambda: seen.append(box[0].state))
    for work in (lambda j: {}, lambda j: 1 / 0):
        go.clear()
        box[:] = [reg.submit("x", "y", lambda j, w=work: (go.wait(5), w(j))[1])]
        go.set()
        end = time.time() + 5
        while box[0].state == "running" and time.time() < end:
            time.sleep(0.01)
    assert seen == ["running", "running"] and box[0].state == "failed"


def test_an_audit_from_before_a_change_is_not_kept(monkeypatch):
    from ha_control import config as cfg, security
    c = cfg.Cluster(primary="a", nodes=[cfg.Node(name="a", host="10.0.0.1", port=5432)])
    security.forget()
    answers = iter(["old", "new"])

    def look(node):
        word = next(answers)
        if word == "old":
            security.forget()       # a fix ends while the audit is under way
        return [{"id": word}]
    monkeypatch.setattr(security, "client_tls_findings", lambda cluster: [])
    monkeypatch.setattr(security, "audit_node", look)
    assert security.audit(c) == [{"id": "old"}]
    assert security.audit(c) == [{"id": "new"}] == security.audit(c)
    security.forget()
