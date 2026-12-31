"""The Performance page: what is hidden, what is advised, who may act."""
from __future__ import annotations

import time

import pytest

from ha_control import advisor, history, perf, sqltext
from ha_control import provision as pv
from ha_control.api import ActivityLog


# -- hiding values ----------------------------------------------------------

@pytest.mark.parametrize("sql", [
    "select * from p where name = 'Ann Smith'",
    "select 'x''Ann Smith' from p",
    "select E'it\\'s Ann Smith' from p",
    "select 'it\\'s Ann Smith' from p",
    "select $$Ann Smith$$, $t$Ann Smith$t$",
    "select 1 -- Ann Smith",
    "select 1 /* a /* Ann Smith */ b */ + 2",
    "select 'Ann Smith",             # cut off by track_activity_query_size
    "select $q$Ann Smith",
    "select 1 /* Ann Smith",
    "select U&'Ann Smith', B'1', N'Ann Smith'",
])
def test_no_value_survives_the_scrub(sql):
    out = sqltext.scrub(sql)
    assert "Ann" not in out and "Smith" not in out


def test_the_scrub_keeps_the_shape_of_the_query():
    assert sqltext.scrub('select "Name" from t where id = $1 and n = 42') == \
        'select "Name" from t where id = $1 and n = ?'


# -- advice -----------------------------------------------------------------

def _facts(**over):
    def table(oid, name, rows, columns, **kw):
        return {"oid": oid, "schema": "public", "name": name, "relkind": "r",
                "rows": rows, "is_partition": False, "bytes": rows * 100,
                "index_bytes": 0, "seq_scan": 500, "idx_scan": 0,
                "inserts": rows, "updates": 0, "deletes": 0, "live": rows,
                "dead": 0, "modified": 0, "last_vacuum": "2026-12-01 10:00",
                "last_analyze": "2026-12-01 10:00", "xid_age": 1000,
                "columns": {c: {"type": t, "category": "D" if "time" in t else "N"}
                            for c, t in columns.items()}} | kw
    f = {
        "tables": {1: table(1, "orders", 500_000, {
            "id": "int8", "customer_id": "int4", "created_at": "timestamptz"})},
        "indexes": {1: [_ix("orders_pkey", ["id"], primary=True, unique=True)]},
        "column_stats": {1: {
            "id": {"n_distinct": -1, "null_frac": 0, "avg_width": 8},
            "customer_id": {"n_distinct": 50_000, "null_frac": 0, "avg_width": 4},
            "created_at": {"n_distinct": -1, "null_frac": 0, "avg_width": 8}}},
        "queries": [{"qid": "1", "db": "shop", "calls": 900, "mean_ms": 80.0,
                     "total_ms": 72_000.0, "rows": 9000, "truncated": False,
                     "query": "select * from orders where customer_id = $1"}],
    }
    return f | over


def _ix(name, columns, **kw):
    return {"name": name, "schema": "public", "columns": columns, "am": "btree",
            "valid": True, "partial": False, "expression": False,
            "primary": False, "unique": False} | kw


def test_a_missing_index_is_found_with_the_statement_to_build_and_undo_it():
    f, = advisor.missing_indexes("shop", _facts())
    assert f.kind == "missing-index" and f.level == "now"
    assert f.sql == ['CREATE INDEX CONCURRENTLY "ha_orders_customer_id_idx" ON '
                     '"public"."orders" ("customer_id");']
    assert f.undo[0].startswith("DROP INDEX CONCURRENTLY")


@pytest.mark.parametrize("change", [
    {"indexes": {1: [_ix("c", ["customer_id", "created_at"])]}},
    {"column_stats": {}},                                # never guess
    {"queries": []},
    {"queries": [{"qid": "1", "db": "shop", "calls": 900, "mean_ms": 80.0,
                  "total_ms": 72_000.0, "rows": 1, "truncated": False,
                  "query": "select * from orders where id = $1"}]},
])
def test_no_index_is_advised_when_it_would_not_help(change):
    assert advisor.missing_indexes("shop", _facts(**change)) == []


def test_a_name_from_the_catalog_can_not_break_out_of_its_quotes():
    assert advisor.q('a"; drop table x; --') == '"a""; drop table x; --"'
    with pytest.raises(ValueError):
        advisor.q("a\nb")


def test_partitioning_is_a_guide_and_never_a_button():
    facts = _facts()
    facts["tables"][1] |= {"bytes": 200 << 30, "rows": 400_000_000}
    f, = advisor.partitioning("shop", facts)
    assert f.action is None and "PARTITION BY RANGE" in " ".join(f.sql)


# -- history ----------------------------------------------------------------

@pytest.fixture()
def sealed(tmp_path, monkeypatch):
    from ha_control import store
    st = store.Store(tmp_path / "cluster.db.enc", "a long enough store key")
    return lambda schema: history.SealedDB("x.db.enc", schema, st)


def test_the_history_is_encrypted_and_survives_a_restart(sealed, tmp_path):
    db = sealed(history.AUDIT_SCHEMA)
    log = ActivityLog(db=db)
    log.add("dana", "switch -> standby-1", "ok", "a detail")
    raw = (tmp_path / "x.db.enc").read_bytes()
    assert b"dana" not in raw and b"SQLite" not in raw
    again = ActivityLog(db=sealed(history.AUDIT_SCHEMA))
    assert again.entries()[0]["actor"] == "dana"
    assert again.page(text="STANDBY")["entries"][0]["detail"] == "a detail"
    assert again.page(text="nothing like it")["entries"] == []


def test_the_audit_log_pages_back_without_gaps(sealed):
    log = ActivityLog(db=sealed(history.AUDIT_SCHEMA))
    for i in range(7):
        log.add("dana", f"a{i}", "ok")
    first = log.page(limit=3)
    rest = log.page(before=first["next"], limit=10)
    assert [e["action"] for e in first["entries"] + rest["entries"]] == \
        [f"a{i}" for i in reversed(range(7))]
    assert rest["next"] is None


def test_an_unreadable_history_is_set_aside_not_overwritten(sealed, tmp_path):
    (tmp_path / "x.db.enc").write_bytes(b"HACTL" + b"junk" * 40)
    db = sealed(history.AUDIT_SCHEMA)
    assert db.error
    assert list(tmp_path.glob("x.db.enc.unreadable-*"))


def _collector(sealed, monkeypatch, looks):
    col = perf.Collector(lambda: None, db=sealed(history.PERF_SCHEMA))
    it = iter(looks)
    monkeypatch.setattr(perf, "_statements", lambda node, schema: next(it))
    return col


def _st(qid, calls, ms):
    return {"qid": qid, "db": "shop", "login": "app", "calls": calls,
            "total_ms": ms, "rows": calls, "query": "select 'Ann' "}


def _look(col, now):
    node = type("N", (), {"name": "n1"})()
    deltas, texts = {}, {}
    col._queries(node, "public", deltas, texts)
    col._save(now, deltas, texts, {})


def test_only_what_ran_since_the_last_look_is_counted(sealed, monkeypatch):
    now = time.time()
    col = _collector(sealed, monkeypatch, [
        [_st("1", 1000, 9000.0)],                         # the baseline
        [_st("1", 1010, 9100.0), _st("2", 3, 30.0)],      # 2 is new: all of it
        [_st("1", 4, 40.0), _st("2", 3, 30.0)]])          # 1 was reset
    for i in range(3):
        _look(col, now + i)
    rows, since = col.window("shop", "24h", now)
    assert {r["qid"]: (r["calls"], r["total_ms"]) for r in rows} == \
        {"1": (14, 140.0), "2": (3, 30.0)}
    assert since and "Ann" not in rows[0]["query"]


def test_a_statement_new_to_a_cut_off_list_is_not_counted_in_full(sealed, monkeypatch):
    monkeypatch.setattr(perf, "QUERY_LIMIT", 1)
    now = time.time()
    col = _collector(sealed, monkeypatch, [
        [_st("1", 10, 10.0)], [_st("2", 90_000, 9e6)]])
    _look(col, now)
    _look(col, now)
    assert col.window("shop", "24h", now)[0] == []


# -- the routes -------------------------------------------------------------

ROUTES = ["/api/perf/enable/plan", "/api/perf/enable", "/api/perf/plan",
          "/api/perf/apply", "/api/perf/stop"]


def test_the_routes_need_a_session_and_the_csrf_token(client, cluster_file, fake_cluster):
    for path in ["/api/perf", "/api/perf/live"]:
        assert client.get(path)[0] == 401
    for path in ROUTES:
        assert client.post(path, {})[0] == 401
    client.login()
    client.csrf = "wrong"
    for path in ROUTES:
        status, body = client.post(path, {})
        assert (status, body["code"]) == (403, "bad_csrf"), path


def test_read_only_refuses_every_change(read_only_client, cluster_file, fake_cluster):
    read_only_client.login()
    for path in ("/api/perf/enable", "/api/perf/apply", "/api/perf/stop"):
        assert read_only_client.post(path, {})[0] == 403, path


@pytest.fixture()
def planned(monkeypatch):
    ran = []
    monkeypatch.setattr(perf, "plan_enable", lambda c: pv.Plan(
        node="primary-1", host="10.1.0.3", version=0, role="query tracking",
        steps=[pv.Step("load on primary-1", "load it", local=lambda: ran.append(1) or "ok")]))
    return ran


def test_a_restart_needs_the_name_of_the_primary(client, cluster_file, fake_cluster,
                                                 planned):
    client.login()
    status, body = client.post("/api/perf/enable/plan", {})
    assert status == 200 and body["confirm"] == "primary-1"
    assert client.post("/api/perf/enable", {"confirm": "yes"})[0] == 400
    assert planned == []
    status, job = client.post("/api/perf/enable", {"confirm": "primary-1"})
    assert status == 202
    for _ in range(50):
        job = client.get(f"/api/jobs/{job['id']}")[1]
        if job["state"] != "running":
            break
        time.sleep(0.05)
    assert job["state"] == "ok" and planned == [1]
    assert job["steps"][0]["state"] == "ok"
    actions = [e["action"] for e in client.get("/api/activity")[1]["entries"]]
    assert "query tracking -> on" in actions


def test_sql_from_the_browser_is_ignored(client, cluster_file, fake_cluster, monkeypatch):
    def find(cluster, db, fid, past=None):
        raise perf.PerfError("this recommendation no longer applies")
    monkeypatch.setattr(perf, "find", find)
    client.login()
    status, body = client.post("/api/perf/apply", {
        "db": "appdb", "id": "x", "sql": ["drop table patients"]})
    assert status == 409 and "no longer applies" in body["error"]


def test_stop_checks_what_it_is_given(client, cluster_file, fake_cluster):
    client.login()
    assert client.post("/api/perf/stop", {"node": "nope", "pid": 1})[0] == 400
    status, _ = client.post("/api/perf/stop", {
        "node": "primary-1", "pid": "1); drop table x; --", "started": "1"})
    assert status in (400, 409)


# -- advice that is still true ----------------------------------------------

def _recent(**queries):
    return {"days": 7, "queries": queries}


def test_a_query_that_no_longer_runs_earns_no_index():
    facts = _facts(recent=_recent(other=(5, 50.0, time.time())))
    assert advisor.missing_indexes("shop", facts) == []
    assert [(h["columns"], h["why"]) for h in facts["held"]] == [(["customer_id"], "old")]


def test_the_numbers_are_those_of_the_last_days():
    facts = _facts(recent=_recent(**{"1": (10, 6000.0, time.time())}))
    f, = advisor.missing_indexes("shop", facts)
    assert "600 ms" in f.evidence[1] and "last 7 days" in f.evidence[1]
    # It got fast, by an index made since or by a change in the application.
    facts = _facts(recent=_recent(**{"1": (900, 9.0, time.time()),
                                     "2": (9, 9e6, time.time())}))
    facts["queries"].append(facts["queries"][0] | {"qid": "2", "query": "select 1"})
    assert advisor.missing_indexes("shop", facts) == []


def test_a_slow_query_that_hardly_counts_is_not_urgent():
    facts = _facts(recent=_recent(**{"1": (1, 900.0, time.time()),
                                     "2": (9, 9e6, time.time())}))
    facts["queries"].append(facts["queries"][0] | {"qid": "2", "query": "select 1"})
    f, = advisor.missing_indexes("shop", facts)
    assert f.level == "soon" and "less than 1%" in f.evidence[0]


def test_outdated_statistics_are_refreshed_before_any_index_is_advised():
    facts = _facts()
    facts["tables"][1]["modified"] = 400_000
    assert advisor.missing_indexes("shop", facts) == []
    assert facts["held"][0]["why"] == "statistics"
    assert [f.kind for f in advisor.upkeep("shop", facts)] == ["analyze"]


def test_a_query_that_reads_a_few_pages_does_not_read_the_table_whole():
    facts = _facts()
    facts["tables"][1]["heap_bytes"] = 50_000_000
    facts["queries"][0] |= {"hit": 900 * 40, "read": 0}
    assert advisor.missing_indexes("shop", facts) == []
    facts["queries"][0] |= {"hit": 900 * 6000}
    assert len(advisor.missing_indexes("shop", facts)) == 1


@pytest.mark.parametrize("ix, served", [
    ({"partial": True, "includes": True}, True),
    ({"valid": False, "building": True}, True),
    ({"valid": False, "building": False}, False),
    ({"partial": True, "predicate": "(deleted_at IS NULL)"}, True),
    ({"partial": True, "predicate": "((status)::text = 'void'::text)"}, False),
])
def test_an_index_that_already_serves_the_query_is_seen(ix, served):
    facts = _facts(indexes={1: [_ix("have", ["customer_id"], **ix)]})
    facts["queries"][0]["query"] = \
        "select * from orders where customer_id = $1 and deleted_at is null"
    assert (advisor.missing_indexes("shop", facts) == []) is served


def _unused_facts(**over):
    ixs = [_ix(n, c, oid=o, bytes=1 << 24, scans=0, constraint=False, opclasses=[1] * len(c),
               options=[0] * len(c), replica_identity=False, building=False, definition="x")
           for o, n, c in ((10, "a", ["customer_id"]), (11, "ab", ["customer_id", "created_at"]))]
    return _facts(indexes={1: ixs}, foreign_keys=[], stats_days=90, nodes_missing=[]) | over


def test_a_new_index_is_not_called_unused():
    day = 86400
    facts = _unused_facts(index_seen={10: 0, 11: time.time() - 3 * day})
    facts["indexes"][1] = facts["indexes"][1][1:]
    assert advisor.index_waste("shop", facts) == []
    facts["index_seen"][11] = time.time() - 20 * day
    assert [f.kind for f in advisor.index_waste("shop", facts)] == ["unused-index"]


def test_the_index_that_takes_over_from_a_duplicate_is_kept():
    out = advisor.index_waste("shop", _unused_facts())
    assert [(f.kind, f.target["drop"][1]) for f in out] == [("duplicate-index", "a")]


def test_when_an_index_first_appeared_is_remembered(sealed):
    col = perf.Collector(lambda: None, db=sealed(history.PERF_SCHEMA))
    a, b, c = ({"oid": o, "name": n} for o, n in ((1, "a"), (2, "ha_t_x_idx"), (3, "c")))
    assert col.index_seen("shop", [a, b], 1000.0) == {1: 0, 2: 1000.0}
    assert col.index_seen("shop", [a, c], 2000.0) == {1: 0, 3: 2000.0}
    assert col.index_seen("shop", [a, b, c], 3000.0)[2] == 3000.0


def test_a_short_or_old_history_says_nothing_about_what_still_runs(sealed):
    now = time.time()
    col = perf.Collector(lambda: None, db=sealed(history.PERF_SCHEMA))

    def point(at):
        col.db.write(lambda c: c.execute(
            "INSERT INTO db_point VALUES (?, 'shop', 1, 1, 1, 1, 1, 1)", (int(at),)))
    col.db.write(lambda c: c.execute("INSERT INTO query_hour VALUES (?, '1', 'shop', 3, 30, 3)",
                                     (int(now // 3600) - 5,)))
    point(now - 60)
    assert col.recent("shop", now) is None              # only just started
    point(now - 5 * 86400)
    got = col.recent("shop", now)
    assert got["days"] == 5 and got["queries"]["1"][:2] == (3, 30.0)
    assert col.recent("shop", now + 6 * 3600) is None   # nobody was counting
