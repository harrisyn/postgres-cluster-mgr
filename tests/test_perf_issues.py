"""One row per problem, and how long queries took over time."""
from __future__ import annotations

import time

import pytest

from ha_control import history, issues, perf, sqltext, store

DONE = ("WITH done AS ( SELECT sr.uuid, sr.created_at, MIN(COALESCE(dr.approved_at, "
        "dr.issued)) AS issued_at FROM diagnostic_reports dr JOIN service_requests sr "
        "ON sr.id = dr.request_id WHERE {} GROUP BY sr.uuid ) ")


def same(a, b, part=1):
    return issues.keys(sqltext.scrub(a, 4000))[part] == issues.keys(sqltext.scrub(b, 4000))[part]


@pytest.mark.parametrize("a, b", [
    ("select * from t where id in ($1, $2)", "SELECT *  FROM t WHERE id IN ($1,$2,$3,$4)"),
    ("select * from t where id = $1::integer", 'select * from "t" where id = $4'),
    ("select * from t where at > $1::timestamp with time zone and b = $2",
     "select * from t where at > $1 and b=5"),
    ("select a from t where x = 'Ann'", "select a from t where x = $1 -- hi"),
    ("insert into t (a, b) values ($1, $2)", "insert into t (a, b) values ($1, $2), ($3, $4)"),
    ("select * from t where a = any($1::int[]) and c = $2::numeric(10, 2)",
     "select * from t where a = any($1) and c = $2"),
])
def test_the_values_do_not_make_it_another_statement(a, b):
    assert same(a, b, 0)


@pytest.mark.parametrize("a, b", [
    # Another list of columns, order and page of the same rows.
    ("select a, b from t where x = $1 order by a limit $2", "select count(*) from t where x = $1"),
    # Parts of one dashboard, on the same first block.
    (DONE.format("dr.status = $1") + "SELECT avg(issued_at - created_at) FROM done",
     DONE.format("dr.status = $1 AND sr.kind = $2") + "SELECT date_trunc($3, created_at), count(*) "
     "FROM done GROUP BY 1"),
    ("update t set a = $1 where pk = $2", "update t set b = $1, c = $2 where pk = $3 returning pk"),
    ("insert into t (a) values ($1)", "insert into t (a, b) values ($1, $2)"),
])
def test_the_same_work_is_one_problem(a, b):
    assert not same(a, b, 0) and same(a, b)


@pytest.mark.parametrize("a, b", [
    ("select * from t where a = $1", "select * from t where b = $1"),
    ("select * from t where a = $1", "select * from u where a = $1"),
    ("select * from t where a = $1", "update t set b = $2 where a = $1"),
    ("select * from t where a = $1 and b = $2", "select * from t where a = $1"),
    # A small shared block says nothing about the work of the rest.
    ("with me as (select id from users where id = $1) select * from big, me where x = me.id",
     "with me as (select id from users where id = $1) select * from other, me where y = me.id"),
    ("select a from t union select a from u", "select a from t union select a from v"),
])
def test_different_work_stays_apart(a, b):
    assert not same(a, b)


@pytest.mark.parametrize("odd", ["", "(", ")", "with", "with a as", "select", "values (", "::",
                                 "select $1::", "with x as (select 1", "update", "select from",
                                 "insert into", "select 'open", "((((select 1"])
def test_odd_text_is_never_fatal(odd):
    assert len(issues.keys(sqltext.scrub(odd))) == 2
    issues.headline(odd)


def _row(qid, query, calls, ms, **kw):
    return {"qid": qid, "db": "shop", "query": query, "calls": calls, "total_ms": ms,
            "rows": calls, "hit": 9, "read": 1, "logins": ["app"], "nodes": ["n1"]} | kw


def test_the_versions_are_added_up_and_told_apart():
    rows = [_row("1", DONE.format("dr.status = $1") + "SELECT avg(x) FROM done", 10, 8000.0),
            _row("2", DONE.format("dr.status = $1") + "SELECT count(*) FROM done", 30, 3000.0,
                 nodes=["n2"]),
            _row("3", "select * from t where id = $1", 5, 100.0)]
    first, second = issues.group(rows)
    assert (first["calls"], first["total_ms"], first["mean_ms"]) == (40, 11000.0, 275.0)
    assert first["slowest_ms"] == 800.0 and first["qids"] == ["1", "2"]
    seen = issues.view(first, 11100.0)
    assert seen["version_count"] == 2 and seen["nodes"] == ["n1", "n2"]
    assert [v["part"].endswith(e) for v, e in
            zip(seen["versions"], ["avg(x) FROM done", "count(*) FROM done"])] == [True, True]
    assert "diagnostic_reports" in seen["title"] and "COALESCE" not in seen["title"]
    assert issues.view(second, 11100.0)["versions"] == []


def test_no_value_reaches_the_browser():
    x, = issues.group([_row("1", "select a from t where n = 'Ann'", 1, 1.0),
                       _row("2", "select b from t where n = 'Smith'", 1, 1.0)])
    assert not {"Ann", "Smith"} & set(str(issues.view(x, 2.0)).replace("'", " ").split())


# -- over time ----------------------------------------------------------------

NOW = int(time.time()) // 3600 * 3600 + 1800


@pytest.fixture()
def col(tmp_path):
    st = store.Store(tmp_path / "cluster.db.enc", "a long enough store key")
    c = perf.Collector(lambda: None, db=history.SealedDB("x.db.enc", history.PERF_SCHEMA, st))

    def fill(conn):
        for h in range(72):
            hour = NOW // 3600 - h
            slow = 900.0 if h < 24 else 100.0
            conn.execute("INSERT INTO query_hour VALUES (?, 'a', 'shop', 10, ?, 10)",
                         (hour, slow * 10))
            if h < 3:
                conn.execute("INSERT INTO query_hour VALUES (?, 'b', 'shop', 1, 5, 1)", (hour,))
        conn.execute("INSERT INTO query_text VALUES ('a', 'shop', 'select a from t where x = $1')")
        conn.execute("INSERT INTO query_text VALUES ('b', 'shop', 'select 1 from new_one')")
        for i in range(72 * 12):
            # One bad look, yesterday at noon.
            ms = 5000.0 if i == 200 else 50.0
            conn.execute("INSERT INTO db_point VALUES (?, 'shop', 1, 10, ?, 1, 1, 1)",
                         (NOW - i * 300, ms))
    c.db.write(fill)
    return c


def test_a_short_peak_is_not_lost_in_a_long_period(col):
    out = col.timeline("shop", NOW - 3 * 86400, NOW, now=NOW)
    assert len(out["points"]) <= 301
    assert max(p["peak_ms"] for p in out["points"]) == 500.0
    assert sum(p["calls"] for p in out["points"]) == 72 * 12 * 10


def test_a_query_is_compared_with_the_period_before(col):
    out = col.timeline("shop", NOW - 86400 + 1800, NOW, now=NOW)
    by = {x["title"]: x for x in out["queries"]}
    old = by["select a from t where x = $1"]
    assert (old["mean_ms"], old["before_ms"], old["is_new"]) == (900.0, 100.0, False)
    assert by["select ? from new_one"]["is_new"]
    # Nothing is new when there is nothing to compare with.
    out = col.timeline("shop", NOW - 60 * 3600, NOW, now=NOW)
    assert not any(x["is_new"] or x["before_ms"] for x in out["queries"])


def test_one_query_over_time(col):
    iid = issues.id_of("shop", "select zzz from t where x = $9")
    out = col.timeline("shop", NOW - 6 * 3600, NOW, iid, now=NOW)
    assert len(out["points"]) == 7 and {p["mean_ms"] for p in out["points"]} == {900.0}
    assert col.timeline("shop", NOW - 6 * 3600, NOW, "nope", now=NOW)["points"] == []


def test_the_route_checks_what_it_is_given(client, cluster_file, fake_cluster, col):
    assert client.get("/api/perf/timeline?range=24h")[0] == 401
    client.login()
    assert client.get("/api/perf/timeline?range=24h")[0] in (200, 409)


@pytest.fixture()
def with_history(server, col):
    import gc
    from ha_control.api import Server
    for s in [x for x in gc.get_objects() if isinstance(x, Server)]:
        s.perf = col
    return col


@pytest.mark.parametrize("q", ["", "range=9y", "from=1", "from=a&to=b", "from=nan&to=inf",
                               "from=9&to=3", "from=-inf&to=5"])
def test_an_odd_period_is_refused(client, cluster_file, fake_cluster, with_history, q):
    client.login()
    assert client.get(f"/api/perf/timeline?db=shop&{q}")[0] == 400


def test_a_period_is_answered_from_the_history(client, cluster_file, fake_cluster, with_history):
    client.login()
    status, body = client.get("/api/perf/timeline?db=shop&range=24h")
    assert status == 200 and body["queries"] and body["points"]
    status, body = client.get("/api/perf/timeline?db=' or 1=1 --&range=24h".replace(" ", "%20"))
    assert status == 200 and body["queries"] == []
