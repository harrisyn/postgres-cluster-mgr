"""Backups, zero-loss replication, removing a server, and their alerts."""
from __future__ import annotations

import json
import subprocess
import time

import pytest

from ha_control import backup, history, monitor, removal, syncrep, vault
from ha_control import config as cfg
from ha_control import perf
from ha_control import transport as t

S3 = {"type": "s3", "bucket": "pg-backups", "region": "eu-1",
      "endpoint": "https://s3.example.com/", "path": "/app"}


@pytest.fixture()
def cluster(cluster_file):
    return cfg.load_yaml(cluster_file)


@pytest.fixture()
def store(tmp_path, monkeypatch):
    from ha_control import store as store_mod
    monkeypatch.setenv("HA_CONTROL_STORE", str(tmp_path / "c.db.enc"))
    monkeypatch.setenv("HA_CONTROL_STORE_KEY", "a long enough store key")
    return store_mod.get_store()


# -- settings and secrets ---------------------------------------------------

def test_the_settings_are_cleaned_up_and_given_defaults():
    s = backup.check_settings(S3)
    assert s["endpoint"] == "s3.example.com"
    assert (s["keep_days"], s["hour"], s["full_every"], s["test_every"]) == (14, 2, 7, 7)


@pytest.mark.parametrize("change", [
    {"bucket": "x\nrepo1-cipher-type=none"}, {"endpoint": "http://s3.example.com"},
    {"endpoint": "a b"}, {"path": "/a/../etc"}, {"path": "/a;rm"}, {"region": "$(id)"},
    {"type": "ftp"}, {"keep_days": 0}, {"hour": "25"},
    {"type": "folder", "path": "/etc/cron.d"}, {"type": "folder", "path": "/backups"},
])
def test_a_setting_that_could_reach_a_shell_or_the_config_is_refused(change):
    with pytest.raises(backup.BackupError):
        backup.check_settings(S3 | change)


def test_the_passphrase_can_not_be_replaced_while_backups_need_it(store):
    keys = {"access_key": "AK", "secret_key": "SK"}
    with pytest.raises(backup.BackupError):
        backup.save_secrets(keys, "s3")                 # no passphrase yet
    backup.save_secrets(keys | {"passphrase": "one-long-enough-phrase"}, "s3")
    backup.save_secrets({}, "s3")                       # blank keeps them
    with pytest.raises(backup.BackupError):
        backup.save_secrets({"passphrase": "another-long-enough-one"}, "s3")
    assert vault.get_text(backup.CIPHER) == "one-long-enough-phrase"


def test_no_secret_reaches_a_command_line_or_the_topology(store, cluster, monkeypatch):
    seen = []
    monkeypatch.setattr(perf, "_rows", lambda *a, **k: [
        {"name": "archive_mode", "setting": "off"},
        {"name": "archive_command", "setting": "(disabled)"},
        {"name": "data_directory", "setting": "/var/lib/postgresql/17/main"}])
    monkeypatch.setattr(backup, "run_on", lambda node, script, stdin=None, timeout=0:
                        seen.append((script, stdin)) or "ok")
    backup.save_secrets({"passphrase": "one-long-enough-phrase", "access_key": "AKID",
                         "secret_key": "TOPSECRET"}, "s3")
    s = backup.check_settings(S3)
    plan = backup.plan_enable(cluster, s)
    for step in plan.steps:
        if step.name.startswith("storage"):
            step.local()
    scripts = " ".join(x for x, _ in seen)
    assert "TOPSECRET" not in scripts and "one-long-enough" not in scripts
    assert all("TOPSECRET" in conf and "repo1-cipher-type=aes-256-cbc" in conf
               for _, conf in seen)
    assert "TOPSECRET" not in json.dumps(s)
    # Replicas restart before the primary.
    ships = [x.name for x in plan.steps if x.name.startswith("ship")]
    assert ships[-1].endswith(cluster.primary)


def test_an_existing_archive_is_never_taken_over(store, cluster, monkeypatch):
    monkeypatch.setattr(perf, "_rows", lambda *a, **k: [
        {"name": "archive_mode", "setting": "on"},
        {"name": "archive_command", "setting": "wal-g wal-push %p"},
        {"name": "data_directory", "setting": "/d"}])
    with pytest.raises(backup.BackupError, match="already ships"):
        backup.plan_enable(cluster, backup.check_settings(S3))


@pytest.mark.parametrize("state,push,code,at_most", [
    ("ready", "exit 0", 0, 1), ("ready", "exit 7", 7, 1), ("ready", "sleep 3", 0, 5),
    ("stopping", "exit 0", 0, 1), ("stopping", "exit 7", 7, 1),
    ("stopping", "trap 'exit 63' TERM; sleep 60 >/dev/null 2>&1 & wait", 143, 6),
])
def test_unreachable_storage_does_not_keep_a_server_from_stopping(
        cluster, tmp_path, monkeypatch, state, push, code, at_most):
    monkeypatch.setattr(backup, "STOP_WAIT", 1)
    (tmp_path / "pgbackrest").write_text(f"#!/bin/sh\n{push}\n")
    (tmp_path / "pgbackrest").chmod(0o755)
    (tmp_path / "postmaster.pid").write_text(f"1\n/d\n{state}  \n")
    cmd = backup.archive_command(cluster.primary_node).replace("%p", "pg_wal/1")
    began = time.monotonic()
    r = subprocess.run(["sh", "-c", cmd], cwd=tmp_path, timeout=30, capture_output=True,
                       env={"PATH": f"{tmp_path}:/usr/bin:/bin"})
    assert r.returncode == code, r.stderr
    assert time.monotonic() - began < at_most


# -- the schedule -----------------------------------------------------------

DAY = 86400
NOON = 1_800_000_000 // DAY * DAY + 12 * 3600


def _b(kind, at):
    return {"type": kind, "at": at, "bytes": 1, "label": "x", "error": False}


@pytest.mark.parametrize("have,want", [
    ([], "full"),
    ([_b("diff", NOON)], "full"),
    ([_b("full", NOON - DAY)], "diff"),
    ([_b("full", NOON - 9 * 3600)], None),              # 03:00 today, after the slot
    ([_b("full", NOON - 7 * DAY), _b("diff", NOON - DAY)], "full"),
    ([_b("full", NOON - 8 * DAY), _b("full", NOON - 3600)], None),
])
def test_which_backup_is_due(have, want):
    assert backup.due({"hour": 2, "full_every": 7}, have, NOON) == want


@pytest.fixture()
def scheduler(store, cluster, monkeypatch):
    cluster.backup = {"enabled": True, "hour": 2, "full_every": 7, "test_every": 7}
    world = {"backups": [], "ran": [], "tests": 0, "fail": None}

    def run(node, kind):
        if world["fail"]:
            raise backup.BackupError(world["fail"])
        world["ran"].append(kind)
        world["backups"].insert(0, _b(kind, world["now"]))

    def test(cluster, backups):
        world["tests"] += 1
        return {"node": "standby-1", "databases": ["app"], "missing": [], "seconds": 1,
                "backup": "x"}
    monkeypatch.setattr(backup, "run_backup", run)
    monkeypatch.setattr(backup, "run_test", test)
    monkeypatch.setattr(backup, "info", lambda n: {
        "backups": list(world["backups"]), "problem": None})
    world["now"] = NOON
    world["s"] = backup.Scheduler(lambda: cluster, clock=lambda: world["now"])
    return world


def test_a_week_of_backups_and_tests(scheduler):
    for _ in range(8 * 24):
        scheduler["s"].tick()
        scheduler["now"] += 3600
    assert scheduler["ran"] == ["full"] + ["diff"] * 6 + ["full"] + ["diff"]
    assert scheduler["tests"] == 2


def test_a_failure_waits_an_hour_and_is_remembered(scheduler):
    scheduler["fail"] = "the bucket is gone"
    s = scheduler["s"]
    s.tick()
    assert "bucket is gone" in s.error and s.running is None
    scheduler["fail"] = None
    s.tick()
    assert scheduler["ran"] == []
    scheduler["now"] += 3601
    s.tick()
    assert scheduler["ran"] == ["full"] and s.error is None


def test_a_failed_restore_test_survives_a_restart(scheduler, monkeypatch):
    def bad(*a):
        raise backup.BackupError("it did not start")
    monkeypatch.setattr(backup, "run_test", bad)
    scheduler["s"].tick()
    again = backup.Scheduler(lambda: None, db=history.backup_db())
    assert again.note("test")["ok"] is False


def test_the_list_of_backups_is_read():
    raw = json.dumps([{"name": "ha-control", "status": {"code": 0}, "backup": [{
        "label": "F1", "type": "full", "timestamp": {"start": 10, "stop": 40},
        "info": {"size": 5, "repository": {"delta": 2}}}]}])
    b, = backup.parse_info(raw)["backups"]
    assert (b["at"], b["seconds"], b["bytes"]) == (40, 30, 5)
    assert backup.parse_info("[]")["backups"] == []
    broken = json.dumps([{"name": "ha-control", "status": {"code": 3, "message": "no key"}}])
    assert backup.parse_info(broken)["problem"] == "no key"


# -- alerts -----------------------------------------------------------------

def _sample(**kw):
    s = monitor.Sample(at=1000 * 3600.0, primary="p", expected=["r"])
    s.nodes = {"p": {"reachable": True, "writable": True, "sync": ""},
               "r": {"reachable": True, "writable": False, "sync": ""}}
    s.replication = {"r": {"state": "streaming", "lag_bytes": 0, "lag_seconds": 0}}
    for k, val in kw.items():
        setattr(s, k, val)
    return {a.id: a.severity for a in monitor.evaluate(s, monitor.Thresholds())}


def test_backup_alerts():
    hour = 3600.0
    ok = {"enabled": True, "last": 990 * hour, "test": {"ok": True}}
    assert _sample(backup=ok) == {}
    assert _sample(backup=None) == {}
    assert _sample(backup=ok | {"last": 960 * hour}) == {"backup-old": "warning"}
    assert _sample(backup=ok | {"last": 900 * hour}) == {"backup-old": "critical"}
    assert _sample(backup=ok | {"last": 900 * hour, "running": True}) == {}
    assert _sample(backup=ok | {"last": None, "since": 999 * hour}) == {}
    assert _sample(backup=ok | {"archive_failing": True}) == {"backup-archive": "critical"}
    assert _sample(backup=ok | {"test": {"ok": False, "error": "x"}}) == {
        "backup-test": "critical"}


def test_read_copy_alerts():
    assert _sample(copies={"c": {"problems": [], "lag_bytes": 10}}) == {}
    assert _sample(copies={"c": {"problems": ["app: stopped"], "lag_bytes": 0}}) == {
        "copy:c": "warning"}
    assert _sample(copies={"c": {"problems": [], "lag_bytes": 1 << 40}}) == {
        "copy:c": "warning"}
    assert _sample(copies={"c": {"problems": [], "lag_bytes": 1 << 40,
                                 "copying": True}}) == {}


# -- email ------------------------------------------------------------------

class FakeSMTP:
    def __init__(self):
        self.sent = []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def login(self, user, password):
        self.user = user

    def send_message(self, m):
        self.sent.append(m)


def test_an_alert_is_sent_by_email_and_can_not_add_headers():
    box = FakeSMTP()
    e = monitor.Email("smtp.example.com", 587, "ha@example.com", ["ops@example.com"],
                      "ha@example.com", "pw", connect=lambda: box)
    assert e.send({"event": "firing", "at": "now", "alert": {
        "title": "down\r\nBcc: someone@example.com", "detail": "it is"}})
    m, = box.sent
    assert m["Bcc"] is None and m["Subject"].startswith("[HA Control] Problem: down")


def test_email_needs_tls(monkeypatch):
    class Plain:
        def __init__(self, *a, **k):
            pass

        def starttls(self, context):
            raise monitor.smtplib.SMTPNotSupportedError("no STARTTLS")

        def close(self):
            pass

        def login(self, *a):
            raise AssertionError("signed in without TLS")
    monkeypatch.setattr(monitor.smtplib, "SMTP", Plain)
    e = monitor.Email("smtp.example.com", 587, "a@example.com", ["b@example.com"], "u", "p")
    assert e.send({"event": "test"}, attempts=1) is False
    assert "STARTTLS" in e.last_error


def test_one_broken_target_does_not_stop_the_other():
    class T:
        def __init__(self, ok):
            self.ok, self.n = ok, 0

        def send(self, payload, attempts=3):
            self.n += 1
            return self.ok
    a, b = T(False), T(True)
    assert monitor.Fanout([a, b]).send({}) is False
    assert (a.n, b.n) == (1, 1)


# -- zero-loss replication --------------------------------------------------

def _live(primary="", replica="", state="streaming", writer="primary-1"):
    s = monitor.Sample(at=1.0)
    s.nodes = {n: {"reachable": True, "writable": n == writer, "sync": x}
               for n, x in (("primary-1", primary), ("standby-1", replica))}
    s.replication = {"standby-1": {"state": state}} if state else {}
    return s


def test_writes_wait_for_a_standby_only_while_there_is_one(cluster):
    calls = []

    def put(node, value):
        calls.append((node.name, value))
    name = 'ANY 1 ("standby-1")'
    syncrep.apply(cluster, _live(primary="operator's own"), setter=put)
    assert calls == []                                  # never turned on: hands off
    cluster.sync = {"enabled": True}
    syncrep.apply(cluster, _live(), setter=put)
    syncrep.apply(cluster, _live(primary=name), setter=put)
    syncrep.apply(cluster, _live(primary=name, state=None), setter=put)
    assert calls == [("primary-1", name), ("primary-1", "")]


def test_a_server_that_is_not_the_primary_never_waits(cluster):
    calls = []
    cluster.sync = {"enabled": True}
    syncrep.apply(cluster, _live(primary='ANY 1 ("standby-1")', replica="old"),
                  setter=lambda n, val: calls.append((n.name, val)))
    assert calls == [("standby-1", "")]
    # In the middle of a switch nothing is touched.
    assert syncrep.wanted(cluster, _live(writer="standby-1")) == {}


# -- removing a server ------------------------------------------------------

@pytest.fixture()
def servers(monkeypatch):
    """A primary whose standby uses a slot with a name that is not ours."""
    def query(dsn, sql, **kw):
        if "pg_is_in_recovery" in sql:
            return t.SQLResult([], [["t" if "10.1.0.3" in dsn else "f"]])
        if "pg_replication_slots" in sql:
            return t.SQLResult([], [["legacy_slot", "f", ""], ["other", "f", ""]])
        return t.SQLResult([], [["legacy_slot"]])
    monkeypatch.setattr(t, "query", query)
    monkeypatch.setattr(t, "try_query", query)
    monkeypatch.setattr(perf, "_ssh_ok", lambda n: True)


def test_removing_a_server_frees_the_slot_it_really_uses(cluster, servers, monkeypatch):
    ran, order = [], []
    monkeypatch.setattr(perf, "run_super", lambda n, db, sql, **k: ran.append((n.name, sql)))
    monkeypatch.setattr(removal, "run_on", lambda n, s: order.append("stop") or "stopped")
    monkeypatch.setattr(removal.pgdog, "is_managed", lambda c: False)

    def save(fn):
        order.append("save")
        fn(cluster)
        return cluster
    p = removal.plan(cluster, "standby-1", save)
    assert any("pgdog.toml" in w for w in p.warnings)
    assert any("last standby" in w for w in p.warnings)
    perf.execute(p, log=lambda m: None)
    assert order == ["save", "stop"] and not cluster.has_node("standby-1")
    (where, sql), = ran
    assert where == "primary-1" and "'legacy_slot'" in sql and "other" not in sql


def test_the_primary_is_never_removed(cluster, servers):
    with pytest.raises(removal.RemovalError):
        removal.plan(cluster, "primary-1", lambda fn: cluster)


def test_nothing_is_removed_while_the_primary_is_in_doubt(cluster, servers, monkeypatch):
    monkeypatch.setattr(t, "try_query", lambda *a, **k: None)
    with pytest.raises(removal.RemovalError, match="does not answer"):
        removal.plan(cluster, "standby-1", lambda fn: cluster)


# -- the routes -------------------------------------------------------------

def test_the_routes_are_guarded(client, cluster_file, fake_cluster):
    posts = ["/api/backup/plan", "/api/backup", "/api/backup/run",
             "/api/replication/sync-mode", "/api/removal/plan", "/api/removal"]
    for path in ("/api/backup", "/api/replication/sync-mode"):
        assert client.get(path)[0] == 401
    client.login()
    client.csrf = "wrong"
    for path in posts:
        assert client.post(path, {})[1]["code"] == "bad_csrf", path


def test_read_only_refuses(read_only_client, cluster_file, fake_cluster):
    read_only_client.login()
    for path in ("/api/backup", "/api/backup/run", "/api/replication/sync-mode",
                 "/api/removal"):
        assert read_only_client.post(path, {})[0] == 403, path


def test_the_backup_page_never_shows_a_secret(client, cluster_file, fake_cluster, store):
    vault.put(backup.CIPHER, "one-long-enough-phrase")
    client.login()
    status, body = client.get("/api/backup")
    assert status == 200 and body["new_passphrase"] is False
    assert "one-long" not in json.dumps(body)


def test_the_topology_keeps_the_new_settings(store, cluster, tmp_path):
    cluster.backup, cluster.sync = {"enabled": True, "hour": 3}, {"enabled": True}
    store.save(cluster)
    got = store.load()
    assert (got.backup["hour"], got.sync) == (3, {"enabled": True})
