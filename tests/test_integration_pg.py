"""Against a real PostgreSQL: verify-full TLS and the security audit.

Runs when the PostgreSQL server binaries are installed (the GitHub
runner has them; so does a Debian or Ubuntu host with the postgresql
package). Skipped otherwise. As root, the server runs as `postgres`,
because PostgreSQL refuses to run as root.
"""
from __future__ import annotations

import glob
import os
import pwd
import shutil
import socket
import subprocess
import tempfile
from pathlib import Path

import pytest

from ha_control import config as cfg
from ha_control import pki
from ha_control import security
from ha_control import transport as t


def _bindir() -> str | None:
    found = sorted(glob.glob("/usr/lib/postgresql/*/bin/initdb")
                   + glob.glob("/usr/pgsql-*/bin/initdb"))
    if found:
        return str(Path(found[-1]).parent)
    w = shutil.which("initdb")
    return str(Path(w).parent) if w else None


BIN = _bindir()
pytestmark = pytest.mark.skipif(
    BIN is None or shutil.which("psql") is None,
    reason="the PostgreSQL server binaries are not installed",
)


HAVE_STATEMENTS = bool(BIN and glob.glob(
    f"{Path(BIN).parent}/lib/pg_stat_statements.so"))


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _as_server_user(cmd: list[str]) -> list[str]:
    if os.geteuid() != 0:
        return cmd
    try:
        pwd.getpwnam("postgres")
    except KeyError:
        pytest.skip("running as root and there is no postgres user")
    return ["runuser", "-u", "postgres", "--", *cmd]


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    # pytest's own temp root is 0700; the postgres user could not reach
    # a directory under it when the tests run as root.
    root = Path(tempfile.mkdtemp(prefix="ha-control-pg-"))
    os.chmod(root, 0o755)
    pkidir = root / "pki"
    ca = pki.CA(pkidir)
    ca.init()
    ca.issue_server("local1", ["127.0.0.1", "localhost"])
    data = root / "data"
    port = _free_port()
    if os.geteuid() == 0:
        shutil.chown(root, "postgres")
        for p in [pkidir, *pkidir.rglob("*")]:
            shutil.chown(p, "postgres")
    os.chmod(pkidir, 0o711)
    os.chmod(pkidir / "ca.crt", 0o644)

    subprocess.run(_as_server_user([f"{BIN}/initdb", "-D", str(data), "-A",
                                    "trust", "-U", "postgres"]),
                   check=True, capture_output=True)
    with open(data / "postgresql.conf", "a") as f:
        f.write(
            "ssl = on\n"
            f"ssl_cert_file = '{pkidir}/nodes/local1.crt'\n"
            f"ssl_key_file = '{pkidir}/nodes/local1.key'\n"
            f"port = {port}\n"
            f"unix_socket_directories = '{root}'\n"
            "listen_addresses = '127.0.0.1'\n"
            "password_encryption = md5\n"
            + ("shared_preload_libraries = 'pg_stat_statements'\n"
               if HAVE_STATEMENTS else "")
        )
    with open(data / "pg_hba.conf", "a") as f:
        f.write("hostssl all all 10.0.0.0/8 trust\n"
                "host all all 192.168.0.0/16 md5\n")
    subprocess.run(_as_server_user([f"{BIN}/pg_ctl", "-D", str(data), "-l",
                                    str(root / "log"), "-w", "start"]),
                   check=True, capture_output=True)
    yield {"port": port, "ca": str(pkidir / "ca.crt"), "root": root}
    subprocess.run(_as_server_user([f"{BIN}/pg_ctl", "-D", str(data), "-m",
                                    "fast", "stop"]), capture_output=True)
    shutil.rmtree(root, ignore_errors=True)


def _node(server, host="127.0.0.1", rootcert=None, sslmode="verify-full"):
    return cfg.Node(name="local1", host=host, port=server["port"],
                    superuser="postgres", admin_user="postgres",
                    sslmode=sslmode, sslrootcert=rootcert or server["ca"])


def test_verify_full_connects_with_the_issued_certificate(server):
    n = _node(server)
    r = t.query(n.dsn(), "SELECT ssl, version FROM pg_stat_ssl "
                         "WHERE pid = pg_backend_pid()")
    assert r.rows[0][0] == "t"
    assert r.rows[0][1].startswith("TLSv1.")


def test_verify_full_also_accepts_the_dns_name(server):
    n = _node(server, host="localhost")
    assert t.scalar(n.dsn(), "SELECT 1") == "1"


def test_verify_full_refuses_a_server_signed_by_another_ca(server, tmp_path):
    other = pki.CA(tmp_path / "other")
    other.init()
    n = _node(server, rootcert=str(other.cert_path))
    with pytest.raises(t.SQLError):
        t.scalar(n.dsn(), "SELECT 1")


def test_the_audit_finds_what_is_wrong_with_a_real_server(server):
    titles = {f["id"].split("-local1")[0]: f["level"]
              for f in security.audit_node(_node(server))}
    assert titles["security-pwenc"] == "high"
    assert any(k.startswith("security-hba-trust") for k in titles)
    assert any(k.startswith("security-hba-md5") for k in titles)
    assert any(k.startswith("security-hba-nossl") for k in titles)
    # The loopback rules initdb writes are not network exposure.
    for f in security.audit_node(_node(server)):
        assert "127.0.0.1" not in f["detail"] and "::1" not in f["detail"]


def test_the_generated_roles_apply_twice_and_least_privilege_holds(server):
    dsn = (f"host={server['root']} port={server['port']} user=postgres "
           "dbname=postgres")
    sql = security.roles_sql()
    for _ in range(2):  # idempotent
        subprocess.run(["psql", dsn, "-v", "ON_ERROR_STOP=1", "-q", "-f", "-"],
                       input=sql, text=True, check=True, capture_output=True)
    r = t.query(dsn, "SELECT rolname, rolsuper, rolreplication FROM pg_roles "
                     "WHERE rolname IN ('ha_monitor','ha_admin','replicator') "
                     "ORDER BY rolname")
    assert r.rows == [("ha_admin", "f", "t"), ("ha_monitor", "f", "f"),
                      ("replicator", "f", "t")]
    # The admin role can read pg_hba for the audit; the monitor cannot.
    admin = cfg.Node(name="local1", host=str(server["root"]),
                     port=server["port"], superuser="ha_admin",
                     admin_user="ha_admin", sslmode="prefer")
    ids = [f["id"] for f in security.audit_node(admin)]
    assert not any("hba-unreadable" in i for i in ids)
    monitor = cfg.Node(name="local1", host=str(server["root"]),
                       port=server["port"], superuser="ha_monitor",
                       admin_user="ha_monitor", sslmode="prefer")
    ids = [f["id"] for f in security.audit_node(monitor)]
    assert any("hba-unreadable" in i for i in ids)


def test_our_scram_verifier_matches_what_postgres_computes(server):
    """PostgreSQL hashes 'pw' itself; ours, with its salt, must be identical."""
    import base64
    from ha_control import provision
    dsn = (f"host={server['root']} port={server['port']} user=postgres "
           "dbname=postgres")
    t.execute(dsn, "SET password_encryption = 'scram-sha-256'; "
                   "DROP ROLE IF EXISTS scram_probe; "
                   "CREATE ROLE scram_probe LOGIN PASSWORD 'correct horse'")
    theirs = t.scalar(dsn, "SELECT rolpassword FROM pg_authid "
                           "WHERE rolname = 'scram_probe'")
    iters, salt = theirs.split("$")[1].split(":")
    ours = provision.scram_verifier("correct horse", int(iters),
                                    base64.b64decode(salt))
    assert ours == theirs
    # And a verifier we send is stored as is: the password never travels.
    mine = provision.scram_verifier("another one")
    t.execute(dsn, f"ALTER ROLE scram_probe PASSWORD '{mine}'")
    assert t.scalar(dsn, "SELECT rolpassword FROM pg_authid "
                         "WHERE rolname = 'scram_probe'") == mine


def test_adopt_detects_the_real_server(server):
    from ha_control import upgrade
    d = upgrade.detect(_node(server), refresh=False)
    out = subprocess.run([f"{BIN}/postgres", "--version"], capture_output=True,
                         text=True).stdout
    assert str(d.version_num // 10000) in out
    assert d.ssl == "on" and not d.in_recovery
    assert "postgres" in d.databases
    assert d.assessment.major == d.version_num // 10000
    assert d.assessment.summary().startswith(f"PostgreSQL {d.assessment.major}.")


@pytest.mark.skipif(not HAVE_STATEMENTS, reason="no pg_stat_statements")
def test_a_slow_query_is_tracked_advised_on_and_fixed(server):
    """The whole Performance page, on a real server."""
    from ha_control import perf
    node = _node(server)
    cluster = cfg.Cluster(primary="local1", nodes=[node])

    def sql(text, db="shop"):
        perf.run_super(node, db, text)
    sql("CREATE DATABASE shop;", "postgres")
    perf.execute(perf.plan_enable(cluster), log=lambda m: None)
    assert perf.tracking(cluster)["state"] == "on"
    sql("SET search_path = public; CREATE TABLE visits (id bigserial PRIMARY KEY, patient int, note text);"
        "INSERT INTO visits (patient, note) SELECT g % 20000, 'n' FROM "
        "generate_series(1, 100000) g;")
    # On its own: a session's inserts are counted when it ends, which would
    # be after an ANALYZE in the same one.
    sql("ANALYZE public.visits;")
    for i in range(30):
        t.query(node.dsn("shop"),
                f"SELECT count(*) FROM visits WHERE patient = {i} AND note <> 'Ann Smith'")
    r = perf.report(cluster, "shop")
    assert "Ann" not in str(r)
    assert any("visits" in q["query"] and q["calls"] == 30 for q in r["queries"])
    assert r["held"] == []
    f = next(x for x in r["findings"] if x["kind"] == "missing-index")
    assert '"visits" ("patient")' in f["sql"][0]
    # The free-disk check needs SSH; the build itself does not.
    plan = perf.plan_apply(cluster, perf.find(cluster, "shop", f["id"]))
    plan.steps = [s for s in plan.steps if s.name != "disk space"]
    perf.execute(plan, log=lambda m: None)
    with pytest.raises(perf.PerfError):
        perf.find(cluster, "shop", f["id"])
