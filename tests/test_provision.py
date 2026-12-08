"""Provisioning: the plan, the scripts, the secrets and the stop-on-failure."""
from __future__ import annotations

import base64
import hashlib
import hmac
import subprocess

import pytest

from ha_control import config as cfg
from ha_control import pki
from ha_control import provision as pv
from ha_control import transport as t


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("HA_CONTROL_PKI_DIR", str(tmp_path / "pki"))
    monkeypatch.setenv("HA_CONTROL_PGPASSFILE", str(tmp_path / "pgpass"))
    pki.CA().init()
    return tmp_path


def _cluster(**node_kw):
    kw = dict(name="db-1", host="10.0.0.1", port=5432, superuser="ha_monitor",
              admin_user="ha_admin", allowed_roles=["primary", "replica"])
    kw.update(node_kw)
    return cfg.Cluster(primary="db-1", nodes=[
        cfg.Node(**kw),
        cfg.Node(name="db-2", host="10.0.0.2", port=5432,
                 allowed_roles=["replica"]),
    ])


# ---------------------------------------------------------------------------
# SCRAM
# ---------------------------------------------------------------------------

def test_the_scram_verifier_has_the_postgres_format():
    ver = pv.scram_verifier("secret", salt=b"0123456789abcdef")
    algo, rest = ver.split("$", 1)
    iters_salt, keys = rest.split("$")
    iters, salt = iters_salt.split(":")
    stored, server = keys.split(":")
    assert algo == "SCRAM-SHA-256" and iters == "4096"
    assert base64.b64decode(salt) == b"0123456789abcdef"
    salted = hashlib.pbkdf2_hmac("sha256", b"secret", b"0123456789abcdef", 4096)
    ck = hmac.new(salted, b"Client Key", "sha256").digest()
    assert base64.b64decode(stored) == hashlib.sha256(ck).digest()
    assert base64.b64decode(server) == hmac.new(salted, b"Server Key",
                                                "sha256").digest()


def test_every_verifier_gets_its_own_salt():
    assert pv.scram_verifier("x") != pv.scram_verifier("x")


def test_generated_passwords_need_no_escaping():
    for _ in range(50):
        pw = pv.new_password()
        assert len(pw) >= 40
        assert not set(pw) & set(":\\'\" \n")


def test_the_password_sql_carries_only_verifiers():
    sql = pv._password_sql({"ha_admin": pv.scram_verifier("plain-text-pw")})
    assert "plain-text-pw" not in sql
    assert sql.startswith("ALTER ROLE ha_admin PASSWORD 'SCRAM-SHA-256$4096:")


def test_the_password_sql_refuses_an_unsafe_role():
    with pytest.raises(Exception):
        pv._password_sql({"x; DROP ROLE y": "SCRAM-SHA-256$1:a$b:c"})


# ---------------------------------------------------------------------------
# The plan
# ---------------------------------------------------------------------------

def test_a_primary_gets_every_step(env):
    p = pv.plan(_cluster(), "db-1", 17, ["10.0.0.10/32"])
    assert [s.name for s in p.steps] == [
        "preflight", "repository", "packages", "tls", "configuration",
        "restart", "roles", "verify"]
    assert p.role == "primary"


def test_a_replica_is_cloned_not_initialised(env):
    p = pv.plan(_cluster(), "db-2", 17, ["10.0.0.10/32"])
    assert p.role == "replica"
    names = [s.name for s in p.steps]
    assert names == ["preflight", "repository", "packages", "tls",
                     "primary access", "slot", "clone", "configuration",
                     "restart", "verify"]
    assert "roles" not in names
    pkgs = next(s for s in p.steps if s.name == "packages")
    assert "create_main_cluster = false" in pkgs.script
    # The pg_hba refresh runs on the primary, not on the new node.
    access = next(s for s in p.steps if s.name == "primary access")
    assert access.target.name == "db-1"
    assert "pg_reload_conf" in access.script
    # Without the replicator password saved, the operator is warned.
    assert any("provision the primary" in w for w in p.warnings)


def test_the_replication_conninfo_never_holds_a_password():
    primary = _cluster().primary_node
    ci = pv.replication_conninfo(primary, _cluster().node("db-2"))
    assert "password" not in ci
    assert "sslmode=verify-full" in ci and "user=replicator" in ci
    assert f"passfile={pv.REPL_PASSFILE}" in ci
    assert "application_name=db-2" in ci


def test_the_clone_refuses_to_overwrite_a_cluster_it_did_not_make():
    s = pv._clone_script(17, 5432, "db_2_slot", "host=x")
    assert "refusing" in s and "exit 6" in s
    assert "standby.signal" in s  # re-running on a replica is a no-op
    assert s.index("pg_createcluster") < s.index("pg_basebackup")
    assert "password" not in s.split("IFS= read -r passfile")[0]


def test_the_clone_needs_the_replicator_password(env):
    p = pv.plan(_cluster(), "db-2", 17, ["10.0.0.10/32"])
    clone = next(s for s in p.steps if s.name == "clone")
    with pytest.raises(pv.ProvisionError, match="provision the primary"):
        clone.local()


def test_the_replica_passfile_covers_every_node(env):
    from ha_control import secrets as pgpass
    c = _cluster()
    pgpass.write_entry("10.0.0.1", 5432, "replicator", "p:w\\x")
    body = pv._repl_passfile(c)
    lines = body.splitlines()
    assert lines == ["10.0.0.1:5432:*:replicator:p\\:w\\\\x",
                     "10.0.0.2:5432:*:replicator:p\\:w\\\\x"]


def test_a_failed_clone_drops_the_slot(env, monkeypatch):
    from ha_control import secrets as pgpass
    c = _cluster()
    pgpass.write_entry("10.0.0.1", 5432, "replicator", "pw")
    p = pv.plan(c, "db-2", 17, ["10.0.0.10/32"])
    p.steps = [s for s in p.steps if s.name in ("slot", "clone")]
    sql = []
    monkeypatch.setattr(t, "execute", lambda dsn, q: sql.append(q))
    monkeypatch.setattr(t, "_key_for", lambda n: None)

    def boom(*a, **k):
        raise t.SSHError("pg_basebackup failed")
    monkeypatch.setattr(t, "ssh_exec", boom)
    with pytest.raises(pv.ProvisionError, match="step 2 \\(clone\\)"):
        pv.execute(c, p, log=lambda m: None)
    assert "pg_create_physical_replication_slot" in sql[0]
    assert "pg_drop_replication_slot" in sql[-1]


def test_the_primary_cannot_be_provisioned_as_a_replica(env):
    with pytest.raises(pv.ProvisionError, match="is the primary"):
        pv.plan(_cluster(), "db-1", 17, ["10.0.0.10/32"], role="replica")


@pytest.mark.parametrize("version", [12, 13, 14, 20, "x"])
def test_unsupported_versions_are_refused(env, version):
    with pytest.raises(pv.ProvisionError):
        pv.plan(_cluster(), "db-1", version, ["10.0.0.10/32"])


def test_an_unknown_node_is_refused(env):
    with pytest.raises(pv.ProvisionError, match="not in the topology"):
        pv.plan(_cluster(), "db-9", 17, ["10.0.0.10/32"])


def test_a_container_node_is_refused(env):
    with pytest.raises(pv.ProvisionError, match="container"):
        pv.plan(_cluster(service="pg-svc"), "db-1", 17, ["10.0.0.10/32"])


def test_a_wide_open_control_network_is_refused(env):
    with pytest.raises(pv.ProvisionError):
        pv.plan(_cluster(), "db-1", 17, ["0.0.0.0/0"])


def test_provisioning_needs_a_ca(tmp_path, monkeypatch):
    monkeypatch.setenv("HA_CONTROL_PKI_DIR", str(tmp_path / "none"))
    monkeypatch.setenv("HA_CONTROL_PGPASSFILE", str(tmp_path / "pgpass"))
    with pytest.raises(pv.ProvisionError, match="init-ca"):
        pv.plan(_cluster(), "db-1", 17, ["10.0.0.10/32"])


def test_a_primary_needs_a_writable_pgpass(env, monkeypatch):
    monkeypatch.setattr(pv.pgpass, "writable", lambda: False)
    with pytest.raises(pv.ProvisionError, match="pgpass"):
        pv.plan(_cluster(), "db-1", 17, ["10.0.0.10/32"])


def test_the_plan_tells_you_to_use_the_least_privilege_roles(env):
    p = pv.plan(_cluster(superuser="postgres", admin_user=None), "db-1", 17,
                ["10.0.0.10/32"])
    assert any("ha_monitor" in w for w in p.warnings)


# ---------------------------------------------------------------------------
# The scripts
# ---------------------------------------------------------------------------

def test_the_repository_key_is_checked_against_the_pinned_fingerprint():
    s = pv._repo_script(pv.PGDG_FINGERPRINT)
    assert pv.PGDG_FINGERPRINT in s
    assert "--proto '=https'" in s
    assert "exit 4" in s
    # The keyring is only installed after the comparison.
    assert s.index("!= ") < s.index(f"install -m 0644 \"$tmp\" {pv.PGDG_KEYRING}")
    assert f"Signed-By: {pv.PGDG_KEYRING}" in s


def test_the_repository_script_refuses_a_different_key(tmp_path):
    """Run the comparison itself with a fake gpg that reports another key."""
    fake = tmp_path / "bin"
    fake.mkdir()
    (fake / "gpg").write_text("#!/bin/sh\necho 'fpr:::::::::DEADBEEF:'\n")
    (fake / "gpg").chmod(0o755)
    snippet = (
        f'PATH={fake}:$PATH\ntmp=$(mktemp)\n'
        "fpr=$(gpg --show-keys --with-colons \"$tmp\" 2>/dev/null "
        "| awk -F: '/^fpr:/ {print $10; exit}')\n"
        f'if [ "$fpr" != {pv.PGDG_FINGERPRINT} ]; then echo refused; exit 4; fi\n'
        "echo trusted\n")
    r = subprocess.run(["sh", "-c", snippet], capture_output=True, text=True)
    assert r.returncode == 4 and "refused" in r.stdout


def test_a_primary_cluster_is_created_with_checksums():
    s = pv._packages_script(17, True)
    assert "create_main_cluster = true" in s
    assert "--data-checksums" in s and "--auth-host=scram-sha-256" in s


def test_secrets_go_through_stdin_not_the_command(env):
    p = pv.plan(_cluster(), "db-1", 17, ["10.0.0.10/32"])
    script, stdin = next(s for s in p.steps if s.name == "tls").local()
    key = (env / "pki" / "nodes" / "db-1.key").read_text()
    assert "PRIVATE KEY" not in script
    assert base64.b64encode(key.encode()).decode() in stdin
    assert "umask 077" in script
    assert "chmod 0600 /etc/postgresql-tls/server.key.tmp" in script


def test_the_role_passwords_never_reach_the_server_and_land_in_pgpass(env):
    p = pv.plan(_cluster(), "db-1", 17, ["10.0.0.10/32"])
    script, stdin, after = next(s for s in p.steps if s.name == "roles").local()
    after()
    lines = (env / "pgpass").read_text().splitlines()
    assert {ln.split(":")[0] for ln in lines} == {"10.0.0.1", "10.0.0.2"}
    for ln in lines:
        pw = ln.split(":", 4)[4]
        assert pw not in stdin and pw not in script
    assert stdin.count("SCRAM-SHA-256$") == 3
    assert (env / "pgpass").stat().st_mode & 0o077 == 0


def test_the_configuration_hardens_the_server(env):
    conf = pv.render_conf(_cluster().nodes[0], 17)
    for want in ("ssl = on", "ssl_min_protocol_version = 'TLSv1.2'",
                 "password_encryption = 'scram-sha-256'", "wal_log_hints = on",
                 "listen_addresses = 'localhost,10.0.0.1'", "log_connections = on"):
        assert want in conf
    assert "'*'" not in conf


def test_the_hba_lets_the_control_plane_roles_in(env):
    p = pv.plan(_cluster(superuser="postgres", admin_user=None), "db-1", 17,
                ["10.0.0.10/32"])
    step = next(s for s in p.steps if s.name == "configuration")
    hba = base64.b64decode(step.stdin.splitlines()[1]).decode()
    line = next(ln for ln in hba.splitlines() if "10.0.0.10/32" in ln)
    assert "ha_admin" in line and "ha_monitor" in line


# ---------------------------------------------------------------------------
# Running it
# ---------------------------------------------------------------------------

def test_execute_stops_at_the_first_failure_and_says_where(env, monkeypatch):
    ran = []

    def ssh(host, command, user="root", key=None, timeout=60, input=None, **k):
        ran.append(command)
        if "apt.postgresql.org" in command:
            raise t.SSHError("fingerprint mismatch")
        return t.SSHResult("ok", "", 0)
    monkeypatch.setattr(t, "ssh_exec", ssh)
    monkeypatch.setattr(t, "_key_for", lambda n: None)
    c = _cluster()
    p = pv.plan(c, "db-1", 17, ["10.0.0.10/32"])
    with pytest.raises(pv.ProvisionError) as exc:
        pv.execute(c, p, log=lambda m: None)
    msg = str(exc.value)
    assert "step 2 (repository)" in msg and "preflight completed" in msg.replace(
        "Steps preflight completed", "preflight completed")
    assert len(ran) == 2  # nothing after the failure ran
