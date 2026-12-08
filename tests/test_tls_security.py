"""TLS policy, the internal CA and the security audit (no server needed)."""
from __future__ import annotations

import ipaddress
import os
import stat

import pytest
from cryptography import x509

from ha_control import config as cfg
from ha_control import pki
from ha_control import security
from ha_control import validate as v


def _yaml(tmp_path, tls: str = "") -> str:
    p = tmp_path / "c.yaml"
    p.write_text(
        "primary: a\n"
        f"{tls}"
        "nodes:\n"
        "  - {name: a, host: 10.0.0.1, superuser: ha_monitor, "
        "admin_user: ha_admin, allowed_roles: [primary]}\n"
        "  - {name: b, host: 10.0.0.2, public_host: db-b.example.com, "
        "allowed_roles: [replica]}\n"
        "pooler: {name: pgdog, host: 10.0.0.2, port: 6432}\n",
        encoding="utf-8",
    )
    return str(p)


# ---------------------------------------------------------------------------
# The TLS policy
# ---------------------------------------------------------------------------

def test_a_cluster_without_a_tls_section_keeps_prefer(tmp_path, monkeypatch):
    monkeypatch.delenv("HA_CONTROL_PG_SSLMODE", raising=False)
    monkeypatch.delenv("HA_CONTROL_PG_SSLROOTCERT", raising=False)
    c = cfg.load_yaml(_yaml(tmp_path))
    c.validate()
    assert "sslmode=prefer" in c.nodes[0].dsn()
    assert "sslrootcert" not in c.nodes[0].dsn()


def test_verify_full_reaches_every_dsn(tmp_path, monkeypatch):
    monkeypatch.delenv("HA_CONTROL_PG_SSLMODE", raising=False)
    monkeypatch.delenv("HA_CONTROL_PG_SSLROOTCERT", raising=False)
    c = cfg.load_yaml(_yaml(
        tmp_path, "tls: {sslmode: verify-full, root_cert: /etc/ha/ca.crt}\n"))
    c.validate()
    for dsn in (c.nodes[0].dsn(), c.nodes[0].admin_dsn(), c.nodes[1].dsn(),
                c.pooler.dsn()):
        assert "sslmode=verify-full sslrootcert=/etc/ha/ca.crt" in dsn


def test_the_environment_wins(tmp_path, monkeypatch):
    monkeypatch.setenv("HA_CONTROL_PG_SSLMODE", "verify-full")
    monkeypatch.setenv("HA_CONTROL_PG_SSLROOTCERT", "/run/secrets/ca.crt")
    c = cfg.load_yaml(_yaml(tmp_path, "tls: {sslmode: require}\n"))
    c.validate()
    assert "sslmode=verify-full sslrootcert=/run/secrets/ca.crt" in c.nodes[1].dsn()


@pytest.mark.parametrize("mode", ["disable", "allow", "bogus"])
def test_cleartext_modes_are_refused(tmp_path, monkeypatch, mode):
    monkeypatch.delenv("HA_CONTROL_PG_SSLMODE", raising=False)
    with pytest.raises(cfg.ConfigError):
        cfg.load_yaml(_yaml(tmp_path, f"tls: {{sslmode: {mode}}}\n")).validate()


def test_a_verifying_mode_needs_a_root_cert(tmp_path, monkeypatch):
    monkeypatch.delenv("HA_CONTROL_PG_SSLMODE", raising=False)
    monkeypatch.delenv("HA_CONTROL_PG_SSLROOTCERT", raising=False)
    with pytest.raises(cfg.ConfigError, match="root_cert"):
        cfg.load_yaml(_yaml(tmp_path, "tls: {sslmode: verify-full}\n")).validate()


def test_a_root_cert_path_cannot_inject_into_the_dsn(tmp_path, monkeypatch):
    monkeypatch.delenv("HA_CONTROL_PG_SSLMODE", raising=False)
    monkeypatch.delenv("HA_CONTROL_PG_SSLROOTCERT", raising=False)
    with pytest.raises(cfg.ConfigError):
        cfg.load_yaml(_yaml(
            tmp_path,
            "tls: {sslmode: verify-full, root_cert: '/x sslmode=disable'}\n",
        )).validate()


def test_the_tls_policy_survives_a_yaml_round_trip(tmp_path, monkeypatch):
    monkeypatch.delenv("HA_CONTROL_PG_SSLMODE", raising=False)
    monkeypatch.delenv("HA_CONTROL_PG_SSLROOTCERT", raising=False)
    c = cfg.load_yaml(_yaml(
        tmp_path, "tls: {sslmode: verify-full, root_cert: /etc/ha/ca.crt}\n"))
    out = tmp_path / "out.yaml"
    monkeypatch.setattr("ha_control.store.get_store", lambda: None)
    cfg.dump(c, out)
    again = cfg.load_yaml(out)
    assert (again.sslmode, again.ssl_root_cert) == ("verify-full", "/etc/ha/ca.crt")


def test_the_tls_policy_survives_the_encrypted_store(tmp_path, monkeypatch):
    from ha_control import store as store_mod
    monkeypatch.delenv("HA_CONTROL_PG_SSLMODE", raising=False)
    monkeypatch.delenv("HA_CONTROL_PG_SSLROOTCERT", raising=False)
    c = cfg.load_yaml(_yaml(
        tmp_path, "tls: {sslmode: verify-full, root_cert: /etc/ha/ca.crt}\n"))
    st = store_mod.Store(tmp_path / "s.db.enc", "a-long-test-store-key-123")
    st.save(c)
    again = st.load()
    assert (again.sslmode, again.ssl_root_cert) == ("verify-full", "/etc/ha/ca.crt")


# ---------------------------------------------------------------------------
# The CA
# ---------------------------------------------------------------------------

def test_the_ca_and_node_keys_are_private(tmp_path):
    ca = pki.CA(tmp_path / "pki")
    ca.init()
    ca.issue_server("node-1", ["10.0.0.1"])
    crt, key = ca.node_paths("node-1")
    for p in (ca.key_path, key):
        assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(tmp_path / "pki").st_mode) == 0o700


def test_an_existing_ca_is_not_replaced_by_accident(tmp_path):
    ca = pki.CA(tmp_path)
    ca.init()
    first = ca.cert_path.read_bytes()
    with pytest.raises(pki.PKIError):
        ca.init()
    assert ca.cert_path.read_bytes() == first
    ca.init(force=True)
    assert ca.cert_path.read_bytes() != first


def test_a_node_certificate_names_every_address(tmp_path):
    ca = pki.CA(tmp_path)
    ca.init()
    info = ca.issue_server("standby-1", ["10.0.0.2", "db-b.example.com"])
    assert set(info.sans) == {"10.0.0.2", "db-b.example.com", "standby-1"}
    cert = x509.load_pem_x509_certificate(ca.node_paths("standby-1")[0].read_bytes())
    sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert ipaddress.ip_address("10.0.0.2") in sans.get_values_for_type(x509.IPAddress)
    bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert bc.ca is False
    # It was signed by the CA.
    cert.verify_directly_issued_by(
        x509.load_pem_x509_certificate(ca.cert_path.read_bytes()))


def test_issuing_needs_a_ca(tmp_path):
    with pytest.raises(pki.PKIError):
        pki.CA(tmp_path).issue_server("a", ["10.0.0.1"])


def test_issuing_refuses_an_unsafe_name_or_host(tmp_path):
    ca = pki.CA(tmp_path)
    ca.init()
    with pytest.raises(v.ValidationError):
        ca.issue_server("../../etc/x", ["10.0.0.1"])
    with pytest.raises(v.ValidationError):
        ca.issue_server("a", ["10.0.0.1 x"])


def test_the_status_reports_expiry(tmp_path):
    ca = pki.CA(tmp_path)
    ca.init()
    ca.issue_server("a", ["10.0.0.1"])
    st = ca.status(["a", "b"])
    assert st["ca"]["days_left"] > 3000
    assert 390 <= st["nodes"]["a"]["days_left"] <= pki.LEAF_DAYS
    assert st["nodes"]["b"] is None


# ---------------------------------------------------------------------------
# The audit
# ---------------------------------------------------------------------------

def test_prefer_is_flagged_and_verify_full_is_not(tmp_path, monkeypatch):
    monkeypatch.delenv("HA_CONTROL_PG_SSLMODE", raising=False)
    monkeypatch.delenv("HA_CONTROL_PG_SSLROOTCERT", raising=False)
    c = cfg.load_yaml(_yaml(tmp_path))
    assert security.client_tls_findings(c)[0]["id"] == "security-tls-unverified"
    c.sslmode, c.ssl_root_cert = "verify-full", "/ca.crt"
    assert security.client_tls_findings(c) == []


def _rule(line, typ, addr, mask, method, db="all", user="all"):
    return {"line_number": line, "type": typ, "address": addr,
            "netmask": mask, "auth_method": method, "database": db,
            "user_name": user}


def test_hba_findings():
    rules = [
        _rule(1, "local", None, None, "trust"),
        _rule(2, "host", "127.0.0.1", "255.255.255.255", "trust"),
        _rule(3, "host", "::1", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "trust"),
        _rule(4, "hostssl", "10.0.0.0", "255.0.0.0", "trust"),
        _rule(5, "host", "192.168.0.0", "255.255.0.0", "md5"),
        _rule(6, "hostssl", "10.0.0.0", "255.0.0.0", "scram-sha-256"),
        _rule(7, "hostnossl", "0.0.0.0", "0.0.0.0", "reject"),
        _rule(8, "host", "0.0.0.0", "0.0.0.0", "password"),
    ]
    ids = [f["id"] for f in security.hba_findings("n", rules)]
    assert ids == [
        "security-hba-trust-n-4",
        "security-hba-md5-n-5", "security-hba-nossl-n-5",
        "security-hba-password-n-8", "security-hba-nossl-n-8",
    ]


def test_the_audit_is_cached(tmp_path, monkeypatch):
    monkeypatch.delenv("HA_CONTROL_PG_SSLMODE", raising=False)
    c = cfg.load_yaml(_yaml(tmp_path))
    calls = []
    monkeypatch.setattr(security, "audit_node",
                        lambda n: calls.append(n.name) or [])
    security._CACHE.clear()
    security.audit(c, {"a", "b"}, now=1000)
    security.audit(c, {"a", "b"}, now=1100)
    assert calls == ["a", "b"]
    security.audit(c, {"a", "b"}, now=1000 + security.AUDIT_TTL + 1)
    assert calls == ["a", "b", "a", "b"]


def test_unreachable_nodes_are_not_audited(tmp_path, monkeypatch):
    c = cfg.load_yaml(_yaml(tmp_path))
    calls = []
    monkeypatch.setattr(security, "audit_node",
                        lambda n: calls.append(n.name) or [])
    security._CACHE.clear()
    security.audit(c, {"b"}, now=5)
    assert calls == ["b"]


# ---------------------------------------------------------------------------
# The generators
# ---------------------------------------------------------------------------

def test_the_hba_only_accepts_scram_over_tls(tmp_path):
    c = cfg.load_yaml(_yaml(tmp_path))
    out = security.hba_conf(c, ["10.0.0.10/32"], ["10.1.0.0/24"])
    rules = [ln.split() for ln in out.splitlines()
             if ln and not ln.startswith("#")]
    for r in rules:
        if r[0] == "local":
            continue
        if r[0] == "hostssl":
            assert r[-1] == "scram-sha-256"
        else:
            assert r[-1] == "reject", r
    assert ["hostssl", "replication", "replicator", "10.0.0.1/32",
            "scram-sha-256"] in rules
    assert not any(m in out for m in (" trust", " md5", " password"))


@pytest.mark.parametrize("bad", [["0.0.0.0/0"], ["::/0"], ["not-a-cidr"], []])
def test_the_hba_refuses_wide_open_or_missing_networks(tmp_path, bad):
    c = cfg.load_yaml(_yaml(tmp_path))
    with pytest.raises(v.ValidationError):
        security.hba_conf(c, bad)


def test_the_roles_sql_has_no_password_and_no_superuser():
    sql = security.roles_sql()
    assert "PASSWORD '" not in sql.upper()
    assert " SUPERUSER" not in sql.replace("NOSUPERUSER", "")
    assert "CREATE ROLE replicator LOGIN REPLICATION" in sql


def test_the_roles_sql_refuses_unsafe_names():
    with pytest.raises(v.ValidationError):
        security.roles_sql(monitor="x; DROP ROLE postgres")


# ---------------------------------------------------------------------------
# The console
# ---------------------------------------------------------------------------

def test_security_findings_reach_the_console(client, cluster_file,
                                             fake_cluster, monkeypatch):
    monkeypatch.setattr(security, "audit_node", lambda n: [
        security._finding(f"ssl-off-{n.name}", f"TLS is off on {n.name}",
                          "detail", n.name, "critical")])
    security._CACHE.clear()
    client.login()
    status, body = client.get("/api/status")
    assert status == 200
    ids = {a["id"] for a in body["assessments"]}
    assert "security-tls-unverified" in ids
    assert any(i.startswith("security-ssl-off-") for i in ids)


def test_a_failing_audit_does_not_break_the_status(client, cluster_file,
                                                   fake_cluster, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("no")
    monkeypatch.setattr(security, "audit", boom)
    client.login()
    status, body = client.get("/api/status")
    assert status == 200
    assert "security-audit-failed" in {a["id"] for a in body["assessments"]}


def test_expiring_certificates_reach_the_console(client, cluster_file,
                                                 fake_cluster, monkeypatch,
                                                 tmp_path):
    monkeypatch.setenv("HA_CONTROL_PKI_DIR", str(tmp_path / "pki"))
    monkeypatch.setattr(security, "audit", lambda *a, **k: [])
    ca = pki.CA()
    ca.init()
    monkeypatch.setattr(pki, "LEAF_DAYS", 10)
    ca.issue_server("standby-1", ["10.1.0.4"])
    client.login()
    _, body = client.get("/api/status")
    titles = [a["title"] for a in body["assessments"]]
    assert any("standby-1 expires in" in t for t in titles)
