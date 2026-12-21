"""Server onboarding, the vault, settings, console commands, fresh installs."""
from __future__ import annotations

import os
import subprocess

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ed25519, rsa

from ha_control import config as cfg
from ha_control import serveraccess as sa
from ha_control import settings
from ha_control import sshkeys
from ha_control import store as store_mod
from ha_control import transport as t
from ha_control import vault

PW = "correct horse battery"


@pytest.fixture()
def env(tmp_path, monkeypatch):
    """An encrypted store and a credential directory, both empty."""
    monkeypatch.setenv("HA_CONTROL_STORE", str(tmp_path / "store.enc"))
    monkeypatch.setenv("HA_CONTROL_STORE_KEY", "test-store-key-0123456789")
    monkeypatch.setenv("HA_CONTROL_SSH_SECRET_DIR", str(tmp_path / "secrets"))
    monkeypatch.setattr(cfg, "DEFAULT_CONFIG_PATH", tmp_path / "missing.yaml")
    for name in list(os.environ):
        if name in settings.BY_NAME and name != "HA_CONTROL_UI_SESSION_SECRET":
            monkeypatch.delenv(name, raising=False)
    store_mod._STORE_CACHE.clear()
    settings.invalidate()
    yield tmp_path
    store_mod._STORE_CACHE.clear()
    settings.invalidate()


def _openssh(key, passphrase: bytes | None = None) -> str:
    enc = (serialization.BestAvailableEncryption(passphrase) if passphrase
           else serialization.NoEncryption())
    return key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.OpenSSH,
                             enc).decode()


# -- the store and the vault ------------------------------------------------


def test_a_fresh_install_gets_an_empty_store(env):
    st = store_mod.get_store()
    assert st.seed_if_missing() is True
    cluster = cfg.load()
    assert cluster.is_empty and cluster.nodes == []
    with pytest.raises(cfg.ConfigError, match="no servers yet"):
        cluster.primary_node


def test_an_early_secret_does_not_hide_the_seed_file(env, cluster_file,
                                                     monkeypatch):
    # The session key is written before the store is seeded on start-up;
    # the seed must still be imported.
    monkeypatch.setattr(cfg, "DEFAULT_CONFIG_PATH", cluster_file)
    vault.put("x", "value")
    assert [n.name for n in cfg.load().nodes] == ["primary-1", "standby-1"]


def test_saving_the_topology_keeps_settings_and_secrets(env):
    st = store_mod.get_store()
    st.seed_if_missing()
    vault.put("loginkey:abc", b"secret-bytes", {"fingerprint": "fp"})
    settings.save({"HA_CONTROL_STATUS_TTL": "9"})
    st.save(store_mod.empty_cluster())
    assert vault.get("loginkey:abc") == b"secret-bytes"
    assert settings.raw("HA_CONTROL_STATUS_TTL") == "9.0"


def test_a_secret_is_never_on_disk_in_the_clear(env):
    vault.put("setting:TOKEN", "a-very-distinctive-token-value")
    raw = (env / "store.enc").read_bytes()
    assert b"a-very-distinctive" not in raw
    assert vault.get_text("setting:TOKEN") == "a-very-distinctive-token-value"


def test_a_secret_is_bound_to_its_name(env):
    st = store_mod.get_store()
    vault.put("a", "first")
    vault.put("b", "second")
    st.transaction(lambda c: c.execute(
        "UPDATE secrets SET nonce = (SELECT nonce FROM secrets WHERE name='a'),"
        " ciphertext = (SELECT ciphertext FROM secrets WHERE name='a') "
        "WHERE name = 'b'"))
    with pytest.raises(vault.VaultError):
        vault.get("b")


def test_a_temporary_key_file_is_private_and_removed(env):
    with vault.temp_key_file(b"KEY") as path:
        assert oct(os.stat(path).st_mode & 0o777) == "0o600"
        assert oct(os.stat(os.path.dirname(path)).st_mode & 0o777) == "0o700"
    assert not os.path.exists(path)
    assert not os.path.exists(os.path.dirname(path))


def test_the_vault_refuses_without_a_store(monkeypatch):
    monkeypatch.delenv("HA_CONTROL_STORE", raising=False)
    with pytest.raises(vault.VaultError):
        vault.put("x", "y")


# -- uploaded keys -------------------------------------------------------------


def test_a_key_with_a_passphrase_is_opened_once_and_stored_without_it():
    key = ed25519.Ed25519PrivateKey.generate()
    text = _openssh(key, b"pass phrase")
    with pytest.raises(sshkeys.CredentialError, match="passphrase"):
        sshkeys.parse_private_key(text)
    with pytest.raises(sshkeys.CredentialError, match="passphrase is wrong"):
        sshkeys.parse_private_key(text, "nope")
    parsed = sshkeys.parse_private_key(text, "pass phrase")
    assert parsed.kind == "ed25519"
    assert b"bcrypt" not in parsed.private_openssh       # unencrypted now
    serialization.load_ssh_private_key(parsed.private_openssh, None)
    assert "PRIVATE" not in repr(parsed)


def test_pem_keys_are_accepted():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM,
                            serialization.PrivateFormat.TraditionalOpenSSL,
                            serialization.BestAvailableEncryption(b"pw")).decode()
    parsed = sshkeys.parse_private_key(pem, "pw")
    assert parsed.kind == "rsa" and parsed.bits == 2048
    assert parsed.public_key.startswith("ssh-rsa ")


@pytest.mark.parametrize("make,match", [
    (lambda: rsa.generate_private_key(public_exponent=65537, key_size=1024)
     .private_bytes(serialization.Encoding.PEM,
                    serialization.PrivateFormat.TraditionalOpenSSL,
                    serialization.NoEncryption()).decode(), "2048"),
    (lambda: dsa.generate_private_key(key_size=2048)
     .private_bytes(serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption()).decode(), "DSA"),
    (lambda: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA== me", "public key"),
    (lambda: "PuTTY-User-Key-File-3: ssh-ed25519\n", "PuTTY"),
    (lambda: "hello", "not a private key"),
    (lambda: "x" * (64 * 1024), "too large"),
])
def test_bad_keys_are_refused_with_a_reason(make, match):
    with pytest.raises(sshkeys.CredentialError, match=match):
        sshkeys.parse_private_key(make())


def test_an_uploaded_key_is_kept_encrypted_and_listed_without_the_key(env):
    text = _openssh(ed25519.Ed25519PrivateKey.generate())
    view = sa.save_login_key(text, None, "aws <script>")
    assert set(view) >= {"id", "fingerprint", "type"}
    assert "PRIVATE" not in repr(view)
    assert "<" not in view["label"]
    raw = (env / "store.enc").read_bytes()
    assert b"OPENSSH PRIVATE KEY" not in raw
    # The same key twice is one entry.
    assert sa.save_login_key(text)["id"] == view["id"]
    assert [k["id"] for k in sa.list_login_keys()] == [view["id"]]
    assert sa.delete_login_key(view["id"]) is True
    assert sa.list_login_keys() == []


# -- settings ----------------------------------------------------------------


def test_the_environment_wins_then_the_store_then_the_default(env, monkeypatch):
    assert settings.raw("HA_CONTROL_SERVER_TTL") == "30"
    settings.save({"HA_CONTROL_SERVER_TTL": "40"})
    assert settings.number("HA_CONTROL_SERVER_TTL", 30) == 40
    monkeypatch.setenv("HA_CONTROL_SERVER_TTL", "50")
    assert settings.number("HA_CONTROL_SERVER_TTL", 30) == 50
    assert settings.source("HA_CONTROL_SERVER_TTL") == "env"


def test_settings_are_checked(env):
    for bad in ({"HA_CONTROL_SERVER_TTL": "1"},
                {"HA_CONTROL_ALERT_WEBHOOK": "http://example.com/x"},
                {"HA_CONTROL_ALERT_WEBHOOK": "https://u:p@example.com/x"},
                {"HA_CONTROL_PGDG_FINGERPRINT": "abc"},
                {"HA_CONTROL_SERVICE_ACCOUNT": "root"},
                {"HA_CONTROL_SERVICE_ACCOUNT": "a;b"},
                {"HA_CONTROL_METRICS_TOKEN": "short"},
                {"HA_CONTROL_UI_SESSION_SECRET": "x" * 40},
                {"NOT_A_SETTING": "1"}):
        with pytest.raises(settings.SettingsError):
            settings.save(bad)


def test_a_secret_setting_is_never_shown(env):
    settings.save({"HA_CONTROL_METRICS_TOKEN": "token-0123456789abcdef"})
    item = next(s for s in settings.view()["settings"]
                if s["name"] == "HA_CONTROL_METRICS_TOKEN")
    assert item["set"] is True and item["value"] is None
    assert "token-0123456789abcdef" not in repr(settings.view())
    # An empty box keeps it; clear removes it.
    settings.save({"HA_CONTROL_METRICS_TOKEN": ""})
    assert settings.raw("HA_CONTROL_METRICS_TOKEN") == "token-0123456789abcdef"
    settings.save({}, clear=["HA_CONTROL_METRICS_TOKEN"])
    assert settings.raw("HA_CONTROL_METRICS_TOKEN") == ""


def test_the_session_key_is_generated_once_and_kept(env, monkeypatch):
    monkeypatch.delenv("HA_CONTROL_UI_SESSION_SECRET", raising=False)
    first = settings.session_secret()
    settings.invalidate()
    assert first and settings.session_secret() == first


# -- elevation and the service account --------------------------------------


class FakeRun:
    def __init__(self):
        self.calls = []

    def __call__(self, cmd, **kw):
        self.calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "0\n", "")


def test_a_service_account_runs_through_sudo_and_others_do_not(env, monkeypatch):
    run = FakeRun()
    monkeypatch.setattr(t.subprocess, "run", run)
    sshkeys.get_store().record_account("10.0.0.5", "ha-control",
                                       mode="service", sudo=True)
    t.ssh_exec("10.0.0.5", "id -u && echo 'a b'", user="ha-control")
    t.ssh_exec("10.0.0.6", "id -u", user="ha-control")
    t.ssh_exec("10.0.0.5", "id -u", user="root")
    remote = [c[-1] for c in run.calls]
    assert remote[0] == ('sudo -n -H -- env SSH_CONNECTION="$SSH_CONNECTION" '
                         "/bin/bash -c 'id -u && echo '\"'\"'a b'\"'\"''")
    assert remote[1] == "id -u"
    assert remote[2] == "id -u"


def test_an_onboarded_account_is_reached_with_the_shared_key(env):
    ks = sshkeys.get_store()
    ks.generate_shared_key()
    ks.record_account("10.0.0.5", "ha-control", mode="service", sudo=True)
    node = cfg.Node(name="n", host="10.0.0.5", port=5432, ssh_user="ha-control",
                    ssh_key="/elsewhere")
    assert ks.resolve_key(node) == str(ks.shared_key_path)


def test_the_plan_says_what_is_granted():
    p = sa.plan("service", "ubuntu", ["10.0.0.0/24"])
    text = " ".join(p["grants"])
    assert "NOPASSWD: ALL" in text and "visudo" in text and "10.0.0.0/24" in text
    assert "revoke" in p and "why" in p
    with pytest.raises(sa.AccessError):
        sa.plan("everything", "root")


def test_the_key_line_is_restricted():
    key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHdCPG71SOROOeDoF+qFXlpTQU7Qw/X+eaLAKiFrj+Pr comment;rm -rf"
    line = sa.authorized_line(key, ["10.0.0.0/24", "bad cidr"])
    assert line.startswith('restrict,from="10.0.0.0/24" ssh-ed25519 ')
    assert "rm -rf" not in line and line.endswith(" ha-control")


def test_a_failed_proof_rolls_the_server_back(env, monkeypatch):
    ks = sshkeys.get_store()
    ks.generate_shared_key()
    scripts = []

    def fake(host, command, user="root", key=None, timeout=60, check=True,
             password=None, input=None, elevate=None):
        scripts.append((user, command))
        if "sudo=" in command:              # the probe
            return t.SSHResult("uid=0\nsudo=root\nos=Debian\n", "", 0)
        if command == "sudo -n id -u":      # the proof fails
            return t.SSHResult("", "Permission denied", 255)
        return t.SSHResult("created=1\n", "", 0)

    monkeypatch.setattr(t, "ssh_exec", fake)
    with pytest.raises(sa.AccessError, match="rolled back"):
        sa.bootstrap("10.0.0.9", "root", sa.Credential("password", password="pw-123456"),
                     "service")
    assert any("userdel" in c and "sudoers.d" in c for _, c in scripts)
    assert ks.account("ha-control", "10.0.0.9") is None


def test_the_password_never_appears_in_an_error(env, monkeypatch):
    sshkeys.get_store().generate_shared_key()

    def fake(*a, **kw):
        return t.SSHResult("", "denied for pw-SECRET-999", 255)

    monkeypatch.setattr(t, "ssh_exec", fake)
    with pytest.raises(sa.AccessError) as exc:
        sa.bootstrap("10.0.0.9", "root",
                     sa.Credential("password", password="pw-SECRET-999"), "login")
    assert "pw-SECRET-999" not in str(exc.value)


# -- commands ----------------------------------------------------------------


def test_command_output_is_capped_and_scrubbed():
    out, cut = sa.clean_output(
        "db:5432:*:postgres:hunter2\n-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n"
        "-----END OPENSSH PRIVATE KEY-----\nPGPASSWORD=xyz tok-1234567890\n",
        ["tok-1234567890"])
    assert "hunter2" not in out and "abc" not in out and "xyz" not in out
    assert "tok-1234567890" not in out and not cut
    big, cut = sa.clean_output("a" * (sa.MAX_OUTPUT + 10))
    assert cut and len(big) == sa.MAX_OUTPUT


def test_commands_are_limited():
    for bad in ("", "   ", "x" * (sa.MAX_COMMAND + 1), "ls\x00"):
        with pytest.raises(sa.AccessError):
            sa.check_command(bad)


def test_a_command_is_bounded_on_the_server_too(env, monkeypatch):
    seen = {}

    def fake(host, command, user="root", key=None, timeout=60, check=True, **kw):
        seen.update(command=command, timeout=timeout)
        return t.SSHResult("ok\n", "", 0)

    monkeypatch.setattr(t, "ssh_exec", fake)
    node = cfg.Node(name="n", host="10.0.0.5", port=5432)
    out = sa.run_command(node, "echo 'hi'", 999)
    assert seen["command"].startswith("timeout -k 5 300 /bin/bash -c ")
    assert seen["timeout"] == 315 and out["exit"] == 0


# -- the API -------------------------------------------------------------------


@pytest.fixture()
def onboarded(env, client, monkeypatch):
    """A one-node cluster in the store, signed in."""
    st = store_mod.get_store()
    st.seed_if_missing()
    client.login()
    status, body = client.post("/api/nodes", {"name": "db-1", "host": "10.0.0.5"})
    assert status == 200, body
    return client


def test_the_first_server_becomes_the_primary(onboarded):
    cluster = cfg.load()
    assert cluster.primary == "db-1"
    assert "primary" in cluster.node("db-1").allowed_roles


def test_an_empty_install_answers_instead_of_failing(env, client):
    store_mod.get_store().seed_if_missing()
    client.login()
    status, body = client.get("/api/status")
    assert status == 200 and body["nodes"] == [] and body["empty"]
    assert body["assessments"][0]["id"] == "no-servers"
    status, body = client.get("/api/topology")
    assert status == 200 and body["nodes"] == []
    status, body = client.get("/api/logical")
    assert status == 409 and body["code"] == "no_servers"


def test_running_a_command_needs_the_password_and_the_name(onboarded, monkeypatch):
    ran = []
    monkeypatch.setattr(sa, "run_command",
                        lambda node, cmd, timeout: ran.append(cmd) or {
                            "exit": 0, "timed_out": False, "stdout": "x",
                            "stderr": "", "truncated": False, "seconds": 0.1})
    c = onboarded
    body = {"node": "db-1", "command": "id", "confirm": "db-1"}
    assert c.post("/api/servers/exec", {**body, "password": "wrong"})[0] == 403
    assert c.post("/api/servers/exec", {**body, "confirm": "x",
                                        "password": PW})[0] == 400
    status, out = c.post("/api/servers/exec", {**body, "password": PW})
    assert status == 200 and out["stdout"] == "x" and ran == ["id"]
    _, act = c.get("/api/activity")
    assert any(e["action"] == "command -> db-1" for e in act["entries"])
    saved = c.csrf
    c.csrf = None
    assert c.post("/api/servers/exec", {**body, "password": PW})[0] == 403
    c.csrf = saved


def test_commands_can_be_turned_off(onboarded, monkeypatch):
    monkeypatch.setenv("HA_CONTROL_CONSOLE_COMMANDS", "0")
    status, body = onboarded.post("/api/servers/exec", {
        "node": "db-1", "command": "id", "confirm": "db-1", "password": PW})
    assert status == 403 and body["code"] == "disabled"


def test_wrong_passwords_lock_out(onboarded):
    for _ in range(6):
        status, _ = onboarded.post("/api/settings", {"changes": {}, "password": "x"})
    assert status == 429


def test_settings_need_the_password_and_respect_the_environment(onboarded,
                                                                monkeypatch):
    c = onboarded
    change = {"changes": {"HA_CONTROL_STATUS_TTL": "8"}}
    assert c.post("/api/settings", change)[0] == 403
    status, body = c.post("/api/settings", {**change, "password": PW})
    assert status == 200 and body["changed"] == ["HA_CONTROL_STATUS_TTL"]
    monkeypatch.setenv("HA_CONTROL_STATUS_TTL", "3")
    status, body = c.post("/api/settings", {**change, "password": PW})
    assert status == 400 and "environment" in body["error"]


def test_an_uploaded_key_is_answered_with_its_fingerprint_only(onboarded):
    text = _openssh(ed25519.Ed25519PrivateKey.generate(), b"pp")
    status, body = onboarded.post("/api/servers/keys",
                                  {"private_key": text, "passphrase": "pp"})
    assert status == 200 and body["key"]["fingerprint"].startswith("SHA256:")
    assert "PRIVATE" not in str(body)
    status, state = onboarded.get("/api/servers/access")
    assert status == 200 and "PRIVATE" not in str(state)
    assert len(state["keys"]) == 1
    status, body = onboarded.post("/api/servers/keys",
                                  {"private_key": text, "passphrase": "bad"})
    assert status == 400 and "pp" not in body["error"]


def test_installing_the_key_needs_the_address_typed(onboarded):
    status, body = onboarded.post("/api/servers/access", {
        "host": "10.0.0.5", "user": "root", "mode": "service",
        "auth": {"kind": "password", "password": "x"}, "confirm": "nope"})
    assert status == 400 and "confirm" in body["error"]
