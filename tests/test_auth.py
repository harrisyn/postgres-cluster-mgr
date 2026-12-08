"""The authentication boundary.

These tests are the ones that matter most: every management view and
every action has to be behind the credentials, and `/healthz` has to
stay open so the container healthcheck keeps passing.
"""
from __future__ import annotations

import pytest

from ha_control import auth as auth_mod


# ---------------------------------------------------------------------------
# The credential configuration
# ---------------------------------------------------------------------------


def test_no_credential_means_not_configured(monkeypatch):
    for name in ("HA_CONTROL_UI_PASSWORD", "HA_CONTROL_UI_PASSWORD_HASH",
                 "HA_CONTROL_UI_PASSWORD_FILE"):
        monkeypatch.delenv(name, raising=False)
    cfg = auth_mod.load_config()
    assert not cfg.configured
    assert any("closed" in w or "no UI credential" in w
               for w in cfg.warnings)


def test_plaintext_password_is_read(monkeypatch):
    monkeypatch.setenv("HA_CONTROL_UI_PASSWORD", "a long enough passphrase")
    monkeypatch.delenv("HA_CONTROL_UI_PASSWORD_HASH", raising=False)
    cfg = auth_mod.load_config()
    assert cfg.configured
    assert cfg.password == "a long enough passphrase"


def test_password_file_is_read(monkeypatch, tmp_path):
    path = tmp_path / "password"
    path.write_text("from-a-mounted-secret\n", encoding="utf-8")
    monkeypatch.delenv("HA_CONTROL_UI_PASSWORD", raising=False)
    monkeypatch.setenv("HA_CONTROL_UI_PASSWORD_FILE", str(path))
    cfg = auth_mod.load_config()
    assert cfg.configured
    assert cfg.password == "from-a-mounted-secret"


def test_password_hash_round_trip():
    encoded = auth_mod.hash_password("hunter2 is not long enough", 1000)
    assert encoded.startswith("pbkdf2_sha256$")
    assert auth_mod.verify_hash("hunter2 is not long enough", encoded)
    assert not auth_mod.verify_hash("something else", encoded)


def test_hash_verification_rejects_a_broken_hash():
    assert not auth_mod.verify_hash("x", "not-a-hash")
    assert not auth_mod.verify_hash("x", "pbkdf2_sha256$abc$zz$zz")


# ---------------------------------------------------------------------------
# Signing in
# ---------------------------------------------------------------------------


def test_sign_in_with_the_right_password(monkeypatch):
    monkeypatch.setenv("HA_CONTROL_UI_PASSWORD", "correct horse battery")
    monkeypatch.setenv("HA_CONTROL_UI_USERNAME", "operator")
    auth = auth_mod.Authenticator(auth_mod.load_config())
    sess = auth.sign_in("operator", "correct horse battery", "10.0.0.1")
    assert sess.authenticated
    assert sess.username == "operator"


def test_sign_in_with_the_wrong_password(monkeypatch):
    monkeypatch.setenv("HA_CONTROL_UI_PASSWORD", "correct horse battery")
    auth = auth_mod.Authenticator(auth_mod.load_config())
    with pytest.raises(auth_mod.NotAuthenticated):
        auth.sign_in("admin", "wrong", "10.0.0.1")


def test_sign_in_with_the_wrong_user_name(monkeypatch):
    monkeypatch.setenv("HA_CONTROL_UI_PASSWORD", "correct horse battery")
    auth = auth_mod.Authenticator(auth_mod.load_config())
    with pytest.raises(auth_mod.NotAuthenticated):
        auth.sign_in("someone else", "correct horse battery", "10.0.0.1")


def test_sign_in_without_a_configured_credential(monkeypatch):
    for name in ("HA_CONTROL_UI_PASSWORD", "HA_CONTROL_UI_PASSWORD_HASH",
                 "HA_CONTROL_UI_PASSWORD_FILE"):
        monkeypatch.delenv(name, raising=False)
    auth = auth_mod.Authenticator(auth_mod.load_config())
    with pytest.raises(auth_mod.NotConfigured):
        auth.sign_in("admin", "anything", "10.0.0.1")


def test_repeated_failures_lock_the_account_out(monkeypatch):
    monkeypatch.setenv("HA_CONTROL_UI_PASSWORD", "correct horse battery")
    monkeypatch.setenv("HA_CONTROL_UI_MAX_ATTEMPTS", "3")
    monkeypatch.setenv("HA_CONTROL_UI_LOCKOUT_SECONDS", "600")
    auth = auth_mod.Authenticator(auth_mod.load_config())
    for _ in range(3):
        with pytest.raises(auth_mod.NotAuthenticated):
            auth.sign_in("admin", "wrong", "10.0.0.1")
    with pytest.raises(auth_mod.RateLimited):
        auth.sign_in("admin", "correct horse battery", "10.0.0.1")


# ---------------------------------------------------------------------------
# Sessions
# ---------------------------------------------------------------------------


def test_session_cookie_is_signed(monkeypatch):
    monkeypatch.setenv("HA_CONTROL_UI_PASSWORD", "correct horse battery")
    monkeypatch.setenv("HA_CONTROL_UI_SESSION_SECRET", "a-secret")
    auth = auth_mod.Authenticator(auth_mod.load_config())
    sess = auth.sessions.create("admin")
    cookie = auth.sessions.cookie_value(sess.sid)
    assert auth.sessions.parse_cookie(cookie) == sess.sid
    # A tampered signature is rejected.
    sid, _, signature = cookie.rpartition(".")
    assert auth.sessions.parse_cookie(f"{sid}.{signature[:-1]}x") is None
    # A tampered session id is rejected. The first character is
    # replaced with a *different* one: a random id may well start with
    # an "x" already, and then nothing would have been tampered with.
    replacement = "y" if sid[0] != "y" else "z"
    assert auth.sessions.parse_cookie(f"{replacement}{sid[1:]}.{signature}") is None
    assert auth.sessions.parse_cookie("nonsense") is None
    assert auth.sessions.parse_cookie("") is None


def test_a_different_secret_invalidates_the_cookie(monkeypatch):
    monkeypatch.setenv("HA_CONTROL_UI_PASSWORD", "correct horse battery")
    monkeypatch.setenv("HA_CONTROL_UI_SESSION_SECRET", "one")
    first = auth_mod.Authenticator(auth_mod.load_config())
    sess = first.sessions.create("admin")
    cookie = first.sessions.cookie_value(sess.sid)

    monkeypatch.setenv("HA_CONTROL_UI_SESSION_SECRET", "two")
    second = auth_mod.Authenticator(auth_mod.load_config())
    assert second.sessions.parse_cookie(cookie) is None


def test_sign_in_rotates_the_session_id(monkeypatch):
    monkeypatch.setenv("HA_CONTROL_UI_PASSWORD", "correct horse battery")
    auth = auth_mod.Authenticator(auth_mod.load_config())
    anon = auth.sessions.create()
    rotated = auth.sessions.rotate(anon, "admin")
    assert rotated.sid != anon.sid
    # The old id is gone, so a planted cookie is worthless.
    assert auth.sessions.get(anon.sid) is None


def test_expired_sessions_are_gone(monkeypatch):
    monkeypatch.setenv("HA_CONTROL_UI_PASSWORD", "correct horse battery")
    monkeypatch.setenv("HA_CONTROL_UI_SESSION_TTL", "60")
    auth = auth_mod.Authenticator(auth_mod.load_config())
    sess = auth.sessions.create("admin")
    assert auth.sessions.get(sess.sid) is not None
    # Pretend it was last used a long time ago.
    sess.last_seen -= 3600
    assert auth.sessions.get(sess.sid) is None


def test_csrf_token_must_match_the_session(monkeypatch):
    monkeypatch.setenv("HA_CONTROL_UI_PASSWORD", "correct horse battery")
    auth = auth_mod.Authenticator(auth_mod.load_config())
    sess = auth.sessions.create("admin")
    auth.check_csrf(sess, sess.csrf)
    with pytest.raises(auth_mod.CsrfError):
        auth.check_csrf(sess, "not-the-token")
    with pytest.raises(auth_mod.CsrfError):
        auth.check_csrf(sess, None)


def test_status_never_leaks_the_credential(monkeypatch):
    monkeypatch.setenv("HA_CONTROL_UI_PASSWORD", "correct horse battery")
    auth = auth_mod.Authenticator(auth_mod.load_config())
    status = auth.status()
    assert status["configured"] is True
    assert "correct horse battery" not in repr(status)
