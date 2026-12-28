"""The credential bootstrap and the per-server status.

Three things are checked here, because they are the promises the
console makes:

1. **the initial credential is not persisted and not logged** - it is
   used for one connection and then forgotten;
2. **the shared key is required after the onboarding** - a node that
   has been onboarded is reached with the shared key and nothing else,
   and a failed onboarding leaves the node the way it was;
3. **the server status is either complete or clearly absent** - a node
   that cannot be reached says so, it does not show empty readings.
"""
from __future__ import annotations

import base64
import json
import os
import re
import shlex
import shutil
import stat
import tempfile
import time
from pathlib import Path

import pytest

from ha_control import bootstrap as bootstrap_mod
from ha_control import serverstatus
from ha_control import sshkeys
from ha_control import transport as t
from ha_control.config import Node

# A syntactically valid key pair. It is a throwaway: it never leaves
# the test, and the store only ever looks at its shape.
_BLOB = base64.b64encode(
    b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes(range(32))
).decode("ascii")

TEST_PUBLIC_KEY = f"ssh-ed25519 {_BLOB} ha-control test key"
# A second, different pair - so a test can tell the two apart.
_OTHER_BLOB = base64.b64encode(
    b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes(range(32, 64))
).decode("ascii")
OTHER_PUBLIC_KEY = f"ssh-ed25519 {_OTHER_BLOB} ha-control second test key"
TEST_PRIVATE_KEY = (
    "-----BEGIN OPENSSH PRIVATE KEY-----\n"
    "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtz\n"
    "-----END OPENSSH PRIVATE KEY-----\n"
)

INITIAL_PASSWORD = "initial-credential-value"

needs_ssh_keygen = pytest.mark.skipif(
    shutil.which("ssh-keygen") is None,
    reason="ssh-keygen is not installed in this image",
)


# ---------------------------------------------------------------------------
# Fixtures and fakes
# ---------------------------------------------------------------------------


@pytest.fixture()
def secret_dir(tmp_path, monkeypatch):
    """The credential store, outside the repository."""
    d = tmp_path / "secrets"
    monkeypatch.setenv("HA_CONTROL_SSH_SECRET_DIR", str(d))
    monkeypatch.setenv("HA_CONTROL_SSH_INITIAL_EPHEMERAL", "1")
    return d


@pytest.fixture()
def store(secret_dir):
    s = sshkeys.CredentialStore(secret_dir)
    s.ensure_dir()
    s.write_shared_keys(TEST_PRIVATE_KEY, TEST_PUBLIC_KEY)
    return s


def make_node(**kw):
    defaults = dict(name="standby-1", host="10.1.0.4", port=5432,
                    ssh_user="root", ssh_key="/root/.ssh/id_rsa")
    defaults.update(kw)
    return Node(**defaults)


class FakeSSH:
    """A fake SSH transport.

    It records every call - the command, the key and the password it
    was handed - so a test can check what would have gone over the
    wire. With `echo_password` set, the refusal quotes the password
    back, which is what a third-party tool might do; the app has to
    scrub that.
    """

    def __init__(self, password=INITIAL_PASSWORD, bootstrap_key=None,
                 shared_key_ok=True, shared_key_path=None,
                 normal_key_ok=False, echo_password=False):
        self.password = password
        self.bootstrap_key = bootstrap_key
        self.shared_key_ok = shared_key_ok
        self.shared_key_path = shared_key_path
        self.normal_key_ok = normal_key_ok
        self.echo_password = echo_password
        self.calls = []
        self.installs = []
        self.rollbacks = []

    def _accepts(self, key, password):
        if password is not None:
            return password == self.password
        if not key:
            return False
        if self.shared_key_path and key == self.shared_key_path:
            return self.shared_key_ok
        if self.bootstrap_key:
            try:
                content = Path(key).read_text(encoding="utf-8").strip()
            except OSError:
                content = ""
            if content == self.bootstrap_key.strip():
                return True
        return self.normal_key_ok

    def __call__(self, host, command, user="root", key=None, timeout=60,
                 check=True, password=None):
        self.calls.append({"host": host, "command": command, "key": key,
                           "password": password})
        if self._accepts(key, password):
            if "grep -qxF" in command and "authorized_keys" in command:
                self.installs.append(command)
            elif "authorized_keys.ha-control.bak" in command:
                self.rollbacks.append(command)
            return t.SSHResult("", "", 0)
        stderr = "Permission denied (publickey)."
        if self.echo_password and password:
            stderr = f"the password {password} was rejected"
        res = t.SSHResult("", stderr, 255)
        if check:
            raise t.SSHError(
                f"command failed on {host} (rc=255): {stderr}"
            )
        return res


class ServerSSH:
    """A fake SSH transport that answers the read-only server commands."""

    LOG = [
        "2026-12-07 09:12:01 UTC [12] LOG:  database system is ready",
        "2026-12-07 09:14:26 UTC [16] WARNING:  password authentication "
        'failed for user "app"',
        "2026-12-07 09:16:44 UTC [20] LOG:  restore command: "
        'psql "postgresql://app:s3cr3t@10.1.0.3:5432/appdb"',
    ]

    def __init__(self, container=None):
        self.container = container
        self.commands = []

    def __call__(self, host, command, user="root", key=None, timeout=60,
                 check=True, password=None):
        self.commands.append(command)
        flat = " ".join(command.split())
        if "df -Pk" in flat:
            return t.SSHResult(
                "/dev/vda1 51475068 12345678 37000000 26% /\n", "", 0)
        if "meminfo" in flat:
            return t.SSHResult("16384000 8192000\n", "", 0)
        if "pgrep -x postgres" in flat:
            box = (f"d|docker\nc|{self.container}|my-postgres-replica|running|Up 2 days|"
                   "postgres:17|\n" if self.container else "")
            return t.SSHResult("p|running\n" + box, "", 0)
        if "docker logs" in flat:
            return t.SSHResult("\n" + "\n".join(self.LOG) + "\n", "", 0)
        if "journalctl" in flat or "tail -n" in flat:
            return t.SSHResult("\n".join(self.LOG) + "\n", "", 0)
        return t.SSHResult("", "", 0)


def reachable_for(host, user="root", key=None, timeout=8, password=None):
    """Only the replica answers."""
    return host == "10.1.0.4"


class FakeHost:
    """A node with a real `authorized_keys` file.

    The two scripts the bootstrap sends are interpreted: the install
    takes a backup and appends the shared public key, the restore
    copies the backup back. The restore can be made to fail (`cp:
    permission denied`) and the node can be made unreachable while it
    runs, so a test can see what state the node is really in
    afterwards - not only what the app says about it.

    The verification with the shared key always fails, so the bootstrap
    always reaches the rollback.
    """

    def __init__(self, authorized_keys="", restore="ok",
                 shared_key_path=None):
        self.authorized_keys = authorized_keys
        self.backup = None
        # "ok", "error" (the command fails) or "unreachable".
        self.restore = restore
        self.shared_key_path = shared_key_path
        self.calls = []
        self.restored = False

    def _install(self, command):
        # The key is the quoted word after `grep -qxF`.
        match = re.search(r"grep -qxF\s+('[^']*'|\S+)", command)
        assert match, command
        key = shlex.split(match.group(1))[0]
        self.backup = self.authorized_keys
        if key not in self.authorized_keys.splitlines():
            self.authorized_keys = (
                (self.authorized_keys + "\n" + key).strip("\n") + "\n"
            )
        return t.SSHResult("", "", 0)

    def _restore(self):
        if self.restore == "unreachable":
            raise t.SSHError("ssh to 10.1.0.4 timed out after 60s")
        if self.restore == "error":
            # The command ran and failed: a non-zero exit code, not an
            # exception.
            return t.SSHResult("", "cp: permission denied", 1)
        if self.backup is not None:
            self.authorized_keys = self.backup
            self.backup = None
        self.restored = True
        return t.SSHResult("", "", 0)

    def __call__(self, host, command, user="root", key=None, timeout=60,
                 check=True, password=None):
        self.calls.append({"host": host, "command": command, "key": key,
                           "password": password})
        if command.strip() == "true":
            # The first connection (with the initial credential) or the
            # verification (with the shared key).
            if key == self.shared_key_path:
                res = t.SSHResult("", "Permission denied (publickey).", 255)
                if check:
                    raise t.SSHError(
                        f"command failed on {host} (rc=255): {res.stderr}"
                    )
                return res
            return t.SSHResult("", "", 0)
        if "grep -qxF" in command:
            return self._install(command)
        if "authorized_keys.ha-control.bak" in command and "rm -f" in command:
            return self._restore()
        return t.SSHResult("", "", 0)


# ---------------------------------------------------------------------------
# 1. The initial credential is not persisted and not logged
# ---------------------------------------------------------------------------


def test_the_store_refuses_to_keep_an_initial_credential_by_default(store):
    """The default is: the credential is for one connection, and gone."""
    with pytest.raises(sshkeys.CredentialError) as exc:
        store.write_initial_credential("standby-1", "password",
                                       INITIAL_PASSWORD)
    assert "not stored on disk" in str(exc.value)
    assert not list(store.dir.glob("initial_*"))


def test_a_stored_initial_credential_is_outside_the_repository(secret_dir,
                                                                monkeypatch):
    """When it is kept, it is kept in the root-owned secret directory."""
    monkeypatch.setenv("HA_CONTROL_SSH_INITIAL_EPHEMERAL", "0")
    s = sshkeys.CredentialStore(secret_dir)
    s.write_shared_keys(TEST_PRIVATE_KEY, TEST_PUBLIC_KEY)
    s.write_initial_credential("standby-1", "password", INITIAL_PASSWORD)

    path = s.initial_path("standby-1").with_suffix(".pass")
    assert path.is_file()
    assert path.parent == secret_dir
    mode = stat.S_IMODE(path.stat().st_mode)
    assert mode == 0o600, oct(mode)
    dir_mode = stat.S_IMODE(secret_dir.stat().st_mode)
    assert dir_mode == 0o700, oct(dir_mode)


def test_the_bootstrap_does_not_write_the_password_to_disk(store, monkeypatch):
    """The password is used for one connection and then forgotten."""
    node = make_node()
    ssh = FakeSSH(shared_key_path=str(store.shared_key_path))
    monkeypatch.setattr(t, "ssh_exec", ssh)

    result = bootstrap_mod.bootstrap_node(
        None, node, store, password=INITIAL_PASSWORD)

    assert result["onboarded"] is True
    # Nothing in the credential store holds the password.
    for path in store.dir.rglob("*"):
        if path.is_file():
            assert INITIAL_PASSWORD not in path.read_text(encoding="utf-8")
    assert not list(store.dir.glob("initial_*"))


def test_the_bootstrap_never_writes_the_password_into_a_command(store,
                                                                  monkeypatch):
    """The password travels in the environment, not in the command."""
    node = make_node()
    ssh = FakeSSH(shared_key_path=str(store.shared_key_path))
    monkeypatch.setattr(t, "ssh_exec", ssh)

    bootstrap_mod.bootstrap_node(None, node, store, password=INITIAL_PASSWORD)

    for call in ssh.calls:
        assert INITIAL_PASSWORD not in call["command"]
        assert INITIAL_PASSWORD not in str(call["key"])


def test_the_transport_hands_the_password_to_sshpass_in_the_environment(
        monkeypatch):
    """It must never be on the command line, where `ps` would show it."""
    seen = {}

    class Proc:
        returncode = 0
        stdout = ""
        stderr = ""

    def fake_run(cmd, capture_output=True, text=True, timeout=None, env=None):
        seen["cmd"] = cmd
        seen["env"] = env
        return Proc()

    monkeypatch.setattr(t.subprocess, "run", fake_run)
    t.ssh_exec("10.1.0.4", "true", password=INITIAL_PASSWORD)

    assert INITIAL_PASSWORD not in " ".join(seen["cmd"])
    assert seen["env"]["SSHPASS"] == INITIAL_PASSWORD
    # The password path must not keep BatchMode, or ssh would never
    # ask for a password at all.
    assert "BatchMode" not in seen["cmd"]


def test_a_bootstrap_key_file_is_removed_afterwards(store, monkeypatch):
    """The one-time key is written, used, and unlinked."""
    node = make_node()
    ssh = FakeSSH(password=None, bootstrap_key=TEST_PRIVATE_KEY,
                  shared_key_path=str(store.shared_key_path))
    monkeypatch.setattr(t, "ssh_exec", ssh)

    written = []
    original = tempfile.mkstemp

    def spy(*a, **kw):
        fd, path = original(*a, **kw)
        written.append(path)
        return fd, path

    monkeypatch.setattr(tempfile, "mkstemp", spy)

    bootstrap_mod.bootstrap_node(None, node, store,
                                  bootstrap_key=TEST_PRIVATE_KEY)

    assert written, "the bootstrap key was not written to a file"
    for path in written:
        assert not os.path.exists(path), path


def test_the_store_never_hands_a_secret_back(store):
    """The console may see the fingerprint and whether something is set."""
    state = store.state(["standby-1", "primary-1"])
    blob = json.dumps(state)
    assert "PRIVATE KEY" not in blob
    assert state["shared"]["set"] is True
    assert state["shared"]["fingerprint"].startswith("SHA256:")
    assert state["nodes"][0]["initial_credential"] == "not set"


def test_a_stored_initial_credential_is_reported_as_set_but_not_shown(
        secret_dir, monkeypatch):
    monkeypatch.setenv("HA_CONTROL_SSH_INITIAL_EPHEMERAL", "0")
    s = sshkeys.CredentialStore(secret_dir)
    s.write_shared_keys(TEST_PRIVATE_KEY, TEST_PUBLIC_KEY)
    s.write_initial_credential("standby-1", "password", INITIAL_PASSWORD)

    state = s.state(["standby-1"])
    assert state["nodes"][0]["initial_credential"] == "set"
    assert INITIAL_PASSWORD not in json.dumps(state)


def test_the_bootstrap_deletes_the_stored_initial_credential(secret_dir,
                                                              monkeypatch):
    """Once the node is onboarded, the initial credential is gone."""
    monkeypatch.setenv("HA_CONTROL_SSH_INITIAL_EPHEMERAL", "0")
    s = sshkeys.CredentialStore(secret_dir)
    s.write_shared_keys(TEST_PRIVATE_KEY, TEST_PUBLIC_KEY)
    s.write_initial_credential("standby-1", "password", INITIAL_PASSWORD)

    ssh = FakeSSH(shared_key_path=str(s.shared_key_path))
    monkeypatch.setattr(t, "ssh_exec", ssh)

    bootstrap_mod.bootstrap_node(None, make_node(), s,
                                  password=INITIAL_PASSWORD)

    assert not list(s.dir.glob("initial_*"))
    assert s.read_initial_credential("standby-1") is None


def test_a_failed_bootstrap_scrubs_the_password(store, monkeypatch):
    """A refusal that quotes the password back is scrubbed."""
    node = make_node()
    ssh = FakeSSH(password="a-different-password", echo_password=True,
                  shared_key_path=str(store.shared_key_path))
    monkeypatch.setattr(t, "ssh_exec", ssh)

    with pytest.raises(bootstrap_mod.BootstrapError) as exc:
        bootstrap_mod.bootstrap_node(None, node, store,
                                     password=INITIAL_PASSWORD)

    message = str(exc.value)
    assert INITIAL_PASSWORD not in message
    assert "***" in message


def test_a_failed_bootstrap_scrubs_the_chained_exception(store, monkeypatch):
    """The job log keeps the traceback, so the chain is scrubbed too."""
    node = make_node()
    ssh = FakeSSH(password="a-different-password", echo_password=True,
                  shared_key_path=str(store.shared_key_path))
    # The connection itself fails, rather than being refused.
    def boom(*a, **kw):
        raise t.SSHError(f"the password {INITIAL_PASSWORD} was rejected")
    monkeypatch.setattr(t, "ssh_exec", boom)

    with pytest.raises(bootstrap_mod.BootstrapError) as exc:
        bootstrap_mod.bootstrap_node(None, node, store,
                                     password=INITIAL_PASSWORD)

    assert INITIAL_PASSWORD not in str(exc.value)
    cause = exc.value.__cause__
    assert cause is not None
    assert INITIAL_PASSWORD not in json.dumps([str(a) for a in cause.args])


def test_a_failed_bootstrap_leaves_the_node_untouched(store, monkeypatch):
    """Nothing is installed when the first connection fails."""
    node = make_node()
    ssh = FakeSSH(password="a-different-password",
                  shared_key_path=str(store.shared_key_path))
    monkeypatch.setattr(t, "ssh_exec", ssh)

    with pytest.raises(bootstrap_mod.BootstrapError) as exc:
        bootstrap_mod.bootstrap_node(None, node, store,
                                     password=INITIAL_PASSWORD)

    assert "Nothing was changed" in str(exc.value)
    assert not ssh.installs
    assert not store.is_onboarded("standby-1")


def test_the_api_scrubs_a_credential_shaped_message():
    """The console's own scrubber replaces the value, not just the name."""
    from ha_control import api

    assert "hunter2" not in api.redact("password=hunter2")
    assert api.redact("password=hunter2") == "password=***"
    assert "hunter2" not in api.redact("connect postgres://u:hunter2@h/db")
    assert "BEGIN" not in api.redact(
        "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n"
        "-----END OPENSSH PRIVATE KEY-----")


# ---------------------------------------------------------------------------
# 2. The shared key is required after the onboarding
# ---------------------------------------------------------------------------


def test_after_the_onboarding_the_node_is_reached_with_the_shared_key(store,
                                                                      monkeypatch):
    node = make_node()
    ssh = FakeSSH(shared_key_path=str(store.shared_key_path))
    monkeypatch.setattr(t, "ssh_exec", ssh)

    bootstrap_mod.bootstrap_node(None, node, store, password=INITIAL_PASSWORD)

    assert store.is_onboarded("standby-1")
    assert store.resolve_key(node) == str(store.shared_key_path)
    # The verification connection used the shared key, and nothing else.
    assert ssh.calls[-1]["key"] == str(store.shared_key_path)
    assert ssh.calls[-1]["password"] is None


def test_a_node_that_is_not_onboarded_uses_its_configured_key(store):
    node = make_node()
    assert store.resolve_key(node) == "/root/.ssh/id_rsa"


def test_an_onboarded_node_can_be_bootstrapped_again(store, monkeypatch):
    """A rebuilt machine, or a rotated shared key, needs the key again.

    The onboarding marker says the node was onboarded; it does not say
    the key is still on it. The console offers the bootstrap again for
    exactly that case.
    """
    node = make_node()
    ssh = FakeSSH(shared_key_path=str(store.shared_key_path))
    monkeypatch.setattr(t, "ssh_exec", ssh)

    bootstrap_mod.bootstrap_node(None, node, store, password=INITIAL_PASSWORD)
    assert store.is_onboarded("standby-1")

    result = bootstrap_mod.bootstrap_node(None, node, store,
                                          password=INITIAL_PASSWORD)

    assert result["onboarded"] is True
    assert len(ssh.installs) == 2
    # The install is guarded, so the key is not added twice.
    assert "grep -qxF" in ssh.installs[-1]
    # And the shared key, not the initial credential, is what verifies it.
    assert ssh.calls[-1]["key"] == str(store.shared_key_path)
    assert ssh.calls[-1]["password"] is None


def test_an_onboarded_node_without_a_shared_key_is_an_error(store):
    """The node cannot be reached, and the app says so."""
    node = make_node()
    store.mark_onboarded("standby-1")
    store.shared_key_path.unlink()
    with pytest.raises(sshkeys.CredentialError) as exc:
        store.resolve_key(node)
    assert "cannot be reached" in str(exc.value)


def test_a_failed_verification_puts_the_node_back(store, monkeypatch):
    """The shared key did not work, so the node is left as it was."""
    node = make_node()
    ssh = FakeSSH(shared_key_ok=False,
                  shared_key_path=str(store.shared_key_path))
    monkeypatch.setattr(t, "ssh_exec", ssh)

    with pytest.raises(bootstrap_mod.BootstrapError) as exc:
        bootstrap_mod.bootstrap_node(None, node, store,
                                     password=INITIAL_PASSWORD)

    assert "put back the way it was" in str(exc.value)
    # The rollback was sent to the node.
    assert ssh.rollbacks
    # And the node is not marked as onboarded.
    assert not store.is_onboarded("standby-1")
    assert store.resolve_key(node) == "/root/.ssh/id_rsa"


def test_a_failed_install_puts_the_node_back(store, monkeypatch):
    """The install can fail after the key was appended.

    The file may have been touched when the command died, so the node
    is put back - and the error says what state it is in.
    """
    node = make_node()
    ssh = FakeSSH(shared_key_path=str(store.shared_key_path))

    def boom(host, command, user="root", key=None, timeout=60, check=True,
             password=None):
        if "grep -qxF" in command:
            ssh.installs.append(command)
            raise t.SSHError("the connection was lost")
        return ssh(host, command, user=user, key=key, timeout=timeout,
                   check=check, password=password)

    monkeypatch.setattr(t, "ssh_exec", boom)

    with pytest.raises(bootstrap_mod.BootstrapError) as exc:
        bootstrap_mod.bootstrap_node(None, node, store,
                                     password=INITIAL_PASSWORD)

    assert "put back the way it was" in str(exc.value)
    assert ssh.rollbacks
    assert not store.is_onboarded("standby-1")


def test_a_failed_rollback_says_the_node_may_have_changed(store, monkeypatch):
    """When the rollback fails, the error must not claim the node is
    untouched."""
    node = make_node()
    ssh = FakeSSH(shared_key_ok=False,
                  shared_key_path=str(store.shared_key_path))

    def boom(host, command, user="root", key=None, timeout=60, check=True,
             password=None):
        if "authorized_keys.ha-control.bak" in command and "rm -f" in command:
            raise t.SSHError("the connection was lost")
        return ssh(host, command, user=user, key=key, timeout=timeout,
                   check=check, password=password)

    monkeypatch.setattr(t, "ssh_exec", boom)

    with pytest.raises(bootstrap_mod.BootstrapError) as exc:
        bootstrap_mod.bootstrap_node(None, node, store,
                                     password=INITIAL_PASSWORD)

    assert "may have been changed" in str(exc.value)
    assert "put back the way it was" not in str(exc.value)


def test_a_restore_that_works_says_the_node_is_back(store, monkeypatch):
    """The restore succeeded, so the node is the way it was.

    The shared public key must not be on the node any more.
    """
    node = make_node()
    host = FakeHost(authorized_keys="ssh-ed25519 AAAA other-key\n",
                    restore="ok",
                    shared_key_path=str(store.shared_key_path))
    monkeypatch.setattr(t, "ssh_exec", host)

    with pytest.raises(bootstrap_mod.BootstrapError) as exc:
        bootstrap_mod.bootstrap_node(None, node, store,
                                     password=INITIAL_PASSWORD)

    assert "put back the way it was" in str(exc.value)
    assert host.restored is True
    # The file is the one that was there before the install.
    assert host.authorized_keys == "ssh-ed25519 AAAA other-key\n"
    assert TEST_PUBLIC_KEY.split()[1] not in host.authorized_keys


def test_a_restore_that_fails_says_the_node_may_have_changed(store,
                                                              monkeypatch):
    """A restore that fails is not a restore.

    `cp: permission denied` is a non-zero exit code, not an exception:
    the connection is fine, the command failed. The old code ignored
    the result of the restore and reported that the node had been put
    back the way it was - while the shared key was still on it.
    """
    node = make_node()
    host = FakeHost(restore="error",
                    shared_key_path=str(store.shared_key_path))
    monkeypatch.setattr(t, "ssh_exec", host)

    with pytest.raises(bootstrap_mod.BootstrapError) as exc:
        bootstrap_mod.bootstrap_node(None, node, store,
                                     password=INITIAL_PASSWORD)

    message = str(exc.value)
    assert "may have been changed" in message
    assert "put back the way it was" not in message
    # The operator is told what went wrong and what to do about it.
    assert "permission denied" in message
    assert "authorized_keys" in message
    # And the node really does still hold the shared public key.
    assert TEST_PUBLIC_KEY.split()[1] in host.authorized_keys


def test_an_unreachable_node_during_the_restore_says_it_may_have_changed(
        store, monkeypatch):
    """The node cannot be reached while the restore runs."""
    node = make_node()
    host = FakeHost(restore="unreachable",
                    shared_key_path=str(store.shared_key_path))
    monkeypatch.setattr(t, "ssh_exec", host)

    with pytest.raises(bootstrap_mod.BootstrapError) as exc:
        bootstrap_mod.bootstrap_node(None, node, store,
                                     password=INITIAL_PASSWORD)

    message = str(exc.value)
    assert "may have been changed" in message
    assert "put back the way it was" not in message
    assert "authorized_keys" in message
    # The shared public key is still on the node: nobody removed it.
    assert TEST_PUBLIC_KEY.split()[1] in host.authorized_keys


def test_the_bootstrap_needs_a_shared_key(store, monkeypatch):
    """Nothing is installed without a key to install."""
    empty = sshkeys.CredentialStore(store.dir.parent / "empty")
    empty.ensure_dir()
    ssh = FakeSSH()
    monkeypatch.setattr(t, "ssh_exec", ssh)

    with pytest.raises(bootstrap_mod.BootstrapError) as exc:
        bootstrap_mod.bootstrap_node(None, make_node(), empty,
                                     password=INITIAL_PASSWORD)
    assert "no shared key" in str(exc.value)
    assert not ssh.calls


def test_the_bootstrap_needs_an_initial_credential(store, monkeypatch):
    ssh = FakeSSH(shared_key_path=str(store.shared_key_path))
    monkeypatch.setattr(t, "ssh_exec", ssh)

    with pytest.raises(bootstrap_mod.BootstrapError) as exc:
        bootstrap_mod.bootstrap_node(None, make_node(), store)
    assert "no initial credential" in str(exc.value)


def test_the_bootstrap_uses_the_stored_initial_credential(store, monkeypatch):
    """A credential mounted as a secret file is used without being copied."""
    store.ephemeral = False
    store.write_initial_credential("standby-1", "password", INITIAL_PASSWORD)
    ssh = FakeSSH(shared_key_path=str(store.shared_key_path))
    monkeypatch.setattr(t, "ssh_exec", ssh)

    result = bootstrap_mod.bootstrap_node(None, make_node(), store)

    assert result["onboarded"] is True
    assert ssh.calls[0]["password"] == INITIAL_PASSWORD


def test_the_installed_public_key_is_the_shared_one(store, monkeypatch):
    node = make_node()
    ssh = FakeSSH(shared_key_path=str(store.shared_key_path))
    monkeypatch.setattr(t, "ssh_exec", ssh)

    bootstrap_mod.bootstrap_node(None, node, store, password=INITIAL_PASSWORD)

    assert ssh.installs
    script = ssh.installs[0]
    assert "authorized_keys" in script
    assert _BLOB in script
    # The install is guarded: it is not appended twice, and the file is
    # backed up first.
    assert "grep -qxF" in script
    assert "authorized_keys.ha-control.bak" in script


def test_the_install_script_cannot_be_shaped_by_the_key(store, monkeypatch):
    """Only the key type and the blob reach the remote shell."""
    node = make_node()
    ssh = FakeSSH(shared_key_path=str(store.shared_key_path))
    monkeypatch.setattr(t, "ssh_exec", ssh)

    # A public key whose comment tries to run something.
    store.write_shared_keys(TEST_PRIVATE_KEY, f"{TEST_PUBLIC_KEY}; rm -rf /")
    assert store.read_shared_public_key().strip() == f"ssh-ed25519 {_BLOB}"

    bootstrap_mod.bootstrap_node(None, node, store, password=INITIAL_PASSWORD)

    script = ssh.installs[0]
    assert "rm -rf" not in script
    assert _BLOB in script


def test_a_malformed_public_key_is_refused(store):
    """The blob has to be base64, or it is not a key."""
    with pytest.raises(sshkeys.CredentialError):
        store.write_shared_keys(TEST_PRIVATE_KEY,
                                "ssh-ed25519 AAAAB3NzaC1yc2E'test; rm -rf /")


# ---------------------------------------------------------------------------
# 3. The server status
# ---------------------------------------------------------------------------


def test_the_server_status_has_the_readings(monkeypatch):
    node = make_node()
    monkeypatch.setattr(t, "ssh_exec", ServerSSH())
    monkeypatch.setattr(t, "ssh_reachable", reachable_for)
    monkeypatch.setattr(t, "scalar", lambda dsn, sql, timeout=30:
                        "/var/log/postgresql/postgresql-17-main.log")

    status = serverstatus.server_status(node)

    assert status["reachable"] is True
    assert status["disk"]["available"] is True
    assert status["disk"]["percent"] == 26
    assert status["memory"]["available"] is True
    assert status["memory"]["percent"] == 50
    assert status["postgres"]["available"] is True
    assert status["postgres"]["running"] is True
    assert status["log"]["available"] is True
    assert status["log"]["lines"]


def test_the_sql_state_is_carried_into_the_server_status(monkeypatch):
    node = make_node()
    monkeypatch.setattr(t, "ssh_exec", ServerSSH())
    monkeypatch.setattr(t, "ssh_reachable", reachable_for)
    monkeypatch.setattr(t, "scalar", lambda dsn, sql, timeout=30: "/log")

    status = serverstatus.server_status(node, {
        "version": "17.7", "in_recovery": True, "read_only": False,
        "lag_bytes": 4096, "lag_seconds": 0.2,
    })

    assert status["postgres"]["version"] == "17.7"
    assert status["postgres"]["in_recovery"] is True
    assert status["postgres"]["lag_bytes"] == 4096


def test_an_unreachable_node_is_clearly_marked(monkeypatch):
    """No empty readings pretending to be zeroes."""
    node = make_node()
    monkeypatch.setattr(t, "ssh_exec", ServerSSH())
    monkeypatch.setattr(t, "ssh_reachable", lambda *a, **kw: False)

    status = serverstatus.server_status(node)

    assert status["reachable"] is False
    assert "could not be reached" in status["reason"]
    for part in ("disk", "memory", "postgres", "log"):
        assert status[part]["available"] is False
        assert status[part]["reason"]
    assert status["disk"].get("percent") is None
    assert status["log"]["lines"] == []


def test_the_log_is_redacted(monkeypatch):
    """Nothing that looks like a credential reaches the browser."""
    node = make_node()
    monkeypatch.setattr(t, "ssh_exec", ServerSSH())
    monkeypatch.setattr(t, "ssh_reachable", reachable_for)
    monkeypatch.setattr(t, "scalar", lambda dsn, sql, timeout=30: "/log")

    status = serverstatus.server_status(node)
    blob = json.dumps(status)

    assert "s3cr3t" not in blob
    assert "password authentication failed" in blob


def test_the_log_is_capped(monkeypatch):
    """At most 60 lines, each one truncated."""
    node = make_node()
    ssh = ServerSSH()
    ssh.LOG = ["x" * 900] * 200
    monkeypatch.setattr(t, "ssh_exec", ssh)
    monkeypatch.setattr(t, "ssh_reachable", reachable_for)
    monkeypatch.setattr(t, "scalar", lambda dsn, sql, timeout=30: "/log")

    status = serverstatus.server_status(node)

    assert len(status["log"]["lines"]) <= serverstatus.MAX_LOG_LINES
    assert len(status["log"]["lines"][0]) <= serverstatus.MAX_LINE_LENGTH + 2


def test_a_containerised_node_reads_the_docker_log(monkeypatch):
    """The log location depends on how the node runs PostgreSQL."""
    node = make_node(service="my-postgres-replica")
    ssh = ServerSSH(container="pg-replica-1")
    monkeypatch.setattr(t, "ssh_exec", ssh)
    monkeypatch.setattr(t, "ssh_reachable", reachable_for)

    status = serverstatus.server_status(node)

    assert status["log"]["source"] == "docker logs pg-replica-1"
    assert any("docker logs" in c for c in ssh.commands)


def test_the_redactor_covers_the_usual_shapes():
    r = serverstatus.redact_log
    assert "hunter2" not in r("password=hunter2")
    assert "hunter2" not in r("PGPASSWORD=hunter2")
    assert "hunter2" not in r("secret=hunter2")
    assert "hunter2" not in r("postgresql://app:hunter2@host/db")
    assert ("md5" + "a" * 32) not in r("md5" + "a" * 32)
    assert "BEGIN" not in r(
        "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n"
        "-----END OPENSSH PRIVATE KEY-----")
    assert r("nothing to see here") == "nothing to see here"


PEM_BLOCK = (
    "-----BEGIN OPENSSH PRIVATE KEY-----\n"
    "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtz\n"
    "c2VjcmV0LWtleS1tYXRlcmlhbC1ub3QtcmVhbGx5LXNlY3JldC1hdC1hbGw\n"
    "-----END OPENSSH PRIVATE KEY-----"
)


def test_a_multi_line_private_key_is_redacted():
    """A PEM block spans lines; a per-line redaction never catches it."""
    out = serverstatus.redact_log(PEM_BLOCK)
    assert "BEGIN" not in out
    assert "b3BlbnNzaC1rZXktdjE" not in out
    assert "c2VjcmV0LWtleS1tYXRlcmlhbC" not in out
    assert "private key" in out


def test_a_truncated_private_key_is_redacted():
    """A block whose END is missing must not leak its body either."""
    out = serverstatus.redact_log(
        "LOG: something went wrong\n"
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtz")
    assert "b3BlbnNzaC1rZXktdjE" not in out
    assert "BEGIN" not in out


def test_a_multi_line_private_key_never_reaches_the_console(monkeypatch):
    """The log is redacted as a whole, before it is split into lines."""
    class KeyLog(ServerSSH):
        LOG = [
            "2026-12-07 09:12:01 UTC [12] LOG:  database system is ready",
            PEM_BLOCK,
            "2026-12-07 09:13:01 UTC [12] LOG:  done",
        ]

    node = make_node()
    monkeypatch.setattr(t, "ssh_exec", KeyLog())
    monkeypatch.setattr(t, "ssh_reachable", reachable_for)
    monkeypatch.setattr(t, "scalar", lambda dsn, sql, timeout=30: "/log")

    status = serverstatus.server_status(node)
    blob = json.dumps(status)

    assert "b3BlbnNzaC1rZXktdjE" not in blob
    assert "c2VjcmV0LWtleS1tYXRlcmlhbC" not in blob
    assert "BEGIN OPENSSH" not in blob
    # The rest of the log is still there.
    assert "database system is ready" in blob


def test_a_multi_line_private_key_is_scrubbed_from_an_error(monkeypatch):
    """The job log keeps the traceback, so the scrubber has to catch it."""
    from ha_control import api

    out = api.redact("the connection failed:\n" + PEM_BLOCK)
    assert "b3BlbnNzaC1rZXktdjE" not in out
    assert "BEGIN OPENSSH" not in out


# The body of a private key. It is not a real key: it is the marker
# every redaction test looks for.
KEY_BODY = "c2VjcmV0LWtleS1tYXRlcmlhbC1ub3QtcmVhbGx5LXNlY3JldC1hdC1hbGw"


def _block_shapes():
    """The shapes of a private key, split at the BEGIN marker.

    The first list is the line the block starts on, the second is the
    rest of it. A test can put the first list above the window the
    console shows and the second inside it - which is the case the
    redaction used to miss, because a pattern that needs the BEGIN and
    the END in the same text cannot match a block whose BEGIN is not in
    the window any more.
    """
    return {
        "upper case": (
            ["-----BEGIN OPENSSH PRIVATE KEY-----"],
            [KEY_BODY, "-----END OPENSSH PRIVATE KEY-----"],
        ),
        "lower case": (
            ["-----begin openssh private key-----"],
            [KEY_BODY, "-----end openssh private key-----"],
        ),
        "mixed case": (
            ["-----Begin OpenSSH Private Key-----"],
            [KEY_BODY, "-----End OpenSSH Private Key-----"],
        ),
        "no END": (
            ["-----BEGIN OPENSSH PRIVATE KEY-----"],
            [KEY_BODY],
        ),
        "two blocks": (
            ["-----BEGIN OPENSSH PRIVATE KEY-----"],
            [KEY_BODY, "-----END OPENSSH PRIVATE KEY-----",
             "-----BEGIN RSA PRIVATE KEY-----",
             KEY_BODY + "-second", "-----END RSA PRIVATE KEY-----"],
        ),
        "split by other lines": (
            ["-----BEGIN OPENSSH PRIVATE KEY-----"],
            [KEY_BODY, "LOG: a line inside the block", KEY_BODY,
             "-----END OPENSSH PRIVATE KEY-----"],
        ),
    }


@pytest.mark.parametrize("shape", list(_block_shapes()))
def test_a_private_key_that_starts_above_the_window_is_redacted(monkeypatch,
                                                                shape):
    """A block whose BEGIN is above the window is still private."""
    head, tail = _block_shapes()[shape]
    log = (
        head
        + [f"LOG: filler line {i}" for i in range(70)]
        + tail
        + [f"LOG: ordinary line {i}" for i in range(29)]
    )
    node = make_node()
    ssh = ServerSSH()
    ssh.LOG = log
    monkeypatch.setattr(t, "ssh_exec", ssh)
    monkeypatch.setattr(t, "ssh_reachable", reachable_for)
    monkeypatch.setattr(t, "scalar", lambda dsn, sql, timeout=30: "/log")

    status = serverstatus.server_status(node)
    blob = json.dumps(status)

    assert KEY_BODY not in blob
    assert "BEGIN OPENSSH" not in blob
    assert "begin openssh" not in blob


def test_the_log_around_a_redacted_block_is_kept(monkeypatch):
    """The redaction takes the block out, not the log with it."""
    node = make_node()
    ssh = ServerSSH()
    ssh.LOG = (
        ["-----BEGIN OPENSSH PRIVATE KEY-----"]
        + [f"LOG: filler line {i}" for i in range(70)]
        + [KEY_BODY, "-----END OPENSSH PRIVATE KEY-----"]
        + [f"LOG: ordinary line {i}" for i in range(29)]
    )
    monkeypatch.setattr(t, "ssh_exec", ssh)
    monkeypatch.setattr(t, "ssh_reachable", reachable_for)
    monkeypatch.setattr(t, "scalar", lambda dsn, sql, timeout=30: "/log")

    status = serverstatus.server_status(node)
    blob = json.dumps(status)

    assert KEY_BODY not in blob
    # The rest of the log is still there.
    assert "ordinary line 28" in blob


def test_a_private_key_above_the_window_never_reaches_the_api(
        client, cluster_file, fake_cluster, monkeypatch):
    """Nothing private is in the answer the browser gets."""
    client.login()
    head, tail = _block_shapes()["upper case"]
    ssh = ServerSSH()
    ssh.LOG = (
        head
        + [f"LOG: filler line {i}" for i in range(70)]
        + tail
        + [f"LOG: ordinary line {i}" for i in range(29)]
    )
    monkeypatch.setattr(t, "ssh_exec", ssh)
    monkeypatch.setattr(t, "ssh_reachable", reachable_for)
    monkeypatch.setattr(t, "scalar", lambda dsn, sql, timeout=30: "/log")

    status, body = client.get("/api/servers")

    assert status == 200
    blob = json.dumps(body)
    assert KEY_BODY not in blob
    assert "BEGIN OPENSSH" not in blob


def test_a_lowercase_private_key_is_redacted():
    """The markers are matched without regard to their case."""
    out = serverstatus.redact_log(
        "-----begin openssh private key-----\n"
        f"{KEY_BODY}\n"
        "-----end openssh private key-----")
    assert KEY_BODY not in out
    assert "private key" in out


def test_a_mixed_case_private_key_is_redacted():
    """Mixed case is mixed case too."""
    out = serverstatus.redact_log(
        "-----Begin OpenSSH Private Key-----\n"
        f"{KEY_BODY}\n"
        "-----End OpenSSH Private Key-----")
    assert KEY_BODY not in out
    assert "private key" in out


def test_a_lowercase_private_key_is_scrubbed_from_an_error():
    """The error scrubber matches the same way."""
    from ha_control import api

    out = api.redact("the connection failed:\n"
                     "-----begin openssh private key-----\n"
                     f"{KEY_BODY}\n"
                     "-----end openssh private key-----")
    assert KEY_BODY not in out
    assert "BEGIN OPENSSH" not in out.upper()


def test_two_private_keys_are_redacted():
    """Two blocks in one log are both removed."""
    out = serverstatus.redact_log(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        f"{KEY_BODY}\n"
        "-----END OPENSSH PRIVATE KEY-----\n"
        "LOG: a line between the two blocks\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        f"{KEY_BODY}-second\n"
        "-----END RSA PRIVATE KEY-----")
    assert KEY_BODY not in out
    assert f"{KEY_BODY}-second" not in out
    # The line between them was not inside a block, so it is kept.
    assert "a line between the two blocks" in out


def test_a_private_key_split_by_other_lines_is_redacted():
    """Other log lines inside the block do not stop it being removed."""
    out = serverstatus.redact_log(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        f"{KEY_BODY}\n"
        "LOG: another line inside the block\n"
        f"{KEY_BODY}-continued\n"
        "-----END OPENSSH PRIVATE KEY-----")
    assert KEY_BODY not in out
    assert "another line inside the block" not in out


def test_a_private_key_on_one_long_line_is_redacted():
    """A block written on a single long line is still a block."""
    out = serverstatus.redact_log(
        "-----BEGIN OPENSSH PRIVATE KEY----- " + ("A" * 5000) +
        " -----END OPENSSH PRIVATE KEY-----")
    assert "AAAA" not in out
    assert "private key" in out


def test_a_private_key_on_one_long_line_is_redacted_in_any_case():
    """The same line, with markers that are not in upper case.

    The line is long enough that it is cut to the window's length
    after the redaction - the redaction has to happen first, or the
    marker at the end of the line is cut away and the body survives.
    """
    out = serverstatus.redact_log(
        "-----begin openssh private key----- " + ("A" * 5000) +
        " -----end openssh private key-----")
    assert "AAAA" not in out
    assert "private key" in out


def test_a_truncated_private_key_erases_the_lines_after_it():
    """A block whose END is missing is removed - and so is what follows.

    There is no way to tell where a key that was cut short ends, so
    everything from the BEGIN onwards is dropped. The log after it is
    lost with it. That is the safe way round: a key that is not shown
    is better than a key that is.
    """
    out = serverstatus.redact_log(
        "LOG: something went wrong\n"
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        f"{KEY_BODY}\n"
        "LOG: a line that comes after it\n")
    assert KEY_BODY not in out
    assert "BEGIN" not in out
    assert "a line that comes after it" not in out


# ---------------------------------------------------------------------------
# The HTTP surface
# ---------------------------------------------------------------------------


def test_the_credentials_endpoint_needs_a_session(client):
    status, body = client.get("/api/credentials")
    assert status == 401
    assert body["code"] == "not_authenticated"


def test_the_server_endpoint_needs_a_session(client):
    status, _ = client.get("/api/servers")
    assert status == 401


def test_the_credentials_endpoint_never_returns_a_private_key(client,
                                                              cluster_file,
                                                              secret_dir):
    client.login()
    status, body = client.get("/api/credentials")
    assert status == 200
    blob = json.dumps(body)
    assert "PRIVATE KEY" not in blob
    assert body["shared"]["set"] is False
    assert body["shared"]["fingerprint"] is None
    assert {n["name"] for n in body["nodes"]} == {"primary-1", "standby-1"}


def test_the_shared_key_endpoint_needs_the_csrf_token(client, cluster_file,
                                                       secret_dir):
    client.login()
    client.csrf = None
    status, body = client.post("/api/credentials/shared-key",
                               {"action": "generate"})
    assert status == 403
    assert body["code"] == "bad_csrf"


def test_the_bootstrap_endpoint_needs_the_csrf_token(client, cluster_file,
                                                      secret_dir):
    client.login()
    client.csrf = None
    status, _ = client.post("/api/nodes/bootstrap",
                             {"node": "standby-1", "confirm": "standby-1",
                              "password": INITIAL_PASSWORD})
    assert status == 403


def test_the_bootstrap_endpoint_needs_the_typed_confirmation(client,
                                                              cluster_file,
                                                              secret_dir):
    client.login()
    status, body = client.post("/api/nodes/bootstrap",
                               {"node": "standby-1", "confirm": "standby-0",
                                "password": INITIAL_PASSWORD})
    assert status == 400
    assert "standby-1" in body["error"]


def test_the_bootstrap_endpoint_needs_an_initial_credential(client,
                                                             cluster_file,
                                                             secret_dir):
    client.login()
    status, body = client.post("/api/nodes/bootstrap",
                               {"node": "standby-1", "confirm": "standby-1"})
    assert status == 400
    assert "initial credential" in body["error"]


@needs_ssh_keygen
def test_a_generated_shared_key_is_never_handed_back(client, cluster_file,
                                                       secret_dir):
    client.login()
    status, body = client.post("/api/credentials/shared-key",
                               {"action": "generate"})
    assert status == 200
    assert body["set"] is True
    assert body["fingerprint"].startswith("SHA256:")
    assert "PRIVATE KEY" not in json.dumps(body)
    # The public key is public.
    assert body["public_key"].startswith("ssh-")


def test_an_imported_shared_key_is_never_handed_back(client, cluster_file,
                                                      secret_dir):
    client.login()
    status, body = client.post("/api/credentials/shared-key",
                               {"action": "import",
                                "private_key": TEST_PRIVATE_KEY,
                                "public_key": TEST_PUBLIC_KEY})
    assert status == 200
    assert "PRIVATE KEY" not in json.dumps(body)
    assert body["fingerprint"].startswith("SHA256:")


def test_the_activity_log_records_the_change_without_the_value(client,
                                                               cluster_file,
                                                               secret_dir):
    client.login()
    client.post("/api/credentials/shared-key",
                {"action": "import",
                 "private_key": TEST_PRIVATE_KEY,
                 "public_key": TEST_PUBLIC_KEY})
    _, body = client.get("/api/activity")
    assert body["entries"]
    assert any("shared SSH key" in e["action"] for e in body["entries"])
    assert "PRIVATE KEY" not in json.dumps(body)


def test_the_bootstrap_request_does_not_echo_the_password(client,
                                                           cluster_file,
                                                           secret_dir,
                                                           monkeypatch):
    """The response, the job and the activity log carry no value."""
    client.login()
    store = sshkeys.CredentialStore(secret_dir)
    store.write_shared_keys(TEST_PRIVATE_KEY, TEST_PUBLIC_KEY)
    ssh = FakeSSH(shared_key_path=str(store.shared_key_path))
    monkeypatch.setattr(t, "ssh_exec", ssh)

    status, body = client.post("/api/nodes/bootstrap",
                               {"node": "standby-1", "confirm": "standby-1",
                                "password": INITIAL_PASSWORD})
    assert status == 202
    assert INITIAL_PASSWORD not in json.dumps(body)

    # Wait for the job to finish.
    job = None
    for _ in range(100):
        _, job = client.get(f"/api/jobs/{body['id']}")
        if job["state"] != "running":
            break
        time.sleep(0.05)
    assert job["state"] == "ok", job
    assert INITIAL_PASSWORD not in json.dumps(job)

    _, activity = client.get("/api/activity")
    assert INITIAL_PASSWORD not in json.dumps(activity)
    assert any("bootstrap" in e["action"] for e in activity["entries"])


def test_the_server_endpoint_marks_an_unreachable_node(client, cluster_file,
                                                        fake_cluster,
                                                        monkeypatch):
    client.login()
    monkeypatch.setattr(t, "ssh_exec", ServerSSH())
    monkeypatch.setattr(t, "ssh_reachable", reachable_for)
    monkeypatch.setattr(t, "scalar", lambda dsn, sql, timeout=30:
                        "/var/log/postgresql/x.log")

    status, body = client.get("/api/servers")
    assert status == 200
    servers = {s["name"]: s for s in body["servers"]}
    assert set(servers) == {"primary-1", "standby-1"}

    good = servers["standby-1"]
    assert good["reachable"] is True
    assert good["disk"]["available"] is True
    assert good["memory"]["available"] is True
    assert good["postgres"]["available"] is True
    assert good["log"]["available"] is True

    bad = servers["primary-1"]
    assert bad["reachable"] is False
    assert bad["reason"]
    for part in ("disk", "memory", "postgres", "log"):
        assert bad[part]["available"] is False
        assert bad[part]["reason"]


# ---------------------------------------------------------------------------
# 4. The environment is a source for the initial credential
# ---------------------------------------------------------------------------


def test_the_initial_credential_can_come_from_the_environment(store,
                                                              monkeypatch):
    """The README promises it. The code has to read it."""
    monkeypatch.setenv("HA_CONTROL_INITIAL_CREDENTIAL_STANDBY_1",
                       INITIAL_PASSWORD)

    assert store.read_initial_credential("standby-1") == ("password",
                                                           INITIAL_PASSWORD)
    # It is for that node only.
    assert store.read_initial_credential("primary-1") is None


def test_the_generic_environment_credential_is_for_any_node(store, monkeypatch):
    monkeypatch.setenv("HA_CONTROL_INITIAL_CREDENTIAL", INITIAL_PASSWORD)
    assert store.read_initial_credential("standby-1")[1] == INITIAL_PASSWORD
    assert store.read_initial_credential("primary-1")[1] == INITIAL_PASSWORD


def test_a_private_key_in_the_environment_is_used_as_a_key(store, monkeypatch):
    monkeypatch.setenv("HA_CONTROL_INITIAL_CREDENTIAL", TEST_PRIVATE_KEY)

    kind, value = store.read_initial_credential("standby-1")
    assert kind == "key"
    assert value == TEST_PRIVATE_KEY.rstrip("\n")


def test_the_environment_wins_over_a_staged_credential(store, monkeypatch):
    store.ephemeral = False
    store.write_initial_credential("standby-1", "password", "staged-value")
    monkeypatch.setenv("HA_CONTROL_INITIAL_CREDENTIAL_STANDBY_1",
                       INITIAL_PASSWORD)

    assert store.read_initial_credential("standby-1")[1] == INITIAL_PASSWORD


def test_the_bootstrap_uses_the_environment_credential(store, monkeypatch):
    """The operator does not have to paste it in the browser either."""
    monkeypatch.setenv("HA_CONTROL_INITIAL_CREDENTIAL_STANDBY_1",
                       INITIAL_PASSWORD)
    node = make_node()
    ssh = FakeSSH(shared_key_path=str(store.shared_key_path))
    monkeypatch.setattr(t, "ssh_exec", ssh)

    result = bootstrap_mod.bootstrap_node(None, node, store)

    assert result["onboarded"] is True
    assert ssh.calls[0]["password"] == INITIAL_PASSWORD


def test_the_environment_credential_is_not_written_to_disk(store, monkeypatch):
    """It comes from the environment and stays there."""
    monkeypatch.setenv("HA_CONTROL_INITIAL_CREDENTIAL_STANDBY_1",
                       INITIAL_PASSWORD)
    node = make_node()
    ssh = FakeSSH(shared_key_path=str(store.shared_key_path))
    monkeypatch.setattr(t, "ssh_exec", ssh)

    bootstrap_mod.bootstrap_node(None, node, store)

    for path in store.dir.rglob("*"):
        if path.is_file():
            assert INITIAL_PASSWORD not in path.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# 5. The host keys, the deadlines and the refusals
# ---------------------------------------------------------------------------


def test_ssh_records_the_host_keys_where_the_app_can_write(monkeypatch,
                                                             tmp_path):
    """Without a writable file, ssh accepts a host key and forgets it."""
    known = tmp_path / "known_hosts"
    monkeypatch.setenv("HA_CONTROL_KNOWN_HOSTS", str(known))
    seen = {}

    class Proc:
        returncode = 0
        stdout = ""
        stderr = ""

    def fake_run(cmd, **kw):
        seen["cmd"] = cmd
        return Proc()

    monkeypatch.setattr(t.subprocess, "run", fake_run)
    t.ssh_exec("10.1.0.4", "true")

    assert f"UserKnownHostsFile={known}" in seen["cmd"]


def test_the_known_hosts_path_is_only_used_where_it_can_be_written(monkeypatch,
                                                                   tmp_path):
    """A directory that cannot be written to is not offered to ssh."""
    monkeypatch.setenv("HA_CONTROL_KNOWN_HOSTS",
                       str(tmp_path / "no-such-dir" / "known_hosts"))
    assert t.known_hosts_path() is None


def test_the_log_path_is_quoted(monkeypatch):
    """The path comes from the server, so it is quoted for the shell."""
    node = make_node()
    ssh = ServerSSH()
    monkeypatch.setattr(t, "ssh_exec", ssh)
    monkeypatch.setattr(t, "ssh_reachable", reachable_for)
    monkeypatch.setattr(t, "scalar", lambda dsn, sql, timeout=30:
                        "/var/log/postgresql/a b.log")

    serverstatus.server_status(node)

    tails = [c for c in ssh.commands if c.startswith("tail -n")]
    assert tails, ssh.commands
    assert "'/var/log/postgresql/a b.log'" in tails[0]


def test_the_server_status_has_a_deadline(monkeypatch):
    """A node that does not answer in time says so."""
    node = make_node()
    monkeypatch.setattr(t, "ssh_exec", ServerSSH())
    monkeypatch.setattr(t, "ssh_reachable", reachable_for)
    monkeypatch.setattr(t, "scalar", lambda dsn, sql, timeout=30: "/log")

    status = serverstatus.server_status(node,
                                         deadline=time.monotonic() - 1)

    assert status["timed_out"] is True
    assert "ran out of time" in status["reason"]


def test_the_collection_reports_the_nodes_it_did_not_reach(cluster_file,
                                                            monkeypatch):
    """The whole collection has a deadline, and it is reported."""
    from ha_control import config as cfg

    monkeypatch.setattr(t, "ssh_exec", ServerSSH())
    monkeypatch.setattr(t, "ssh_reachable", reachable_for)
    monkeypatch.setattr(t, "scalar", lambda dsn, sql, timeout=30: "/log")

    cluster = cfg.load()
    out = serverstatus.collect(cluster, deadline=time.monotonic() - 1)

    assert len(out) == len(cluster.nodes)
    assert all(s["timed_out"] for s in out)
    assert all("ran out of time" in s["reason"] for s in out)


def test_the_server_endpoint_keeps_to_its_deadline_when_the_database_hangs(
        client, cluster_file, monkeypatch):
    """The deadline covers the database, not only the SSH commands.

    A database that answers the first query and then stops must not
    hold the request open past the time the endpoint advertises. The
    cluster snapshot is a database query, so it has to be inside the
    deadline too - and the time that is left is what the queries are
    given.
    """
    from ha_control import api

    monkeypatch.setattr(api, "SERVER_TIMEOUT", 2.0)
    monkeypatch.setattr(t, "ssh_exec", ServerSSH())
    monkeypatch.setattr(t, "ssh_reachable", reachable_for)

    calls = []

    def hanging_query(dsn, sql, timeout=30):
        calls.append((sql, timeout))
        if sql.strip() == "SELECT 1":
            return t.SQLResult(["?column?"], [("1",)])
        # The database answers the first query and then stops.
        time.sleep(timeout)
        raise t.SQLError(f"query timed out after {timeout}s")

    def hanging_scalar(dsn, sql, timeout=30):
        calls.append((sql, timeout))
        time.sleep(timeout)
        raise t.SQLError(f"query timed out after {timeout}s")

    monkeypatch.setattr(t, "query", hanging_query)
    monkeypatch.setattr(t, "scalar", hanging_scalar)

    client.login()
    started = time.monotonic()
    status, body = client.get("/api/servers")
    elapsed = time.monotonic() - started

    assert status == 200
    assert body["timeout_seconds"] == 2.0
    # The request is back within the deadline it advertises.
    assert elapsed < 3.5, f"the request took {elapsed:.1f}s"
    # And no query was given more time than the deadline had left.
    assert calls
    for sql, timeout in calls:
        assert timeout <= 2.0, (sql, timeout)
    # The nodes that were not reached are reported as such.
    assert body["timed_out"] == ["primary-1", "standby-1"]


def test_a_missing_key_blocks_the_switch(client, cluster_file, fake_cluster,
                                         monkeypatch):
    """A missing key is a blocked switch, not a server error."""

    def boom(*a, **kw):
        raise t.SSHError("the shared key is not in the credential store")

    monkeypatch.setattr(t, "ssh_reachable", boom)
    client.login()

    status, body = client.post("/api/switch/plan", {"target": "standby-1"})

    assert status == 409
    assert body["code"] == "blocked"


def test_the_shared_key_endpoint_honours_read_only(read_only_client,
                                                    cluster_file, secret_dir):
    """Replacing the key takes every node's access away. Not in read-only."""
    read_only_client.login()

    status, body = read_only_client.post("/api/credentials/shared-key",
                                         {"action": "generate"})

    assert status == 403
    assert body["code"] == "read_only"


def test_replacing_the_shared_key_needs_the_confirmation(client, cluster_file,
                                                          secret_dir):
    """A new key replaces the old one on every node, so it is confirmed."""
    client.login()
    client.post("/api/credentials/shared-key",
                {"action": "import",
                 "private_key": TEST_PRIVATE_KEY,
                 "public_key": TEST_PUBLIC_KEY})

    status, body = client.post("/api/credentials/shared-key",
                               {"action": "generate"})

    assert status == 400
    assert "replace" in body["error"]


def test_importing_over_an_existing_key_needs_the_confirmation(client,
                                                                cluster_file,
                                                                secret_dir):
    """Pasting a pair over an existing one replaces it as well.

    The paste is a way of setting the shared key, so it is confirmed
    the same way a new pair is - the confirmation is not about how the
    pair was made.
    """
    client.login()
    client.post("/api/credentials/shared-key",
                {"action": "import",
                 "private_key": TEST_PRIVATE_KEY,
                 "public_key": TEST_PUBLIC_KEY})
    store = sshkeys.CredentialStore(secret_dir)
    before = store.shared_fingerprint()

    status, body = client.post("/api/credentials/shared-key",
                               {"action": "import",
                                "private_key": TEST_PRIVATE_KEY,
                                "public_key": TEST_PUBLIC_KEY})

    assert status == 400
    assert "replace" in body["error"]
    # The pair that was there is still there.
    assert store.shared_fingerprint() == before


def test_importing_over_an_existing_key_works_with_the_confirmation(
        client, cluster_file, secret_dir):
    """With the confirmation, the pair is replaced."""
    client.login()
    client.post("/api/credentials/shared-key",
                {"action": "import",
                 "private_key": TEST_PRIVATE_KEY,
                 "public_key": TEST_PUBLIC_KEY})
    store = sshkeys.CredentialStore(secret_dir)
    before = store.shared_fingerprint()

    status, body = client.post("/api/credentials/shared-key",
                               {"action": "import",
                                "confirm": "replace",
                                "private_key": TEST_PRIVATE_KEY,
                                "public_key": OTHER_PUBLIC_KEY})

    assert status == 200
    assert body["replaced"] is True
    assert store.shared_fingerprint() == body["fingerprint"]
    assert store.shared_fingerprint() != before


def test_the_console_asks_for_the_confirmation_when_a_pair_is_pasted_over():
    """The console asks for the same confirmation.

    The API refuses an import over an existing pair without it, so the
    console has to ask for it and send it - otherwise the paste fails
    with an error the operator did not expect.
    """
    from ha_control.api import STATIC_DIR

    js = (STATIC_DIR / "app.js").read_text(encoding="utf-8")
    start = js.index("function renderImportForm")
    end = js.index("function renderBootstrapForm")
    form = js[start:end]
    # The form asks for the typed confirmation ...
    assert "replace" in form
    assert "confirm" in form
    # ... and sends it.
    assert "confirm:" in form


@needs_ssh_keygen
def test_the_shared_key_can_be_replaced_with_the_confirmation(client,
                                                              cluster_file,
                                                              secret_dir):
    client.login()
    client.post("/api/credentials/shared-key",
                {"action": "import",
                 "private_key": TEST_PRIVATE_KEY,
                 "public_key": TEST_PUBLIC_KEY})
    store = sshkeys.CredentialStore(secret_dir)
    before = store.shared_fingerprint()

    status, body = client.post("/api/credentials/shared-key",
                               {"action": "generate", "confirm": "replace"})

    assert status == 200
    assert body["replaced"] is True
    assert body["fingerprint"] != before
    assert store.shared_fingerprint() == body["fingerprint"]


def test_a_failed_bootstrap_is_in_the_activity_log(client, cluster_file,
                                                   secret_dir, monkeypatch):
    """A failed bootstrap is exactly what an operator has to see."""
    client.login()
    store = sshkeys.CredentialStore(secret_dir)
    store.write_shared_keys(TEST_PRIVATE_KEY, TEST_PUBLIC_KEY)
    ssh = FakeSSH(password="a-different-password",
                  shared_key_path=str(store.shared_key_path))
    monkeypatch.setattr(t, "ssh_exec", ssh)

    status, body = client.post("/api/nodes/bootstrap",
                               {"node": "standby-1", "confirm": "standby-1",
                                "password": INITIAL_PASSWORD})
    assert status == 202

    job = None
    for _ in range(100):
        _, job = client.get(f"/api/jobs/{body['id']}")
        if job["state"] != "running":
            break
        time.sleep(0.05)
    assert job["state"] == "failed", job

    _, activity = client.get("/api/activity")
    entries = [e for e in activity["entries"] if "bootstrap" in e["action"]]
    assert entries
    assert entries[0]["outcome"] == "failed"
    assert INITIAL_PASSWORD not in json.dumps(activity)


def test_a_pgpass_entry_reads_back_with_its_escapes(tmp_path):
    from ha_control import secrets as pgpass
    f = tmp_path / "pgpass"
    pgpass.write_entry("10.0.0.1", 5432, "replicator", r"a:b\c", path=f)
    pgpass.write_entry("10.0.0.1", 5432, "ha_monitor", "other", path=f)
    assert pgpass.read_entry("10.0.0.1", 5432, "replicator", path=f) == r"a:b\c"
    assert pgpass.read_entry("10.0.0.1", 5433, "replicator", path=f) is None
    assert pgpass.read_entry("10.0.0.2", 5432, "replicator", path=f) is None
