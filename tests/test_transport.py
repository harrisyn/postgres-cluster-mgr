"""The SSH transport: the shape of the commands that reach a host."""
from __future__ import annotations

import base64

import pytest

from ha_control import transport as t
from ha_control.config import Node


def make_node(**kw):
    defaults = dict(name="n1", host="10.1.0.4", port=5432, ssh_user="root",
                    ssh_key="/root/.ssh/id_rsa")
    defaults.update(kw)
    return Node(**defaults)


class FakeSSH:
    """Captures the command that would have gone to the host.

    With `container` set, the file is only found inside the container
    - which is the case the standby runs in.
    """

    HOST_PATH = "/var/lib/postgresql/17/main/postgresql.auto.conf"
    CONTAINER_PATH = "/var/lib/postgresql/data/postgresql.auto.conf"

    def __init__(self, container=None):
        self.commands = []
        self.container = container

    def __call__(self, host, command, user="root", key=None, timeout=60,
                 check=True):
        self.commands.append(command)
        if "docker ps" in command:
            return t.SSHResult(self.container or "", "", 0)
        if "docker exec" in command:
            return t.SSHResult(self.CONTAINER_PATH, "", 0)
        if command.startswith("test -f"):
            if self.container:
                # Not on the host - only inside the container.
                return t.SSHResult("", "", 1)
            return t.SSHResult(self.HOST_PATH, "", 0)
        return t.SSHResult("", "", 0)


def test_the_settings_are_written_as_separate_lines(monkeypatch):
    """Two settings have to end up on two lines, not one."""
    ssh = FakeSSH()
    monkeypatch.setattr(t, "ssh_exec", ssh)
    t.set_recovery_settings(make_node(), {
        "default_transaction_read_only": "on",
        "primary_conninfo": "host=10.1.0.3 port=5432",
    })
    script = ssh.commands[-1]
    payload = script.split("printf '%s' '")[1].split("' | base64")[0]
    block = base64.b64decode(payload).decode()
    lines = block.strip().split("\n")
    assert len(lines) == 2
    assert lines[0] == "default_transaction_read_only = 'on'"
    assert lines[1] == "primary_conninfo = 'host=10.1.0.3 port=5432'"


def test_the_value_is_base64_so_the_shell_cannot_see_it(monkeypatch):
    """A value with a quote or a substitution in it stays inert."""
    ssh = FakeSSH()
    monkeypatch.setattr(t, "ssh_exec", ssh)
    nasty = "host=x' ; rm -rf / # $(whoami) `id` \\"
    t.set_recovery_settings(make_node(), {"primary_conninfo": nasty})
    script = ssh.commands[-1]
    assert "$(whoami)" not in script
    assert "`id`" not in script
    payload = script.split("printf '%s' '")[1].split("' | base64")[0]
    block = base64.b64decode(payload).decode()
    # The quote inside the value is doubled, the way PostgreSQL's
    # configuration file escapes it.
    expected = "primary_conninfo = '" + nasty.replace("'", "''") + "'"
    assert block.strip() == expected


def test_the_container_prefix_names_the_container_only(monkeypatch):
    """`docker exec <container> <path>` would run the file as a program.

    The `-i` matters too: without it `docker exec` does not attach
    stdin, so the payload would never reach the file - and the old
    setting would already have been deleted by the sed above it.
    """
    ssh = FakeSSH(container="pg-replica-1")
    monkeypatch.setattr(t, "ssh_exec", ssh)
    t.set_recovery_settings(make_node(service="my-postgres-replica"),
                            {"default_transaction_read_only": "on"})
    script = ssh.commands[-1]
    assert "PRE='docker exec -i pg-replica-1'" in script
    assert "docker exec pg-replica-1 /var/lib" not in script
    # The write has to be verified, not assumed.
    assert "grep -qE" in script


def test_a_setting_name_that_is_not_a_setting_is_refused(monkeypatch):
    monkeypatch.setattr(t, "ssh_exec", FakeSSH())
    with pytest.raises(t.SSHError):
        t.set_recovery_settings(make_node(), {"rm -rf /": "x"})


def test_the_old_primary_path_is_used_on_a_host_install(monkeypatch):
    ssh = FakeSSH()
    monkeypatch.setattr(t, "ssh_exec", ssh)
    t.set_recovery_settings(make_node(), {"default_transaction_read_only": "on"})
    assert "PRE=''" in ssh.commands[-1]


def test_ssh_reachable_is_false_when_the_command_fails(monkeypatch):
    class Failing:
        def __call__(self, *a, **kw):
            raise t.SSHError("no route to host")

    monkeypatch.setattr(t, "ssh_exec", Failing())
    assert t.ssh_reachable("10.1.0.3") is False


def test_ssh_reachable_is_false_on_a_non_zero_exit(monkeypatch):
    class Refusing:
        def __call__(self, *a, **kw):
            return t.SSHResult("", "permission denied", 255)

    monkeypatch.setattr(t, "ssh_exec", Refusing())
    assert t.ssh_reachable("10.1.0.3") is False


def test_a_large_answer_is_read_whole(tmp_path, monkeypatch):
    """The Performance page reads a catalog as one JSON value, which for a
    few hundred tables is larger than the csv module's default limit."""
    psql = tmp_path / "psql"
    psql.write_text("#!/bin/sh\necho x\nhead -c 3000000 /dev/zero | tr '\\0' a\n")
    psql.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path), prepend=":")
    assert len(t.query("host=x", "SELECT 1").scalar()) == 3_000_000


COLLATION = ('WARNING:  database "postgres" has a collation version mismatch\n'
             "DETAIL:  The database was created using collation version 2.39, but the "
             "operating system provides version 2.41.\n"
             "HINT:  Rebuild all objects in this database.\n")


def test_a_warning_never_hides_the_error():
    err = 'psql:<stdin>:2: ERROR:  permission denied to set parameter "x"\nDETAIL:  why'
    assert t.error_text(COLLATION + err) == err
    assert t.error_text(COLLATION) == COLLATION.strip()
    assert t.error_text("some\n  other text") == "some\n  other text"
