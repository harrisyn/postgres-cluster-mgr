"""The live passfile is seeded from a read-only one, once."""
from __future__ import annotations

import os
import stat
import sys

import pytest

from ha_control import secrets as pgpass


@pytest.fixture()
def paths(tmp_path, monkeypatch):
    seed = tmp_path / "ro" / "pgpass"
    seed.parent.mkdir()
    seed.write_text("10.0.0.1:5432:*:ha_monitor:s3cret\n")
    live = tmp_path / "secrets" / "pgpass"
    monkeypatch.setenv("HA_CONTROL_PGPASSFILE", str(live))
    monkeypatch.setenv("HA_CONTROL_PGPASSFILE_SEED", str(seed))
    return seed, live


def test_seeds_the_live_file_when_missing(paths):
    seed, live = paths
    assert pgpass.seed_passfile() is True
    assert live.read_text() == seed.read_text()
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(live).st_mode) == 0o600
    assert pgpass.writable()


def test_never_overwrites_the_live_file(paths):
    seed, live = paths
    live.parent.mkdir()
    live.write_text("10.0.0.1:5432:*:ha_admin:generated\n")
    assert pgpass.seed_passfile() is False
    assert "generated" in live.read_text()


def test_no_seed_configured_does_nothing(paths, monkeypatch):
    _, live = paths
    monkeypatch.delenv("HA_CONTROL_PGPASSFILE_SEED")
    assert pgpass.seed_passfile() is False
    assert not live.exists()


def test_seed_equal_to_live_does_nothing(paths, monkeypatch):
    seed, _ = paths
    monkeypatch.setenv("HA_CONTROL_PGPASSFILE", str(seed))
    assert pgpass.seed_passfile() is False


def test_ensure_env_seeds_and_points_libpq(paths, monkeypatch):
    _, live = paths
    monkeypatch.delenv("PGPASSFILE", raising=False)
    pgpass.ensure_env()
    assert live.is_file()
    assert os.environ["PGPASSFILE"] == str(live)
