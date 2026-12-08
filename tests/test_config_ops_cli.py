"""The configuration model, the switch plan and the CLI."""
from __future__ import annotations

import pytest

from ha_control import config as cfg
from ha_control import ops
from ha_control.cli import build_parser


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


def test_a_valid_config_loads(cluster_file):
    cluster = cfg.load(cluster_file)
    assert cluster.primary == "primary-1"
    assert [n.name for n in cluster.nodes] == ["primary-1", "standby-1"]
    assert cluster.pooler.name == "pgdog"


def test_the_admin_role_survives_a_round_trip(cluster_file, tmp_path):
    """`apply` rewrites cluster.yaml - it must not drop admin_user.

    Without it every later switch is refused, because the app would
    have no administrative role to promote with.
    """
    cluster = cfg.load(cluster_file)
    out = tmp_path / "written.yaml"
    cfg.dump(cluster, out)
    written = cfg.load(out)
    for node in written.nodes:
        assert node.admin_user == "ha_admin", node.name
    assert written.primary == cluster.primary


def test_the_dump_keeps_the_other_node_fields(cluster_file, tmp_path):
    cluster = cfg.load(cluster_file)
    out = tmp_path / "written.yaml"
    cfg.dump(cluster, out)
    written = cfg.load(out)
    for node in written.nodes:
        assert node.ssh_key == "/root/.ssh/id_rsa"
        assert node.databases == ["appdb"]
        assert "primary" in node.allowed_roles


def test_the_backup_directory_can_come_from_the_environment(cluster_file,
                                                            monkeypatch):
    monkeypatch.setenv("HA_CONTROL_BACKUP_DIR", "/somewhere/else")
    assert cfg.load(cluster_file).backup_dir == "/somewhere/else"


def test_the_lag_limit_can_come_from_the_environment(cluster_file,
                                                      monkeypatch):
    monkeypatch.setenv("HA_CONTROL_MAX_LAG_BYTES", "1024")
    assert cfg.load(cluster_file).max_lag_bytes == 1024


def test_a_broken_limit_falls_back_instead_of_crashing(cluster_file,
                                                       monkeypatch):
    monkeypatch.setenv("HA_CONTROL_MAX_LAG_BYTES", "not a number")
    assert cfg.load(cluster_file).max_lag_bytes == 16777216


def test_a_duplicate_node_is_refused(tmp_path):
    path = tmp_path / "cluster.yaml"
    path.write_text(
        "primary: a\nnodes:\n"
        "  - {name: a, host: 1.1.1.1, allowed_roles: [primary]}\n"
        "  - {name: a, host: 2.2.2.2, allowed_roles: [replica]}\n",
        encoding="utf-8",
    )
    with pytest.raises(cfg.ConfigError):
        cfg.load(path)


def test_a_primary_that_may_not_be_primary_is_refused(tmp_path):
    path = tmp_path / "cluster.yaml"
    path.write_text(
        "primary: a\nnodes:\n"
        "  - {name: a, host: 1.1.1.1, allowed_roles: [replica]}\n",
        encoding="utf-8",
    )
    with pytest.raises(cfg.ConfigError):
        cfg.load(path)


# ---------------------------------------------------------------------------
# The switch plan
# ---------------------------------------------------------------------------


def test_a_switch_is_blocked_without_ssh_to_the_primary(cluster_file,
                                                        fake_cluster,
                                                        monkeypatch):
    cluster = cfg.load(cluster_file)
    with pytest.raises(ops.SwitchBlocked) as exc:
        ops.plan_switch(cluster, "standby-1")
    assert "SSH" in str(exc.value)
    assert "10.1.0.3" in str(exc.value)


def test_a_switch_to_the_primary_itself_is_refused(cluster_file,
                                                   fake_cluster):
    cluster = cfg.load(cluster_file)
    with pytest.raises(ops.SwitchBlocked):
        ops.plan_switch(cluster, "primary-1")


def test_a_switch_to_an_unknown_node_is_refused(cluster_file, fake_cluster):
    cluster = cfg.load(cluster_file)
    with pytest.raises(ops.SwitchBlocked):
        ops.plan_switch(cluster, "nowhere")


def test_a_node_without_an_admin_role_cannot_be_switched_to(cluster_file,
                                                            fake_cluster,
                                                            monkeypatch):
    cluster = cfg.load(cluster_file)
    for node in cluster.nodes:
        node.admin_user = None
    with pytest.raises(ops.SwitchBlocked) as exc:
        ops.plan_switch(cluster, "standby-1")
    assert "admin_user" in str(exc.value)


def test_the_lag_gate_names_the_replica_that_is_behind(cluster_file,
                                                        fake_cluster,
                                                        monkeypatch):
    cluster = cfg.load(cluster_file)
    monkeypatch.setattr(ops.t, "ssh_reachable", lambda *a, **kw: True)
    monkeypatch.setattr(ops, "replication_lag_detail", lambda node: [{
        "application_name": "standby-1",
        "lag_bytes": 999_999_999,
        "lag_seconds": 30.0,
    }])
    with pytest.raises(ops.SwitchBlocked) as exc:
        ops.plan_switch(cluster, "standby-1")
    assert "standby-1" in str(exc.value)
    assert "999999999" in str(exc.value)


def test_the_plan_warns_about_the_rewind(cluster_file, fake_cluster,
                                          monkeypatch):
    """wal_log_hints is off, so the old primary needs a base backup."""
    cluster = cfg.load(cluster_file)
    monkeypatch.setattr(ops.t, "ssh_reachable", lambda *a, **kw: True)
    plan = ops.plan_switch(cluster, "standby-1")
    assert any("cannot be rewound" in w for w in plan.warnings)


def test_the_plan_has_the_steps_in_the_right_order(cluster_file,
                                                   fake_cluster,
                                                   monkeypatch):
    cluster = cfg.load(cluster_file)
    monkeypatch.setattr(ops.t, "ssh_reachable", lambda *a, **kw: True)
    plan = ops.plan_switch(cluster, "standby-1")
    names = [s.name for s in plan.steps]
    assert names.index("quiesce") < names.index("fence")
    assert names.index("fence") < names.index("promote")
    assert names.index("promote") < names.index("repoint")
    # The fence is what makes the promotion safe, so it is destructive.
    assert [s for s in plan.steps if s.name == "fence"][0].destructive


# ---------------------------------------------------------------------------
# can_rewind
# ---------------------------------------------------------------------------


def test_rewind_is_possible_with_wal_log_hints():
    st = ops.NodeStatus(name="n", wal_log_hints="on", data_checksums=False)
    assert st.can_rewind()[0] is True


def test_rewind_is_possible_with_checksums():
    st = ops.NodeStatus(name="n", wal_log_hints="off", data_checksums=True)
    assert st.can_rewind()[0] is True


def test_rewind_is_impossible_without_either():
    st = ops.NodeStatus(name="n", wal_log_hints="off", data_checksums=False)
    ok, why = st.can_rewind()
    assert ok is False
    assert "base backup" in why


def test_rewind_is_unknown_when_the_node_did_not_answer():
    st = ops.NodeStatus(name="n")
    ok, why = st.can_rewind()
    assert ok is False
    assert "not known" in why


# ---------------------------------------------------------------------------
# The CLI
# ---------------------------------------------------------------------------


def test_switch_is_a_dry_run_without_yes():
    args = build_parser().parse_args(["switch", "--to", "standby-1"])
    assert args.dry_run is False
    assert args.yes is False


def test_switch_with_yes_is_not_a_dry_run():
    """`--yes` has to be able to switch, or the CLI can never switch."""
    args = build_parser().parse_args(["switch", "--to", "standby-1", "--yes"])
    assert args.dry_run is False
    assert args.yes is True


def test_apply_with_yes_is_not_a_dry_run():
    args = build_parser().parse_args(["apply", "--yes"])
    assert args.dry_run is False
    assert args.yes is True


def test_init_with_answers_prints_the_plan_and_stops(tmp_path, monkeypatch,
                                                     capsys):
    from ha_control import cli
    monkeypatch.setenv("HA_CONTROL_PKI_DIR", str(tmp_path / "pki"))
    monkeypatch.setenv("HA_CONTROL_PGPASSFILE", str(tmp_path / "pgpass"))
    monkeypatch.setenv("HA_CONTROL_SSH_SECRET_DIR", str(tmp_path / "secrets"))
    monkeypatch.delenv("HA_CONTROL_STORE", raising=False)
    conf = tmp_path / "cluster.yaml"
    conf.write_text("primary: db-1\nnodes:\n"
                    "  - {name: db-1, host: 10.0.0.1, port: 5432,"
                    " allowed_roles: [primary, replica]}\n"
                    "  - {name: db-2, host: 10.0.0.2, port: 5432,"
                    " allowed_roles: [replica]}\n")
    answers = tmp_path / "a.json"
    answers.write_text('{"mode": "new", "version": 18, '
                       '"control_cidrs": "10.0.0.10/32"}')
    monkeypatch.setattr("sys.stdin", open("/dev/null"))
    rc = cli.main(["--config", str(conf), "init", "--answers", str(answers)])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "Provision db-1 as the primary" in out
    assert "Clone db-2 from db-1" in out
    assert "Dry run" in out
    assert "postgres_version" not in conf.read_text()  # nothing persisted


def test_init_refuses_bad_answers(tmp_path, monkeypatch, capsys):
    from ha_control import cli
    monkeypatch.setenv("HA_CONTROL_PKI_DIR", str(tmp_path / "pki"))
    monkeypatch.setenv("HA_CONTROL_PGPASSFILE", str(tmp_path / "pgpass"))
    monkeypatch.delenv("HA_CONTROL_STORE", raising=False)
    conf = tmp_path / "cluster.yaml"
    conf.write_text("primary: db-1\nnodes:\n"
                    "  - {name: db-1, host: 10.0.0.1, port: 5432,"
                    " allowed_roles: [primary, replica]}\n")
    answers = tmp_path / "a.json"
    answers.write_text('{"mode": "new", "version": 14, '
                       '"control_cidrs": "10.0.0.10/32"}')
    monkeypatch.setattr("sys.stdin", open("/dev/null"))
    rc = cli.main(["--config", str(conf), "init", "--answers", str(answers)])
    assert rc == 2 and "not supported" in capsys.readouterr().out
