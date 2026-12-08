"""The encrypted node store, and the console's node editor.

The node definitions used to live in `cluster.yaml`, which the compose
mounts read-only: an IP that moved could not be changed from the
console at all. They live in an encrypted SQLite store now, and the
console owns them.

These tests check that the store is really encrypted, that the
topology survives a round trip, that an unusable topology is never
written, and that the endpoints that change a node are behind the
session and the CSRF token.
"""
from __future__ import annotations

import json
import os
import stat

import pytest

from ha_control import config as cfg
from ha_control import store as store_mod
from ha_control.store import Store, StoreError

STORE_KEY = "a-store-passphrase-for-the-tests"


@pytest.fixture()
def seeded_store(tmp_path, cluster_file, monkeypatch):
    """A store, seeded from the configuration file."""
    monkeypatch.setenv("HA_CONTROL_STORE", str(tmp_path / "cluster.db.enc"))
    monkeypatch.setenv("HA_CONTROL_STORE_KEY", STORE_KEY)
    store = store_mod.get_store()
    store.seed_if_missing(cluster_file)
    return store


# ---------------------------------------------------------------------------
# The store
# ---------------------------------------------------------------------------


def test_the_store_is_seeded_from_the_configuration_file(seeded_store):
    """The read-only file becomes the seed; the store is the live topology."""
    cluster = seeded_store.load()
    assert cluster.primary == "primary-1"
    assert [n.name for n in cluster.nodes] == ["primary-1", "standby-1"]
    assert cluster.nodes[0].host == "10.1.0.3"


def test_the_store_file_is_not_readable_as_plain_text(seeded_store):
    """The whole store is encrypted, so no host or name is on disk."""
    blob = seeded_store.path.read_bytes()
    assert b"10.1.0.3" not in blob
    assert b"primary-1" not in blob
    assert b"standby-1" not in blob
    assert b"ha_monitor" not in blob
    # It is a ciphertext with a header, not a SQLite file.
    assert not blob.startswith(b"SQLite format 3")
    assert blob.startswith(b"HACONF")


def test_the_store_file_is_owner_only(seeded_store):
    mode = stat.S_IMODE(seeded_store.path.stat().st_mode)
    assert mode == 0o600, oct(mode)


def test_a_wrong_key_cannot_open_the_store(seeded_store, tmp_path):
    other = Store(seeded_store.path, passphrase="not-the-key")
    with pytest.raises(StoreError) as exc:
        other.load()
    assert "could not be decrypted" in str(exc.value)


def test_a_store_without_a_key_refuses_to_open(seeded_store, monkeypatch):
    """It does not fall back to an unencrypted topology."""
    monkeypatch.delenv("HA_CONTROL_STORE_KEY", raising=False)
    other = Store(seeded_store.path)
    with pytest.raises(StoreError) as exc:
        other.load()
    assert "no key was given" in str(exc.value)


def test_a_store_without_a_key_fails_the_management_api_closed(
        client, seeded_store, monkeypatch):
    """With the store there and the key gone, the app refuses to answer.

    It does not fall back to the seed file: the seed is the *seed*, and
    the store is the live topology once it exists. Without the key the
    topology cannot be read, so the endpoints that need it fail -
    loudly, rather than with a topology nobody asked for.
    """
    monkeypatch.delenv("HA_CONTROL_STORE_KEY", raising=False)
    monkeypatch.delenv("HA_CONTROL_STORE_KEY_FILE", raising=False)
    client.login()

    status, body = client.get("/api/servers")

    assert status == 500
    assert "key" in body["error"].lower()


def test_without_a_store_file_the_seed_is_still_the_source_of_truth(
        cluster_file, monkeypatch, tmp_path):
    """A store path with no key and no store file changes nothing.

    This is what makes the upgrade safe: setting `HA_CONTROL_STORE`
    alone changes nothing until there is a key to encrypt with.
    """
    monkeypatch.setenv("HA_CONTROL_STORE", str(tmp_path / "cluster.db.enc"))
    monkeypatch.delenv("HA_CONTROL_STORE_KEY", raising=False)
    monkeypatch.delenv("HA_CONTROL_STORE_KEY_FILE", raising=False)

    assert store_mod.get_store() is None
    cluster = cfg.load()
    assert cluster.primary == "primary-1"


def test_the_topology_round_trips(seeded_store):
    def change(cluster):
        cluster.nodes[1].host = "10.1.0.9"
        cluster.nodes[1].databases = ["appdb", "postgres"]
        cluster.nodes[1].allowed_roles = ["replica", "primary"]

    seeded_store.mutate(change)

    again = seeded_store.load()
    assert again.nodes[1].host == "10.1.0.9"
    assert again.nodes[1].databases == ["appdb", "postgres"]
    assert again.nodes[1].allowed_roles == ["replica", "primary"]
    assert again.nodes[0].host == "10.1.0.3"


def test_a_node_can_be_added_and_removed(seeded_store):
    def add(cluster):
        from ha_control.config import Node
        cluster.nodes.append(Node(name="standby-2", host="10.1.0.5",
                                  port=5432))

    seeded_store.mutate(add)
    assert "standby-2" in [n.name for n in seeded_store.load().nodes]

    def remove(cluster):
        cluster.nodes = [n for n in cluster.nodes if n.name != "standby-2"]

    seeded_store.mutate(remove)
    assert "standby-2" not in [n.name for n in seeded_store.load().nodes]


def test_an_unusable_topology_is_never_written(seeded_store):
    """A change that would break the cluster is refused, and nothing is
    written."""
    before = seeded_store.path.read_bytes()

    def break_it(cluster):
        # Take the primary out of the topology: the cluster would have
        # no primary at all.
        cluster.nodes = [n for n in cluster.nodes if n.name != cluster.primary]

    with pytest.raises(cfg.ConfigError):
        seeded_store.mutate(break_it)

    assert seeded_store.path.read_bytes() == before


def test_the_store_is_read_from_disk_on_every_load(seeded_store):
    """A change made by another process - the CLI - is picked up."""
    def change(cluster):
        cluster.nodes[0].host = "10.1.0.30"

    seeded_store.mutate(change)

    # A second store object, as a separate process would have.
    other = Store(seeded_store.path, passphrase=STORE_KEY)
    assert other.load().nodes[0].host == "10.1.0.30"


def test_the_store_is_cached_per_process(seeded_store):
    """The store is read on every request, and the key derivation is
    deliberately slow, so both are kept rather than repeated."""
    assert store_mod.get_store() is store_mod.get_store()
    assert seeded_store._key is not None


def test_the_yaml_is_still_the_source_of_truth_without_a_store(cluster_file,
                                                                monkeypatch):
    """Nothing changes for anything that does not configure a store."""
    monkeypatch.delenv("HA_CONTROL_STORE", raising=False)
    cluster = cfg.load()
    assert cluster.primary == "primary-1"
    assert [n.name for n in cluster.nodes] == ["primary-1", "standby-1"]


def test_the_store_is_the_source_of_truth_when_it_is_configured(seeded_store):
    def change(cluster):
        cluster.nodes[0].host = "10.1.0.44"

    seeded_store.mutate(change)
    assert cfg.load().nodes[0].host == "10.1.0.44"


# ---------------------------------------------------------------------------
# The console's node editor
# ---------------------------------------------------------------------------


def test_the_node_list_needs_a_session(client):
    status, body = client.get("/api/nodes")
    assert status == 401
    assert body["code"] == "not_authenticated"


def test_the_node_list_shows_the_topology(client, seeded_store):
    client.login()
    status, body = client.get("/api/nodes")
    assert status == 200
    assert body["editable"] is True
    assert {n["name"] for n in body["nodes"]} == {"primary-1", "standby-1"}
    node = next(n for n in body["nodes"] if n["name"] == "standby-1")
    assert node["host"] == "10.1.0.4"
    assert node["port"] == 5432
    assert node["ssh_user"] == "root"


def test_adding_a_node_needs_the_csrf_token(client, seeded_store):
    client.login()
    client.csrf = None
    status, _ = client.post("/api/nodes", {"name": "standby-2",
                                             "host": "10.1.0.5"})
    assert status == 403


def test_a_node_can_be_added(client, seeded_store):
    client.login()
    status, body = client.post("/api/nodes", {
        "name": "standby-2", "host": "10.1.0.5", "port": 5432,
        "ssh_user": "root", "ssh_key": "/root/.ssh/id_rsa",
        "superuser": "ha_monitor", "admin_user": "ha_admin",
        "databases": ["appdb"], "allowed_roles": ["replica"],
    })
    assert status == 200
    assert body["node"]["name"] == "standby-2"

    _, listing = client.get("/api/nodes")
    assert "standby-2" in {n["name"] for n in listing["nodes"]}
    # And the app now sees it.
    assert "standby-2" in {n.name for n in cfg.load().nodes}


def test_a_duplicate_node_is_refused(client, seeded_store):
    client.login()
    status, body = client.post("/api/nodes", {"name": "standby-1",
                                               "host": "10.1.0.4"})
    assert status == 409
    assert "already a node" in body["error"]


def test_a_node_without_a_host_is_refused(client, seeded_store):
    client.login()
    status, body = client.post("/api/nodes", {"name": "standby-2"})
    assert status == 400
    assert "host is required" in body["error"]


def test_an_unknown_role_is_refused(client, seeded_store):
    client.login()
    status, body = client.post("/api/nodes", {"name": "standby-2",
                                               "host": "10.1.0.5",
                                               "allowed_roles": ["wizard"]})
    assert status == 400
    assert "unknown roles" in body["error"]


@pytest.mark.parametrize("field,value", [
    ("host", "-oProxyCommand=touch /tmp/pwned"),
    ("host", "10.1.0.5 sslmode=disable"),
    ("ssh_user", "-oProxyCommand=id"),
    ("superuser", "x sslmode=disable"),
    ("service", "svc; reboot"),
    ("ssh_key", "/root/.ssh/id rsa"),
])
def test_an_unsafe_field_is_refused(client, seeded_store, field, value):
    client.login()
    body = {"name": "standby-2", "host": "10.1.0.5", field: value}
    status, out = client.post("/api/nodes", body)
    assert status == 400, out
    _, nodes = client.get("/api/nodes")
    assert "standby-2" not in json.dumps(nodes)


def test_a_node_can_be_moved_to_another_address(client, seeded_store):
    """The case the operator asked about: the IP changed."""
    client.login()
    status, body = client.post("/api/nodes/standby-1",
                               {"host": "10.1.0.99", "port": 5433})
    assert status == 200
    assert body["node"]["host"] == "10.1.0.99"
    assert body["node"]["port"] == 5433
    assert cfg.load().node("standby-1").host == "10.1.0.99"


def test_the_change_is_recorded_without_the_values(client, seeded_store):
    client.login()
    client.post("/api/nodes/standby-1", {"host": "10.1.0.99"})
    _, activity = client.get("/api/activity")
    entry = activity["entries"][0]
    assert "node updated" in entry["action"]
    assert "host" in entry["detail"]
    assert "10.1.0.99" not in json.dumps(activity)


def test_an_unknown_node_is_a_404(client, seeded_store):
    client.login()
    status, body = client.post("/api/nodes/nope", {"host": "10.1.0.5"})
    assert status == 404


def test_removing_a_node_needs_the_typed_confirmation(client, seeded_store):
    client.login()
    status, body = client.request("DELETE", "/api/nodes/standby-1",
                                  {"confirm": "standby-0"})
    assert status == 400
    assert "standby-1" in body["error"]
    assert "standby-1" in {n.name for n in cfg.load().nodes}


def test_a_node_can_be_removed(client, seeded_store):
    client.login()
    status, body = client.request("DELETE", "/api/nodes/standby-1",
                                  {"confirm": "standby-1"})
    assert status == 200
    assert body["removed"] == "standby-1"
    assert "standby-1" not in {n.name for n in cfg.load().nodes}


def test_the_primary_cannot_be_removed(client, seeded_store):
    client.login()
    status, body = client.request("DELETE", "/api/nodes/primary-1",
                                  {"confirm": "primary-1"})
    assert status == 409
    assert "primary" in body["error"]
    assert "primary-1" in {n.name for n in cfg.load().nodes}


def test_removing_a_node_needs_the_csrf_token(client, seeded_store):
    client.login()
    client.csrf = None
    status, _ = client.request("DELETE", "/api/nodes/standby-1",
                                {"confirm": "standby-1"})
    assert status == 403


def test_the_topology_is_not_editable_without_a_store(client, cluster_file,
                                                       monkeypatch):
    """While it is still in cluster.yaml, the console says so."""
    monkeypatch.delenv("HA_CONTROL_STORE", raising=False)
    client.login()
    status, body = client.post("/api/nodes", {"name": "standby-2",
                                               "host": "10.1.0.5"})
    assert status == 409
    assert body["code"] == "not_editable"

    _, listing = client.get("/api/nodes")
    assert listing["editable"] is False
