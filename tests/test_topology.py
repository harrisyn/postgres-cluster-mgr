"""The architecture tree, server discovery, the node's network choice
and connecting or installing PgDog from the console."""
from __future__ import annotations

import json

import pytest

from ha_control import config as cfg
from ha_control import discover
from ha_control import provision as pv
from ha_control import security
from ha_control import store as store_mod
from ha_control import topology
from ha_control import transport as t

SECRET = "s3cret-Admin-Pass-xyz"


@pytest.fixture()
def env(tmp_path, cluster_file, monkeypatch):
    monkeypatch.setenv("HA_CONTROL_PKI_DIR", str(tmp_path / "pki"))
    monkeypatch.setenv("HA_CONTROL_PGPASSFILE", str(tmp_path / "pgpass"))
    monkeypatch.setenv("HA_CONTROL_SSH_SECRET_DIR", str(tmp_path / "secrets"))
    monkeypatch.setenv("HA_CONTROL_STORE", str(tmp_path / "nodes.db.enc"))
    monkeypatch.setenv("HA_CONTROL_STORE_KEY", "a-long-test-store-key-123")
    store_mod.get_store().seed_if_missing(cluster_file)
    return tmp_path


# ---------------------------------------------------------------------------
# The tree
# ---------------------------------------------------------------------------

def test_the_topology_needs_a_session(client):
    assert client.get("/api/topology")[0] == 401
    assert client.get("/api/tls/ca.crt")[0] == 401


def test_the_tree_has_the_pooler_on_top_and_the_primary_first(client, env, fake_cluster):
    client.login()
    code, tree = client.get("/api/topology")
    assert code == 200, tree
    assert tree["control_plane"]["name"] == "HA Control"
    assert tree["pooler"]["host"] == "10.1.0.4"
    # A PgDog connected as it was: its TLS is its own business.
    assert tree["pooler"]["managed"] is False
    assert tree["pooler"]["connection"]["tls_required"] is False
    store_mod.get_store().mutate(lambda c: setattr(c.pooler, "managed", True))
    _, managed = client.get("/api/topology")
    assert managed["pooler"]["connection"]["tls_required"] is True
    names = [n["name"] for n in tree["nodes"]]
    assert names[0] == "primary-1"
    assert tree["nodes"][0]["is_primary"] is True
    assert tree["nodes"][0]["version"] == "17.7"
    # PgDog's own view: writes and reads to the primary it reports.
    assert tree["routing"]["source"] == "pgdog"
    assert {"from": "pooler", "to": "primary-1", "kind": "write"} in tree["links"]
    assert {"from": "primary-1", "to": "standby-1", "kind": "replication"} in tree["links"]


def test_the_tree_never_carries_a_secret(client, env, fake_cluster, monkeypatch):
    from ha_control import pgdog
    creds = pgdog.Credentials()
    creds.set_user("app", "appdb", SECRET)
    client.login()
    _, tree = client.get("/api/topology")
    raw = json.dumps(tree)
    assert SECRET not in raw
    assert "password" not in raw.lower().replace("password was shown", "")
    # The login name is there, so people know what to connect as.
    assert tree["pooler"]["connection"]["logins"] == ["app"]
    assert tree["pooler"]["connection"]["uri"].startswith("postgresql://app@10.1.0.4:6545/appdb")


def test_routing_follows_the_configuration_when_pgdog_is_silent(env, fake_cluster):
    cluster = cfg.load()
    snap = {"nodes": [
        {"name": "primary-1", "reachable": True, "writable": True, "role": "primary"},
        {"name": "standby-1", "reachable": True, "writable": False, "role": "replica"}],
        "pooler": {"reachable": False, "pools": []}, "actual_primary": "primary-1"}
    tree = topology.build(cluster, snap)
    assert tree["routing"] == {"source": "config", "writes": ["primary-1"],
                               "reads": ["primary-1", "standby-1"]}
    kinds = {(lk["to"], lk["kind"]) for lk in tree["links"] if lk["from"] == "pooler"}
    assert kinds == {("primary-1", "write"), ("standby-1", "read")}


def test_a_cluster_without_a_pooler_has_no_pooler_links(env, fake_cluster):
    cluster = cfg.load()
    cluster.pooler = None
    tree = topology.build(cluster, {"nodes": []})
    assert tree["pooler"] is None
    assert not [lk for lk in tree["links"] if lk["from"] == "pooler"]


def test_tailnet_details_show_when_a_node_is_on_the_mesh(env):
    cluster = cfg.load()
    cluster.nodes[1].mesh_ip = "100.101.1.2"
    tree = topology.build(cluster, {"nodes": []})
    node = next(n for n in tree["nodes"] if n["name"] == "standby-1")
    assert node["tailnet"]["ip"] == "100.101.1.2"
    assert node["tailnet"]["hostname"] == "standby-1"
    assert node["network"] == "tailnet"


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

SAMPLE = """hostname=db-3.internal
fqdn=db-3.internal
os=Ubuntu 24.04.1 LTS
addr=lo inet 127.0.0.1/8
addr=eth0 inet 10.1.0.9/24
addr=eth1 inet 203.0.113.9/24
addr=tailscale0 inet 100.101.7.8/32
addr=eth0 inet6 fe80::1/64
route=default via 10.1.0.1 dev eth0 proto static
tailscale=installed
tailscale_json_begin
{"BackendState": "Running", "Self": {"TailscaleIPs": ["100.101.7.8", "fd7a:115c:a1e0::8"], "DNSName": "db-3.tail1234.ts.net.", "HostName": "db-3"}, "CurrentTailnet": {"Name": "example.org", "MagicDNSEnabled": true}}
tailscale_json_end
pg=16 main 5432 online postgres /var/lib/postgresql/16/main /var/log/postgresql/postgresql-16-main.log
pg_installed=16
listen=0.0.0.0:22
listen=10.1.0.9:5432
docker=yes
"""


def test_the_script_output_becomes_facts():
    f = discover.parse(SAMPLE, target="10.1.0.9")
    assert f["hostname"] == "db-3.internal"
    kinds = {a["ip"]: a["kind"] for a in f["addresses"]}
    assert kinds["10.1.0.9"] == "lan"
    assert kinds["203.0.113.9"] == "public"
    assert kinds["100.101.7.8"] == "tailnet"
    assert kinds["127.0.0.1"] == "local"
    assert f["default_iface"] == "eth0"
    assert f["tailscale"]["dns_name"] == "db-3.tail1234.ts.net"
    assert f["tailscale"]["tailnet"] == "example.org"
    assert f["postgres"] == [{"version": 16, "cluster": "main", "port": 5432, "status": "online"}]
    assert 5432 in f["listening"] and f["docker"] is True


def test_a_shared_private_network_means_lan(env):
    f = discover.parse(SAMPLE, target="10.1.0.9")
    s = discover.suggest(f, cfg.load())
    assert s["network"] == "lan"
    assert "10.1.0.0/24" in s["reason"]
    assert s["addresses"] == {"lan": "10.1.0.9", "tailnet": "100.101.7.8",
                              "public": "203.0.113.9"}
    assert s["public_host"] == "203.0.113.9"
    assert s["name"] == "db-3"
    # A name already in the cluster gets a free variant.
    cluster = cfg.load()
    cluster.nodes[0].name = "db-3"
    assert discover.suggest(f, cluster)["name"] == "db-3-2"
    assert s["port"] == 5432


def test_the_tailnet_is_picked_when_the_cluster_uses_it(env):
    f = discover.parse(SAMPLE.replace("10.1.0.9/24", "192.168.50.9/24"),
                       target="203.0.113.9")
    cluster = cfg.load()
    cluster.nodes[0].mesh_ip = "100.101.1.1"
    s = discover.suggest(f, cluster)
    assert s["network"] == "tailnet"


def test_public_is_picked_when_nothing_private_is_shared(env):
    out = "\n".join(line for line in SAMPLE.splitlines()
                    if "tailscale" not in line and "TailscaleIPs" not in line
                    and "10.1.0.9/24" not in line)
    f = discover.parse(out, target="203.0.113.9")
    s = discover.suggest(f, cfg.load())
    assert s["network"] == "public"
    assert s["available"] == {"lan": False, "tailnet": False, "public": True}


def test_garbage_from_a_server_is_ignored():
    f = discover.parse("addr=eth0 inet not-an-ip\npg=x y z\nlisten=foo\n"
                       "tailscale_json_begin\n{not json\ntailscale_json_end\n")
    assert f["addresses"] == [] and f["postgres"] == [] and f["listening"] == []


def test_discovery_over_the_api(client, env, monkeypatch):
    seen = {}

    def fake_ssh(host, command, user="root", key=None, timeout=60, check=True, **kw):
        seen.update(host=host, user=user, command=command)
        return t.SSHResult(SAMPLE, "", 0)
    monkeypatch.setattr(t, "ssh_exec", fake_ssh)
    client.login()
    code, body = client.post("/api/discover", {"host": "10.1.0.9", "ssh_user": "root"})
    assert code == 200, body
    assert body["suggested"]["network"] == "lan"
    assert seen["host"] == "10.1.0.9"
    # Read-only: nothing that writes or restarts.
    for word in ("systemctl", "apt", "rm ", "tailscale up", "> /"):
        assert word not in seen["command"]


def test_discovery_refuses_a_bad_host(client, env):
    client.login()
    code, _ = client.post("/api/discover", {"host": "-oProxyCommand=x", "ssh_user": "root"})
    assert code == 400
    code, _ = client.post("/api/discover", {"host": "10.1.0.9", "ssh_user": "root;id"})
    assert code == 400


def test_discovery_needs_the_csrf_token(client, env):
    client.login()
    client.csrf = "wrong"
    assert client.post("/api/discover", {"host": "10.1.0.9"})[0] == 403


# ---------------------------------------------------------------------------
# The network a node uses
# ---------------------------------------------------------------------------

def test_public_needs_a_public_address(client, env):
    client.login()
    code, body = client.post("/api/nodes", {"name": "db-3", "host": "10.1.0.9",
                                            "network": "public"})
    assert code in (400, 409), body
    assert "public_host" in body["error"]
    code, body = client.post("/api/nodes", {"name": "db-3", "host": "10.1.0.9",
                                            "public_host": "203.0.113.9",
                                            "network": "public"})
    assert code == 200, body
    assert body["node"]["network"] == "public"
    node = cfg.load().node("db-3")
    assert node.network == "public"


def test_an_unknown_network_is_refused(client, env):
    client.login()
    code, _ = client.post("/api/nodes", {"name": "db-3", "host": "10.1.0.9",
                                         "network": "carrier-pigeon"})
    assert code == 400


def test_the_chosen_network_decides_the_peer_address(env):
    cluster = cfg.load()
    a, b = cluster.nodes
    a.public_host, a.mesh_ip, b.mesh_ip = "203.0.113.3", "100.101.1.3", "100.101.1.4"
    assert pv.peer_address(a, b) == "100.101.1.3"      # automatic: the mesh
    a.network = "lan"
    assert pv.peer_address(a, b) == a.host and a.peer == a.host
    a.network = "public"
    assert pv.peer_address(a, b) == "203.0.113.3" and a.peer == "203.0.113.3"
    # The public address is admitted for replication, and listened on.
    hba = security.hba_conf(cluster, ["10.0.0.10/32"])
    assert "203.0.113.3/32" in hba
    assert "203.0.113.3" in pv.render_conf(a, 17)


def test_the_network_survives_the_store_and_the_yaml(env, tmp_path):
    store = store_mod.get_store()

    def change(c):
        c.nodes[1].network = "lan"
    store.mutate(change)
    assert cfg.load().node("standby-1").network == "lan"
    c = cfg.load_yaml()
    c.nodes[0].network = "lan"
    out = tmp_path / "out.yaml"
    import os
    os.environ.pop("HA_CONTROL_STORE", None)
    try:
        cfg.dump(c, out)
    finally:
        os.environ["HA_CONTROL_STORE"] = str(tmp_path / "nodes.db.enc")
    assert cfg.load_yaml(out).node("primary-1").network == "lan"


# ---------------------------------------------------------------------------
# PgDog from the console
# ---------------------------------------------------------------------------

def test_an_existing_pgdog_is_connected_and_its_password_stays_hidden(
        client, env, fake_cluster, server, monkeypatch):
    from ha_control import poolerfind
    seen = {}

    def negotiate(cluster, password=None):
        seen["admin"] = (cluster.pooler.admin_db, cluster.pooler.admin_user)
        return {"ok": True, "tls": "require", "verified": False,
                "problem": None, "message": "ok", "detail": ""}
    monkeypatch.setattr(poolerfind, "negotiate", negotiate)
    client.login()
    code, body = client.post("/api/pooler", {"host": "10.1.0.7", "port": 6432,
                                             "admin_password": SECRET})
    assert code == 200, body
    assert body["connected"] and body["tls"] == "require"
    # A stock PgDog's admin database and user are "admin".
    assert seen["admin"] == ("admin", "admin")
    p = cfg.load().pooler
    assert p.tls == "require" and p.sslmode == "require" and p.sslrootcert is None
    assert SECRET not in json.dumps(body)
    assert cfg.load().pooler.host == "10.1.0.7"
    # Kept in the pgpass file (0600), nowhere else.
    pgpass = (env / "pgpass").read_text()
    assert SECRET in pgpass
    _, act = client.get("/api/activity")
    assert SECRET not in json.dumps(act)
    _, tree = client.get("/api/topology")
    assert SECRET not in json.dumps(tree)
    blob = (env / "nodes.db.enc").read_bytes()
    assert SECRET.encode() not in blob


def test_a_pgdog_that_refuses_the_login_is_not_saved(client, env, fake_cluster,
                                                     server, monkeypatch):
    from ha_control import poolerfind
    monkeypatch.setattr(poolerfind, "negotiate", lambda c, password=None: {
        "ok": False, "tls": None, "problem": "wrong_password",
        "message": "PgDog refused the admin login", "detail": "x"})
    client.login()
    code, body = client.post("/api/pooler", {"host": "10.1.0.7",
                                             "admin_password": SECRET})
    assert code == 200 and body["connected"] is False
    assert body["problem"] == "wrong_password"
    assert cfg.load().pooler is None or cfg.load().pooler.host != "10.1.0.7"
    pf = env / "pgpass"
    assert not pf.exists() or SECRET not in pf.read_text()
    # Saved anyway when asked (PgDog may be down for now), password not kept.
    code, body = client.post("/api/pooler", {"host": "10.1.0.7", "save_anyway": True,
                                             "admin_password": SECRET})
    assert cfg.load().pooler.host == "10.1.0.7"
    assert not pf.exists() or SECRET not in pf.read_text()


def test_a_pooler_cannot_take_a_database_port(client, env):
    client.login()
    code, body = client.post("/api/pooler", {"host": "10.1.0.3", "port": 5432})
    assert code == 400 and "primary-1" in body["error"]


def test_the_pooler_is_removed_only_with_its_name(client, env):
    client.login()
    assert client.post("/api/pooler/remove", {"confirm": "nope"})[0] == 400
    code, body = client.post("/api/pooler/remove", {"confirm": "pgdog"})
    assert code == 200, body
    assert cfg.load().pooler is None


def test_installing_pgdog_needs_a_pinned_image_and_an_app_login(client, env):
    client.login()
    code, body = client.post("/api/pooler/plan", {"host": "10.1.0.7", "image": "ghcr.io/pgdogdev/pgdog:latest"})
    assert code == 400 or code == 409
    assert "pinned" in body["error"]
    code, body = client.post("/api/pooler/plan", {"host": "10.1.0.7", "image": "ghcr.io/pgdogdev/pgdog:v0.1.65"})
    assert code == 409 and "application logins" in body["error"]


def test_the_pooler_endpoints_are_refused_in_read_only_mode(read_only_client, env):
    read_only_client.login()
    for path in ("/api/pooler", "/api/pooler/remove", "/api/pooler/deploy"):
        assert read_only_client.post(path, {"host": "10.1.0.7"})[0] == 403, path


def test_the_ca_certificate_is_served_without_its_key(client, env):
    client.login()
    assert client.get("/api/tls/ca.crt")[0] == 404
    from ha_control import pki
    pki.CA().init()
    code, body = client.get("/api/tls/ca.crt")
    assert code == 200
    assert "BEGIN CERTIFICATE" in body and "PRIVATE KEY" not in body


# ---------------------------------------------------------------------------
# Bare metal, Docker containers and Swarm services
# ---------------------------------------------------------------------------

CONTAINERS = SAMPLE.replace("pg=16 main 5432 online postgres /var/lib/postgresql/16/main /var/log/postgresql/postgresql-16-main.log\n", "") + (
    "container=pg-main|postgres:17-bookworm|0.0.0.0:5433->5432/tcp, [::]:5433->5432/tcp|\n"
    "container=redis|redis:7|6379/tcp|\n"
    "container=bad;name|postgres:17||\n")


def test_postgres_containers_are_found_and_suggested():
    f = discover.parse(CONTAINERS, target="10.1.0.9")
    c = f["containers"]
    assert [(x["name"], x["image"], x["port"], x["swarm_service"], x["running"])
            for x in c] == [("pg-main", "postgres:17-bookworm", 5433, None, True)]
    # Every container is listed for picking, PostgreSQL or not.
    assert [x["name"] for x in f["docker_containers"]] == ["pg-main", "redis"]
    s = discover.suggest(f, None)
    assert (s["runtime"], s["service"], s["port"]) == ("container", "pg-main", 5433)


def test_a_swarm_task_suggests_its_service():
    out = CONTAINERS.replace("container=pg-main|postgres:17-bookworm|0.0.0.0:5433->5432/tcp, [::]:5433->5432/tcp|",
                             "container=pg.1.abc|postgres:17|5432/tcp|pg")
    s = discover.suggest(discover.parse(out, target="10.1.0.9"), None)
    assert (s["runtime"], s["service"]) == ("swarm", "pg")


DOCKER_HOST = SAMPLE.replace("pg=16 main 5432 online postgres /var/lib/postgresql/16/main /var/log/postgresql/postgresql-16-main.log\n", "") + (
    "docker=yes\n"
    "container=legacy-pg|postgres:17|  |  |exited|Exited (0) 2 days ago|\n"
    "container=analytics-db.1.gl88zvx3p|postgres:17@sha256:abc|5432/tcp|analytics-db|running|Up 10 minutes|\n"
    "container=pgdog|ghcr.io/pgdogdev/pgdog:main|0.0.0.0:6432->6432/tcp||running|Up 1 hour|shop\n"
    "container=web|nginx:1|80/tcp||running|Up 1 hour|shop\n"
    "swarm=manager\n"
    "service=analytics-db|postgres:17@sha256:abc|1/1|*:5544->5432/tcp|replicated\n"
    "service=pooler|ghcr.io/pgdogdev/pgdog:main|0/1||replicated\n")


def test_stopped_containers_and_swarm_services_are_listed():
    f = discover.parse(DOCKER_HOST, target="10.1.0.9")
    byname = {c["name"]: c for c in f["docker_containers"]}
    assert byname["legacy-pg"]["running"] is False
    assert byname["legacy-pg"]["state"] == "exited"
    # The task's port comes from its service (published on the ingress).
    assert byname["analytics-db.1.gl88zvx3p"]["port"] == 5544
    assert byname["pgdog"]["kind"] == "pgdog" and byname["pgdog"]["compose_project"] == "shop"
    assert byname["web"]["kind"] == "other"
    assert f["swarm"] == "manager"
    svcs = {x["name"]: x for x in f["swarm_services"]}
    assert svcs["analytics-db"]["port"] == 5544 and svcs["analytics-db"]["running"]
    assert svcs["pooler"]["kind"] == "pgdog" and not svcs["pooler"]["running"]
    assert f["pgdog"]["container"] == "pgdog"
    # Only the running PostgreSQL counts for the suggestion: the Swarm one.
    s = discover.suggest(f, None)
    assert (s["runtime"], s["service"], s["port"]) == ("swarm", "analytics-db", 5544)


def test_docker_that_this_account_cannot_use_is_reported():
    f = discover.parse(SAMPLE + "docker=denied\n", target="10.1.0.9")
    assert f["docker"] == "denied" and f["docker_containers"] == []


def test_a_host_cluster_wins_over_containers():
    s = discover.suggest(discover.parse(SAMPLE + "container=pg-main|postgres:17|5432/tcp|\n", target="10.1.0.9"), None)
    assert s["runtime"] == "host" and s["service"] is None


def test_a_node_can_be_added_by_container_name(client, env):
    client.login()
    code, body = client.post("/api/nodes", {"name": "db-c", "host": "10.1.0.9", "port": 5433,
                                            "runtime": "container", "service": "pg-main"})
    assert code == 200, body
    assert body["node"]["runtime"] == "container" and body["node"]["service"] == "pg-main"
    n = cfg.load().node("db-c")
    assert n.runtime_kind == "container" and n.is_service
    assert "name=^/pg-main$" in n.container_query()
    # A container without a name, and a bad name, are refused.
    assert client.post("/api/nodes", {"name": "db-d", "host": "10.1.0.9", "runtime": "container"})[0] in (400, 409)
    assert client.post("/api/nodes", {"name": "db-e", "host": "10.1.0.9", "runtime": "container",
                                      "service": "x;rm -rf /"})[0] == 400
    # Back to bare metal drops the container name.
    code, body = client.post("/api/nodes/db-c", {"runtime": "host"})
    assert code == 200 and body["node"]["service"] is None and body["node"]["runtime"] == "host"


def test_old_topologies_keep_meaning_swarm_or_host(env):
    c = cfg.load()
    n = c.nodes[0]
    assert n.runtime_kind == "host"
    n.service = "pg"
    assert n.runtime_kind == "swarm"
    assert "com.docker.swarm.service.name=pg" in n.container_query()


def test_each_runtime_is_fenced_its_own_way(env):
    from ha_control import replication
    n = cfg.load().nodes[0]
    assert "pg_ctlcluster" in replication.fence_script(n)
    n.service, n.runtime = "pg-main", "container"
    s = replication.fence_script(n)
    # The restart policy goes first, so Docker cannot bring it back.
    assert s.index("docker update --restart=no") < s.index("docker stop")
    assert "pg_ctlcluster" not in s
    n.runtime = "swarm"
    assert "docker service update --replicas 0 pg-main" in replication.fence_script(n)


def test_the_runtime_survives_the_store(env):
    store = store_mod.get_store()

    def change(c):
        c.nodes[1].runtime, c.nodes[1].service = "container", "pg-replica"
    store.mutate(change)
    n = cfg.load().node("standby-1")
    assert (n.runtime, n.service) == ("container", "pg-replica")
