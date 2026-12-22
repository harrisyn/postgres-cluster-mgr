"""Servers at a cloud provider: the drivers, the plans and the routes.

Nothing here reaches a provider. `Provider` answers the REST calls of
both from memory, and every request that was made can be looked at.
"""
from __future__ import annotations

import http.server
import json
import threading

import pytest

from ha_control import cloud, cloudapi, provision, serveraccess, sshkeys, vault
from ha_control import config as cfg
from ha_control import store as store_mod
from ha_control import transport as t

KEY = "dop_v1_" + "a" * 40
PUBLIC = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDU1sQldMWsUS16n95r1tIJSB2Jf10 ha"


class Provider:
    """Both services, as far as the drivers use them."""

    def __init__(self) -> None:
        self.calls: list = []
        self.servers: dict = {}
        self.networks: list = []
        self.firewalls: list = []
        self.keys: list = []
        self.lose_answer = False

    def writes(self, path: str = "") -> list:
        return [(m, p, b) for m, p, b in self.calls if m != "GET" and p.startswith(path)]

    def call(self, driver, method, path, body=None, **query):
        self.calls.append((method, path, body))
        out = getattr(self, driver.id)(method, path, body or {}, query)
        if out is None:
            raise cloudapi.CloudError("not found", 404)
        return out

    def _create(self, body: dict) -> int:
        sid = 100 + len(self.servers)
        self.servers[sid] = body
        if self.lose_answer:
            raise cloudapi.CloudError("no answer")
        return sid

    # -- DigitalOcean ----------------------------------------------------

    def _droplet(self, sid: int) -> dict:
        b = self.servers[sid]
        return {"id": sid, "name": b["name"], "status": "active", "tags": b["tags"],
                "region": {"slug": b["region"]}, "size_slug": b["size"],
                "networks": {"v4": [{"type": "private", "ip_address": f"10.110.0.{sid}"},
                                    {"type": "public", "ip_address": f"198.51.100.{sid}"}]}}

    def digitalocean(self, method, path, body, query):
        last = path.rsplit("/", 1)[-1]
        if method == "GET":
            size = {"available": True, "regions": ["fra1"], "vcpus": 2}
            fixed = {
                "/regions": {"regions": [{"slug": "fra1", "name": "Frankfurt 1",
                                          "available": True},
                                         {"slug": "old1", "name": "Old", "available": False}]},
                "/sizes": {"sizes": [
                    size | {"slug": "s-1", "memory": 1024, "disk": 25, "price_monthly": 6},
                    size | {"slug": "s-4", "memory": 4096, "disk": 80, "price_monthly": 24},
                    size | {"slug": "gpu-1", "memory": 99999, "disk": 999,
                            "price_monthly": 2000}]},
                "/account/keys": {"ssh_keys": self.keys}, "/vpcs": {"vpcs": self.networks},
                "/firewalls": {"firewalls": self.firewalls},
                "/droplets": {"droplets": [
                    self._droplet(s) for s, b in self.servers.items()
                    if query.get("tag_name") in (None, *b["tags"])]}}
            if path in fixed:
                return fixed[path]
            return {"droplet": self._droplet(int(last))} if int(last) in self.servers else None
        if method == "DELETE":
            return {} if self.servers.pop(int(last), None) else None
        if method == "PUT":
            self.firewalls[0].update(body)
            return {"firewall": self.firewalls[0]}
        if path == "/account/keys":
            self.keys.append(body | {"id": 1})
            return {"ssh_key": self.keys[-1]}
        if path == "/vpcs":
            self.networks.append(body | {"id": "net-1", "ip_range": "10.110.0.0/20"})
            return {"vpc": self.networks[-1]}
        if path == "/tags":
            return {"tag": body}
        if path == "/firewalls":
            self.firewalls.append(body | {"id": "fw-1"})
            return {"firewall": self.firewalls[-1]}
        return {"droplet": self._droplet(self._create(body)) | {"status": "new", "networks": {}}}

    # -- Hetzner ---------------------------------------------------------

    def _server(self, sid: int) -> dict:
        b = self.servers[sid]
        return {"id": sid, "name": b["name"], "status": "running", "labels": b["labels"],
                "location": {"name": b["location"]}, "server_type": {"name": b["server_type"]},
                "public_net": {"ipv4": {"ip": f"198.51.100.{sid}"}},
                "private_net": [{"network": 501, "ip": f"10.90.0.{sid}"}]}

    def hetzner(self, method, path, body, query):
        last = path.rsplit("/", 1)[-1]

        def price(n):
            return [{"location": "fsn1", "price_monthly": {"net": str(n), "gross": "99"}}]
        if method == "GET":
            kind = {"description": "x", "cpu_type": "shared", "cores": 2, "memory": 4,
                    "disk": 40, "architecture": "x86",
                    "locations": [{"name": "fsn1", "available": True}]}
            fixed = {
                "/locations": {"locations": [
                    {"name": "fsn1", "city": "Falkenstein", "country": "DE",
                     "network_zone": "eu-central"}]},
                "/pricing": {"pricing": {"currency": "EUR", "primary_ips": [
                    {"type": "ipv4", "prices": price("0.5000")}]}},
                "/server_types": {"server_types": [
                    kind | {"name": "cx23", "prices": price("3.4900")},
                    kind | {"name": "cax11", "architecture": "arm", "prices": price(3)},
                    kind | {"name": "gone", "prices": price(1), "locations": [
                        {"name": "fsn1", "available": False}]}]},
                "/ssh_keys": {"ssh_keys": self.keys}, "/networks": {"networks": self.networks},
                "/firewalls": {"firewalls": self.firewalls},
                "/servers": {"servers": [
                    self._server(s) for s, b in self.servers.items()
                    if query.get("label_selector") in (
                        None, *(f"{k}={v}" for k, v in b["labels"].items()))]}}
            if path in fixed:
                return fixed[path]
            return {"server": self._server(int(last))} if int(last) in self.servers else None
        if method == "DELETE":
            return {} if self.servers.pop(int(last), None) else None
        if path == "/ssh_keys":
            self.keys.append(body | {"id": 1})
            return {"ssh_key": self.keys[-1]}
        if path == "/networks":
            self.networks.append(body | {"id": 501})
            return {"network": self.networks[-1]}
        if path.endswith("/set_rules"):
            self.firewalls[0].update(body)
            return {"actions": []}
        if path == "/firewalls":
            self.firewalls.append(body | {"id": 701})
            return {"firewall": self.firewalls[-1]}
        return {"server": self._server(self._create(body))}


@pytest.fixture()
def provider(monkeypatch):
    p = Provider()
    monkeypatch.setattr(cloudapi.Driver, "call",
                        lambda self, m, path, body=None, **q: p.call(self, m, path, body, **q))
    return p


@pytest.fixture()
def store(tmp_path, monkeypatch):
    monkeypatch.setenv("HA_CONTROL_STORE", str(tmp_path / "c.db.enc"))
    monkeypatch.setenv("HA_CONTROL_STORE_KEY", "a long enough store key")
    monkeypatch.setenv("HA_CONTROL_KNOWN_HOSTS", str(tmp_path / "known_hosts"))
    monkeypatch.setenv("HA_CONTROL_SSH_SECRET_DIR", str(tmp_path / "ssh"))
    return store_mod.get_store()


@pytest.fixture()
def save(store):
    def save(fn):
        store.mutate(fn)
        return cfg.load()
    return save


@pytest.fixture()
def ssh(monkeypatch, store):
    """A server that lets us in and tells where we came from."""
    ran = []

    def run(host, script, **kw):
        ran.append((host, script, kw))
        out = "from=192.0.2.9\n" if "SSH_CONNECTION" in script else ""
        if "ssh-keygen" in script:
            out = "ssh-ed25519 AAAANEWNEWNEW\n"
        return t.SSHResult(out, "", 0)
    monkeypatch.setattr(t, "ssh_exec", run)
    monkeypatch.setattr(cloud.time, "sleep", lambda s: None)
    monkeypatch.setattr(serveraccess, "bootstrap", lambda *a, **k: {})
    keys = sshkeys.get_store()
    monkeypatch.setattr(type(keys), "has_shared_key", lambda self: True)
    monkeypatch.setattr(type(keys), "read_shared_public_key", lambda self: PUBLIC)
    return ran


def empty(store):
    """A console with no servers yet."""
    store.mutate(lambda c: (c.nodes.clear(), setattr(c, "primary", "")))
    return cfg.load()


def run(plan):
    return [s.local() for s in plan.steps]


ASK = {"digitalocean": {"provider": "digitalocean", "name": "db-1", "region": "fra1",
                        "size": "s-4"},
       "hetzner": {"provider": "hetzner", "name": "db-1", "region": "fsn1", "size": "cx23"}}


# -- the driver and the wire ------------------------------------------------

@pytest.fixture()
def wire(monkeypatch):
    seen, answers = [], []

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def go(self):
            seen.append((self.command, self.path, self.headers.get("Authorization")))
            code, body, extra = answers.pop(0) if answers else (200, {}, {})
            raw = json.dumps(body).encode()
            self.send_response(code)
            for k, v in extra.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        do_GET = do_POST = go
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setattr(cloudapi.DigitalOcean, "base", f"http://127.0.0.1:{srv.server_port}")
    monkeypatch.setattr(cloudapi.time, "sleep", lambda s: None)
    yield seen, answers
    srv.shutdown()


def test_the_key_goes_in_a_header_and_never_follows_a_redirect(wire):
    seen, answers = wire
    answers.append((302, {}, {"Location": "http://127.0.0.1:1/steal"}))
    with pytest.raises(cloudapi.CloudError) as err:
        cloudapi.DigitalOcean(KEY).call("GET", "/regions")
    assert seen == [("GET", "/regions", f"Bearer {KEY}")] and err.value.status == 302


def test_reading_is_retried_and_creating_never_is(wire):
    seen, answers = wire
    answers += [(503, {}, {}), (200, {"ok": 1}, {})]
    assert cloudapi.DigitalOcean(KEY).call("GET", "/regions") == {"ok": 1}
    answers.append((503, {}, {}))
    with pytest.raises(cloudapi.CloudError):
        cloudapi.DigitalOcean(KEY).call("POST", "/droplets", {})
    assert [m for m, _, _ in seen] == ["GET", "GET", "POST"]


def test_an_error_never_repeats_the_key(wire):
    _seen, answers = wire
    answers.append((422, {"message": f"bad token {KEY}"}, {}))
    with pytest.raises(cloudapi.CloudError) as err:
        cloudapi.DigitalOcean(KEY).call("POST", "/droplets", {})
    assert KEY not in str(err.value) and "bad token" in str(err.value)
    assert KEY not in repr(cloudapi.DigitalOcean(KEY))


@pytest.mark.parametrize("key", ["", "short", KEY + "\r\nX: y", "a b" * 20, None])
def test_a_key_that_could_not_be_one_is_not_sent(key):
    with pytest.raises(cloudapi.CloudError):
        cloudapi.DigitalOcean(key)


@pytest.mark.parametrize("sid", ["1/../2", "", "1?x=1", "a b"])
def test_an_id_can_not_leave_its_place_in_the_path(sid):
    with pytest.raises(cloudapi.CloudError):
        cloudapi.Hetzner(KEY).delete(sid)


# -- accounts ---------------------------------------------------------------

def test_a_key_is_tried_then_kept_and_only_its_fingerprint_is_shown(provider, store):
    cloud.connect("hetzner", KEY)
    a = next(a for a in cloud.accounts() if a["id"] == "hetzner")
    assert a["connected"] and KEY not in json.dumps(cloud.accounts())
    assert vault.get_text("cloud:hetzner") == KEY


def test_a_key_that_does_not_work_is_not_kept(store, monkeypatch):
    def no(*a, **k):
        raise cloudapi.CloudError("no", 401)
    monkeypatch.setattr(cloudapi.Driver, "call", no)
    with pytest.raises(cloudapi.CloudError):
        cloud.connect("digitalocean", KEY)
    assert not any(a["connected"] for a in cloud.accounts())


# -- choosing ---------------------------------------------------------------

def test_the_sizes_say_what_fits_and_leave_out_what_never_would(provider, store):
    cloud.connect("digitalocean", KEY)
    cat = cloud.catalog(empty(store), "digitalocean")
    assert [r["id"] for r in cat["regions"]] == ["fra1"]
    assert [(s["id"], s["fits"]) for s in cat["sizes"]] == [("s-4", True)]


def test_a_hetzner_price_includes_the_public_address(provider, store):
    cloud.connect("hetzner", KEY)
    sizes = cloud.catalog(empty(store), "hetzner")["sizes"]
    assert [(s["id"], s["prices"], s["currency"]) for s in sizes] == \
        [("cx23", {"fsn1": 3.99}, "EUR")]


@pytest.mark.parametrize("change", [
    {"name": "db;rm"}, {"name": "-x"}, {"name": "DB"}, {"name": ""}, {"size": "gpu-1"},
    {"size": "s-1"}, {"region": "old1"}, {"provider": "aws"}, {"region": None}])
def test_a_choice_that_is_not_on_offer_is_refused(provider, store, save, change):
    cloud.connect("digitalocean", KEY)
    with pytest.raises(cloudapi.CloudError):
        cloud.plan_launch(empty(store), ASK["digitalocean"] | change, save)
    assert not provider.writes()


def test_a_disk_the_data_does_not_fit_on_is_refused(provider, store, save, monkeypatch):
    cloud.connect("digitalocean", KEY)
    monkeypatch.setattr(cloud, "needs", lambda c: {
        "data_bytes": 90 * 1024 ** 3, "disk_gb": 240, "memory_gb": 23})
    with pytest.raises(cloudapi.CloudError, match="does not fit"):
        cloud.plan_launch(empty(store), ASK["digitalocean"], save)


# -- launching --------------------------------------------------------------

@pytest.mark.parametrize("name", ["digitalocean", "hetzner"])
def test_a_blank_server_is_closed_before_it_exists_and_joins_the_topology(
        provider, store, save, ssh, name):
    cloud.connect(name, KEY)
    empty(store)
    plan = cloud.plan_launch(cfg.load(), ASK[name], save)
    assert not provider.writes(), "a preview must not create anything"
    run(plan)
    made = [p for _m, p, _b in provider.writes()]
    create = "/droplets" if name == "digitalocean" else "/servers"
    assert made.index("/firewalls") < made.index(create)
    c = cfg.load()
    node = c.node("db-1")
    assert c.primary == "db-1" and node.host.startswith("198.51.100.")
    assert node.private_ip.startswith("10.") and node.private_net.startswith(f"{name}:")
    body = provider.writes(create)[0][2]
    tag = f"ha-control-{c.cloud['id']}"
    if name == "digitalocean":
        assert body["tags"] == [tag] and provider.firewalls[0]["tags"] == [tag]
    else:
        assert body["firewalls"] == [{"firewall": 701}]
        assert body["labels"] == {"ha-control": c.cloud["id"]}
    text = json.dumps(cfg.load().cloud)
    assert KEY not in text and "PRIVATE" not in text


def test_the_firewall_narrows_to_the_address_the_console_has(provider, store, save, ssh):
    cloud.connect("hetzner", KEY)
    empty(store)
    run(cloud.plan_launch(cfg.load(), ASK["hetzner"], save))
    first = provider.writes("/firewalls")[0][2]["rules"]
    assert [r["source_ips"] for r in first if r["port"] == "22"] == [["0.0.0.0/0"]]
    now = provider.firewalls[0]["rules"]
    assert [r["source_ips"] for r in now if r["port"] == "22"] == [["192.0.2.9/32"]]
    assert not any("0.0.0.0/0" in r["source_ips"] for r in now)


def test_the_first_identity_is_ours_and_is_replaced_after_the_first_sign_in(
        provider, store, save, ssh, tmp_path):
    cloud.connect("digitalocean", KEY)
    empty(store)
    old = "198.51.100.100 ssh-rsa OLDOLDOLD\n203.0.113.5 ssh-ed25519 OTHER\n"
    (tmp_path / "known_hosts").write_text(old)
    run(cloud.plan_launch(cfg.load(), ASK["digitalocean"], save))
    data = provider.writes("/droplets")[0][2]["user_data"]
    head, body = data.split("\n", 1)
    first = json.loads(body)
    assert head == "#cloud-config" and first["ssh_pwauth"] is False
    known = (tmp_path / "known_hosts").read_text()
    assert "AAAANEWNEWNEW" in known and "OLDOLDOLD" not in known and "OTHER" in known
    assert first["ssh_keys"]["ed25519_public"].split()[1] not in known


def test_a_server_whose_answer_got_lost_is_still_shown_and_can_be_deleted(
        provider, store, save, ssh):
    cloud.connect("digitalocean", KEY)
    empty(store)
    provider.lose_answer = True
    with pytest.raises(cloudapi.CloudError):
        run(cloud.plan_launch(cfg.load(), ASK["digitalocean"], save))
    assert len(provider.writes("/droplets")) == 1
    row, = cloud.view(cfg.load())["servers"]
    assert row["name"] == "db-1" and not row["in_cluster"]
    run(cloud.plan_delete(cfg.load(), "digitalocean", row["id"], save))
    assert not provider.servers


def _with(store, **fields):
    def change(c):
        c.pg_version = 16
        for k, val in fields.items():
            setattr(c.primary_node, k, val)
    store.mutate(change)
    return cfg.load()


def test_a_primary_the_cloud_can_not_reach_blocks_before_anything_is_paid(
        provider, store, save, cluster_file, monkeypatch):
    cloud.connect("digitalocean", KEY)
    monkeypatch.setattr(t, "try_query", lambda *a, **k: None)
    c = _with(store, host="10.1.0.3")
    with pytest.raises(cloudapi.CloudError, match="Network page"):
        cloud.plan_launch(c, ASK["digitalocean"], save)
    c = _with(store, host="198.51.100.7")
    plan = cloud.plan_launch(c, ASK["digitalocean"], save)
    assert plan.steps[-1].name == "standby"
    assert any("firewall of its own" in w for w in plan.warnings)


def test_servers_on_one_private_network_use_it_and_others_do_not():
    a = cfg.Node(name="a", host="198.51.100.1", port=5432, private_ip="10.9.0.1",
                 private_net="hetzner:1")
    b = cfg.Node(name="b", host="198.51.100.2", port=5432, private_ip="10.9.0.2",
                 private_net="hetzner:1")
    other = cfg.Node(name="c", host="198.51.100.3", port=5432, private_ip="10.9.0.3",
                     private_net="digitalocean:x")
    assert provision.peer_address(a, b) == "10.9.0.1"
    assert provision.peer_address(a, other) == "198.51.100.1"


# -- the firewall later -----------------------------------------------------

def test_the_firewall_follows_the_topology_and_asks_nothing_when_it_is_right(
        provider, store, save, ssh):
    cloud.connect("hetzner", KEY)
    empty(store)
    run(cloud.plan_launch(cfg.load(), ASK["hetzner"], save))
    before = len(provider.calls)
    assert cloud.follow(cfg.load(), save) == [] and len(provider.calls) == before
    store.mutate(lambda c: setattr(c, "app_cidrs", ["192.0.2.128/25"]))
    assert cloud.follow(cfg.load(), save) == ["Hetzner"]
    rule = {r["port"]: r["source_ips"] for r in provider.firewalls[0]["rules"]}
    assert "192.0.2.128/25" in rule["5432"] and "192.0.2.128/25" not in rule["22"]


def test_a_firewall_that_can_not_be_updated_is_told_once(store, monkeypatch):
    def no(*a):
        raise cloudapi.CloudError("no")
    monkeypatch.setattr(cloud, "follow", no)
    told = []
    f = cloud.Follower(None, lambda *a: told.append(a))
    c = cfg.Cluster(nodes=[], primary="", cloud={"id": "x"})
    for _ in range(2):
        f.observe(c).join()
        assert f.observe(c) is None         # not before the pause is over
        f._after = 0
    assert len(told) == 1 and told[0][2] == "failed"


def test_an_address_range_for_everybody_never_reaches_the_firewall():
    assert cloud._nets(["0.0.0.0/0", "db.example.com", "10.1.2.3/8", "192.0.2.1", None]) == \
        ["10.0.0.0/8", "192.0.2.1/32"]


# -- deleting ---------------------------------------------------------------

def test_a_server_that_is_not_ours_can_not_be_deleted(provider, store, save, ssh):
    cloud.connect("digitalocean", KEY)
    empty(store)
    run(cloud.plan_launch(cfg.load(), ASK["digitalocean"], save))
    provider.servers[555] = provider.servers[100] | {"tags": [], "name": "somebody-elses"}
    with pytest.raises(cloudapi.CloudError, match="does not belong"):
        cloud.plan_delete(cfg.load(), "digitalocean", "555", save)


def test_ownership_is_checked_again_at_the_moment_of_deleting(
        provider, store, save, ssh, monkeypatch):
    cloud.connect("digitalocean", KEY)
    empty(store)
    run(cloud.plan_launch(cfg.load(), ASK["digitalocean"], save))
    monkeypatch.setattr(t, "try_query", lambda *a, **k: None)
    plan = cloud.plan_delete(cfg.load(), "digitalocean", "100", save)
    provider.servers[100] = provider.servers[100] | {"tags": []}
    with pytest.raises(cloudapi.CloudError, match="any more"):
        run(plan)
    assert 100 in provider.servers


def test_a_primary_is_only_deleted_when_it_was_never_set_up(
        provider, store, save, ssh, monkeypatch):
    cloud.connect("digitalocean", KEY)
    empty(store)
    run(cloud.plan_launch(cfg.load(), ASK["digitalocean"], save))
    monkeypatch.setattr(t, "try_query", lambda *a, **k: object())
    with pytest.raises(cloudapi.CloudError, match="has a database"):
        cloud.plan_delete(cfg.load(), "digitalocean", "100", save)
    store.mutate(lambda c: setattr(c, "pg_version", 16))
    with pytest.raises(Exception, match="is the primary"):
        cloud.plan_delete(cfg.load(), "digitalocean", "100", save)
    store.mutate(lambda c: setattr(c, "pg_version", None))
    monkeypatch.setattr(t, "try_query", lambda *a, **k: None)
    with pytest.raises(cloudapi.CloudError, match="still runs there"):
        cloud.disconnect(cfg.load(), "digitalocean")
    run(cloud.plan_delete(cfg.load(), "digitalocean", "100", save))
    assert cfg.load().is_empty and not provider.servers
    cloud.disconnect(cfg.load(), "digitalocean")


# -- pinned host keys -------------------------------------------------------

def test_a_pinned_host_is_strict_and_the_others_stay_as_they_were(store, tmp_path):
    t.pin_host("198.51.100.1", ["ssh-ed25519 AAAA"])
    args = " ".join(t._host_key_options("198.51.100.1"))
    assert "StrictHostKeyChecking=yes" in args and "HostKeyAlgorithms=ssh-ed25519" in args
    assert "Strict" not in " ".join(t._host_key_options("198.51.100.11"))
    assert (tmp_path / "known_hosts").stat().st_mode & 0o777 == 0o600
    t.pin_host("198.51.100.1", [])
    assert (tmp_path / "known_hosts").read_text() == ""


def test_an_old_hashed_entry_for_the_address_is_forgotten(store, tmp_path):
    import base64
    import hmac
    salt = b"s" * 20
    digest = hmac.new(salt, b"198.51.100.1", "sha1").digest()
    line = "|1|" + "|".join(base64.b64encode(x).decode() for x in (salt, digest))
    (tmp_path / "known_hosts").write_text(f"{line} ssh-rsa OLD\n")
    t.pin_host("198.51.100.1", ["ssh-ed25519 AAAA"])
    assert "OLD" not in (tmp_path / "known_hosts").read_text()


@pytest.mark.parametrize("key", ["ssh-rsa AAAA", "ssh-ed25519 A\nB x", "ssh-ed25519 A;B"])
def test_only_a_clean_ed25519_key_is_pinned(store, key):
    with pytest.raises(t.SSHError):
        t.pin_host("198.51.100.1", ["ssh-ed25519 A;B"] if "\n" in key else [key])


# -- the routes -------------------------------------------------------------

def test_the_routes_need_a_session_and_hide_the_key(client, provider, store):
    assert client.get("/api/cloud")[0] == 401
    assert client.post("/api/cloud/launch", {})[0] in (401, 403)
    client.login()
    status, body = client.post("/api/cloud/account", {"provider": "hetzner", "key": KEY})
    assert status == 200 and KEY not in json.dumps(body)
    status, body = client.get("/api/cloud")
    assert status == 200 and KEY not in json.dumps(body)
    assert client.post("/api/cloud/catalog", {"provider": "nope"})[0] == 409


def test_a_launch_needs_its_name_typed(client, provider, store, ssh):
    client.login()
    client.post("/api/cloud/account", {"provider": "hetzner", "key": KEY})
    empty(store)
    status, plan = client.post("/api/cloud/launch/plan", ASK["hetzner"])
    assert status == 200 and plan["confirm"] == "db-1"
    assert "3.99 EUR a month" in json.dumps(plan)
    assert client.post("/api/cloud/launch", ASK["hetzner"] | {"confirm": "db"})[0] == 400
    assert not provider.writes()
    status, job = client.post("/api/cloud/launch", ASK["hetzner"] | {"confirm": "db-1"})
    assert status == 202
    for _ in range(100):
        job = client.get(f"/api/jobs/{job['id']}")[1]
        if job["state"] != "running":
            break
        threading.Event().wait(0.05)
    assert job["state"] == "ok", job
    assert cfg.load().has_node("db-1")


def test_a_read_only_console_changes_nothing(read_only_client, provider, store):
    read_only_client.login()
    for path in ("account", "launch", "delete", "access"):
        assert read_only_client.post(f"/api/cloud/{path}", ASK["hetzner"])[0] == 403
    assert not provider.calls
