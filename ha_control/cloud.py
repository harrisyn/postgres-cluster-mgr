"""Launch database servers at a cloud provider, and remove them again.

One launch is one plan: a private network and a firewall for this
cluster, the server, our service account on it, and then either a new
standby (when there is a cluster) or a blank server for the guided setup.

What keeps it safe:

- The account key stays in the vault. The browser sees its fingerprint.
- The firewall exists before the server does, and only names addresses of
  this console, of the cluster and of the applications.
- We make the server's first identity ourselves and pin it, so not even
  the first sign-in takes a stranger's word. It is replaced right after,
  because the provider keeps what a server was created with.
- Everything made carries a tag of this cluster. The list of servers is
  read from the provider by that tag, so one whose launch went wrong is
  still shown (it costs money), and only a tagged one can be deleted.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import secrets
import threading
import time

from . import mesh
from . import provision as pv
from . import removal
from . import replication
from . import serveraccess
from . import settings
from . import sshkeys
from . import transport as t
from . import validate as v
from . import vault
from .cloudapi import DRIVERS, TAG, CloudError, Driver
from .config import Cluster, Node

ANYONE = ["0.0.0.0/0"]
NAME_RE = re.compile(r"[a-z0-9]([a-z0-9-]{0,40}[a-z0-9])?")
BOOT_WAIT = 600


# ---------------------------------------------------------------------------
# The accounts
# ---------------------------------------------------------------------------

def _provider(name) -> type[Driver]:
    if name not in DRIVERS:
        raise CloudError("choose one of: " + ", ".join(d.label for d in DRIVERS.values()))
    return DRIVERS[name]


def driver(name: str) -> Driver:
    cls = _provider(name)
    key = vault.get_text(f"cloud:{name}") if vault.available() else None
    if not key:
        raise CloudError(f"connect your {cls.label} account first")
    return cls(key)


def connect(name: str, key: str) -> None:
    """Try the key, then keep it."""
    if not vault.available():
        raise CloudError("this needs the encrypted store, to keep the key in")
    d = _provider(name)(str(key or "").strip())
    d.check()
    vault.put(f"cloud:{name}", str(key).strip(),
              {"fingerprint": hashlib.sha256(str(key).strip().encode()).hexdigest()[:12]})


def disconnect(cluster: Cluster, name: str) -> None:
    _provider(name)
    left = [n for n, s in _servers(cluster).items() if s["provider"] == name]
    if left:
        raise CloudError(f"{', '.join(left)} still runs there and could no longer be "
                         "removed from here. Remove it first")
    vault.delete(f"cloud:{name}")


def accounts() -> list[dict]:
    out = []
    for name, cls in DRIVERS.items():
        meta = vault.meta(f"cloud:{name}") if vault.available() else None
        out.append({"id": name, "label": cls.label, "needs": list(cls.needs),
                    "connected": meta is not None,
                    "fingerprint": (meta or {}).get("fingerprint"),
                    "since": (meta or {}).get("updated_at")})
    return out


# ---------------------------------------------------------------------------
# What we remember
# ---------------------------------------------------------------------------

def _servers(cluster: Cluster) -> dict:
    return (cluster.cloud or {}).get("servers") or {}


def _tag(state: dict) -> str:
    return f"{TAG}-{state['id']}"


def _remember(save, fn) -> Cluster:
    """Change the cloud part of the saved topology."""
    def change(c: Cluster) -> None:
        state = json.loads(json.dumps(c.cloud or {}))
        state.setdefault("id", secrets.token_hex(4))
        for k in ("networks", "firewalls", "servers"):
            state.setdefault(k, {})
        fn(state)
        c.cloud = state
    return save(change)


def view(cluster: Cluster) -> dict:
    """The servers there are, as the providers tell it."""
    known, rows, problems = _servers(cluster), [], []
    for a in accounts():
        if not a["connected"]:
            continue
        mine = {s["id"]: (n, s) for n, s in known.items() if s["provider"] == a["id"]}
        try:
            found = driver(a["id"]).servers(_tag(cluster.cloud)) if cluster.cloud else []
        except CloudError as exc:
            problems.append(str(exc))
            found = [{"id": i, "name": n, "ready": None, "public_ip": s.get("public_ip"),
                      "private_ip": None, "region": s["region"], "size": s["size"]}
                     for i, (n, s) in mine.items()]
        for s in found:
            name, saved = mine.pop(s["id"], (s["name"], {}))
            rows.append({
                "name": name, "id": s["id"], "provider": a["id"], "label": a["label"],
                "region": s["region"], "size": s["size"], "public_ip": s["public_ip"],
                "ready": s["ready"], "price": saved.get("price"),
                "currency": saved.get("currency"),
                "in_cluster": cluster.has_node(name),
                "primary": name == cluster.primary})
        rows += [{"name": n, "id": i, "provider": a["id"], "label": a["label"],
                  "region": s["region"], "size": s["size"], "public_ip": None,
                  "ready": None, "gone": True, "in_cluster": cluster.has_node(n),
                  "primary": n == cluster.primary} for i, (n, s) in mine.items()]
    return {"accounts": accounts(), "servers": sorted(rows, key=lambda r: r["name"]),
            "problems": problems, "console": (cluster.cloud or {}).get("console"),
            "names": [n.name for n in cluster.nodes],
            "standby": bool(cluster.pg_version) and not cluster.is_empty}


# ---------------------------------------------------------------------------
# Choosing
# ---------------------------------------------------------------------------

def needs(cluster: Cluster) -> dict:
    """How big a server has to be to hold this cluster's data."""
    size = 0
    if not cluster.is_empty:
        r = t.try_query(cluster.primary_node.dsn(), "SELECT coalesce(sum("
                        "pg_database_size(oid)), 0)::bigint FROM pg_database", timeout=10)
        if r is not None and r.rows:
            size = int(r.rows[0][0])
    gb = size / 1024 ** 3
    # Room to grow, for the changes kept back for a standby, and for the system.
    return {"data_bytes": size, "disk_gb": max(40, round(gb * 2.5 + 15)),
            "memory_gb": min(64, max(4, round(gb / 4)))}


def catalog(cluster: Cluster, provider: str) -> dict:
    got, want = driver(provider).catalog(), needs(cluster)
    sizes = [s for s in got["sizes"] if s["memory_gb"] >= 2]
    offered = {r for s in sizes for r in s["prices"]}
    return {"provider": provider, "needs": want,
            "regions": [r for r in got["regions"] if r["id"] in offered],
            "sizes": [s | {"fits": s["disk_gb"] >= want["disk_gb"]
                           and s["memory_gb"] >= want["memory_gb"]} for s in sizes]}


def _choice(cluster: Cluster, data: dict) -> dict:
    """Check a request against what the provider offers right now."""
    name = str(data.get("name") or "").strip()
    if not NAME_RE.fullmatch(name):
        raise CloudError("use lower-case letters, digits and dashes for the name")
    if cluster.has_node(name) or name in _servers(cluster):
        raise CloudError(f"there is already a server named {name}")
    cat = catalog(cluster, str(data.get("provider") or ""))
    region = next((r for r in cat["regions"] if r["id"] == data.get("region")), None)
    size = next((s for s in cat["sizes"] if s["id"] == data.get("size")), None)
    if region is None or size is None or region["id"] not in size["prices"]:
        raise CloudError("that size is not offered in that region right now")
    want = cat["needs"]
    if size["disk_gb"] * 1024 ** 3 < want["data_bytes"] * 1.2:
        raise CloudError(f"your data does not fit on a {size['disk_gb']} GB disk")
    return {"name": name, "provider": cat["provider"], "region": region, "size": size,
            "price": size["prices"][region["id"]], "fits": size["fits"], "needs": want}


def _route(cluster: Cluster, net_id: str | None) -> str:
    """How a new standby reaches the primary: private, tailnet or public."""
    p = cluster.primary_node
    if net_id and p.private_net == net_id:
        return "private"
    if p.mesh_ip and p.network != "public":
        if not mesh.auth_key():
            raise CloudError("your servers talk over Tailscale, and a new one needs an "
                             "auth key to join. Save one on the Network page first")
        return "tailnet"
    if v.address_kind(pv.peer_address(p, Node(name="new", host="0.0.0.0", port=5432))) \
            in ("public", "name"):
        return "public"
    raise CloudError(
        f"{p.name} has a private address ({p.host}), which a cloud server can not reach. "
        "Set up the private network on the Network page first; the new server then "
        "joins it by itself")


# ---------------------------------------------------------------------------
# The firewall
# ---------------------------------------------------------------------------

def _nets(values) -> list[str]:
    """Addresses and ranges, tidied. Host names cannot go in a firewall."""
    out = []
    for x in values:
        try:
            net = ipaddress.ip_network(str(x or "").strip(), strict=False)
        except ValueError:
            continue
        if net.prefixlen and str(net) not in out:
            out.append(str(net))
    return sorted(out)


def rules(cluster: Cluster, state: dict, provider: str) -> list[dict]:
    """Who may connect to the cloud servers, and to what."""
    console = [state["console"]] if state.get("console") else []
    here = {n for n, s in (state.get("servers") or {}).items() if s["provider"] == provider}
    nodes = [n for n in cluster.nodes if n.name in here]
    peers = [x for n in [*cluster.nodes, *(cluster.logical or [])]
             for x in (n.host, getattr(n, "public_host", None))]
    peers += [s.get("public_ip") for s in (state.get("servers") or {}).values()]
    ranges = [n["range"] for k, n in (state.get("networks") or {}).items()
              if k.startswith(f"{provider}:")]
    apps, pool = list(cluster.app_cidrs or []), cluster.pooler
    db = _nets([*console, *(cluster.control_cidrs or []), *peers, *ranges, *apps,
                pool.host if pool else None])
    out = [{"port": 22, "from": console or ANYONE}]
    if db:
        out += [{"port": p, "from": db} for p in sorted({5432, *(n.port for n in nodes)})]
    if pool and any(pool.host in (n.host, n.public_host, n.private_ip) for n in nodes):
        pg = _nets([*console, *(cluster.control_cidrs or []), *apps, *ranges])
        if pg:
            out.append({"port": pool.port, "from": pg})
    return out


def _apply_firewall(cluster: Cluster, d: Driver, state: dict, save) -> str:
    want = rules(cluster, state, d.id)
    fw = d.ensure_firewall(_tag(state), _tag(state), want)
    _remember(save, lambda s: s["firewalls"].update({d.id: {"id": fw, "rules": want}}))
    return fw


class Follower:
    """Runs `follow` next to the monitor, which must never wait for a
    provider. A failure is told once, and tried again later."""

    def __init__(self, save, activity) -> None:
        self.save, self.activity = save, activity
        self._busy = threading.Lock()
        self._after, self._said = 0.0, ""

    def observe(self, cluster: Cluster) -> threading.Thread | None:
        if not cluster.cloud or time.time() < self._after \
                or not self._busy.acquire(blocking=False):
            return None
        job = threading.Thread(target=self._run, args=(cluster,), daemon=True,
                               name="cloud-firewall")
        job.start()
        return job

    def _run(self, cluster: Cluster) -> None:
        try:
            for label in follow(cluster, self.save):
                self.activity("monitor", f"firewall at {label} -> updated", "ok", "")
            self._said = ""
        except Exception as exc:  # noqa: BLE001 - tried again below
            self._after = time.time() + 300
            if str(exc) != self._said:
                self._said = str(exc)
                self.activity("monitor", "cloud firewall", "failed", self._said)
        finally:
            self._busy.release()


def follow(cluster: Cluster, save) -> list[str]:
    """Bring the firewalls in line after a server, an application network or
    the pooler was added or removed. Asks nobody when nothing changed."""
    state, out = cluster.cloud or {}, []
    for p, saved in (state.get("firewalls") or {}).items():
        if saved.get("rules") != rules(cluster, state, p):
            _apply_firewall(cluster, driver(p), state, save)
            out.append(DRIVERS[p].label)
    return out


# ---------------------------------------------------------------------------
# The first minutes of a server
# ---------------------------------------------------------------------------

def _identity() -> tuple[str, str]:
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = Ed25519PrivateKey.generate()
    return (key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH,
                              ser.NoEncryption()).decode(),
            key.public_key().public_bytes(ser.Encoding.OpenSSH,
                                          ser.PublicFormat.OpenSSH).decode())


def user_data(private: str, public: str) -> str:
    """cloud-init reads YAML, and JSON is YAML that needs no quoting rules."""
    return "#cloud-config\n" + json.dumps({
        "ssh_deletekeys": True, "ssh_genkeytypes": ["ed25519"],
        "ssh_keys": {"ed25519_private": private, "ed25519_public": public},
        "ssh_pwauth": False, "disable_root": False})


_BOOTED = r"""
if command -v cloud-init >/dev/null; then
  cloud-init status --wait >/dev/null 2>&1 || [ $? -eq 2 ] || {
    echo "the server's first start did not finish: $(cloud-init status --long | tail -n 1)" >&2
    exit 7; }
fi
echo "from=${SSH_CONNECTION%% *}"
"""

_NEW_IDENTITY = r"""set -eu
umask 077
k=/etc/ssh/ssh_host_ed25519_key
rm -f "$k.new" "$k.new.pub"
ssh-keygen -q -t ed25519 -N '' -C '' -f "$k.new"
cat "$k.new.pub"
"""

_USE_IDENTITY = r"""set -eu
k=/etc/ssh/ssh_host_ed25519_key
[ -s "$k.new" ]
chmod 0644 "$k.new.pub"
mv -f "$k.new" "$k"; mv -f "$k.new.pub" "$k.pub"
# Other programs installing something at first start must not fail ours.
if [ -d /etc/apt/apt.conf.d ]; then
  echo 'DPkg::Lock::Timeout "300";' > /etc/apt/apt.conf.d/90ha-control
fi
if [ -d /run/systemd/system ]; then systemctl try-reload-or-restart ssh
elif [ -s /run/sshd.pid ]; then kill -HUP "$(cat /run/sshd.pid)"; fi
echo replaced
"""


class _Launch:
    """One launch, step by step. Each step says what it did."""

    def __init__(self, cluster: Cluster, choice: dict, route: str, save) -> None:
        self.cluster, self.c, self.route, self.save = cluster, choice, route, save
        self.name, self.driver = choice["name"], driver(choice["provider"])
        self.net: dict = {}
        self.server: dict = {}
        self.mesh_ip: str | None = None

    @property
    def state(self) -> dict:
        return self.cluster.cloud

    def _save(self, fn) -> None:
        self.cluster = _remember(self.save, fn)

    def network(self) -> str:
        self._save(lambda s: None)              # gives the cluster its tag
        region = self.c["region"]
        key = f"{self.driver.id}:{region['zone']}"
        self.net = self.driver.ensure_network(f"{_tag(self.state)}-{region['zone']}",
                                              region["id"], region["zone"])
        self._save(lambda s: s["networks"].update({key: self.net}))
        return f"{self.net['range']} in {region['name']}"

    def firewall(self) -> str:
        self.fw = _apply_firewall(self.cluster, self.driver, self.state, self.save)
        who = self.state.get("console")
        return ("closed, except to this console and your own servers" if who else
                "closed, except for signing in with our key. That is narrowed to this "
                "console once we know its address")

    def create(self) -> str:
        store = sshkeys.get_store()
        if not store.has_shared_key():
            store.generate_shared_key()
        key = self.driver.ensure_key(store.read_shared_public_key() or "")
        private, self.first = _identity()
        made = self.driver.create(self.name, self.c["region"]["id"], self.c["size"]["id"],
                                  key, self.net, self.fw, _tag(self.state),
                                  user_data(private, self.first))
        row = {"provider": self.driver.id, "id": made["id"], "price": self.c["price"],
               "region": self.c["region"]["id"], "size": self.c["size"]["id"],
               "currency": self.c["size"]["currency"], "at": int(time.time())}
        self._save(lambda s: s["servers"].update({self.name: row}))
        deadline = time.time() + BOOT_WAIT
        while not (made["ready"] and made["public_ip"] and made["private_ip"]):
            if time.time() > deadline:
                raise CloudError(f"{self.driver.label} has not started it after "
                                 f"{BOOT_WAIT // 60} minutes")
            time.sleep(4)
            made = self.driver.server(made["id"], _tag(self.state))
        self.server = made
        self._save(lambda s: s["servers"][self.name].update(public_ip=made["public_ip"]))
        return f"{self.name} is {made['public_ip']}"

    def _root(self, script: str, timeout: int = 60, check: bool = True):
        return t.ssh_exec(self.server["public_ip"], script, user="root",
                          key=str(sshkeys.get_store().shared_key_path),
                          timeout=timeout, check=check, elevate=False)

    def sign_in(self) -> str:
        ip = self.server["public_ip"]
        # The address may have belonged to another server before.
        sshkeys.get_store().forget_host(ip)
        t.pin_host(ip, [self.first])
        deadline, said = time.time() + BOOT_WAIT, ""
        while True:
            try:
                res = self._root(_BOOTED, timeout=BOOT_WAIT, check=False)
                if res.ok:
                    break
                said = (res.stderr or "").strip()[:200]
                if res.returncode == 7:
                    raise CloudError(said)
            except t.SSHError as exc:
                said = str(exc)[:200]
            if time.time() > deadline:
                raise CloudError(
                    f"could not sign in to {self.name}: {said}. If this console's "
                    "address has changed, use \"The console has moved\" and try again")
            time.sleep(5)
        seen = re.search(r"^from=([0-9a-fA-F.:]+)$", res.stdout, re.M)
        new = self._root(_NEW_IDENTITY).out.splitlines()[-1]
        t.pin_host(ip, [self.first, new])
        self._root(_USE_IDENTITY)
        t.pin_host(ip, [new])
        for i in range(10):
            time.sleep(1)
            if self._root("true", timeout=15, check=False).ok:
                break
        else:
            raise CloudError(f"{self.name} did not come back with its new identity")
        serveraccess.bootstrap(ip, "root", serveraccess.Credential("shared"), "service")
        if seen and not self.state.get("console"):
            _narrow(self, seen.group(1))
        return "signed in, and checked that it is the server we made"

    def join(self) -> str:
        """Onto the tailnet, as `mesh.plan` does for a whole cluster."""
        ip, user = self.server["public_ip"], serveraccess.service_user()
        key, authkey = str(sshkeys.get_store().shared_key_path), mesh.auth_key()
        if not authkey:
            raise CloudError("the Tailscale auth key is gone")
        fp = settings.raw("HA_CONTROL_TAILSCALE_FINGERPRINT",
                          mesh.TS_FINGERPRINT).replace(" ", "").upper()
        tags = (self.cluster.mesh or {}).get("tags") or [mesh.DEFAULT_TAG]
        t.ssh_exec(ip, mesh.repo_script(fp), user=user, key=key, timeout=900)
        out = t.ssh_exec(ip, mesh.up_script(self.name, tags), user=user, key=key,
                         timeout=200, input=authkey + "\n").out
        self.mesh_ip = mesh.parse_ip(out)
        return f"{self.name} is {self.mesh_ip} there"

    def _fields(self) -> dict:
        return {"name": self.name, "host": self.server["public_ip"], "port": 5432,
                "ssh_user": serveraccess.service_user(), "mesh_ip": self.mesh_ip,
                "private_ip": self.server["private_ip"],
                "private_net": f"{self.driver.id}:{self.net['id']}"}

    def register(self) -> str:
        def change(c: Cluster) -> None:
            if c.has_node(self.name):
                raise CloudError(f"there is already a server named {self.name}")
            node = Node(**self._fields(), allowed_roles=["replica", "primary"])
            if c.is_empty:
                c.primary = self.name
            c.nodes.append(node)
        self.cluster = self.save(change)
        _apply_firewall(self.cluster, self.driver, self.state, self.save)
        return "ready for the guided setup"

    def standby(self) -> str:
        trial, node, plan = replication.plan_add(self.cluster, self._fields())

        def add(_trial) -> None:
            def change(c: Cluster) -> None:
                if not c.has_node(node.name):
                    c.nodes.append(node)
                if node.mesh_ip and (c.mesh or {}).get("moved"):
                    c.mesh = {**c.mesh, "moved": [*c.mesh["moved"], node.name]}
            self.cluster = self.save(change)
            _apply_everywhere(self.cluster, self.save)
        out = replication.execute_add(trial, node, plan, add, log=lambda m: None)
        return "; ".join([f"{self.name} follows {self.cluster.primary}",
                          *out.get("warnings", [])])


def _narrow(run, address: str) -> None:
    """Only this console may try to sign in from now on."""
    net = _nets([address])
    if not net:
        return
    run.cluster = _remember(run.save, lambda s: s.update(console=net[0]))
    _apply_everywhere(run.cluster, run.save)


def _apply_everywhere(cluster: Cluster, save) -> None:
    for p in cluster.cloud.get("firewalls") or {}:
        _apply_firewall(cluster, driver(p), cluster.cloud, save)


def plan_launch(cluster: Cluster, data: dict, save) -> pv.Plan:
    c = _choice(cluster, data)
    if t.known_hosts_path() is None:
        raise CloudError("there is no writable place to keep server identities")
    standby = bool(cluster.pg_version) and not cluster.is_empty
    zone = f"{c['provider']}:{c['region']['zone']}"
    known = ((cluster.cloud or {}).get("networks") or {}).get(zone)
    route = _route(cluster, f"{c['provider']}:{known['id']}" if known else None) \
        if standby else ""
    run = _Launch(cluster, c, route, save)
    label, size = run.driver.label, c["size"]
    money = f"{c['price']:.2f} {size['currency']}"
    p = pv.Plan(node=c["name"], host="", version=int(cluster.pg_version or 0),
                role="cloud server")

    def step(name: str, text: str, fn) -> None:
        p.steps.append(pv.Step(name, text, local=fn))
    step("private network", f"a network at {label} that only this cluster's servers are "
         "on" + (" (it exists already)" if known else ""), run.network)
    step("firewall", "closed to everyone but this console, your servers and the "
         "applications you allowed", run.firewall)
    step("server", f"{size['cpus']} CPUs, {size['memory_gb']:g} GB memory, "
         f"{size['disk_gb']} GB disk in {c['region']['name']}. {label} bills you about "
         f"{money} a month from now on", run.create)
    step("sign in", "check that it is really our server, give it a new identity, and "
         "add this console's own account", run.sign_in)
    if route == "tailnet":
        step("Tailscale", "join the private network your other servers use", run.join)
    if standby:
        how = {"private": "over the private network", "tailnet": "over Tailscale",
               "public": "over the internet, encrypted"}[route]
        step("standby", f"install PostgreSQL {cluster.pg_version}, copy the data from "
             f"{cluster.primary} {how}, and keep following it", run.standby)
    else:
        step("add it", "to your servers, ready for the guided setup", run.register)
    p.warnings.append(f"the price is what {label} lists today, before tax and any extra "
                      "traffic. You pay until the server is deleted, also when it is "
                      "switched off")
    if not c["fits"]:
        p.warnings.append(f"for your data we would take at least {c['needs']['memory_gb']} "
                          f"GB memory and a {c['needs']['disk_gb']} GB disk")
    if not size["dedicated"]:
        p.warnings.append("this size shares its CPUs with other customers. That is fine for "
                          "a standby or a small database, and less even under heavy load")
    if route == "public" and cluster.primary not in _servers(cluster):
        p.warnings.append(f"if {cluster.primary} has a firewall of its own, it has to let "
                          "the new server in on port "
                          f"{cluster.primary_node.port} once you know its address")
    return p


# ---------------------------------------------------------------------------
# The console has moved
# ---------------------------------------------------------------------------

def plan_access(cluster: Cluster, save) -> pv.Plan:
    """Let the console back in when its own address has changed."""
    servers = [(n, s) for n, s in _servers(cluster).items() if cluster.has_node(n)]
    if not servers:
        raise CloudError("there is no cloud server to open up")

    class Run:
        pass
    run = Run()
    run.cluster, run.save = cluster, save
    p = pv.Plan(node="", host="", version=0, role="cloud access")

    def open_up() -> str:
        run.cluster = _remember(save, lambda s: s.pop("console", None))
        _apply_everywhere(run.cluster, save)
        return "open to anyone who holds our key, for a moment"

    def look() -> str:
        said = ""
        for _ in range(12):
            for name, _s in servers:
                n = cluster.node(name)
                try:
                    out = t.ssh_exec(n.host, 'echo "from=${SSH_CONNECTION%% *}"',
                                     user=n.ssh_user, key=t._key_for(n), timeout=20).out  # noqa: SLF001
                except t.SSHError as exc:
                    said = str(exc)[:200]
                    continue
                seen = re.search(r"^from=([0-9a-fA-F.:]+)$", out, re.M)
                if seen:
                    _narrow(run, seen.group(1))
                    return f"this console connects from {seen.group(1)}"
            time.sleep(5)
        raise CloudError(f"none of them could be reached: {said}")
    p.steps += [pv.Step("open", "let sign-ins with our key through from anywhere",
                        local=open_up),
                pv.Step("look and close", "see which address this console has now, and "
                        "allow only that one", local=look)]
    return p


# ---------------------------------------------------------------------------
# Deleting one
# ---------------------------------------------------------------------------

def plan_delete(cluster: Cluster, provider: str, sid: str, save) -> pv.Plan:
    """Take a server out of the cluster, then delete it at the provider."""
    if not cluster.cloud:
        raise CloudError("no server was launched from here")
    d, tag, sid = driver(provider), _tag(cluster.cloud), str(sid)
    name = next((n for n, s in _servers(cluster).items()
                 if s["provider"] == provider and s["id"] == sid), None)
    try:
        server = d.server(sid, tag)
    except CloudError as exc:
        if exc.status != 404 or name is None:
            raise
        server = None
    if server is not None and not server["ours"]:
        raise CloudError("that server does not belong to this cluster")
    name = name or server["name"]
    ips = {x for x in ((server or {}).get("public_ip"), (server or {}).get("private_ip"),
                       _servers(cluster).get(name, {}).get("public_ip")) if x}
    if cluster.pooler is not None and cluster.pooler.host in ips:
        raise CloudError(f"PgDog runs on {name}. Move it to another server first")
    copies = [c.name for c in cluster.logical or [] if c.host in ips]
    if copies:
        raise CloudError(f"the read copy {', '.join(copies)} is on {name}. Remove it first")
    here = [n for n in cluster.nodes if n.host in ips or n.name == name]
    p = pv.Plan(node=name, host="", version=0, role="cloud removal")
    for n in here:
        if n.name == cluster.primary and not cluster.pg_version and len(cluster.nodes) == 1:
            # Launched, but never set up: there is no database to lose.
            if t.try_query(n.dsn(), "SELECT 1", timeout=8) is not None:
                raise CloudError(f"{n.name} has a database on it")

            def forget() -> str:
                def change(c: Cluster) -> None:
                    c.nodes, c.primary = [], ""
                save(change)
                return "saved"
            p.steps.append(pv.Step("take it out", "it was never set up", local=forget))
            continue
        sub = removal.plan(cluster, n.name, save)
        for s in sub.steps:
            # "its data stays on the server" is not true for this one.
            s.description = s.description.split("; its data stays")[0]
        p.steps += sub.steps
        p.warnings += sub.warnings

    def destroy() -> str:
        # Asked again now: a plan can be old, and this can not be undone.
        try:
            now = d.server(sid, tag)
        except CloudError as exc:
            if exc.status != 404:
                raise
            now = None
        if now is not None:
            if not now["ours"]:
                raise CloudError("that server does not belong to this cluster any more")
            d.delete(sid)
        for ip in ips:
            sshkeys.get_store().forget_host(ip)
            t.pin_host(ip, [])
        c = _remember(save, lambda s: s["servers"].pop(name, None))
        try:
            _apply_everywhere(c, save)
        except CloudError as exc:
            return f"deleted, but the firewall was not updated: {exc}"
        return "deleted, and no longer billed"
    p.steps.append(pv.Step(f"delete it at {d.label}",
                           "the server and everything on its disk, for good", local=destroy))
    p.warnings.append(f"{name} and its disk are gone for good after this. Your data stays on "
                      "the other servers of the cluster" if here and cluster.pg_version
                      else f"{name} and its disk are gone for good after this")
    return p
