"""Read a server's networking over SSH, so nobody has to type it.

One read-only script: the host name, every interface address, the
default route, Tailscale's own view (if it is installed), the
PostgreSQL clusters (Debian layout) and what listens on the usual
ports. Nothing is changed on the server, and nothing is asked of a
third-party service: a public address is only reported when the server
holds one on an interface, or when it is the address we reached it on.

From that, `suggest()` proposes how the server should talk to the
rest of the cluster:

- lan      it shares a private network with a node already in the cluster
- tailnet  it is on the tailnet (or the cluster uses one)
- public   neither - the servers meet over their public addresses
"""
from __future__ import annotations

import ipaddress
import json
import re

from . import transport as t
from . import validate as v
from .config import Cluster

SCRIPT = r"""set -u
echo "hostname=$(hostname 2>/dev/null || true)"
echo "fqdn=$(hostname -f 2>/dev/null || true)"
if [ -r /etc/os-release ]; then . /etc/os-release; echo "os=${PRETTY_NAME:-}"; fi
if command -v ip >/dev/null 2>&1; then
  ip -o addr show 2>/dev/null | awk '{print "addr=" $2 " " $3 " " $4}'
  ip -o route show default 2>/dev/null | head -n 2 | sed 's/^/route=/'
fi
if command -v tailscale >/dev/null 2>&1; then
  echo "tailscale=installed"
  echo "tailscale_json_begin"
  tailscale status --json --peers=false 2>/dev/null | head -c 65536
  echo
  echo "tailscale_json_end"
fi
if command -v pg_lsclusters >/dev/null 2>&1; then
  pg_lsclusters --no-header 2>/dev/null | head -n 20 | sed 's/^/pg=/'
  # Which cluster each one is: a copy carries its primary's identifier.
  pg_lsclusters --no-header 2>/dev/null | head -n 20 | while read -r ver name _p _s _o dir _l; do
    id=$(LC_ALL=C timeout 3 "/usr/lib/postgresql/$ver/bin/pg_controldata" "$dir" 2>/dev/null | sed -n 's/^Database system identifier: *//p')
    [ -n "$id" ] && echo "pgid=$ver $name $id"
  done
fi
ls -1 /usr/lib/postgresql 2>/dev/null | head -n 20 | sed 's/^/pg_installed=/'
if command -v ss >/dev/null 2>&1; then
  ss -ltnH 2>/dev/null | awk '{print "listen=" $4}' | head -n 200
fi
# PostgreSQL that is not in the Debian layout: a server process with -D.
ps -eo args 2>/dev/null | grep -E '^[^ ]*(postgres|postmaster) .*-D ' | grep -v grep | head -n 5 | sed 's/^/pg_proc=/'
# PgDog, however it runs.
command -v pgdog >/dev/null 2>&1 && echo "pgdog_bin=yes"
if command -v pgrep >/dev/null 2>&1 && pgrep -x pgdog >/dev/null 2>&1; then echo "pgdog_proc=yes"; fi
for u in /etc/systemd/system/pgdog.service /lib/systemd/system/pgdog.service; do
  [ -e "$u" ] && echo "pgdog_unit=present" && break
done
# Where the control plane reached this server from (its address as the
# server sees it), so the setup can suggest who may connect.
echo "client=${SSH_CONNECTION%% *}"
if command -v docker >/dev/null 2>&1; then
  if docker info >/dev/null 2>&1; then
    echo "docker=yes"
    # Every container, stopped ones too: a stopped database is still the
    # one the operator may mean.
    docker ps -a --format '{{.Names}}|{{.Image}}|{{.Ports}}|{{.Label "com.docker.swarm.service.name"}}|{{.State}}|{{.Status}}|{{.Label "com.docker.compose.project"}}' 2>/dev/null | head -n 100 | sed 's/^/container=/'
    docker ps --format '{{.Names}}|{{.Image}}|{{.Ports}}' 2>/dev/null | grep -Ei 'postg|timescale|pgvector|crunchy|5432/tcp' | head -n 5 | while IFS='|' read -r c _rest; do
      id=$(timeout 4 docker exec "$c" sh -c 'LC_ALL=C pg_controldata "$PGDATA"' </dev/null 2>/dev/null | sed -n 's/^Database system identifier: *//p')
      [ -n "$id" ] && echo "cid=$c $id"
    done
    swarm=$(docker info --format '{{.Swarm.LocalNodeState}} {{.Swarm.ControlAvailable}}' 2>/dev/null || true)
    case "$swarm" in
      "active true")
        echo "swarm=manager"
        docker service ls --format '{{.Name}}|{{.Image}}|{{.Replicas}}|{{.Ports}}|{{.Mode}}' 2>/dev/null | head -n 100 | sed 's/^/service=/'
        ;;
      active*) echo "swarm=worker" ;;
    esac
  else
    # Installed, but this account may not use it (not root, not in the
    # docker group): say so rather than report no containers.
    echo "docker=denied"
  fi
fi
exit 0
"""

_PG_RE = re.compile(r"^(\d+)\s+(\S+)\s+(\d+)\s+(\S+)")
_PG_IMAGES = ("postgres", "postgis", "timescale", "pgvector", "supabase/postgres",
              "bitnami/postgresql", "crunchy", "cloudnative-pg")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


def _published(ports: str, inner: int) -> int | None:
    """The host port that `inner` is published on, from docker's Ports."""
    for m in re.finditer(r"(?:[\d.]+|\[[0-9a-f:]*\]|::|\*)?:(\d+)->%d/tcp" % inner, ports):
        return int(m.group(1))
    return None


def _kind_of(image: str, ports: str) -> str:
    low = image.lower()
    if "pgdog" in low:
        return "pgdog"
    if any(k in low for k in _PG_IMAGES) or "5432/tcp" in ports:
        return "postgres"
    return "other"


def _any_container(val: str) -> dict | None:
    """One `docker ps -a` line, whatever runs in it."""
    parts = val.split("|")
    if len(parts) < 3:
        return None
    name, image, ports = parts[0].strip(), parts[1].strip()[:200], parts[2]
    if not _NAME_RE.match(name):
        return None
    service = parts[3].strip() if len(parts) > 3 else ""
    state = (parts[4].strip().lower() if len(parts) > 4 else "") or "running"
    status = parts[5].strip()[:80] if len(parts) > 5 else ""
    project = parts[6].strip() if len(parts) > 6 else ""
    kind = _kind_of(image, ports)
    return {"name": name, "image": image,
            "port": _published(ports, 6432 if kind == "pgdog" else 5432),
            "swarm_service": service if _NAME_RE.match(service or "") else None,
            "state": state if re.fullmatch(r"[a-z]{1,16}", state) else "unknown",
            "running": state == "running",
            "status": status,
            "compose_project": project if _NAME_RE.match(project or "") else None,
            "kind": kind}


def _container(val: str) -> dict | None:
    """One `docker ps` line, if it looks like PostgreSQL."""
    c = _any_container(val)
    if c is None or c["kind"] != "postgres":
        return None
    return c


def _service(val: str) -> dict | None:
    """One `docker service ls` line."""
    parts = val.split("|")
    if len(parts) < 2:
        return None
    name, image = parts[0].strip(), parts[1].strip()[:200]
    if not _NAME_RE.match(name):
        return None
    replicas = parts[2].strip()[:16] if len(parts) > 2 else ""
    ports = parts[3] if len(parts) > 3 else ""
    kind = _kind_of(image, ports)
    m = re.fullmatch(r"(\d+)/(\d+).*", replicas)
    running = bool(m and int(m.group(1)) > 0)
    return {"name": name, "image": image, "replicas": replicas,
            "running": running, "kind": kind,
            "port": _published(ports, 6432 if kind == "pgdog" else 5432),
            "mode": (parts[4].strip()[:16] if len(parts) > 4 else "") or None}


def _pgdog_container(val: str) -> dict | None:
    """One `docker ps` line, if it is a running PgDog."""
    c = _any_container(val)
    if c is None or c["kind"] != "pgdog" or not c["running"]:
        return None
    return {"name": c["name"], "image": c["image"], "port": c["port"]}


_DATA_DIR_RE = re.compile(r"\s-D\s+(/[A-Za-z0-9._/@+-]{1,250})")


class DiscoverError(RuntimeError):
    """The server could not be read."""


def _ip(value: str):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _kind(ip) -> str:
    return "name" if ip is None else v.address_kind(str(ip))


def parse(out: str, target: str | None = None) -> dict:
    """The script's output, as facts. Unknown lines are ignored."""
    facts: dict = {"hostname": None, "fqdn": None, "os": None,
                   "addresses": [], "default_iface": None, "gateway": None,
                   "tailscale": None, "postgres": [], "pg_installed": [],
                   "listening": [], "docker": False, "containers": [],
                   "docker_containers": [], "swarm": None, "swarm_services": [],
                   "pg_processes": [], "pgdog": None, "client_ip": None}
    pgdog: dict = {}
    lines = out.splitlines()
    ts_json: list[str] = []
    in_ts = False
    for raw in lines:
        line = raw.strip()
        if in_ts:
            if line == "tailscale_json_end":
                in_ts = False
            else:
                ts_json.append(raw)
            continue
        if line == "tailscale_json_begin":
            in_ts = True
            continue
        key, _, val = line.partition("=")
        if key in ("hostname", "fqdn", "os"):
            facts[key] = val.strip()[:200] or None
        elif key == "addr":
            parts = val.split()
            if len(parts) >= 3 and parts[1] in ("inet", "inet6"):
                iface, cidr = parts[0], parts[2]
                try:
                    iface_net = ipaddress.ip_interface(cidr)
                except ValueError:
                    continue
                ip = iface_net.ip
                facts["addresses"].append({
                    "iface": iface[:32], "ip": str(ip),
                    "network": str(iface_net.network),
                    "family": 6 if ip.version == 6 else 4,
                    "kind": _kind(ip),
                })
        elif key == "route":
            m = re.search(r"\bdev\s+(\S+)", val)
            g = re.search(r"\bvia\s+(\S+)", val)
            if m and not facts["default_iface"]:
                facts["default_iface"] = m.group(1)[:32]
            if g and not facts["gateway"] and _ip(g.group(1)):
                facts["gateway"] = g.group(1)
        elif key == "tailscale":
            facts["tailscale"] = facts["tailscale"] or {"installed": True}
        elif key == "pg":
            m = _PG_RE.match(val)
            if m:
                facts["postgres"].append({"version": int(m.group(1)),
                                          "cluster": m.group(2)[:63],
                                          "port": int(m.group(3)),
                                          "status": m.group(4)[:32]})
        elif key == "pgid":
            m = re.fullmatch(r"(\d+) (\S+) (\d{1,20})", val.strip())
            for p in facts["postgres"] if m else ():
                if (str(p["version"]), p["cluster"]) == m.group(1, 2):
                    p["system"] = m.group(3)
        elif key == "cid":
            m = re.fullmatch(r"(\S+) (\d{1,20})", val.strip())
            for c in facts["docker_containers"] + facts["containers"] if m else ():
                if c["name"] == m.group(1):
                    c["system"] = m.group(2)
        elif key == "pg_installed":
            if val.strip().isdigit():
                facts["pg_installed"].append(int(val.strip()))
        elif key == "listen":
            port = val.rsplit(":", 1)[-1]
            if port.isdigit():
                p = int(port)
                if p not in facts["listening"]:
                    facts["listening"].append(p)
        elif key == "docker":
            facts["docker"] = "denied" if val.strip() == "denied" else True
        elif key == "swarm":
            facts["swarm"] = val.strip() if val.strip() in ("manager", "worker") else None
        elif key == "service":
            svc = _service(val)
            if svc and len(facts["swarm_services"]) < 60:
                facts["swarm_services"].append(svc)
        elif key == "container":
            any_c = _any_container(val)
            if any_c and len(facts["docker_containers"]) < 60:
                facts["docker_containers"].append(any_c)
            c = _container(val)
            if c and len(facts["containers"]) < 20:
                facts["containers"].append(c)
            pc = _pgdog_container(val)
            if pc and "container" not in pgdog:
                pgdog["container"] = pc
        elif key == "pg_proc":
            m = _DATA_DIR_RE.search(val)
            if m and len(facts["pg_processes"]) < 5:
                d = m.group(1)
                if ".." not in d and d not in [p["data_dir"] for p in facts["pg_processes"]]:
                    facts["pg_processes"].append({"data_dir": d})
        elif key == "pgdog_bin" and val.strip() == "yes":
            pgdog["binary"] = True
        elif key == "pgdog_proc" and val.strip() == "yes":
            pgdog["running"] = True
        elif key == "pgdog_unit" and val.strip() == "present":
            pgdog["service"] = True
        elif key == "client":
            ip = _ip((val.split() or [""])[0])
            if ip is not None:
                facts["client_ip"] = str(ip)

    if ts_json:
        try:
            doc = json.loads("\n".join(ts_json))
        except ValueError:
            doc = None
        if isinstance(doc, dict):
            me = doc.get("Self") or {}
            ips = [str(x) for x in (me.get("TailscaleIPs") or doc.get("TailscaleIPs") or [])]
            tail = doc.get("CurrentTailnet") or {}
            facts["tailscale"] = {
                "installed": True,
                "state": str(doc.get("BackendState") or "")[:32] or None,
                "ips": [x for x in ips if _ip(x)][:4],
                "dns_name": (str(me.get("DNSName") or "").rstrip(".")[:253] or None),
                "hostname": str(me.get("HostName") or "")[:63] or None,
                "tailnet": str(tail.get("Name") or "")[:253] or None,
                "magic_dns": bool(tail.get("MagicDNSEnabled")),
            }
    facts["listening"].sort()
    # A Swarm task's port is published by its service (ingress), which
    # `docker ps` does not show.
    by_service = {svc["name"]: svc for svc in facts["swarm_services"]}
    for c in facts["docker_containers"] + facts["containers"]:
        svc = by_service.get(c.get("swarm_service") or "")
        if svc and not c.get("port"):
            c["port"] = svc.get("port")
    for svc in facts["swarm_services"]:
        if svc["kind"] == "pgdog" and svc["running"] and "container" not in pgdog:
            pgdog["container"] = {"name": svc["name"], "image": svc["image"],
                                  "port": svc.get("port")}
    if pgdog:
        c = pgdog.get("container")
        running = bool(pgdog.get("running") or c)
        port = (c or {}).get("port") or (6432 if 6432 in facts["listening"] else None)
        facts["pgdog"] = {
            "running": running,
            "how": "container" if c else ("service" if pgdog.get("service") else
                                          ("process" if pgdog.get("running") else "installed")),
            "listening": 6432 in facts["listening"],
            "port": port if running else None,
            "container": (c or {}).get("name"),
        }
    facts["target"] = target
    return facts


def place(facts: dict, cluster: Cluster) -> None:
    """Say of each PostgreSQL found whether it is part of the cluster.

    `belongs`: True for a copy of our primary (the same system
    identifier), False for a database of its own, None when either side
    could not be read, which is never taken for a no. `node`: the name it
    already has here, if it was added before.
    """
    rows = facts["postgres"] + facts["docker_containers"]
    if not rows or cluster.is_empty:
        return
    ours = None
    if cluster.is_set_up:
        r = t.try_query(cluster.primary_node.dsn(),
                        "SELECT system_identifier::text FROM pg_control_system()",
                        timeout=8)
        ours = str(r.rows[0][0]) if r is not None and r.rows and r.rows[0] else None
    here = {a["ip"] for a in facts["addresses"] if a["kind"] != "local"}
    here.add(facts.get("target"))
    known = [n for n in [*cluster.nodes, *(c.as_node() for c in cluster.logical)]
             if here & {n.host, n.public_host, n.mesh_ip} - {None}]
    for row in rows:
        sysid = row.get("system")
        row["belongs"] = (sysid == ours) if sysid and ours else None
        svc = {row.get("name"), row.get("swarm_service")} - {None}
        row["node"] = next(
            (n.name for n in known
             if (n.service in svc if n.service else
                 row.get("port") == n.port)), None)


def _addr_of(facts: dict, kind: str, family: int = 4) -> str | None:
    rows = [a for a in facts["addresses"] if a["kind"] == kind and a["family"] == family]
    iface = facts.get("default_iface")
    for a in rows:
        if a["iface"] == iface:
            return a["ip"]
    return rows[0]["ip"] if rows else None


def suggest(facts: dict, cluster: Cluster | None) -> dict:
    """The addresses to use and the network to pick, with the reason."""
    target = facts.get("target")
    tkind = _kind(_ip(target)) if target else None
    lan = _addr_of(facts, "lan")
    ts = facts.get("tailscale") or {}
    tailnet = next((x for x in ts.get("ips") or [] if ":" not in x), None) or \
        _addr_of(facts, "tailnet")
    public = _addr_of(facts, "public") or _addr_of(facts, "public", 6) or \
        (target if tkind == "public" else None)

    nodes = list(cluster.nodes) if cluster is not None else []
    # A private network shared with a node already in the cluster?
    shared = None
    for a in facts["addresses"]:
        if a["kind"] != "lan":
            continue
        net = ipaddress.ip_network(a["network"], strict=False)
        for n in nodes:
            ip = _ip(n.host)
            if ip is not None and ip.version == net.version and ip in net \
                    and str(ip) != a["ip"]:
                shared = (n.name, str(net))
                break
        if shared:
            break
    cluster_on_mesh = any(n.mesh_ip for n in nodes)

    if shared:
        pick, why = "lan", f"it shares {shared[1]} with {shared[0]}"
    elif tailnet and (cluster_on_mesh or not nodes):
        pick, why = "tailnet", "it is on the tailnet" + (
            " with the rest of the cluster" if cluster_on_mesh else "")
    elif public and not lan:
        pick, why = "public", "it has no private address the others can reach"
    elif public and nodes:
        pick, why = "public", ("it shares no private network with the "
                               "cluster's nodes")
    else:
        pick, why = "lan", "its private address"

    host = target or {"lan": lan, "tailnet": tailnet, "public": public}[pick]
    pg = facts.get("postgres") or []
    containers = facts.get("containers") or []
    # How PostgreSQL runs: a Debian cluster on the host wins; otherwise
    # a single PostgreSQL container (a Swarm task means its service).
    runtime, service, cport = "host", None, None
    running = [c for c in containers if c.get("running", True)]
    if not pg and len(running) == 1:
        c = running[0]
        if c.get("swarm_service"):
            runtime, service = "swarm", c["swarm_service"]
        else:
            runtime, service = "container", c["name"]
        cport = c.get("port")
    return {
        "network": pick,
        "reason": why,
        "available": {"lan": bool(lan), "tailnet": bool(tailnet),
                      "public": bool(public)},
        "addresses": {"lan": lan, "tailnet": tailnet, "public": public},
        "host": host,
        "public_host": public if public and public != host else None,
        "mesh_ip": tailnet,
        "port": pg[0]["port"] if len(pg) == 1 else cport,
        "runtime": runtime,
        "service": service,
        "pg_cluster": pg[0]["cluster"] if len(pg) == 1 else None,
        "name": _free_name(_node_name(facts.get("hostname")), nodes),
    }


def _free_name(name: str | None, nodes) -> str | None:
    """The host's name, or the first free variant of it."""
    if not name:
        return None
    # db-1 next to DB-1 would be allowed, and would only confuse.
    taken = {n.name.lower() for n in nodes}
    if name.lower() not in taken:
        return name
    for i in range(2, 100):
        cand = f"{name[:60]}-{i}"
        if cand.lower() not in taken:
            return cand
    return None


def _node_name(hostname: str | None) -> str | None:
    if not hostname:
        return None
    name = re.sub(r"[^A-Za-z0-9._-]", "-", hostname.split(".")[0]).strip("-._")
    try:
        return v.node_name(name[:63]) if name else None
    except v.ValidationError:
        return None


def run(host: str, user: str, key: str | None, cluster: Cluster | None,
        timeout: int = 25) -> dict:
    """Read a server and suggest how it joins the cluster."""
    host = v.host(host)
    user = v.unix_user(user)
    res = t.ssh_exec(host, SCRIPT, user=user, key=key, timeout=timeout,
                     check=False)
    if not res.ok and not res.out.strip():
        raise DiscoverError(
            f"could not read {host} over SSH as {user}: "
            f"{(res.stderr or '').strip()[:300] or 'no answer'}. Is the "
            "shared key installed for that user?")
    facts = parse(res.out, target=host)
    return {"facts": facts, "suggested": suggest(facts, cluster)}
