"""How PostgreSQL really runs on a server: on the host, or in Docker.

A node says so itself (`runtime` and `service`), and everything that
goes over SSH - logs, settings, fencing - depends on it. When a server
with several containers was added, that could not be told apart and the
node was left as a plain host, where "run this as the postgres user"
then fails.

`find` settles it with proof rather than a guess: the database is asked
over SQL which instance it is (its system identifier and the second it
started), and then each PostgreSQL on the server is asked the same. Two
instances cannot share both. Read-only.

`look` is the everyday question the status page, the logs and the
terminal ask: where is this PostgreSQL right now, and is it up? What is
recorded is only the first thing it tries, because a container is
replaced on every deploy and may be recorded under a name it no longer
has, or not at all. It never reads "docker refused to answer" as
"nothing is running".
"""
from __future__ import annotations

import re
import shlex
import threading
import time

from . import transport as t
from . import validate as v
from .config import Cluster, Node

IDENTITY_SQL = ("SELECT s.system_identifier || ' ' || "
                "extract(epoch FROM pg_postmaster_start_time())::bigint "
                "FROM pg_control_system() s")

TTL = 600
_LOCK = threading.Lock()
_SEEN: dict = {}
_PLACES: dict = {}

# Sets D to the docker command that works for this account: docker, or
# docker through sudo where the account is not in the docker group.
DOCKER = ("D=docker; docker ps -q >/dev/null 2>&1 || "
          "{ sudo -n docker ps -q >/dev/null 2>&1 && D='sudo -n docker'; }")


def _script(port: int) -> str:
    return "\n".join([
        "set -u",
        "if command -v pg_lsclusters >/dev/null 2>&1 && pg_lsclusters -h | "
        f"awk '{{print $3}}' | grep -qx {v.port(port)}; then echo host; exit 0; fi",
        "command -v docker >/dev/null 2>&1 || exit 0",
        DOCKER,
        "$D ps --format '{{.ID}}|{{.Names}}|"
        "{{.Label \"com.docker.swarm.service.name\"}}' 2>/dev/null | head -60 | "
        "while IFS='|' read -r id name svc; do",
        '  $D top "$id" 2>/dev/null | grep -qi postgres || continue',
        "  ans=$(timeout 8 $D exec -u postgres \"$id\" sh -c "
        "'exec psql -X -At -U \"${POSTGRES_USER:-postgres}\" -d postgres -c \"$1\"' "
        f"sh {shlex.quote(IDENTITY_SQL)} </dev/null 2>/dev/null) || continue",
        '  echo "c|$name|$svc|$ans"',
        "done",
    ])


def find(node: Node, timeout: int = 40) -> dict | None:
    """`{"runtime", "service"}` when the node runs in Docker and is not
    recorded so, or is recorded under another name; None when it is right
    already, or cannot be told."""
    found = prove(node, timeout)
    if found is None or (found["runtime"], found["service"]) == (
            node.runtime_kind, node.service):
        return None
    return {"runtime": found["runtime"], "service": found["service"]}


def prove(node: Node, timeout: int = 40) -> dict | None:
    """The container that gives the same answer as the node's database."""
    want = t.try_query(node.dsn(), IDENTITY_SQL, timeout=8)
    if want is None or not want.rows:
        return None
    try:
        out = t.ssh_exec(node.host, _script(node.port), user=node.ssh_user,
                         key=t._key_for(node), timeout=timeout,  # noqa: SLF001
                         check=False).out
    except t.SSHError:
        return None
    for line in out.splitlines():
        parts = line.strip().split("|")
        if parts == ["host"]:
            return None
        if len(parts) == 4 and parts[0] == "c" and parts[3] == want.rows[0][0]:
            try:
                name = v.service(parts[2] or parts[1])
            except v.ValidationError:
                return None
            return {"runtime": "swarm" if parts[2] else "container",
                    "service": name, "container": parts[1]}
    return None


# -- where is it right now ----------------------------------------------------

def _look_script(port: int) -> str:
    fmt = ("{{.Names}}|{{.Label \"com.docker.swarm.service.name\"}}|{{.State}}|"
           "{{.Status}}|{{.Image}}|{{.Ports}}")
    return "\n".join([
        "command -v pg_lsclusters >/dev/null 2>&1 && pg_lsclusters -h 2>/dev/null | "
        f"awk '$3 == {v.port(port)} {{print \"h|\" $4 \"|\" $NF; exit}}'",
        "pgrep -x postgres >/dev/null 2>&1 && echo 'p|running'",
        "systemctl cat pgdog.service >/dev/null 2>&1 && "
        "echo \"g|$(systemctl is-active pgdog.service 2>/dev/null)\"",
        "if command -v docker >/dev/null 2>&1; then",
        f"  {DOCKER}",
        "  if all=$($D ps -a --format " + shlex.quote(fmt) + " 2>&1); then",
        '    echo "d|$D"',
        "    printf '%s\\n' \"$all\" | head -300 | sed 's/^/c|/'",
        "    if m=$($D info --format '{{.Swarm.ControlAvailable}}' 2>/dev/null) "
        '&& [ "$m" = true ]; then',
        "      echo 'm|manager'",
        "      $D service ls --format '{{.Name}}|{{.Ports}}' 2>/dev/null | "
        "head -300 | sed 's/^/s|/'",
        "    fi",
        "  else",
        "    printf 'x|%s\\n' \"$(printf '%s' \"$all\" | head -1 | cut -c1-200)\"",
        "  fi",
        "fi",
        "true",
    ])


def _publishes(ports: str, port: int) -> bool:
    """Is `port` one of the ports of this server that lead in?"""
    for lo, hi in re.findall(r":(\d+)(?:-(\d+))?->\d+", ports):
        if int(lo) <= port <= int(hi or lo):
            return True
    return False


def _same(recorded: str, name: str, svc: str) -> bool:
    """Does the recorded name mean this container? A Swarm task is
    `service.1.id`, and either half may have been written down."""
    return (recorded in (name, svc) or name.startswith(recorded + ".")
            or bool(svc) and recorded.startswith(svc + "."))


def _place(kind: str, **more) -> dict:
    return {"kind": kind, "service": None, "container": None, "running": None,
            "status": "", "image": "", "docker": "docker", "elsewhere": None,
            "manager": False, "logfile": None, "problem": "",
            "pgdog": None, "recorded": True} | more


def recorded(node: Node) -> dict:
    """The place as it is written down, without asking the server."""
    return _place(node.runtime_kind if node.service else "host",
                  service=node.service)


def look(node: Node, timeout: int = 25) -> dict:
    """Where PostgreSQL runs on the node now. Raises SSHError."""
    res = t.ssh_exec(node.host, _look_script(node.port), user=node.ssh_user,
                     key=t._key_for(node), timeout=timeout, check=False)  # noqa: SLF001
    if not res.ok:
        raise t.SSHError((res.stderr or res.stdout).strip()[:200]
                         or f"{node.host} did not answer")
    place = _read(node, res.stdout)
    if place["kind"] == "swarm" and not place["container"] and place["manager"]:
        _elsewhere(node, place, timeout)
    place["pgdog"] = _pgdog(res.stdout)
    place["recorded"] = (place["kind"], place["service"]) == (
        (node.runtime_kind, node.service) if node.service else ("host", None))
    with _LOCK:
        _PLACES[_key(node)] = (time.time(), place)
        if not place["recorded"] and not _SEEN.get(_key(node), (0, None))[1]:
            _SEEN.pop(_key(node), None)     # worth proving again now
    return place


def _read(node: Node, out: str) -> dict:
    host = None
    procs = manager = False
    docker, refused = None, ""
    boxes: list[dict] = []
    services: dict[str, str] = {}
    for line in out.splitlines():
        tag, _, rest = line.partition("|")
        f = rest.split("|")
        if tag == "h" and len(f) == 2:
            host = {"running": f[0].startswith("online"), "logfile": f[1]}
        elif tag == "p":
            procs = True
        elif tag == "d":
            docker = "sudo -n docker" if rest.startswith("sudo") else "docker"
        elif tag == "x":
            refused = rest or "docker did not answer"
        elif tag == "m":
            manager = True
        elif tag == "s" and len(f) == 2:
            services[f[0]] = f[1]
        elif tag == "c" and len(f) == 6:
            try:
                v.service(f[0])
                if f[1]:
                    v.service(f[1])
            except v.ValidationError:
                continue
            boxes.append(dict(zip(("name", "svc", "state", "status", "image",
                                   "ports"), f)))
    base = {"docker": docker or "docker", "manager": manager}

    def box(b: dict) -> dict:
        up = b["state"] == "running"
        return _place("swarm" if b["svc"] else "container",
                      service=b["svc"] or b["name"],
                      container=b["name"] if up else None, running=up,
                      status=b["status"], image=b["image"][:200],
                      problem="" if up else
                      f"the container {b['name']} is not running ({b['status']})",
                      **base)

    up = [b for b in boxes if b["state"] == "running"]
    mine = [b for b in boxes if node.service
            and _same(node.service, b["name"], b["svc"])]
    for b in mine:
        if b in up:
            return box(b)
    if host and (host["running"] or not node.service):
        return _place("host", running=host["running"], logfile=host["logfile"],
                      **base)
    for b in up:
        if _publishes(b["ports"], node.port):
            return box(b)
    for svc, ports in services.items():
        # A port of a Swarm service answers on every server of the swarm.
        if _publishes(ports, node.port) and v.SERVICE_RE.fullmatch(svc):
            task = next((b for b in up if b["svc"] == svc), None)
            return box(task) if task else _place(
                "swarm", service=svc, running=False,
                problem=f"the service {svc} has no container running", **base)
    if docker and up:
        found = prove(node)
        if found:
            b = next((b for b in up if b["name"] == found["container"]), None)
            if b:
                return box(b)
    if mine:
        return box(mine[0])
    if node.service:
        if docker:
            what = "service" if node.runtime_kind == "swarm" else "container"
            why = f"there is no {what} {node.service} on this server now"
        else:
            why = (f"docker did not answer the account {node.ssh_user}: {refused}"
                   if refused else "docker is not installed on this server")
        return _place(node.runtime_kind, service=node.service,
                      running=False if docker else None, problem=why, **base)
    return _place("host", running=procs, problem="" if not refused else
                  f"docker did not answer the account {node.ssh_user}: {refused}",
                  **base)


def _pgdog(out: str) -> dict | None:
    """The PgDog on the server, from the same answer: the service we
    install, or a container or Swarm service that is called so or runs
    its image. One that runs comes before one that stopped (whose log says
    why)."""
    boxes, away, docker = [], [], "docker"
    for line in out.splitlines():
        tag, _, rest = line.partition("|")
        f = rest.split("|")
        if tag == "g":
            return {"kind": "unit", "service": "pgdog.service",
                    "running": rest.strip() == "active", "docker": "docker"}
        if tag == "d" and rest.startswith("sudo"):
            docker = "sudo -n docker"
        elif tag == "c" and len(f) == 6 and "pgdog" in " ".join(
                (f[0], f[1], f[4])).lower():
            name = f[1] or f[0]
            if v.SERVICE_RE.fullmatch(name):
                boxes.append({"kind": "swarm" if f[1] else "container",
                              "service": name, "running": f[2] == "running"})
        elif tag == "s" and "pgdog" in f[0].lower() and v.SERVICE_RE.fullmatch(f[0]):
            # A manager can read the log of a service that runs elsewhere.
            away.append({"kind": "swarm", "service": f[0], "running": None,
                         "elsewhere": "another server"})
    boxes.sort(key=lambda b: not b["running"])
    boxes = boxes or away
    return boxes[0] | {"docker": docker} if boxes else None


def _elsewhere(node: Node, place: dict, timeout: int) -> None:
    """A Swarm service without a container here: which server has it?"""
    out = t.ssh_exec(
        node.host, f"{place['docker']} service ps {v.service(place['service'])} "
        "--no-trunc --format '{{.Node}}|{{.CurrentState}}|{{.Error}}' "
        "2>/dev/null | head -5",
        user=node.ssh_user, key=t._key_for(node), timeout=timeout, check=False).out  # noqa: SLF001
    rows = [r.split("|", 2) for r in out.splitlines() if r.count("|") >= 2]
    for where, state, _err in rows:
        if state.startswith("Running"):
            place.update(running=True, elsewhere=where, status=state, problem=(
                f"its container runs on {where}, another server of the swarm"))
            return
    if rows:
        _where, state, err = rows[0]
        place.update(running=False, status=state, problem=(
            f"the service {place['service']} has no container running: "
            f"{state.lower()}" + (f" ({err.strip()[:160]})" if err.strip() else "")))


def last(node: Node) -> dict:
    """The last look, or what is recorded when there was none."""
    with _LOCK:
        hit = _PLACES.get(_key(node))
    return hit[1] if hit else recorded(node)


def places(nodes: list[Node], wait: float = 6, ttl: int = 60) -> dict[str, dict]:
    """The place of every node, looked up side by side. A server that
    takes longer than `wait` is given as last seen, or as recorded."""
    now = time.time()
    with _LOCK:
        due = [n for n in nodes if now - _PLACES.get(_key(n), (0, None))[0] > ttl]

    def one(n: Node) -> None:
        try:
            look(n)
        except Exception:  # noqa: BLE001 - the recorded place stands in
            pass
    threads = [threading.Thread(target=one, args=(n,), daemon=True) for n in due]
    for th in threads:
        th.start()
    end = time.monotonic() + wait
    for th in threads:
        th.join(max(0.0, end - time.monotonic()))
    return {n.name: last(n) for n in nodes}


def words(found: dict) -> str:
    kind = "Swarm service" if found["runtime"] == "swarm" else "container"
    return f"the {kind} {found['service']}"


def record(node: Node, found: dict) -> str:
    """Save it, and use it from here on in this run too."""
    from . import store as store_mod

    def change(c: Cluster) -> None:
        n = c.node(node.name)
        n.runtime, n.service = found["runtime"], found["service"]
    st = store_mod.get_store()
    if st is not None:
        st.mutate(change)
    with _LOCK:
        _SEEN.pop(_key(node), None)
        _PLACES.pop(_key(node), None)
    node.runtime, node.service = found["runtime"], found["service"]
    return f"{node.name} is recorded as {words(found)}"


def _key(node: Node) -> tuple:
    return (node.name, node.host, node.port, node.runtime, node.service)


def known(nodes: list[Node]) -> dict[str, dict]:
    """What the last look found, per node, without waiting for a new one.

    The status page asks this every time it is read, so the looking
    itself happens in the background.
    """
    now = time.time()
    out, due = {}, []
    with _LOCK:
        for n in nodes:
            at, found = _SEEN.get(_key(n), (0.0, None))
            if found:
                out[n.name] = found
            if now - at > TTL:
                _SEEN[_key(n)] = (now, found)       # one look at a time
                due.append(n)

    def look() -> None:
        for n in due:
            try:
                found = find(n)
            except Exception:  # noqa: BLE001 - a hint, never an error
                found = None
            with _LOCK:
                _SEEN[_key(n)] = (time.time(), found)
    if due:
        threading.Thread(target=look, daemon=True, name="runtimes").start()
    return out
