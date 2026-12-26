"""Upgrade the primary to a newer major version with almost no downtime.

    check    what is there, is there room, which way fits (changes nothing)
    prepare  the new version next to the old one, everything copied across
             and kept up to date, while the old one stays in use
    switch   writes stop, the last changes arrive, rows are compared, the
             new version takes the old one's place; seconds
    back     the old one again, as it was at the switch
    standby  rebuild one standby on the new version
    finish   remove the old copy
    cancel   remove the new copy, before a switch or after going back

Two ways to bring the data across. **live** uses logical replication: the
copy is made while applications keep working, so only the switch itself
is felt. **pause** is for databases logical replication cannot carry
(large objects, some extensions): writes stop for as long as the copying
takes, with `pg_upgrade` on a server and a parallel dump and restore for
a container, whose image only has one version in it.

It is the same for PostgreSQL on a server and in a container or Swarm
service. The old one is only ever stopped, never changed beyond what is
taken back, and it refuses writes if something starts it again behind
our back. How far an upgrade is lives in `Cluster.upgrade`, so a restart
of the console does not lose it.
"""
from __future__ import annotations

import base64
import json
import re
import shlex
import threading
import time

from . import liveup_sh as sh
from . import perf
from . import pgdog
from . import provision as pv
from . import recreate
from . import transport as t
from . import upgrade
from . import validate as v
from . import versions
from .config import Cluster, Node

GB = 1024 ** 3
MB = 1024 ** 2
CATCHUP = 120           # seconds writes may wait for the last changes
COUNT_BUDGET = 10       # seconds spent on comparing rows while they wait
METHODS = ("live", "pause")
AT_LEAST = ("max_connections", "max_worker_processes", "max_wal_senders",
            "max_prepared_transactions", "max_locks_per_transaction")
# Extensions that keep data or workers of their own, which a copy of the
# tables does not carry over.
OWN_STORAGE = {"timescaledb": "it keeps its data in a way of its own",
               "citus": "it spreads its tables over several servers",
               "pg_cron": "its jobs would run on both copies",
               "pglogical": "it is replicating already",
               "pgmq": "its queues are tables it manages itself"}
# Compared as a whole row when a table has no key; these have no "equals".
NO_EQUALS = ("json", "xml", "point", "line", "lseg", "box", "path", "polygon", "circle")
_IMAGE_RE = re.compile(r"[a-z0-9][a-z0-9._/:-]{0,180}(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?"
                       r"(@sha256:[0-9a-f]{64})?")
_DB_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}")


class LiveUpError(upgrade.UpgradeError):
    """The upgrade cannot go on."""


def check_image(image: str) -> str:
    image = str(image or "").strip()
    if not _IMAGE_RE.fullmatch(image):
        raise LiveUpError(f"{image[:80]!r} is not the name of a container image")
    return image


# ---------------------------------------------------------------------------
# Running things
# ---------------------------------------------------------------------------

def _run(node: Node, script: str, stdin: str | None = None, timeout: int = 300,
         check: bool = True) -> t.SSHResult:
    return t.ssh_exec(node.host, script, user=node.ssh_user, key=t._key_for(node),  # noqa: SLF001
                      timeout=timeout, input=stdin, check=check)


def _kv(text: str) -> dict[str, str]:
    return dict(x.split("=", 1) for x in text.splitlines()
                if re.match(r"[a-z_0-9]+=", x))


def _last(text: str) -> str:
    lines = [x for x in text.strip().splitlines() if not re.match(r"[a-z_0-9]+=", x)]
    return lines[-1] if lines else "done"


def _watch(node: Node, ctx: dict, script: str, plan, stdin: str | None = None,
           timeout: int = 24 * 3600, check: bool = True) -> t.SSHResult:
    """Run a long script and show what it says about itself meanwhile."""
    box: dict = {}

    def go() -> None:
        try:
            box["ok"] = _run(node, script, stdin, timeout, check)
        except Exception as exc:  # noqa: BLE001 - raised again below
            box["err"] = exc
    th = threading.Thread(target=go, daemon=True)
    th.start()
    say, seen = getattr(plan, "say", None), None
    while th.is_alive():
        th.join(2.0)
        if not th.is_alive() or say is None:
            continue
        try:
            text = _run(node, f"cat {shlex.quote(ctx['dir'] + '/progress')}",
                        timeout=15, check=False).out[:200]
        except t.SSHError:
            continue
        if text and text != seen:
            seen = text
            say(text)
    if "err" in box:
        raise box["err"]
    return box["ok"]


def _json_sql(node: Node, db: str, sql: str) -> dict:
    out = perf.run_super(node, db, f"SELECT row_to_json(x) FROM ({sql}) x;", timeout=60)
    return json.loads(out.strip().splitlines()[-1])


# ---------------------------------------------------------------------------
# Looking
# ---------------------------------------------------------------------------

SERVER_SQL = """
SELECT current_setting('server_version_num')::int AS version_num,
  current_setting('server_version') AS version,
  pg_is_in_recovery() AS replica,
  (SELECT rolname FROM pg_roles WHERE oid = 10) AS su,
  current_setting('port')::int AS port,
  split_part(current_setting('unix_socket_directories'), ',', 1) AS socket,
  current_setting('data_directory') AS data_dir,
  current_setting('hba_file') AS hba,
  current_setting('wal_level') AS wal_level,
  current_setting('max_replication_slots')::int AS max_slots,
  current_setting('max_wal_senders')::int AS max_senders,
  (SELECT count(*) FROM pg_replication_slots) AS slots,
  (SELECT count(*) FROM pg_stat_replication) AS senders,
  (SELECT count(*) FROM pg_replication_slots WHERE slot_type = 'logical') AS logical_slots,
  (SELECT setting::bigint * 8192 FROM pg_settings WHERE name = 'shared_buffers') AS shared_buffers,
  (SELECT count(*) FROM pg_prepared_xacts) AS prepared,
  (SELECT count(*) FROM pg_tablespace WHERE spcname !~ '^pg_') AS tablespaces,
  (SELECT sum(pg_database_size(oid))::bigint FROM pg_database) AS bytes,
  (SELECT json_agg(json_build_object('name', datname, 'open', datallowconn) ORDER BY datname)
     FROM pg_database WHERE NOT datistemplate) AS dbs"""

DB_SQL = f"""
WITH tab AS (SELECT c.oid, c.oid::regclass::text AS name, {sh.NO_KEY} AS nokey
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE {sh.TABLES})
SELECT (SELECT count(*) FROM tab) AS tables,
  (SELECT count(*) FROM tab WHERE nokey) AS nokey,
  (SELECT coalesce(json_agg(name), '[]') FROM (SELECT name FROM tab WHERE nokey ORDER BY 1 LIMIT 5) x) AS nokey_names,
  (SELECT coalesce(json_agg(DISTINCT name), '[]') FROM tab JOIN pg_attribute a ON a.attrelid = tab.oid
     JOIN pg_type y ON y.oid = a.atttypid WHERE nokey AND a.attnum > 0 AND NOT a.attisdropped
     AND y.typname IN ({', '.join(f"'{x}'" for x in NO_EQUALS)})) AS nokey_bad,
  (SELECT count(*) FROM pg_largeobject_metadata) AS lobs,
  (SELECT count(*) FROM pg_class WHERE relkind = 'r' AND relpersistence = 'u') AS unlogged,
  (SELECT count(*) FROM pg_class WHERE relkind = 'm') AS matviews,
  (SELECT count(*) FROM pg_subscription WHERE subdbid = (SELECT oid FROM pg_database WHERE datname = current_database())) AS subs,
  (SELECT count(*) FROM pg_trigger WHERE NOT tgisinternal AND tgenabled IN ('A', 'R')) AS always,
  (SELECT coalesce(json_agg(extname), '[]') FROM pg_extension) AS exts"""


def _facts_script(node: Node, data_dir: str, hba: str, image: str | None) -> str:
    q = shlex.quote
    head = [
        "set -u",
        "echo mem=$(awk '/^MemAvailable/ {print $2 * 1024}' /proc/meminfo)",
        "echo cores=$(nproc)", "echo load=$(cut -d' ' -f2 /proc/loadavg)",
        "echo root=$(id -u)",
        "free() { d=$1; while [ ! -e \"$d\" ]; do d=$(dirname \"$d\"); done; "
        "df -Pk \"$d\" | awk 'NR==2 {print $4 * 1024}'; }"]
    if not node.is_service:
        return "\n".join([
            *head, f"echo free=$(free {q(data_dir)})", "echo usr=$(free /usr)",
            "command -v pg_lsclusters >/dev/null && echo debian=1",
            f"[ -w {q(hba)} ] && echo hba_rw=1",
            "if [ -d /etc/postgresql ]; then pg_lsclusters -h | awk '{print \"cluster_\" NR \"=\" $1 \"/\" $2 \"/\" $3}'; fi",
            f"t={q(data_dir)}/.ha-reflink; if cp --reflink=always {q(data_dir)}/PG_VERSION \"$t\" "
            "2>/dev/null; then echo reflink=1; fi; rm -f \"$t\"",
            "true"])
    b64 = "base64 | tr -d '\\n'"
    lines = [
        *head, f"c=$({node.container_query()})",
        '[ -n "$c" ] || { echo missing=1; exit 0; }',
        f'echo "inspect=$(docker inspect "$c" | {b64})"',
        f'echo "old_image=$(docker image inspect "$(docker inspect -f \'{{{{.Image}}}}\' "$c")" | {b64})"',
        f"docker exec -u postgres \"$c\" test -w {q(hba)} && echo hba_rw=1",
        "command -v curl >/dev/null && [ -S /var/run/docker.sock ] && echo api=1",
        # Where the data is on the server itself, which is where a copy goes.
        "src=$(docker inspect -f '{{range .Mounts}}{{.Destination}}|{{.Source}}{{\"\\n\"}}{{end}}' \"$c\" | "
        f"awk -F'|' -v d={q(data_dir)} '$1 != \"\" && index(d \"/\", $1 \"/\") == 1 {{print $2}}' | tail -1)",
        'echo free=$(free "${src:-/var/lib/docker}")',
        "echo usr=$(free /var/lib/docker)"]
    if node.runtime_kind == "swarm":
        s = q(v.service(node.service or ""))
        lines += [f'echo "service=$(docker service inspect {s} | {b64})"',
                  "echo nodes=$(docker node ls -q 2>/dev/null | wc -l)"]
    if image:
        lines += [f"if docker image inspect {q(image)} >/dev/null 2>&1 || timeout 25 docker manifest "
                  f"inspect {q(image)} >/dev/null 2>&1; then echo image_ok=1; fi"]
    return "\n".join([*lines, "true"])


def _decode(kv: dict, key: str) -> dict:
    try:
        return json.loads(base64.b64decode(kv.get(key) or ""))[0]
    except (ValueError, IndexError, KeyError):
        return {}


def look(node: Node, to: int | None = None, image: str | None = None) -> dict:
    """Everything the checks and the plans need to know. Read-only."""
    try:
        srv = _json_sql(node, "template1", SERVER_SQL)
    except (t.SQLError, t.SSHError) as exc:
        raise LiveUpError(f"{node.name} could not be read as its superuser: {exc}") from exc
    old = srv["version_num"] // 10000
    f: dict = {"server": srv, "old": old, "dbs": {}, "inspect": {}, "old_image": {},
               "service": {}, "image": None}
    guess = None
    if node.is_service and to:
        if not image:
            kv = _kv(_run(node, f'c=$({node.container_query()}); echo "ref=$(docker inspect '
                                "-f '{{.Config.Image}}' \"$c\")\"", timeout=30).out)
            guess = recreate.suggest_image(kv.get("ref", ""), old, to)
        f["image"] = check_image(image) if image else guess
    kv = _kv(_run(node, _facts_script(node, srv["data_dir"], srv["hba"], f["image"]),
                  timeout=60).out)
    f["host"] = kv
    for k in ("inspect", "old_image", "service"):
        f[k] = _decode(kv, k)
        kv.pop(k, None)
    for d in srv["dbs"] or []:
        if d["open"]:
            f["dbs"][d["name"]] = _json_sql(node, d["name"], DB_SQL)
    return f


def _human(n: float) -> str:
    return f"{n / GB:.1f} GB" if n >= GB else f"{max(1, round(n / MB))} MB"


def _workers(dbs: int) -> int:
    return dbs + min(2 * dbs, 6)


def _needs_restart(f: dict) -> bool:
    s, w = f["server"], _workers(len(f["dbs"]))
    return (s["wal_level"] != "logical" or s["max_slots"] < s["slots"] + w
            or s["max_senders"] < s["senders"] + w)


def _buffers(f: dict) -> int:
    """Memory for the new version while both run: what is there, not more."""
    free = int(f["host"].get("mem") or 0)
    return max(128 * MB, min(int(f["server"]["shared_buffers"]), free // 8))


def _room(f: dict, node: Node, method: str) -> int:
    data = int(f["server"]["bytes"] or 0)
    if method == "live":
        times = 1.15
    elif node.is_service:
        times = 1.9             # the dump, and the new database
    else:
        times = 0.2 if f["host"].get("reflink") else 1.1
    return int(data * times) + 2 * GB


def assess(cluster: Cluster, node: Node, f: dict, to: int) -> dict:
    """The checks, in words, and which way is open."""
    items: list[dict] = []
    why: dict[str, list[str]] = {"live": [], "pause": []}

    def add(level: str, title: str, detail: str = "", only: str | None = None) -> None:
        """`only`: this is about one way alone, not about the other."""
        if only and level == "block":
            why[only].append(title)
        items.append({"level": level, "title": title, "detail": detail,
                      **({"only": only} if only else {})})
    s, h, old = f["server"], f["host"], f["old"]
    a = versions.assess(s["version_num"])
    # -- the versions
    if s["replica"]:
        add("block", f"{node.name} is a standby", "Upgrade the primary; standbys are "
            "rebuilt from it afterwards.")
    if to not in pv.SUPPORTED_VERSIONS:
        add("block", f"PostgreSQL {to} is not supported here")
    elif to <= old:
        add("block", f"{node.name} already runs PostgreSQL {old}")
    elif old < 11:
        add("block", f"PostgreSQL {old} is too old to upgrade from here",
            "The live copy needs at least version 11.")
    else:
        add("ok", f"From PostgreSQL {s['version'].split()[0]} to {to}", a.summary())
    if h.get("missing"):
        add("block", "The container is not running")
    if h.get("root") != "0":
        add("block", "We can not act as root on this server",
            "Add it with our service account on the Settings page, or let its login use sudo.")
    if not node.is_service:
        if not h.get("debian"):
            add("block", "PostgreSQL was not installed from Debian or Ubuntu packages",
                "Two versions next to each other need the layout those packages use.")
        if s["su"] != "postgres":
            add("block", f"The superuser is called {s['su']}, not postgres")
        for k, val in h.items():
            if to > old and k.startswith("cluster_") and val.startswith(f"{to}/{node.pg_cluster}/"):
                add("block", f"There is already a PostgreSQL {to} called "
                    f"{node.pg_cluster} on this server", "Remove it with "
                    "pg_dropcluster, if you are sure nothing uses it.")
    # -- room
    free, data = int(h.get("free") or 0), int(s["bytes"] or 0)
    for m in METHODS:
        if free < _room(f, node, m):
            add("block", "Not enough free disk space"
                + (" for the live copy" if m == "live" else " for a copy with a pause"),
                f"The databases take {_human(data)}. This needs {_human(_room(f, node, m))} "
                f"free next to them, and {_human(free)} is free.", only=m)
    if free >= _room(f, node, "live"):
        add("ok", f"{_human(free)} of disk space is free",
            f"The databases take {_human(data)}, and the copy needs "
            f"{_human(_room(f, node, 'live'))} while both exist.")
    usr = int(h.get("usr") or 0)
    if usr < 1.2 * GB:
        add("block", "Not enough space for the new version itself",
            f"{_human(usr)} is free where programs are installed; 1.2 GB is needed.")
    elif node.is_service and usr < data * 0.8:
        add("block", "Not enough space for a dump of the databases",
            f"{_human(usr)} is free where Docker keeps its files.", only="pause")
    mem = int(h.get("mem") or 0)
    if mem < 400 * MB:
        add("block", "Not enough free memory for two versions at once",
            f"{_human(mem)} is available. At least 400 MB is needed.")
    elif mem < 1 * GB:
        add("warn", f"Only {_human(mem)} of memory is available",
            "It is enough, but pick a quiet moment for the copy.")
    else:
        add("ok", f"{_human(mem)} of memory is available",
            f"The new version uses {_human(_buffers(f))} of it for its cache until the "
            "switch, and what the old one had afterwards.")
    cores, load = int(h.get("cores") or 1), float(h.get("load") or 0)
    add("warn" if load > cores else "ok",
        f"The server is {'busy' if load > cores else 'not too busy'}",
        f"Load {load:.1f} on {cores} processor{'s' if cores != 1 else ''}."
        + (" The copy makes it busier, so wait for a quiet moment." if load > cores else ""))
    # -- the container
    image = f["image"]
    if node.is_service and f["inspect"]:
        for p in recreate.problems(f["inspect"], s["data_dir"]):
            add("block", "This container can not be replaced from here", p[0].upper() + p[1:] + ".")
        if not h.get("api"):
            add("block", "curl is missing on this server",
                "It is used to make the new container exactly like the old one. "
                "Install it with: apt-get install curl")
        if not image:
            add("block", "Which image has the new version?",
                "We could not tell from the image in use. Fill it in above.")
        elif not h.get("image_ok"):
            add("block", f"The image {image} was not found",
                "Check the name, and that this server may download it.")
        else:
            add("ok", f"The image {image} is there")
        who = recreate.managed_by(f["inspect"])
        if who == "swarm":
            cons = ((((f["service"].get("Spec") or {}).get("TaskTemplate") or {})
                     .get("Placement") or {}).get("Constraints") or [])
            if int(h.get("nodes") or 0) == 0:
                add("block", "This server is not a manager of the Swarm",
                    "The service can only be changed from a manager.")
            elif int(h.get("nodes") or 0) > 1 and not cons:
                add("block", "The service may start on any server of the Swarm",
                    "Its data is only on this one. Pin the service here first, with a "
                    "placement constraint.")
        if who:
            add("warn", "Your " + ("Swarm stack or Dokploy" if who == "swarm" else "Compose file")
                + " has to be changed too",
                "It still names the old image. After the switch we show the exact lines. "
                "If it is deployed again without them, the old copy comes back, but it "
                "refuses writes, so nothing is mixed up.")
    # -- what the live copy can carry
    dbs = f["dbs"]
    for d in s["dbs"] or []:
        if not d["open"]:
            add("block", f"The database {d['name']} does not accept connections",
                "It would be left behind. Allow connections, or drop it.")
        elif not _DB_RE.fullmatch(d["name"]):
            add("block", f"The name of the database {d['name']!r} has characters in it "
                "that we do not handle")

    def where(key) -> str:
        return ", ".join(n for n, x in dbs.items() if x[key])
    if where("lobs"):
        add("block", f"Large objects are stored in {where('lobs')}",
            "A live copy does not include them.", only="live")
    for n, x in dbs.items():
        for e in sorted(set(x["exts"]) & set(OWN_STORAGE)):
            add("block", f"{n} uses {e}", f"{OWN_STORAGE[e][0].upper()}{OWN_STORAGE[e][1:]}, "
                "so a live copy would not be complete.", only="live")
    if where("subs"):
        add("block", f"{where('subs')} follows another database itself",
            "Changes that arrive that way would be applied twice.", only="live")
    bad = [y for x in dbs.values() for y in x["nokey_bad"]]
    if bad:
        add("block", f"{', '.join(bad[:3])}: no primary key, and a column type that can "
            "not be compared", "Add a primary key to make a live copy possible.", only="live")
    nokey = sum(x["nokey"] for x in dbs.values())
    if nokey and not bad:
        names = [y for x in dbs.values() for y in x["nokey_names"]][:5]
        add("warn", f"{nokey} table{'s have' if nokey > 1 else ' has'} no primary key",
            f"{', '.join(names)}. They are copied too, but big updates to them make the "
            "copy slow. Until the switch, the old database logs whole rows for them.",
            only="live")
    if where("always"):
        add("warn", f"Some triggers in {where('always')} also run on copied changes",
            "They run a second time on the new version. Check that this does no harm.",
            only="live")
    if s["prepared"]:
        add("warn", "There are prepared transactions open", "They have to be finished "
            "before the switch.")
    if s["tablespaces"]:
        add("warn", "There are extra tablespaces", "The new version uses the same folders, "
            "in a subfolder of its own. Check that they have room as well.")
    if s["logical_slots"]:
        add("warn", f"{s['logical_slots']} other system{'s' if s['logical_slots'] > 1 else ''} "
            f"follow{'' if s['logical_slots'] > 1 else 's'} the changes of this database",
            "Read copies, or tools like Debezium. They have to be connected again after "
            "the switch.")
    if not h.get("hba_rw"):
        add("warn", "The access rules can not be changed",
            f"{s['hba']} is read-only. The switch still stops all writes, but can not "
            "refuse new connections while it happens.")
    if _needs_restart(f):
        add("warn", "The live copy starts with one restart of the database",
            "It has to begin recording changes in more detail. Connections drop for a few "
            "seconds; pick a quiet moment.", only="live")
    others = _others(cluster, node.name)
    if others:
        add("warn", f"{', '.join(n.name for n in others)} will be rebuilt after the switch",
            "A standby can not follow a newer version. Until it is rebuilt, there is "
            "nothing to fail over to.")
    if not (cluster.backup or {}).get("enabled"):
        add("warn", "There is no backup made by this console", "The old copy stays until "
            "you remove it, but that is no backup. Make sure you have one.")
    ways = {}
    general = [i for i in items if i["level"] == "block" and not i.get("only")]
    for m in METHODS:
        ways[m] = {"ok": not general and not why[m], "why": why[m]}
    best = next((m for m in METHODS if ways[m]["ok"]), None)
    order = {"block": 0, "warn": 1, "ok": 2}
    for i in items:         # one way closed is only a remark while another is open
        if i.get("only") and i["level"] == "block" and best:
            i["level"] = "warn"
    items.sort(key=lambda i: order[i["level"]])
    return {"node": node.name, "from": old, "to": to, "version": s["version"].split()[0],
            "image": image, "runtime": node.runtime_kind, "items": items, "ways": ways,
            "best": best, "bytes": data, "restart": _needs_restart(f),
            "tables": sum(x["tables"] for x in dbs.values()), "databases": sorted(dbs)}


def check(cluster: Cluster, to: int, image: str | None = None) -> dict:
    node = cluster.primary_node
    if not node.is_service:
        found = perf.runtimes.find(node)
        if found:
            raise LiveUpError(f"{node.name} runs in {perf.runtimes.words(found)}, which is "
                              "not recorded. Use the fix on the Overview page first")
    return assess(cluster, node, look(node, int(to), image), int(to))


# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------

def state(cluster: Cluster) -> dict:
    return cluster.upgrade or {}


def _expect(cluster: Cluster, *phases: str) -> dict:
    u = state(cluster)
    if not u:
        raise LiveUpError("there is no upgrade under way")
    if u.get("phase") not in phases:
        raise LiveUpError({"preparing": "the copy is still being made",
                           "ready": "the switch has not happened yet",
                           "switching": "the switch is happening right now",
                           "switched": "the switch has happened already",
                           "failed": "the copy stopped; clean it up and start again",
                           "returned": "you went back to the old version",
                           }.get(u.get("phase"), "this can not be done now"))
    return u


def _context(node: Node, f: dict, to: int, method: str, where: str) -> dict:
    s = f["server"]
    ctx = {"node": node.name, "runtime": node.runtime_kind, "old": f["old"], "new": int(to),
           "method": method, "dir": where, "port": node.port, "inner_port": s["port"],
           "pg_cluster": node.pg_cluster, "su": s["su"], "databases": sorted(f["dbs"]),
           "hba_rw": bool(f["host"].get("hba_rw")),
           "jobs": max(1, min(8, int(f["host"].get("cores") or 1))),
           "socket": s["socket"] if not node.is_service else "127.0.0.1"}
    if node.is_service:
        ctx |= recreate.names(f["inspect"], node.service, node.runtime_kind,
                              s["data_dir"], f["old"], int(to))
        ctx |= {"service": node.service, "find": node.container_query(),
                "image": f["image"], "policy": recreate.restart_policy(f["inspect"]),
                "managed_by": recreate.managed_by(f["inspect"]),
                "new_port": s["port"] + 1, "data_dir": s["data_dir"]}
    return ctx


def _staging(f: dict, dbs: int, new: int) -> dict:
    w = _workers(dbs)
    out = {"shared_buffers": f"{_buffers(f) // MB}MB",
           "max_logical_replication_workers": w, "max_worker_processes": w + 8,
           "max_replication_slots": max(10, w), "max_sync_workers_per_subscription": 2,
           "default_transaction_read_only": "off"}
    if new >= 18:
        out["max_active_replication_origins"] = max(10, w)
    return out


class _Flow:
    """Builds a plan whose finished steps are remembered in the store."""

    def __init__(self, cluster: Cluster, save, role: str, version: int) -> None:
        node = cluster.primary_node
        self.save, self.cluster, self.node = save, cluster, node
        self.plan = pv.Plan(node=node.name, host=node.host, version=version, role=role)

    def step(self, name: str, text: str, fn, changes: bool = True) -> None:
        self.plan.steps.append(pv.Step(name, text, local=fn, changes=changes))

    def put(self, **values) -> None:
        def change(c: Cluster) -> None:
            c.upgrade = {**(c.upgrade or {}), **values}
        self.cluster = self.save(change) or self.cluster


# ---------------------------------------------------------------------------
# Prepare
# ---------------------------------------------------------------------------

def plan_prepare(cluster: Cluster, to: int, method: str | None, image: str | None,
                 save, f: dict | None = None) -> pv.Plan:
    if state(cluster):
        raise LiveUpError("another upgrade is under way; finish it, or clean it up first")
    if method and method not in METHODS:
        raise LiveUpError(f"the way has to be one of {', '.join(METHODS)}")
    node = cluster.primary_node
    f = f or look(node, int(to), image)
    r = assess(cluster, node, f, int(to))
    method = method or r["best"] or "live"
    if not r["ways"][method]["ok"]:
        stop = [i["title"] for i in r["items"] if i["level"] == "block"
                or i["title"] in r["ways"][method]["why"]]
        raise LiveUpError("this can not start yet: " + "; ".join(dict.fromkeys(stop)))
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    where = f"{cluster.backup_dir.rstrip('/')}/upgrade-{node.name}-{f['old']}-to-{to}-{stamp}"
    ctx = _context(node, f, to, method, where)
    fl = _Flow(cluster, save, "upgrade", int(to))
    p = fl.plan
    _prepare_steps(fl, ctx, f, node)
    p.warnings += [f"{i['title']}. {i['detail']}" for i in r["items"]
                   if i["level"] == "warn" and i.get("only") in (None, method)]
    return p


def _install(node: Node, new: int, old: int) -> str:
    _run(node, pv._repo_script(pv.PGDG_FINGERPRINT, new), timeout=600)  # noqa: SLF001
    _run(node, pv._packages_script(new, False), timeout=1200)  # noqa: SLF001
    # The packages of extensions come per version.
    _run(node, pv._script(  # noqa: SLF001
        f"for p in $(dpkg-query -W -f '${{Package}} ${{db:Status-Abbrev}}\\n' 'postgresql-{old}-*' "
        f"2>/dev/null | awk '$2 == \"ii\" {{print $1}}'); do",
        f'  n="postgresql-{new}-${{p#postgresql-{old}-}}"',
        '  if apt-cache show "$n" >/dev/null 2>&1; then apt-get install -y -q "$n"; fi',
        "done"), timeout=900)
    return f"PostgreSQL {new} is installed; {old} keeps running"


def _pull(node: Node, image: str, new: int) -> dict:
    q = shlex.quote(image)
    out = _run(node, f"docker image inspect {q} >/dev/null 2>&1 || docker pull -q {q} >/dev/null; "
                     f"docker image inspect {q}", timeout=1800).out
    img = json.loads(out)[0]
    if recreate.major_of(img) != new:
        raise LiveUpError(f"the image {image} has PostgreSQL {recreate.major_of(img) or '?'} "
                          f"in it, not {new}")
    return img


def _prepare_steps(fl: _Flow, ctx: dict, f: dict, node: Node) -> None:
    old, new, live = ctx["old"], ctx["new"], ctx["method"] == "live"
    docker = node.is_service
    login = live or docker
    keep: dict = {}

    def guard(fn):
        """Nothing half-made is taken for ready: a step that fails marks it."""
        def go():
            try:
                return fn()
            except Exception:
                fl.put(phase="failed")
                raise
        return go

    def run(*parts, stdin=None, timeout=3600, **extra) -> str:
        return _watch(node, ctx, sh.script(ctx, *parts, **extra), fl.plan, stdin,
                      timeout).out

    def begin() -> str:
        if state(fl.save(lambda c: None) or fl.cluster):
            raise LiveUpError("another upgrade has been started meanwhile")
        fl.put(**ctx, phase="preparing", started=int(time.time()))
        guard(lambda: run(sh.MAKE_DIR, sh.BACKUP))()
        return f"kept on the server in {ctx['dir']}"
    fl.step("save the settings", "keep a copy of the settings, the access rules"
            + (" and the description of the container" if docker else "")
            + ", readable by root only", begin)

    if docker:
        def pull() -> str:
            keep["image"] = _pull(node, ctx["image"], new)
            ctx["target"] = recreate.target_of(keep["image"])
            fl.put(target=ctx["target"])
            return f"{ctx['image']} is here"
        fl.step(f"get PostgreSQL {new}", f"download the image {ctx['image']}", guard(pull))
    else:
        fl.step(f"get PostgreSQL {new}", f"install version {new} next to {old}, from "
                "PostgreSQL's own packages, with the extensions in use",
                guard(lambda: _install(node, new, old)))
    if live and _needs_restart(f):
        s, w = f["server"], _workers(len(f["dbs"]))
        senders = max(s["max_senders"], s["senders"] + w)
        if senders > s["max_senders"]:
            # A standby stops replaying when the primary allows more than it.
            for n in _others(fl.cluster, node.name):
                fl.plan.steps.append(perf._configure_step(  # noqa: SLF001
                    fl.cluster, n, f"prepare {n.name}", f"allow {n.name} the same number of "
                    "followers first, with a restart of it", {"max_wal_senders": str(senders)},
                    True))
        go = perf._configure_step(  # noqa: SLF001
            fl.cluster, node, "", "", {
                "wal_level": "logical",
                "max_replication_slots": str(max(s["max_slots"], s["slots"] + w)),
                "max_wal_senders": str(senders)}, True).local

        def restart() -> str:
            go()
            level = perf.run_super(node, "template1", "SHOW wal_level;").strip()
            if level != "logical":
                raise LiveUpError(f"wal_level is still {level}: it is set in the command of "
                                  "the container. Change it to logical there first")
            return "the database is back, and records changes in enough detail"
        fl.step("restart once", f"one restart of {node.name}, so that it records changes in "
                "enough detail for a live copy", guard(restart))
    if login:
        def access() -> str:
            pw = pv.new_password()
            return _last(run(sh.HBA, sh.ACCESS,
                             stdin=f"{pw}\n{pv.scram_verifier(pw)}\n"))
        fl.step("open a door for the copy", "a temporary login on the old database, usable "
                "from this server only and removed at the end", guard(access))

    def create() -> str:
        opts = _staging(f, len(ctx["databases"]), new)
        if docker:
            body = recreate.stage_body(
                f["inspect"], f["old_image"], ctx["image"],
                container_id=f["inspect"]["Id"], data_dir=f["server"]["data_dir"],
                source=ctx["bind"] or ctx["volume"], target=ctx["target"],
                superuser=ctx["su"], password=pv.new_password(),
                initdb=keep_initdb(), port=ctx["new_port"], options=opts)
            # The restart above, or a redeploy, may have made a new container.
            body["HostConfig"]["NetworkMode"] = "container:" + _run(
                node, f'docker inspect -f "{{{{.Id}}}}" "$({ctx["find"]})"').out.strip()
            out = _kv(run(sh.NEW_DOCKER, stdin=json.dumps(body)))
        else:
            out = _kv(run(sh.NEW_HOST))
        ctx["new_port"] = int(out["newport"])
        fl.put(new_port=ctx["new_port"], new_data=out["newdata"])
        done = _last(run(sh.SETTINGS, STAGING="\n".join(
            f"{k} = '{val}'" for k, val in opts.items())))
        return done

    def keep_initdb() -> list[str]:
        loc = _json_sql(node, "template1", (
            "SELECT pg_encoding_to_char(encoding) AS enc, datcollate AS col, datctype AS typ, "
            "(SELECT setting::bigint / 1048576 FROM pg_settings WHERE name = 'wal_segment_size') "
            "AS wal FROM pg_database WHERE datname = 'template1'"))
        return ["--data-checksums", f"--encoding={loc['enc']}", f"--lc-collate={loc['col']}",
                f"--lc-ctype={loc['typ']}", f"--wal-segsize={loc['wal']}"]
    fl.step(f"start PostgreSQL {new} next to it", "empty, "
            + (f"in a second container ({ctx['stage']})" if docker else "on a spare port")
            + ", reachable from this server only, with the same settings", guard(create))

    if live:
        fl.step("copy the structure", "every database, table, index, function and login",
                guard(lambda: _last(run(sh.SHAPE, sh.STRUCTURE, sh.COPY_STRUCTURE))))
        fl.step("copy the data", "all rows, and from then on every change as it happens. "
                "Your applications keep working",
                guard(lambda: _copy(fl, ctx, node, run)))
        fl.step("measure the new tables", "so that queries are planned well from the start",
                guard(lambda: _last(run(sh.STATISTICS, timeout=6 * 3600))))
    elif not docker:
        fl.step("rehearse", "PostgreSQL's own check whether everything can be moved; "
                "nothing is moved yet",
                guard(lambda: _last(run(sh.PG_UPGRADE, sh.REHEARSE))))

    def ready() -> str:
        fl.put(phase="ready", ready_at=int(time.time()))
        return ("switch whenever it suits you" if live else
                "the data is copied at the switch, while writes wait")
    fl.step("ready", "nothing has changed for your applications yet", ready)


def status(cluster: Cluster) -> dict:
    """How the live copy is doing."""
    u = _expect(cluster, "preparing", "ready", "failed")
    if u.get("method") != "live" or not u.get("new_port"):
        return {}
    node = cluster.node(u["node"])
    kv = _kv(_run(node, sh.script(u, sh.STATUS), timeout=90).out)
    out = {k: int(float(kv.get(k) or 0)) for k in (
        "tables", "ready", "errors", "slots", "active", "lag", "held", "oldsize", "newsize")}
    return out | {"why": re.sub(r"password=\S+", "", kv.get("why", ""))[:300]}


def _copy(fl: _Flow, ctx: dict, node: Node, run) -> str:
    run(sh.SUBSCRIBE)
    fl.put(copying=True)
    return _copied(fl)


def _copied(fl: _Flow) -> str:
    """Wait until everything is across. The servers do the work, so this
    can be picked up again after a restart of the console."""
    say = getattr(fl.plan, "say", lambda text: None)
    errors, misses, pause = 0, 0, 1.0
    while True:
        try:
            st = status(fl.cluster)
            misses = 0
        except t.SSHError:
            misses += 1
            if misses > 20:
                raise
            time.sleep(15)
            continue
        if st["tables"] == st["ready"] and st["active"] == st["slots"] and st["lag"] < 64 * MB:
            return (f"{st['tables']} tables copied ({_human(st['newsize'])}), and following "
                    "every change")
        if st["errors"] > errors + 5:
            raise LiveUpError(f"the copy keeps failing: {st['why'] or 'see the log of the new version'}")
        say(f"{st['ready']} of {st['tables']} tables are complete, {_human(st['newsize'])} of "
            f"about {_human(st['oldsize'])}")
        time.sleep(pause)
        pause = min(10.0, pause * 1.3)


# ---------------------------------------------------------------------------
# Switch
# ---------------------------------------------------------------------------

def _put_files(node: Node, ctx: dict, files: dict[str, str]) -> None:
    lines = ["set -eu", "umask 077"]
    for name in files:
        lines += ["IFS= read -r x", f'printf %s "$x" | base64 -d > {shlex.quote(ctx["dir"] + "/" + name)}']
    _run(node, "\n".join(lines), stdin="".join(
        base64.b64encode(x.encode()).decode() + "\n" for x in files.values()))


def _replacement(node: Node, ctx: dict, inspect: dict, old_image: dict, service: dict) -> dict:
    """Write down how the old container is replaced, from how it is now."""
    bind = bool(ctx.get("bind"))
    source = ctx["bind"] if bind else ctx["volume"]
    if ctx["runtime"] == "swarm":
        fwd, back = recreate.swarm_flags(service, inspect, ctx["data_dir"], image=ctx["image"],
                                         source=source, bind=bind, target=ctx["target"])
        return {"FORWARD": fwd, "BACKWARD": back}
    body, connect = recreate.final_body(inspect, old_image, ctx["image"],
                                        data_dir=ctx["data_dir"], source=source,
                                        target=ctx["target"])
    _put_files(node, ctx, {"final.json": json.dumps(body),
                           "networks": "".join(x + "\n" for x in connect)})
    return {}


def _swap_parts(ctx: dict) -> tuple[str, ...]:
    if ctx["runtime"] == "host":
        return (sh.PG_UPGRADE, sh.SWAP_HOST)
    return (sh.SWAP_DOCKER, sh.SWAP_SWARM if ctx["runtime"] == "swarm" else sh.SWAP_CONTAINER)


def _others(cluster: Cluster, name: str) -> list[Node]:
    return [n for n in cluster.nodes if n.name != name
            and n.name not in (cluster.fenced or [])]


def _pooler_step(fl: _Flow) -> None:
    pool = fl.cluster.pooler
    if pool is None or not pool.enabled or not pgdog.is_managed(fl.cluster):
        return

    def go() -> str:
        try:
            pgdog.execute(fl.cluster, pgdog.plan_apply(fl.cluster), log=lambda m: None)
        except (pgdog.PgDogError, t.SQLError, t.SSHError) as exc:
            raise perf.Unfinished(f"PgDog could not be told: {exc}") from exc
        return "it sends queries to the right servers"
    fl.step("tell PgDog", "which servers answer now", go)


def _settle(fl: _Flow, res: t.SSHResult, live: bool, others: list[Node]) -> str:
    """Write down how the switch ended, from what the server said."""
    u = state(fl.cluster)
    old, new = u["old"], u["new"]
    kv = _kv(res.out)
    if not res.ok or "seconds" not in kv:
        # Before the copy was cut loose it can simply be tried again.
        again = kv.get("stopped") == "start" or (live and kv.get("stopped") == "frozen")
        fl.put(phase="ready" if again else "failed", copying=again and live)
        why = (res.stderr or res.out).strip().splitlines()
        raise LiveUpError(
            f"{why[-1] if why else 'it stopped'}. Nothing was lost: PostgreSQL {old} is "
            "in use as before" + ("" if again else ". Clean up before you try again"))
    result = {"seconds": float(kv["seconds"]), "counted": int(kv.get("counted") or 0),
              "of": int(kv.get("of") or 0), "rows": int(kv.get("rows") or 0),
              "at": int(time.time())}
    names = sorted(n.name for n in others)

    def change(c: Cluster) -> None:
        c.pg_version = new
        c.fenced = sorted(set(c.fenced or []) | set(names))
        c.upgrade = {**(c.upgrade or {}), "phase": "switched", "result": result}
        if c.backup:
            c.backup = {**c.backup, "servers": []}
    fl.cluster = fl.save(change) or fl.cluster
    text = f"writes waited {result['seconds']:.1f} seconds"
    if result["of"]:
        text += (f"; {result['rows']:,} rows in {result['counted']} of {result['of']} "
                 "tables counted on both sides, all the same")
    return text


def plan_switch(cluster: Cluster, save, resume: bool = False) -> pv.Plan:
    """`resume`: the console went away during the switch. The server
    finished it alone; find out how it ended, and do the rest."""
    u = dict(_expect(cluster, "switching" if resume else "ready"))
    if u["node"] != cluster.primary:
        raise LiveUpError(f"{u['node']} is no longer the primary, so its copy is of no use. "
                          "Clean it up, and start again on the new primary")
    node = cluster.primary_node
    live = u["method"] == "live"
    if live and not resume:
        st = status(cluster)
        if st["tables"] != st["ready"] or st["active"] != st["slots"]:
            raise LiveUpError("the copy is not following right now. Wait a moment; if it "
                              "stays like this, clean up and start again")
        if st["lag"] > 256 * MB:
            raise LiveUpError(f"the copy is {_human(st['lag'])} behind. Wait until it has "
                              "caught up, so that writes do not have to wait for it")
    fl = _Flow(cluster, save, "upgrade", u["new"])
    p, old, new = fl.plan, u["old"], u["new"]
    others = _others(cluster, u["node"])
    looked: dict = dict(u.get("standbys") or {}) if resume else {}

    def standbys() -> str:
        ready, left = {}, []
        for n in others:
            try:
                f = look(n, new)
                c = _context(n, f, new, "standby", f"{u['dir']}-{n.name}")
                if n.is_service and not c["image"]:
                    c["image"] = u.get("image")
                if not n.is_service:
                    c["new_port"] = 5433 if n.port != 5433 else 5434
                ready[n.name] = {**c, "state": "old"}
            except (LiveUpError, t.SSHError, t.SQLError) as exc:
                left.append(f"{n.name} ({exc})")
        looked.update(ready)
        fl.put(standbys=ready)
        if left:
            raise perf.Unfinished("could not be read, so stop and rebuild by hand: "
                                  + "; ".join(left))
        return f"{', '.join(ready)}: ready to be rebuilt afterwards"
    if others and not resume:
        fl.step("look at the standbys", "how each one runs, for rebuilding it", standbys,
                changes=False)

    def switch() -> str:
        extra = {"CATCHUP": CATCHUP, "BUDGET": COUNT_BUDGET}
        if node.is_service:
            kv = _kv(_run(node, _facts_script(node, u["data_dir"], "/", None), timeout=60).out)
            extra |= _replacement(node, u, _decode(kv, "inspect"), _decode(kv, "old_image"),
                                  _decode(kv, "service"))
        fl.put(phase="switching", going="over")
        try:
            res = _watch(node, u, sh.guarded(
                "switch", u, sh.HBA, sh.SHAPE, sh.STRUCTURE, sh.LAST_PIECES, sh.COUNTS,
                *_swap_parts(u), sh.SWITCH, **extra), p, check=False,
                timeout=1200 if live else 24 * 3600)
        except t.SSHError as exc:
            # The connection broke, not the switch: the server finishes it.
            try:
                res = _outcome(node, u)
            except LiveUpError as again:
                raise LiveUpError(f"{again} ({exc})") from exc
        return _settle(fl, res, live, others)
    if resume:
        fl.step("see how it ended", "the server carries on by itself when we are not there",
                lambda: _settle(fl, _outcome(node, u), live, others))
    else:
        fl.step("switch over", "stop writes, " + (
            "let the last changes arrive, compare the rows, " if live else
            "copy everything, compare, ") + f"and let PostgreSQL {new} take the place of {old} "
            f"on port {node.port}. If anything is not right, the old one carries on", switch)

    def verify() -> str:
        for i in range(10):
            r = t.try_query(node.admin_dsn(), "SELECT current_setting('server_version'), "
                            "pg_is_in_recovery()", timeout=8)
            if r is not None and r.rows:
                got = r.rows[0]
                if int(got[0].split(".")[0]) != new or got[1] != "f":
                    raise LiveUpError(f"{node.address} answers as PostgreSQL {got[0]}")
                return f"PostgreSQL {got[0].split()[0]} answers on {node.address}"
            time.sleep(1)
        raise perf.Unfinished(f"PostgreSQL {new} runs on the server, but does not answer us "
                              f"on {node.address}. If your applications can not reach it "
                              "either, go back to the old version")
    fl.step("check from here", "connect the way applications do", verify, changes=False)

    if others:
        def stop() -> str:
            left = []
            for name, c in looked.items():
                try:
                    _run(cluster.node(name), sh.script(c, sh.MAKE_DIR, sh.STANDBY_STOP),
                         timeout=180)
                    looked[name]["state"] = "stopped"
                except t.SSHError as exc:
                    left.append(f"{name}: {exc}")
            fl.put(standbys=dict(looked))
            left += [f"{n.name} was not read" for n in others if n.name not in looked]
            if left:
                raise perf.Unfinished("stop these by hand, they show old data: " + "; ".join(left))
            return f"{', '.join(looked)}: stopped, so nobody reads old data from it"
        fl.step("stop the old standbys", "they can not follow the new version", stop)
    _pooler_step(fl)
    if not live:
        fl.step("measure the new tables", "queries can be slow until this is done",
                lambda: _last(_watch(node, u, sh.script(
                    {**u, "find": u.get("find", ""), "stage": ""}, _ANALYZE_AFTER), p).out))
    p.warnings.append("your applications lose their connection and have to connect again. "
                      + ("Writes wait for a few seconds" if live else
                         "Writes stop until everything is copied: for a large database that "
                         "can be long, so pick a quiet moment"))
    if others:
        p.warnings.append(f"there is no standby until you rebuild "
                          f"{', '.join(n.name for n in others)}; do that right afterwards")
        if cluster.pooler and cluster.pooler.enabled and not pgdog.is_managed(cluster):
            p.warnings.append("PgDog was set up outside this tool. It notices by itself that "
                              "the standbys are gone, and may need a moment for it")
    if cluster.logical:
        p.warnings.append("read copies stop following; resync each one afterwards, on the "
                          "Read copies page")
    if (cluster.backup or {}).get("enabled"):
        p.warnings.append("backups have to be told about the new version: save their "
                          "settings again on the Backups page afterwards. Until then there "
                          "is no new backup")
    return p


_ANALYZE_AFTER = r"""
opt=; [ "$NEW" -lt 18 ] || [ "$RT" != host ] || opt=--missing-stats-only
if [ "$RT" = host ]; then
  runuser -u postgres -- "$NB/vacuumdb" --all --analyze-in-stages --quiet -p "$PORT" $opt
else
  docker exec -u postgres "$OC" vacuumdb --all --analyze-in-stages --quiet -U "$SU" -p "$OLDP"
fi
echo "the new version knows its tables"
"""


def _outcome(node: Node, u: dict) -> t.SSHResult:
    """How the switch ended, when nobody was connected to hear it. It
    finishes by itself on the server; wait for its last word."""
    log = shlex.quote(u["dir"] + "/switch.log")
    for i in range(60):
        time.sleep(min(5, i))
        try:
            out = _run(node, f"[ -f {log} ] || echo stopped=start; cat {log}; "
                             f"tail -n 3 {log}.err >&2; true", timeout=20)
        except t.SSHError:
            continue
        if re.search(r"^(seconds|stopped)=", out.stdout, re.M):
            return t.SSHResult(out.stdout, out.stderr, 0 if "seconds=" in out.stdout else 5)
    raise LiveUpError(f"{node.name} does not say how the switch ended. Look at "
                      f"{u['dir']}/switch.log on the server")


def plan_resume(cluster: Cluster, save) -> pv.Plan:
    """Pick up an upgrade after the console was restarted in the middle."""
    u = dict(_expect(cluster, "preparing", "failed", "switching"))
    if u["phase"] == "switching":
        return (plan_back if u.get("going") == "back" else plan_switch)(cluster, save, True)
    if not u.get("copying"):
        raise LiveUpError("it stopped before the copying had begun. Clean it up, and start again")
    node = cluster.node(u["node"])
    fl = _Flow(cluster, save, "upgrade", u["new"])

    def copy() -> str:
        fl.put(phase="preparing")
        try:
            return _copied(fl)
        except Exception:
            fl.put(phase="failed")
            raise
    fl.step("copy the data", "it went on without us; wait until everything is across", copy)
    fl.step("measure the new tables", "so that queries are planned well from the start",
            lambda: _last(_watch(node, u, sh.script(u, sh.STATISTICS), fl.plan,
                                 timeout=6 * 3600).out))
    fl.step("ready", "nothing has changed for your applications yet",
            lambda: (fl.put(phase="ready", ready_at=int(time.time())),
                     "switch whenever it suits you")[1])
    return fl.plan


# ---------------------------------------------------------------------------
# Afterwards
# ---------------------------------------------------------------------------

def _backward(node: Node, u: dict) -> dict:
    if u["runtime"] != "swarm":
        return {}
    raw = _run(node, f"cat {shlex.quote(u['dir'] + '/inspect.json')}; echo; echo ----; "
                     f"cat {shlex.quote(u['dir'] + '/service.json')}").out
    inspect, service = (json.loads(x)[0] for x in raw.split("----"))
    _, back = recreate.swarm_flags(service, inspect, u["data_dir"], image=u["image"],
                                   source=u["bind"] or u["volume"], bind=bool(u["bind"]),
                                   target=u["target"])
    return {"FORWARD": "", "BACKWARD": back}


def plan_back(cluster: Cluster, save, resume: bool = False) -> pv.Plan:
    u = dict(_expect(cluster, "switching" if resume else "switched"))
    node = cluster.node(u["node"])
    if cluster.primary != u["node"]:
        raise LiveUpError(f"{u['node']} is no longer the primary, so the old copy on it can "
                          "not take over")
    rebuilt = [n for n, c in (u.get("standbys") or {}).items() if c.get("state") == "new"]
    fl = _Flow(cluster, save, "upgrade", u["old"])

    def go() -> str:
        fl.put(phase="switching", going="back")
        try:
            out = _watch(node, u, sh.guarded("back", u, sh.HBA, *_swap_parts(u), sh.CLEAN_OLD,
                                             sh.ROLLBACK, **_backward(node, u)),
                         fl.plan, timeout=1200).out
        except Exception:
            fl.put(phase="switched")
            raise

        def change(c: Cluster) -> None:
            c.pg_version = u["old"]
            c.upgrade = {**(c.upgrade or {}), "phase": "returned"}
        fl.cluster = save(change) or fl.cluster
        return _last(out)
    fl.step(f"go back to PostgreSQL {u['old']}", f"stop {u['new']}, and start {u['old']} on "
            f"port {node.port} again, as it was at the switch", go)
    back = {n: c for n, c in (u.get("standbys") or {}).items()
            if c.get("state") == "stopped" and cluster.has_node(n)}
    if back:
        def standbys() -> str:
            left = []
            for name, c in back.items():
                try:
                    _run(cluster.node(name), sh.script(c, sh.STANDBY_START), timeout=180)
                except t.SSHError as exc:
                    left.append(f"{name}: {exc}")

            def change(c: Cluster) -> None:
                c.fenced = [x for x in c.fenced or [] if x not in back]
            fl.cluster = save(change) or fl.cluster
            if left:
                raise perf.Unfinished("; ".join(left))
            return f"{', '.join(back)}: following again"
        fl.step("start the standbys", "they follow the old version again", standbys)
    _pooler_step(fl)
    fl.plan.warnings.append(f"everything written since the switch stays behind in the copy on "
                            f"PostgreSQL {u['new']}. It is kept, stopped, until you clean it up")
    if rebuilt:
        fl.plan.warnings.append(f"{', '.join(rebuilt)} was already rebuilt on {u['new']} and "
                                "can not follow the old version; add it again afterwards")
    return fl.plan


def plan_cancel(cluster: Cluster, save) -> pv.Plan:
    u = dict(_expect(cluster, "preparing", "ready", "failed", "returned"))
    node = cluster.node(u["node"])
    fl = _Flow(cluster, save, "upgrade", u["old"])

    def go() -> str:
        there = _run(node, f"[ ! -f {shlex.quote(u['dir'] + '/hba.path')} ] || echo there").out
        out = "nothing had been made yet"
        if there:
            out = _last(_run(node, sh.script(u, sh.HBA, sh.CLEAN_OLD, sh.CANCEL),
                             timeout=600).out)
        save(lambda c: setattr(c, "upgrade", {}))
        return out
    fl.step("remove the new copy", f"delete the PostgreSQL {u['new']} copy, and take back what "
            f"was changed on {u['old']} for it", go)
    if u["phase"] == "returned":
        fl.plan.warnings.append(f"what was written to PostgreSQL {u['new']} between the switch "
                                "and going back is deleted for good")
    return fl.plan


def plan_standby(cluster: Cluster, name: str, save) -> pv.Plan:
    u = dict(_expect(cluster, "switched"))
    c = dict((u.get("standbys") or {}).get(name) or {})
    if not c or not cluster.has_node(name):
        raise LiveUpError(f"{name} is not a standby that waits to be rebuilt")
    if c.get("state") == "new":
        raise LiveUpError(f"{name} runs PostgreSQL {u['new']} already")
    node, primary = cluster.node(name), cluster.primary_node
    fl = _Flow(cluster, save, "standby", u["new"])
    fl.node = node
    fl.plan.node, fl.plan.host = node.name, node.host
    new, old = u["new"], u["old"]

    def mark(**values) -> None:
        def change(cl: Cluster) -> None:
            all_ = dict(cl.upgrade.get("standbys") or {})
            all_[name] = {**all_.get(name, {}), **values}
            cl.upgrade = {**cl.upgrade, "standbys": all_}
        fl.cluster = save(change) or fl.cluster

    def room() -> str:
        free = int(_kv(_run(node, "\n".join(_facts_script(
            Node(name=name, host=node.host, port=node.port), c.get("old_bind") or "/var/lib", "/", None
        ).splitlines())).out).get("free") or 0)
        need = perf.run_super(primary, "template1", "SELECT sum(pg_database_size(oid))::bigint "
                              "FROM pg_database;")
        if free < int(need) * 1.1 + GB:
            raise LiveUpError(f"{name} has {_human(free)} free and needs "
                              f"{_human(int(need) * 1.1 + GB)} for a second copy")
        return f"{_human(free)} is free"
    fl.step("check the space", "the old copy stays until you remove it, so both have to fit",
            room, changes=False)
    if node.is_service:
        def pull() -> str:
            c["target"] = recreate.target_of(_pull(node, c["image"], new))
            mark(target=c["target"])
            return f"{c['image']} is here"
        fl.step(f"get PostgreSQL {new}", f"download the image {c['image']}", pull)
    else:
        fl.step(f"get PostgreSQL {new}", f"install version {new} next to {old}",
                lambda: _install(node, new, old))

    def build() -> str:
        q = shlex.quote
        if c.get("state") != "stopped":
            _run(node, sh.script(c, sh.MAKE_DIR, sh.STANDBY_STOP), timeout=180)
            mark(state="stopped")
        slot = _run(node, f"cat {q(c['dir'] + '/slot')}").out.strip()
        if slot:
            if not re.fullmatch(r"[a-z0-9_]{1,63}", slot):
                raise LiveUpError(f"unexpected slot name {slot[:60]!r}")
            perf.run_super(primary, "template1", (
                f"SELECT pg_create_physical_replication_slot('{slot}') WHERE NOT EXISTS "
                f"(SELECT 1 FROM pg_replication_slots WHERE slot_name = '{slot}');"))
        # It may not allow less than the primary does.
        extra: dict = {"FLOOR": perf.run_super(primary, "template1", (
            "SELECT name || ' ' || setting FROM pg_settings WHERE name IN ("
            + ", ".join(f"'{x}'" for x in AT_LEAST) + ");"))}
        parts: tuple[str, ...] = (sh.SLOT, sh.PORTED, sh.STANDBY_HOST)
        if node.is_service:
            raw = _run(node, f"cat {q(c['dir'] + '/inspect.json')}").out
            inspect = json.loads(raw)[0]
            old_image = json.loads(_run(node, f"docker image inspect {q(inspect['Image'])}").out)[0]
            service = {}
            if node.runtime_kind == "swarm":
                service = json.loads(_run(node, f"docker service inspect {q(node.service)}").out)[0]
            extra |= _replacement(node, c, inspect, old_image, service)
            mode = (inspect.get("HostConfig") or {}).get("NetworkMode") or "bridge"
            extra["NET"] = "host" if node.runtime_kind == "swarm" else (
                "bridge" if mode == "default" else mode)
            parts = (sh.SLOT, sh.PORTED, *_swap_parts(c), sh.STANDBY_DOCKER)
        return _last(_watch(node, c, sh.script(c, *parts, **extra), fl.plan).out)
    fl.step("copy everything", f"a fresh copy of {primary.name}, started as a standby. Its old "
            "copy stays, stopped", build)

    def follow() -> str:
        # Ask the standby itself: a server built elsewhere can follow under
        # any name, and the others may still wait to be rebuilt.
        for _ in range(45):
            try:
                got = perf.run_super(node, "template1", (
                    "SELECT current_setting('server_version_num')::int / 10000 || ' ' || "
                    "pg_is_in_recovery() || ' ' || EXISTS (SELECT 1 FROM pg_stat_wal_receiver "
                    "WHERE status = 'streaming');"), timeout=15).split()
            except (t.SQLError, t.SSHError):
                got = []
            if got == [str(new), "true", "true"]:
                break
            time.sleep(2)
        else:
            raise LiveUpError(f"{name} runs, but does not follow {primary.name} yet"
                              + (f" (it says {' '.join(got)})" if got else "")
                              + ". Try again in a moment")
        mark(state="new")

        def change(cl: Cluster) -> None:
            cl.fenced = [x for x in cl.fenced or [] if x != name]
        fl.cluster = save(change) or fl.cluster
        return f"{name} follows {primary.name}"
    fl.step("check that it follows", "changes arrive from the primary", follow, changes=False)
    _pooler_step(fl)
    return fl.plan


def plan_finish(cluster: Cluster, save) -> pv.Plan:
    u = dict(_expect(cluster, "switched"))
    waiting = [n for n, c in (u.get("standbys") or {}).items()
               if c.get("state") != "new" and cluster.has_node(n)]
    if waiting:
        raise LiveUpError(f"rebuild {', '.join(waiting)} first, or remove it from the cluster")
    fl = _Flow(cluster, save, "upgrade", u["new"])
    todo = [(cluster.node(u["node"]), u)] + [
        (cluster.node(n), c) for n, c in (u.get("standbys") or {}).items() if cluster.has_node(n)]
    for node, ctx in todo:
        part = sh.FINISH_HOST if ctx["runtime"] == "host" else sh.FINISH_DOCKER
        fl.step(f"clean up {node.name}", f"delete the stopped PostgreSQL {u['old']} copy",
                lambda node=node, ctx=ctx, part=part: _last(
                    _run(node, sh.script(ctx, part), timeout=600).out))
    fl.step("done", "the upgrade is complete",
            lambda: (save(lambda c: setattr(c, "upgrade", {})), "nothing is left over")[1])
    fl.plan.warnings.append(f"after this you can not go back to PostgreSQL {u['old']}. Do it "
                            "when your applications have worked well for a few days")
    if not (cluster.backup or {}).get("enabled"):
        fl.plan.warnings.append("make sure there is a backup of the new version first")
    return fl.plan


ACTIONS = {"prepare": "start the upgrade", "switch": "switch over", "back": "go back",
           "cancel": "clean up", "standby": "rebuild a standby", "finish": "remove the old copy",
           "resume": "carry on"}


def plan(cluster: Cluster, act: str, data: dict, save) -> tuple[pv.Plan, str | None]:
    """The plan for one action, and the word to type for it."""
    p, word = _plan(cluster, act, data, save)
    p.warnings = [w[:1].upper() + w[1:] for w in p.warnings]
    return p, word


def _plan(cluster: Cluster, act: str, data: dict, save) -> tuple[pv.Plan, str | None]:
    if act == "prepare":
        to = data.get("to")
        if not str(to or "").isdigit():
            raise LiveUpError("choose the version to upgrade to")
        p = plan_prepare(cluster, int(to), data.get("method") or None,
                         data.get("image") or None, save)
        restart = any(s.name == "restart once" for s in p.steps)
        return p, cluster.primary if restart else None
    if act == "switch":
        return plan_switch(cluster, save), cluster.primary
    if act == "back":
        return plan_back(cluster, save), cluster.primary
    if act == "cancel":
        return plan_cancel(cluster, save), (
            cluster.primary if state(cluster).get("phase") == "returned" else None)
    if act == "standby":
        name = str(data.get("name") or "")
        return plan_standby(cluster, name, save), None
    if act == "finish":
        return plan_finish(cluster, save), cluster.primary
    if act == "resume":
        return plan_resume(cluster, save), None
    raise LiveUpError("ask for one of " + ", ".join(ACTIONS))


def view(cluster: Cluster) -> dict:
    """For the page: where it stands, without asking a server."""
    u = state(cluster)
    out = {"versions": list(pv.SUPPORTED_VERSIONS), "primary": cluster.primary or None,
           "version": cluster.pg_version, "upgrade": None}
    if u:
        keep = ("node", "old", "new", "method", "phase", "runtime", "image", "started",
                "ready_at", "result", "retired", "old_volume", "old_bind", "managed_by", "dir",
                "service", "copying", "going")
        waiting = u.get("standbys") or (
            {} if u.get("phase") in ("switched", "returned") else
            {n.name: {"state": "old"} for n in _others(cluster, u["node"])})
        out["upgrade"] = {k: u.get(k) for k in keep} | {
            "standbys": {n: c.get("state") for n, c in waiting.items()
                         if cluster.has_node(n)}}
        # What each Compose file, or Dokploy, has to say from now on.
        out["upgrade"]["snippets"] = [
            {"node": n, "by": c["managed_by"], "service": c["service"],
             "text": recreate.snippet(c["image"], c.get("bind") or c["volume"], c["target"],
                                      bool(c.get("bind")))}
            for n, c in [(u["node"], u), *(u.get("standbys") or {}).items()]
            if c.get("managed_by") and c.get("target") and cluster.has_node(n)
            and (c is u or c.get("state") == "new")]
    return out
