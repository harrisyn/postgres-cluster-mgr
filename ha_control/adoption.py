"""Finish adopting a cluster that already existed.

`Keep everything as it is` takes a cluster on without touching a server. It
can then be watched and switched, but not everything works yet: a read copy
needs certificates it can check, a rule in pg_hba.conf and logical decoding.

`checks` looks at what is there and says, one by one, what is already right
and what is missing. Everything that is missing is a fix (`fixes.py`), run on
its own or all together, and none of them takes anything away: the cluster's
own access rules, logins and replication stay as they are, so a standby that
somebody else set up keeps streaming.
"""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor

from . import accessrules
from . import fixes
from . import logical
from . import perf
from . import pki
from . import provision as pv
from . import runtimes
from . import transport as t
from .config import Cluster, Node

ROOM = 3            # free slots and senders to have in hand
_NAMES = ("wal_level", "wal_log_hints", "data_checksums",
          "max_replication_slots", "max_wal_senders")


def applies(cluster: Cluster) -> bool:
    return bool(not cluster.is_empty and cluster.setup.get("adopted")
                and not cluster.hardened)


# -- what is missing --------------------------------------------------------

def _wanted(cluster: Cluster) -> dict[str, str]:
    """The settings the primary needs that it does not have."""
    p = cluster.primary_node
    now = fixes._settings(p, _NAMES)  # noqa: SLF001
    used = perf._rows(p, "SELECT (SELECT count(*) FROM pg_replication_slots) AS slots, "  # noqa: SLF001
                      "(SELECT count(*) FROM pg_stat_replication) AS senders", limit=8)[0]
    want = {}
    if now["wal_level"]["setting"] != "logical":
        want["wal_level"] = "logical"
    if "on" not in (now["wal_log_hints"]["setting"], now["data_checksums"]["setting"]):
        want["wal_log_hints"] = "on"
    for name, n in (("max_replication_slots", used["slots"]),
                    ("max_wal_senders", used["senders"])):
        if int(now[name]["setting"]) - n < ROOM:
            want[name] = str(n + 10)
    return want


_WHY = {
    "wal_level": "logical decoding, which read copies are fed by",
    "wal_log_hints": "a quick rejoin after a switch",
    "max_replication_slots": "room for more copies",
    "max_wal_senders": "room for more copies",
}


def missing(cluster: Cluster) -> list[str]:
    """What still stands in the way of a read copy, in a few words each."""
    out = []
    if cluster.sslmode != "verify-full" or not pki.CA().exists():
        out.append("certificates")
    if not accessrules.allowed(cluster):
        out.append("access rules")
    if logical._wal_level(cluster.primary_node) != "logical":  # noqa: SLF001
        out.append("logical decoding")
    return out


def checks(cluster: Cluster) -> list[dict]:
    """Every part of a full adoption, and whether it is there.

    Asked of the servers each time, never remembered: the page reads this
    right after a fix, and has to see what the fix did. The servers are
    asked all at once, so that it does not have to wait for it either.
    """
    with ThreadPoolExecutor(max_workers=12) as pool:
        return _checks(cluster, pool)


def _checks(cluster: Cluster, pool: ThreadPoolExecutor) -> list[dict]:
    out: list[dict] = []
    wanted: list[tuple[dict, str, str]] = []

    def add(cid: str, title: str, ok: bool, detail: str, fix: str | None = None,
            label: str = "", restart: bool = False, link: dict | None = None) -> None:
        row = {"id": cid, "title": title, "state": "ok" if ok else "todo",
               "detail": detail, "restart": restart}
        if not ok and fix:
            wanted.append((row, fix, label))
        if not ok and link:
            row["link"] = link
        out.append(row)

    def offer(job: tuple[dict, str, str]) -> None:
        row, fix, label = job
        try:
            fixes.plan(cluster, fix)
            row["fix"] = {"id": fix, "label": label}
        except (fixes.FixError, t.SQLError, t.SSHError, pki.PKIError) as exc:
            row |= {"state": "blocked",
                    "detail": f"{row['detail']} It can't be done yet: {exc}."}

    nodes = fixes._nodes(cluster)  # noqa: SLF001
    names = " and ".join(n.name for n in nodes)
    ca = pki.CA()
    allowed = accessrules.allowed(cluster)
    ssh = {n.name: pool.submit(perf._ssh_ok, n) for n in nodes}  # noqa: SLF001
    runs = {n.name: pool.submit(runtimes.find, n) for n in nodes}
    proven = {n.name: pool.submit(fixes._verifies, n, str(ca.cert_path))  # noqa: SLF001
              for n in nodes} if ca.exists() else {}
    block = pool.submit(accessrules.present, cluster.primary_node) if allowed else None
    settings = pool.submit(_wanted, cluster)
    shut = [name for name, f in ssh.items() if not f.result()]
    add("servers", "Access to the servers", not shut,
        f"This console can sign in to {names}." if not shut else
        f"This console cannot sign in to {' and '.join(shut)} over SSH, which every "
        "step below needs.",
        link={"href": "#/architecture", "label": "Connect it"})

    for n in nodes:
        found = None if n.name in shut else runs[n.name].result()
        if found:
            add(f"runtime-{n.name}", f"How PostgreSQL runs on {n.name}", False,
                f"It runs in {runtimes.words(found)}, which is not recorded here yet.",
                f"runtime-{n.name}", "Correct it")

    left = [n.name for n in nodes
            if n.name not in proven or proven[n.name].result() is not None]
    done = cluster.sslmode == "verify-full" and not left
    add("certificates", "Certificates that can be checked", done,
        "Every server proves who it is, and this console checks it." if done else
        (f"{' and '.join(left)} {'need' if len(left) > 1 else 'needs'} a "
         "certificate a read copy can check. " if left else
         "This console does not check the certificates yet. ")
        + "It is swapped with a reload, and taken back if it does not work.",
        "adopt-certificates", "Set up certificates")

    # What was allowed once can be gone: a file is easily replaced by hand.
    gone = block is not None and cluster.primary not in shut and block.result() is False
    done = allowed and not gone
    add("access", "Rules of our own in pg_hba.conf", done,
        "Your rules stay as they are. Ours are in one marked block at the top."
        if done else
        f"Our marked block is no longer in the file on {cluster.primary}. It can be "
        "put back at the top; every rule you have stays." if gone else
        "To let a read copy in, a rule has to be added. It goes in one marked block "
        "at the top; every rule you have stays.",
        "adopt-access", "Put it back" if gone else "Allow it")

    primary = cluster.primary_node
    try:
        want = settings.result()
    except t.SQLError as exc:
        add("settings", "Settings for copies", False,
            f"{primary.name} did not say how it is set up: {exc}")
        list(pool.map(offer, wanted))
        return out
    add("settings", "Settings for copies", not want,
        "Logical decoding is on, a server can rejoin quickly after a switch, and "
        "there is room for more copies." if not want else
        f"{primary.name} still needs "
        + "; ".join(f"{k} = {x} ({_WHY[k]})" for k, x in want.items()) + ".",
        "adopt-settings", "Turn them on", restart=True)
    list(pool.map(offer, wanted))
    return out


def view(cluster: Cluster) -> dict:
    if not applies(cluster):
        return {"applies": False, "checks": []}
    rows = checks(cluster)
    todo = [r for r in rows if r.get("fix")]
    return {"applies": True, "primary": cluster.primary, "checks": rows,
            "done": all(r["state"] == "ok" for r in rows),
            # One button for all of it, when nothing would stop it half way.
            "all": "adopt-all" if len(todo) > 1 and all(
                r["state"] == "ok" or r.get("fix") for r in rows) else None}


# -- the fixes --------------------------------------------------------------

def plan_access(cluster: Cluster, _fid: str = ""):
    from . import store as store_mod
    st = store_mod.get_store()
    if st is None:
        raise fixes.FixError("this needs the encrypted store (HA_CONTROL_STORE), to "
                             "remember that it is allowed")
    nodes = fixes._nodes(cluster)  # noqa: SLF001
    fixes._need_ssh(nodes)  # noqa: SLF001
    p = fixes._new(cluster, "own rules in pg_hba.conf")  # noqa: SLF001
    p.steps = perf.runtime_steps(nodes)
    # The primary first: on a standby the block only matters after a switch.
    for n in reversed(nodes):
        p.steps.append(pv.Step(
            f"our block on {n.name}",
            f"add an empty, marked block at the top of pg_hba.conf on {n.name} and "
            "reload; no restart. The file as it was is kept next to it",
            local=lambda n=n: _block(cluster, n)))

    def save() -> str:
        st.mutate(lambda c: c.setup.__setitem__("access", True))
        return "saved here"
    p.steps.append(pv.Step("remember it", "let this console keep that block up to date",
                           local=save))
    p.warnings.append("none of your own rules is changed or moved, now or later. The "
                      "block only ever holds rules for ha_logical, the login read "
                      "copies use")
    return p, None


def _block(cluster: Cluster, n: Node) -> str:
    try:
        return accessrules.sync(cluster, n)
    except t.SSHError as exc:
        if n.name == cluster.primary:
            raise
        # Its file may be fixed by whoever made the container.
        raise perf.Unfinished(f"{n.name} keeps its rules as they are: "
                              f"{perf._reason(exc)}") from exc  # noqa: SLF001


_STREAMING_SQL = ("SELECT count(*) FROM pg_stat_replication r WHERE state = 'streaming' "
                  "AND application_name <> 'pg_basebackup'")


def _streaming(primary: Node) -> int:
    r = t.try_query(primary.admin_dsn(), _STREAMING_SQL, timeout=8)
    return int(r.scalar() or 0) if r is not None else 0


def _wait_followers(primary: Node, before: int, wait: int = 60) -> str:
    end = time.time() + wait
    while (now := _streaming(primary)) < before:
        if time.time() > end:
            raise fixes.FixError(
                f"{before - now} of {before} replicas did not come back within {wait}s. "
                "The settings are in place; look at the replica's log")
        time.sleep(1)
    return f"all {before} streaming" if before > 1 else "streaming"


def plan_settings(cluster: Cluster, _fid: str = ""):
    primary = cluster.primary_node
    want = _wanted(cluster)
    if not want:
        raise fixes.FixError("this is already on; refresh the page")
    p = fixes._new(cluster, "settings for copies")  # noqa: SLF001
    todo: list[tuple[Node, dict]] = []
    for n in fixes._nodes(cluster):  # noqa: SLF001
        try:
            now = fixes._settings(n, tuple(want))  # noqa: SLF001
        except t.SQLError as exc:
            raise fixes.FixError(f"{n.name} does not answer") from exc
        # Never lower what a server has: a standby that allows less than its
        # primary does not start.
        mine = {k: x for k, x in want.items() if now[k]["setting"] != x
                and not (x.isdigit() and int(now[k]["setting"]) >= int(x))}
        fixed = [k for k in mine if now[k]["fixed"]]
        if fixed and (n.name == primary.name or "max_wal_senders" in fixed):
            raise fixes.FixError(
                f"{n.name} sets {', '.join(fixed)} on its container's start command, "
                "which wins over anything set from here. Change it there")
        if fixed:
            p.warnings.append(f"{n.name} sets {', '.join(fixed)} on its container's "
                              "start command, so that stays. It only matters if "
                              f"{n.name} becomes the primary")
        mine = {k: x for k, x in mine.items() if k not in fixed}
        if mine:
            todo.append((n, mine))
    fixes._need_ssh([n for n, _ in todo])  # noqa: SLF001
    p.steps = perf.runtime_steps([n for n, _ in todo])
    for n, mine in todo:
        p.steps.append(perf._configure_step(  # noqa: SLF001
            cluster, n, f"settings on {n.name}",
            "set " + ", ".join(f"{k} = {x}" for k, x in mine.items())
            + " and restart PostgreSQL there"
            + (" (a few seconds without the database)" if n.name == primary.name
               else " (it catches up by itself)")
            + ". If it does not start, the old settings are put back", mine, True))
    before = _streaming(primary)
    if before:
        p.steps.append(pv.Step(
            "replicas follow again", "wait until every replica that streams from "
            f"{primary.name} now is streaming again", changes=False,
            local=lambda: _wait_followers(primary, before)))
    p.warnings.append("applications lose their connection for a few seconds when "
                      f"{primary.name} restarts; pick a quiet moment")
    return p, primary.name


def plan_all(cluster: Cluster, _fid: str = ""):
    """Everything that is missing, the restart last."""
    p = fixes._new(cluster, "the cluster, fully adopted")  # noqa: SLF001
    confirm = None
    for row in checks(cluster):
        if row["state"] == "ok":
            continue
        if not row.get("fix"):
            raise fixes.FixError(f"{row['title']}: {row['detail']}")
        part, word = fixes.plan(cluster, row["fix"]["id"])
        have = {s.name for s in p.steps}
        p.steps += [s for s in part.steps if s.name not in have]
        p.warnings += [w for w in part.warnings if w not in p.warnings]
        confirm = confirm or word
    if not p.steps:
        raise fixes.FixError("everything is already in place; refresh the page")
    return p, confirm
