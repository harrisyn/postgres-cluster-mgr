"""Per-server status: disk, memory, the PostgreSQL state and the logs.

Everything here is collected over the existing SSH transport, so it
needs the same key an ordinary connection would use. It is read-only:
nothing in this module can change the cluster.

**How the log is found on a node** follows how PostgreSQL runs there,
which is looked up on the server each time (`runtimes.look`):

1. in a container → the file PostgreSQL keeps inside it if it keeps
   one, `docker logs --tail N <container>` otherwise. When that cannot
   be read the reason is given; the server's own journal is not a
   stand-in for it;
2. on the server → the file PostgreSQL itself reports,
   `pg_current_logfile()`, then the one `pg_lsclusters` names, read
   with `tail -n N`;
3. otherwise the systemd journal, `journalctl -u postgresql -n N`.

At most `MAX_LOG_LINES` lines are **shown**, each one is truncated, and
anything that looks like a credential is redacted before it leaves
the process. More is *read* than is shown - `LOG_FETCH_LINES` - so
that a private key which starts above the window can still be
recognised, and removed, as a whole.
"""
from __future__ import annotations

import re
import shlex
import time

from . import runtimes
from . import transport as t
from .config import Cluster, Node
from .transport import _key_for

MAX_LOG_LINES = 60
# How much of the log is read before it is redacted. The console shows
# `MAX_LOG_LINES` of it, but a private key that starts *above* that
# window is still a private key: the text above the window has to be
# read for the block to be recognised, and removed, as a whole.
LOG_FETCH_LINES = 1000
MAX_LINE_LENGTH = 400

# Anything that looks like a credential is replaced before a log line
# is shown in the console.
#
# The private key patterns have to span lines: a PEM block is written
# over several lines, so a pattern that needs the BEGIN and the END in
# the same string never matches it. The second pattern catches a block
# whose END is missing - a truncated log - by dropping everything from
# the BEGIN onwards.
#
# The markers are matched without regard to their case: a tool that
# writes `-----begin openssh private key-----` is still writing a
# private key.
#
# The second pattern is greedy on purpose. A block whose END is
# missing has no end that can be found, so everything from the BEGIN
# onwards is dropped - including the log lines that came after it.
# That is a lot of log to lose over one truncated key, and it is the
# safe way round: a key that is not shown is better than a key that is.
_REDACTIONS = (
    (re.compile(r"(?i)(password\s*=\s*)\S+"), r"\1***"),
    (re.compile(r"(?i)(PGPASSWORD\s*=\s*)\S+"), r"\1***"),
    (re.compile(r"(?i)(secret\s*=\s*)\S+"), r"\1***"),
    (re.compile(r"(?i)(token\s*=\s*)\S+"), r"\1***"),
    (re.compile(r"(?i)(://[^:/\s]+:)[^@\s]+(@)"), r"\1***\2"),
    (re.compile(r"(?i)\bmd5[0-9a-f]{32}\b"), "md5***"),
    (re.compile(r"(?i)\bsha256[0-9a-f]{40,}\b"), "sha256***"),
    # The private key patterns come before the catch-all below: a PEM
    # block has to be removed whole, or its body is left behind.
    (re.compile(r"(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?"
                r"-----END [A-Z ]*PRIVATE KEY-----"), "*** private key ***"),
    (re.compile(r"(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*"),
     "*** private key ***"),
    (re.compile(r"(?i)\bkey\s*=\s*\S{16,}"), "key=***"),
)


def redact_log(text: str) -> str:
    """Remove anything that looks like a credential from a log text.

    The text is redacted as a whole, so a private key that spans
    several lines is caught. It is the caller's job to keep the lines
    apart afterwards.
    """
    if not text:
        return ""
    out = str(text)
    for pattern, replacement in _REDACTIONS:
        out = pattern.sub(replacement, out)
    return out


def _out_of_time(deadline: float | None) -> bool:
    """Has the collection's deadline passed?"""
    return deadline is not None and time.monotonic() >= deadline


def _reason(deadline: float | None, message: str) -> str:
    """The reason a piece of the status is missing."""
    if _out_of_time(deadline):
        return "the collection ran out of time"
    return message


def _run(node: Node, command: str, timeout: int = 25,
         deadline: float | None = None) -> tuple[bool, str]:
    """Run a command on a node. Returns (ok, output).

    The command never runs past the collection's deadline, so one slow
    node cannot hold the whole answer up.
    """
    limit = timeout
    if deadline is not None:
        left = deadline - time.monotonic()
        if left <= 0:
            return False, ""
        limit = max(1, min(timeout, int(left)))
    try:
        res = t.ssh_exec(
            node.host, command, user=node.ssh_user,
            key=_key_for(node), timeout=limit, check=False,
        )
    except Exception:  # noqa: BLE001
        return False, ""
    return res.ok, (res.stdout or res.stderr or "")


def disk_usage(node: Node, deadline: float | None = None) -> dict:
    """How full is the node's filesystem?"""
    ok, out = _run(node, "df -Pk / | tail -1", deadline=deadline)
    if not ok or not out.strip():
        return {"available": False,
                "reason": _reason(deadline, "df did not answer")}
    parts = out.strip().splitlines()[-1].split()
    if len(parts) < 6:
        return {"available": False, "reason": "df answered unexpectedly"}
    try:
        total = int(parts[1])
        used = int(parts[2])
        free = int(parts[3])
        percent = parts[4].rstrip("%")
    except (ValueError, IndexError):
        return {"available": False, "reason": "df answered unexpectedly"}
    return {
        "available": True,
        "total_kb": total,
        "used_kb": used,
        "free_kb": free,
        "percent": int(percent) if percent.isdigit() else None,
        "mount": parts[-1],
    }


def memory_usage(node: Node, deadline: float | None = None) -> dict:
    """How much memory is the node using?"""
    ok, out = _run(node, "awk '/^MemTotal/ {t=$2} /^MemAvailable/ {a=$2} "
                           "END {print t, a}' /proc/meminfo",
                   deadline=deadline)
    if not ok or not out.strip():
        return {"available": False,
                "reason": _reason(deadline, "/proc/meminfo did not answer")}
    parts = out.strip().split()
    try:
        total = int(parts[0])
        available = int(parts[1])
    except (ValueError, IndexError):
        return {"available": False, "reason": "/proc/meminfo answered "
                                              "unexpectedly"}
    used = max(total - available, 0)
    return {
        "available": True,
        "total_kb": total,
        "used_kb": used,
        "available_kb": available,
        "percent": int(used * 100 / total) if total else None,
    }


def postgres_running(node: Node, deadline: float | None = None,
                     answered: bool = False) -> dict:
    """Is PostgreSQL running on the node, and in what?

    `answered`: the database has just answered a query, which settles
    that it runs whatever the server says about processes and containers.
    """
    limit = 25
    if deadline is not None:
        limit = max(1, min(limit, int(deadline - time.monotonic())))
    try:
        if _out_of_time(deadline):
            raise t.SSHError("")
        place = runtimes.look(node, timeout=limit)
    except Exception as exc:  # noqa: BLE001
        why = str(exc)[:200] or "the server did not answer"
        return {"available": False, "running": True if answered else None,
                "reason": _reason(deadline, why),
                "place": runtimes.recorded(node) | {
                    "problem": _reason(deadline, why)}}
    return {"available": True, "running": True if answered else place["running"],
            "container": place["container"], "place": place}


def log_file(node: Node, deadline: float | None = None) -> str | None:
    """The file PostgreSQL writes its log to, if it says."""
    timeout = 10
    if deadline is not None:
        left = deadline - time.monotonic()
        if left <= 0:
            return None
        timeout = max(1, min(timeout, int(left)))
    try:
        from . import transport as transport_mod

        # Asked only when the login may call it: the monitoring role
        # usually may not, and a refused call is an ERROR line in the
        # server's own log on every refresh.
        path = transport_mod.scalar(
            node.dsn(),
            "SELECT CASE WHEN has_function_privilege('pg_current_logfile()', "
            "'EXECUTE') THEN pg_current_logfile() END", timeout=timeout)
    except Exception:  # noqa: BLE001
        return None
    path = (path or "").strip()
    return path or None


# Prints the log of a container: the file PostgreSQL writes inside it when
# it keeps its own, what the container prints otherwise. The first line
# names the file, or is empty.
CONTAINER_LOGFILE = (
    "sh -c 'cd \"$PGDATA\" 2>/dev/null && [ -s current_logfiles ] && "
    "f=$(head -n 1 current_logfiles | cut -d\" \" -f2-) && "
    "[ -r \"$f\" ] && readlink -f \"$f\"'")


def _container_log(place: dict, fetch: int) -> str:
    d, c = place["docker"], shlex.quote(place["container"])
    return (f"f=$({d} exec {c} {CONTAINER_LOGFILE} 2>/dev/null | head -n 1); "
            'printf "%s\\n" "$f"; if [ -n "$f" ]; then '
            f'{d} exec {c} tail -n {fetch} "$f"; '
            f"else {d} logs --tail {fetch} {c}; fi 2>&1")


def recent_log(node: Node, limit: int = MAX_LOG_LINES,
               deadline: float | None = None, place: dict | None = None) -> dict:
    """The last few lines of the PostgreSQL log.

    The log is read, never written. Whatever it contains is redacted
    before it is shown.

    More is read than is shown. A private key that starts above the
    window the console displays is still a private key, and the block
    can only be recognised - and removed as a whole - if the text
    above the window was read too.
    """
    source = None
    lines: list[str] = []
    fetch = max(LOG_FETCH_LINES, limit)

    place = place or runtimes.last(node)
    if place["kind"] != "host":
        # Never the server's own journal: it knows nothing of a container,
        # and an empty box says less than the reason does.
        if place["container"]:
            ok, out = _run(node, _container_log(place, fetch), deadline=deadline)
            path, _, out = out.partition("\n")
            source = (f"{path} in {place['container']}" if path
                      else f"docker logs {place['container']}")
        elif place["service"] and place["elsewhere"]:
            source = f"docker service logs {place['service']}"
            ok, out = _run(node, f"timeout 15 {place['docker']} service logs --raw "
                                 f"--tail {fetch} {shlex.quote(place['service'])} 2>&1",
                           deadline=deadline)
        else:
            ok, out = False, place["problem"]
        if not ok:
            why = redact_log(out).strip().splitlines()
            return {"available": False, "source": source, "lines": [],
                    "reason": _reason(deadline, why[-1][:MAX_LINE_LENGTH] if why
                                      else "docker did not give the log")}
        lines = out.splitlines()
    else:
        for path in (log_file(node, deadline=deadline), place["logfile"]):
            if not path or source:
                continue
            # The path comes from the server, so it is quoted before it
            # reaches the remote shell.
            ok, out = _run(node, f"tail -n {fetch} {shlex.quote(path)}",
                           deadline=deadline)
            if ok:
                source = path
                lines = out.splitlines()
    if source is None:
        ok, out = _run(node, f"journalctl -u postgresql -n {fetch} "
                             "--no-pager -o cat", deadline=deadline)
        if ok:
            source = "journalctl -u postgresql"
            lines = out.splitlines()

    if source is None:
        return {"available": False, "source": None, "lines": [],
                "reason": "the log could not be located on this node"}

    # The whole block is redacted before it is cut to the window: a
    # private key spans several lines, and a redaction that works on
    # one line at a time can never catch it. Cutting first would hide
    # the BEGIN marker of a block that starts above the window, and
    # the body of the key would be shown.
    text = redact_log("\n".join(lines))
    cleaned = []
    for line in text.split("\n")[-limit:]:
        line = line.rstrip()
        if len(line) > MAX_LINE_LENGTH:
            line = line[:MAX_LINE_LENGTH] + " …"
        cleaned.append(line)
    if not any(cleaned):
        return {"available": True, "source": source, "lines": [],
                "reason": "there is nothing in it"}
    return {"available": True, "source": source, "lines": cleaned}


def _unreached(node: Node, reason: str, timed_out: bool = False) -> dict:
    """The status of a node that was not asked."""
    return {
        "name": node.name,
        "host": node.host,
        "reachable": False,
        "reason": reason,
        "timed_out": timed_out,
        "disk": {"available": False, "reason": "the node was not reached"},
        "memory": {"available": False, "reason": "the node was not reached"},
        "postgres": {"available": False, "running": None,
                     "reason": "the node was not reached"},
        "log": {"available": False, "source": None, "lines": [],
                "reason": "the node was not reached"},
    }


def server_status(node: Node, sql: dict | None = None,
                  deadline: float | None = None) -> dict:
    """Everything the console shows about one node.

    `deadline` is the moment the collection has to be finished by. No
    command is started after it, and a command that is already running
    is given the time that is left.
    """
    out = _unreached(node, "the node was not reached")
    if _out_of_time(deadline):
        out = _unreached(
            node,
            "the collection ran out of time before this node was reached",
            timed_out=True,
        )
        return out
    try:
        key = _key_for(node)
    except Exception as exc:  # noqa: BLE001
        out["reason"] = str(exc)
        return out

    probe_timeout = 8
    if deadline is not None:
        left = deadline - time.monotonic()
        if left <= 0:
            out["reason"] = ("the collection ran out of time before this "
                             "node was reached")
            return out
        probe_timeout = max(1, min(probe_timeout, int(left)))
    try:
        reachable = t.ssh_reachable(node.host, user=node.ssh_user, key=key,
                                    timeout=probe_timeout)
    except Exception:  # noqa: BLE001
        reachable = False
    out["reachable"] = reachable
    if not reachable:
        out["reason"] = (
            "the node could not be reached over SSH with the key this "
            "instance holds for it"
        )
        return out

    out["disk"] = disk_usage(node, deadline=deadline)
    out["memory"] = memory_usage(node, deadline=deadline)
    answered = bool(sql) and sql.get("in_recovery") is not None
    out["postgres"] = postgres_running(node, deadline=deadline, answered=answered)
    out["log"] = recent_log(node, deadline=deadline, place=out["postgres"]["place"])
    if sql:
        out["postgres"].update({
            "version": sql.get("version"),
            "in_recovery": sql.get("in_recovery"),
            "read_only": sql.get("read_only"),
            "lag_bytes": sql.get("lag_bytes"),
            "lag_seconds": sql.get("lag_seconds"),
        })
    return out


def collect(cluster: Cluster, sql_by_node: dict | None = None,
            deadline: float | None = None) -> list[dict]:
    """The status of every node in the cluster.

    The whole collection has a deadline. A node that is not reached
    before it says so, rather than holding the answer up.
    """
    sql_by_node = sql_by_node or {}
    out = []
    for node in cluster.nodes:
        if _out_of_time(deadline):
            out.append(_unreached(
                node,
                "the collection ran out of time before this node was "
                "reached",
                timed_out=True,
            ))
            continue
        out.append(server_status(node, sql_by_node.get(node.name),
                                 deadline=deadline))
    return out
