"""Per-server status: disk, memory, the PostgreSQL state and the logs.

Everything here is collected over the existing SSH transport, so it
needs the same key an ordinary connection would use. It is read-only:
nothing in this module can change the cluster.

**How the log is found on a node**, in this order:

1. a node that runs PostgreSQL in a container (`service:` in
   `cluster.yaml`) → `docker logs --tail N <container>`;
2. otherwise the file PostgreSQL itself reports, `pg_current_logfile()`,
   read with `tail -n N`;
3. otherwise the systemd journal, `journalctl -u postgresql -n N`.

At most `MAX_LOG_LINES` lines are read, each one is truncated, and
anything that looks like a credential is redacted before it leaves
the process.
"""
from __future__ import annotations

import re

from . import transport as t
from .config import Cluster, Node
from .transport import _key_for

MAX_LOG_LINES = 60
MAX_LINE_LENGTH = 400

# Anything that looks like a credential is replaced before a log line
# is shown in the console.
_REDACTIONS = (
    (re.compile(r"(?i)(password\s*=\s*)\S+"), r"\1***"),
    (re.compile(r"(?i)(PGPASSWORD\s*=\s*)\S+"), r"\1***"),
    (re.compile(r"(?i)(secret\s*=\s*)\S+"), r"\1***"),
    (re.compile(r"(?i)(token\s*=\s*)\S+"), r"\1***"),
    (re.compile(r"(?i)(://[^:/\s]+:)[^@\s]+(@)"), r"\1***\2"),
    (re.compile(r"(?i)\bmd5[0-9a-f]{32}\b"), "md5***"),
    (re.compile(r"(?i)\bsha256[0-9a-f]{40,}\b"), "sha256***"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?"
                r"-----END [A-Z ]*PRIVATE KEY-----"), "*** private key ***"),
    (re.compile(r"(?i)\bkey\s*=\s*\S{16,}"), "key=***"),
)


def redact_log(text: str) -> str:
    """Remove anything that looks like a credential from a log line."""
    if not text:
        return ""
    out = str(text)
    for pattern, replacement in _REDACTIONS:
        out = pattern.sub(replacement, out)
    return out


def _run(node: Node, command: str, timeout: int = 25) -> tuple[bool, str]:
    """Run a command on a node. Returns (ok, output)."""
    try:
        res = t.ssh_exec(
            node.host, command, user=node.ssh_user,
            key=_key_for(node), timeout=timeout, check=False,
        )
    except Exception:  # noqa: BLE001
        return False, ""
    return res.ok, (res.stdout or res.stderr or "")


def disk_usage(node: Node) -> dict:
    """How full is the node's filesystem?"""
    ok, out = _run(node, "df -Pk / | tail -1")
    if not ok or not out.strip():
        return {"available": False, "reason": "df did not answer"}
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


def memory_usage(node: Node) -> dict:
    """How much memory is the node using?"""
    ok, out = _run(node, "awk '/^MemTotal/ {t=$2} /^MemAvailable/ {a=$2} "
                           "END {print t, a}' /proc/meminfo")
    if not ok or not out.strip():
        return {"available": False, "reason": "/proc/meminfo did not answer"}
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


def postgres_running(node: Node) -> dict:
    """Is PostgreSQL running on the node?

    A containerised node is asked about its service; a host install
    is asked about its processes.
    """
    if node.is_service:
        ok, out = _run(node,
                       "docker ps --filter "
                       f"label=com.docker.swarm.service.name={node.service} "
                       "--format '{{.Names}}' | head -1")
        if not ok:
            return {"available": False, "reason": "docker did not answer",
                    "running": None}
        running = bool(out.strip())
        container = out.strip() or None
        return {"available": True, "running": running,
                "container": container}
    ok, out = _run(node, "pgrep -x postgres > /dev/null && echo running "
                         "|| echo stopped")
    if not ok:
        return {"available": False, "reason": "pgrep did not answer",
                "running": None}
    return {"available": True, "running": out.strip() == "running",
            "container": None}


def log_file(node: Node) -> str | None:
    """The file PostgreSQL writes its log to, if it says."""
    try:
        from . import transport as transport_mod

        path = transport_mod.scalar(node.dsn(),
                                    "SELECT pg_current_logfile()", timeout=10)
    except Exception:  # noqa: BLE001
        return None
    path = (path or "").strip()
    return path or None


def recent_log(node: Node, limit: int = MAX_LOG_LINES) -> dict:
    """The last few lines of the PostgreSQL log.

    The log is read, never written. Whatever it contains is redacted
    before it is shown.
    """
    source = None
    lines: list[str] = []

    if node.is_service:
        ok, out = _run(node, "docker ps --filter "
                              f"label=com.docker.swarm.service.name="
                              f"{node.service} --format '{{{{.Names}}}}' "
                              "| head -1")
        container = out.strip() if ok else ""
        if container:
            ok, out = _run(node, f"docker logs --tail {limit} {container} "
                                 "2>&1")
            if ok:
                source = f"docker logs {container}"
                lines = out.splitlines()
    if source is None:
        path = log_file(node)
        if path:
            ok, out = _run(node, f"tail -n {limit} {path}")
            if ok:
                source = path
                lines = out.splitlines()
    if source is None:
        ok, out = _run(node, f"journalctl -u postgresql -n {limit} "
                             "--no-pager -o cat")
        if ok:
            source = "journalctl -u postgresql"
            lines = out.splitlines()

    if source is None:
        return {"available": False, "source": None, "lines": [],
                "reason": "the log could not be located on this node"}

    cleaned = []
    for line in lines[-limit:]:
        line = line.rstrip()
        if len(line) > MAX_LINE_LENGTH:
            line = line[:MAX_LINE_LENGTH] + " …"
        cleaned.append(redact_log(line))
    return {"available": True, "source": source, "lines": cleaned}


def server_status(node: Node, sql: dict | None = None) -> dict:
    """Everything the console shows about one node."""
    out = {
        "name": node.name,
        "host": node.host,
        "reachable": False,
        "reason": None,
        "disk": {"available": False, "reason": "the node was not reached"},
        "memory": {"available": False, "reason": "the node was not reached"},
        "postgres": {"available": False, "running": None,
                     "reason": "the node was not reached"},
        "log": {"available": False, "source": None, "lines": [],
                "reason": "the node was not reached"},
    }
    try:
        key = _key_for(node)
    except Exception as exc:  # noqa: BLE001
        out["reason"] = str(exc)
        return out

    try:
        reachable = t.ssh_reachable(node.host, user=node.ssh_user, key=key,
                                    timeout=8)
    except Exception:  # noqa: BLE001
        reachable = False
    out["reachable"] = reachable
    if not reachable:
        out["reason"] = (
            "the node could not be reached over SSH with the key this "
            "instance holds for it"
        )
        return out

    out["disk"] = disk_usage(node)
    out["memory"] = memory_usage(node)
    out["postgres"] = postgres_running(node)
    out["log"] = recent_log(node)
    if sql:
        out["postgres"].update({
            "version": sql.get("version"),
            "in_recovery": sql.get("in_recovery"),
            "read_only": sql.get("read_only"),
            "lag_bytes": sql.get("lag_bytes"),
            "lag_seconds": sql.get("lag_seconds"),
        })
    return out


def collect(cluster: Cluster, sql_by_node: dict | None = None) -> list[dict]:
    """The status of every node in the cluster."""
    sql_by_node = sql_by_node or {}
    return [server_status(n, sql_by_node.get(n.name)) for n in cluster.nodes]
