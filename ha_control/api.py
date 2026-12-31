"""The HTTP surface: the health endpoint, the status API and the UI.

Three kinds of endpoint live here:

- `/healthz` is **open**. The container healthcheck calls it, so it
  must answer `200` whatever the UI is doing.
- The static UI files are open. They hold no secrets - they are the
  login form and the stylesheet.
- Every **management** endpoint - the status, the switch plan, the
  switch itself, adding a replica - requires a signed-in session.
  Without a valid session they answer `401`, and if no credential is
  configured at all they answer `503`. They never fall back to
  anonymous access.

The session lives in an httpOnly cookie, so the browser never holds
the credential itself. Mutating calls also carry a CSRF token that is
bound to the session, so a page on another origin cannot drive the
control plane even if it can make the browser send the cookie.
"""
from __future__ import annotations

import hmac
import json
import math
import mimetypes
import os
import re
import threading
import time
import traceback
import urllib.parse
import uuid
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import auth as auth_mod
from . import bootstrap as bootstrap_mod
from . import config as cfg
from . import monitor as monitor_mod
from . import onboarding
from . import ops
from . import pki as pki_mod
from . import replicas
from . import replication
from . import logical as logical_mod
from . import credentials as creds_mod
from . import mesh as mesh_mod
from . import failover as failover_mod
from . import adoption as adoption_mod
from . import fixes as fixes_mod
from . import autofail as autofail_mod
from . import discover as discover_mod
from . import journey as journey_mod
from . import replfind as replfind_mod
from . import pgdog as pgdog_mod
from . import poolerfind
from . import pooltraffic
from . import topology as topology_mod
from . import security as security_mod
from . import serverstatus
from . import serveraccess as serveraccess_mod
from .api_access import AccessRoutes
from .api_backup import BackupRoutes
from .api_cloud import CloudRoutes
from .api_perf import PerfRoutes
from .api_upgrade import UpgradeRoutes
from . import backup as backup_mod
from . import cloud as cloud_mod
from . import cloudapi as cloudapi_mod
from . import removal as removal_mod
from . import syncrep
from . import vault as vault_mod
from . import history as history_mod
from . import perf as perf_mod
from . import settings as settings_mod
from . import sshkeys
from . import store as store_mod
from . import transport as transport_mod
from . import trends as trends_mod
from . import upgrade as upgrade_mod
from . import validate as _v
from .auth import AuthError, CsrfError, NotAuthenticated, NotConfigured
from .config import Node

PORT = int(os.environ.get("HA_CONTROL_API_PORT", "8080"))
STATIC_DIR = Path(__file__).parent / "static"
MAX_BODY_BYTES = 64 * 1024
SNAPSHOT_TTL = 5.0      # HA_CONTROL_STATUS_TTL, a setting
SERVER_TTL = 30.0       # HA_CONTROL_SERVER_TTL, a setting
# The whole per-server status has a deadline. Without one, a node that
# never answers holds the request open for as long as its commands
# take, and the operator gets nothing.
SERVER_TIMEOUT = 45.0   # HA_CONTROL_SERVER_TIMEOUT, a setting
SSH_PROBE_TTL = 60.0    # HA_CONTROL_SSH_PROBE_TTL, a setting


def _server_timeout() -> float:
    return settings_mod.number("HA_CONTROL_SERVER_TIMEOUT", SERVER_TIMEOUT)

# Anything that looks like a credential is scrubbed out of an error
# message before it leaves the process. libpq and ssh do not put
# passwords in their errors, but a third-party tool might.
#
# The patterns replace the *value*, not just the name: replacing
# `password=` on its own would leave `***hunter2` behind, which is the
# secret just as much.
_REDACT = (
    (re.compile(r"(?i)(password\s*=\s*)\S+"), r"\1***"),
    (re.compile(r"(?i)(PGPASSWORD\s*=\s*)\S+"), r"\1***"),
    (re.compile(r"(?i)(secret\s*=\s*)\S+"), r"\1***"),
    (re.compile(r"(?i)(token\s*=\s*)\S+"), r"\1***"),
    (re.compile(r"(?i)(://[^:/\s]+:)[^@\s]+(@)"), r"\1***\2"),
    (re.compile(r"(?i)\bmd5[0-9a-f]{32}\b"), "md5***"),
    (re.compile(r"(?i)\bsha256[0-9a-f]{40,}\b"), "sha256***"),
    # A private key spans several lines, so the pattern has to as well.
    # The second one catches a block whose END is missing - it drops
    # everything from the BEGIN onwards, because a key that was cut
    # short has no end that can be found.
    #
    # The markers are matched without regard to their case.
    (re.compile(r"(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?"
                r"-----END [A-Z ]*PRIVATE KEY-----"), "*** private key ***"),
    (re.compile(r"(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*"),
     "*** private key ***"),
)


def redact(text: str) -> str:
    if not text:
        return ""
    out = str(text)
    for pattern, replacement in _REDACT:
        out = pattern.sub(replacement, out)
    return out


# ---------------------------------------------------------------------------
# The node definitions
# ---------------------------------------------------------------------------

# A node name ends up in a file name, a log line and a shell command,
# so it is kept to characters that cannot mean anything else.
NODE_NAME_RE = _v.NODE_NAME_RE

NODE_ROLES = ("primary", "replica")

# The commit the image was built from (set by the Dockerfile).
REVISION = (os.environ.get("HA_CONTROL_REVISION", "").strip()
            if re.fullmatch(r"[0-9a-f]{7,40}",
                            os.environ.get("HA_CONTROL_REVISION", "").strip())
            else "unknown")


def node_view(node) -> dict:
    """A node as the console shows it."""
    return {
        "name": node.name,
        "host": node.host,
        "port": node.port,
        "public_host": node.public_host,
        "mesh_ip": node.mesh_ip, "private_ip": node.private_ip,
        "ssh_user": node.ssh_user,
        "ssh_key": node.ssh_key,
        "superuser": node.superuser,
        "admin_user": node.admin_user,
        "service": node.service,
        "process_name": node.process_name,
        "databases": list(node.databases),
        "allowed_roles": list(node.allowed_roles),
        "pg_cluster": node.pg_cluster,
        "network": node.network or "auto",
        "runtime": node.runtime_kind,
    }


CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
       "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
       "object-src 'none'; base-uri 'none'; form-action 'self'; "
       "frame-ancestors 'none'")


def _without(cluster, name: str):
    """The cluster without one node - so a node is not compared with
    itself when its networking is re-read."""
    import copy
    c = copy.copy(cluster)
    c.nodes = [n for n in cluster.nodes if n.name != name]
    return c


def pgpass_mod():
    from . import secrets
    return secrets


def node_fields(data: dict, current: dict) -> dict:
    """The editable fields of a node, from a request body.

    Only the fields that were sent are returned, so an update only
    touches what the operator named.
    """
    out: dict = {}

    if "host" in data:
        host = str(data["host"] or "").strip()
        out["host"] = _v.host(host)

    if "port" in data:
        try:
            port = int(data["port"])
        except (TypeError, ValueError):
            raise ValueError("the port has to be a number") from None
        if not 1 <= port <= 65535:
            raise ValueError("the port has to be between 1 and 65535")
        out["port"] = port

    checks = {"public_host": _v.host,
              "ssh_key": lambda x: _v.safe_path(x, "the SSH key path"),
              "admin_user": lambda x: _v.pg_ident(x, "the admin user"),
              "service": _v.service}
    for key, check in checks.items():
        if key in data:
            raw = str(data[key] or "").strip()
            out[key] = check(raw) if raw else None

    if "ssh_user" in data:
        user = str(data["ssh_user"] or "").strip()
        if not user:
            raise ValueError("the SSH user is required")
        out["ssh_user"] = _v.unix_user(user)

    if "superuser" in data:
        superuser = str(data["superuser"] or "").strip()
        if not superuser:
            raise ValueError("the superuser is required")
        out["superuser"] = _v.pg_ident(superuser, "the superuser")

    if "pg_cluster" in data:
        out["pg_cluster"] = _v.pg_cluster(str(data["pg_cluster"] or "").strip()
                                          or "main")

    if "process_name" in data:
        out["process_name"] = (str(data["process_name"] or "").strip()
                               or "postgres")

    if "network" in data:
        out["network"] = _v.network(data["network"])

    if "runtime" in data:
        rt = _v.runtime(data["runtime"])
        out["runtime"] = rt
        if rt == "host":
            out["service"] = None

    if "mesh_ip" in data:
        # The tailnet address, as read from the server by discovery.
        raw = str(data["mesh_ip"] or "").strip()
        out["mesh_ip"] = _v.mesh_ip(raw) if raw else None

    if "databases" in data:
        dbs = data["databases"]
        if isinstance(dbs, str):
            dbs = [d.strip() for d in dbs.split(",") if d.strip()]
        if not isinstance(dbs, list) or any(not isinstance(d, str)
                                            for d in dbs):
            raise ValueError("the databases have to be a list of names")
        out["databases"] = [_v.pg_ident(d, "the database") for d in dbs]

    if "allowed_roles" in data:
        roles = data["allowed_roles"]
        if isinstance(roles, str):
            roles = [r.strip() for r in roles.split(",") if r.strip()]
        if not isinstance(roles, list) or not roles:
            raise ValueError("the node needs at least one role")
        bad = set(roles) - set(NODE_ROLES)
        if bad:
            raise ValueError(
                f"unknown roles {sorted(bad)}; valid roles are "
                f"{NODE_ROLES[0]!r} and {NODE_ROLES[1]!r}"
            )
        out["allowed_roles"] = roles

    if not out and current:
        # An update with no fields is a no-op, not an error.
        return {k: v for k, v in current.items() if k != "name"}
    return out


# ---------------------------------------------------------------------------
# Status
# ---------------------------------------------------------------------------


def snapshot() -> dict:
    """The cluster as it is right now."""
    cluster = cfg.load()
    if cluster.is_empty:
        return {"primary": "", "actual_primary": None, "nodes": [],
                "pooler": None, "generated_at": ops.now_iso(), "empty": True}
    st = ops.inspect_cluster(cluster)
    nodes = []
    for ns in st.nodes:
        node = cluster.node(ns.name)
        nodes.append({
            "name": ns.name,
            "host": node.host,
            "port": node.port,
            "public_host": node.public_host,
            "mesh_ip": node.mesh_ip, "private_ip": node.private_ip,
            "reachable": ns.reachable,
            "in_recovery": ns.in_recovery,
            "role": "primary" if ns.writable else (
                "read-only" if ns.in_recovery is False else "replica"),
            "writable": ns.writable,
            "read_only": ns.read_only,
            "version": ns.version,
            "lag_bytes": ns.lag_bytes,
            "lag_seconds": ns.lag_seconds,
            "databases": ns.databases,
            "wal_log_hints": ns.wal_log_hints,
            "data_checksums": ns.data_checksums,
            "can_rewind": ns.can_rewind()[0],
            "rewind_reason": ns.can_rewind()[1],
            "can_admin": node.can_admin(),
            "allowed_roles": node.allowed_roles,
            "is_service": node.is_service,
            "error": redact(ns.error) if ns.error else None,
        })
    return {
        "primary": cluster.primary,
        "actual_primary": next(
            (n["name"] for n in nodes if n["writable"]),
            None,
        ),
        "nodes": nodes,
        "pooler": st.pooler,
        "generated_at": ops.now_iso(),
    }


def snap_of(cluster, deadline: float | None = None) -> list[dict]:
    """The SQL-side state of every node, for the server status view.

    `deadline` is the moment the collection has to be finished by. The
    queries that read the state are inside it, so a database that
    hangs cannot hold the request open.
    """
    out = []
    for node in cluster.nodes:
        ns = ops.inspect_node(node, deadline=deadline)
        out.append({
            "name": ns.name,
            "version": ns.version,
            "in_recovery": ns.in_recovery,
            "read_only": ns.read_only,
            "lag_bytes": ns.lag_bytes,
            "lag_seconds": ns.lag_seconds,
        })
    return out


def fencing_state(cluster) -> dict:
    """Can the app fence the current primary over SSH?

    Without this the switch is refused, because an unreachable primary
    might still be running and accepting writes. The result is cached,
    because the probe opens an SSH connection.
    """
    from . import transport as t

    if cluster.is_empty:
        return {"node": None, "host": None, "reachable": False,
                "error": "there are no servers yet", "empty": True,
                "checked_at": ops.now_iso()}
    primary = cluster.primary_node
    # The probe uses the same key an ordinary connection would: the
    # shared key, when the node has been onboarded with it, and the
    # key from the configuration otherwise. A node that was onboarded
    # must not be reported as unreachable just because the configured
    # key no longer works for it.
    try:
        key_path = t._key_for(primary)
    except Exception as exc:  # noqa: BLE001
        key_path = None
        key_error = redact(str(exc))
    else:
        key_error = None

    key = (primary.name, primary.host, primary.ssh_user, key_path)
    now = time.time()
    cached = _SSH_CACHE.get("key")
    if cached and cached[0] == key and now - cached[1] < settings_mod.number("HA_CONTROL_SSH_PROBE_TTL", SSH_PROBE_TTL):
        return cached[2]

    reachable = False
    error = None
    try:
        reachable = t.ssh_reachable(
            primary.host, user=primary.ssh_user, key=key_path,
            timeout=8,
        )
        if not reachable:
            error = (
                f"no usable SSH key for {primary.ssh_user}@{primary.host} - "
                "the app cannot fence the primary, so a switch is refused"
            )
    except Exception as exc:  # noqa: BLE001
        error = redact(str(exc))
    if key_error:
        error = key_error

    out = {
        "node": primary.name,
        "host": primary.host,
        "reachable": reachable,
        "error": error,
        "checked_at": ops.now_iso(),
    }
    _SSH_CACHE["key"] = (key, now, out)
    return out


_SSH_CACHE: dict = {}


def assessments(cluster, snap: dict) -> list[dict]:
    """The conditions an operator has to know about, made explicit.

    The two that matter most are the ones the control plane cannot
    work around:

    - the primary cannot be fenced over SSH, so a switch is refused;
    - `wal_log_hints` is off, so demoting the old primary needs a full
      base backup instead of a rewind.
    """
    out: list[dict] = []
    primary_name = cluster.primary
    if cluster.is_empty:
        return [{
            "id": "no-servers", "severity": "info",
            "title": "No servers yet",
            "detail": ("This is a fresh install. Add your first server - "
                       "it becomes the primary - from the Architecture "
                       "page or Setup."),
        }]

    fence = fencing_state(cluster)
    if not fence["reachable"]:
        out.append({
            "id": "ssh-fencing",
            "severity": "blocked",
            "title": f"Cannot fence {primary_name} over SSH",
            "detail": (
                f"The app cannot open an SSH connection to {fence['host']} "
                "as the primary's SSH user, so it cannot stop the old "
                "primary before promoting a new one. An unreachable "
                "primary may still be running and accepting writes, so a "
                "switch would risk split brain - the control plane refuses "
                "it. Install the app's public key in the primary's "
                "authorized_keys and point the node's ssh_key at the "
                "matching private key."
            ),
            "node": primary_name,
        })

    for node in snap["nodes"]:
        if not node["reachable"]:
            out.append({
                "id": f"unreachable-{node['name']}",
                "severity": "warning",
                "title": f"{node['name']} is unreachable",
                "detail": node["error"] or
                          f"No connection to {node['host']}:{node['port']}.",
                "node": node["name"],
            })
            continue
        if node["in_recovery"] is None:
            out.append({
                "id": f"state-unknown-{node['name']}",
                "severity": "warning",
                "title": f"{node['name']} did not report its state",
                "detail": node["error"] or
                          "The node is reachable but did not answer "
                          "pg_is_in_recovery().",
                "node": node["name"],
            })
            continue
        if node["role"] == "primary" and not node["can_rewind"]:
            out.append({
                "id": f"no-rewind-{node['name']}",
                "severity": "warning",
                "title": f"{node['name']} cannot be rewound after a switch",
                "detail": (
                    "After a switch, the old primary comes back as a "
                    "standby. Without wal_log_hints it has to be copied "
                    "again in full, which takes long for a large database. "
                    "With it, only what changed is copied. Turning it on "
                    "restarts PostgreSQL once."
                ),
                "node": node["name"],
            })

    configured = snap["primary"]
    actual = snap["actual_primary"]
    if actual and actual != configured:
        out.append({
            "id": "primary-mismatch",
            "severity": "warning",
            "title": "cluster.yaml does not match the running cluster",
            "detail": (
                f"The configuration says {configured} is the primary, but "
                f"{actual} is out of recovery. Reconcile the config with "
                "'ha-control apply' before the next switch."
            ),
            "node": configured,
        })
    elif actual is None:
        out.append({
            "id": "no-primary",
            "severity": "blocked",
            "title": "No node is out of recovery",
            "detail": (
                "No reachable node reported itself as a primary. The "
                "cluster has no writable node right now."
            ),
            "node": None,
        })

    pooler = snap.get("pooler")
    if pooler and not pooler.get("reachable"):
        out.append({
            "id": "pooler-unreachable",
            "severity": "warning",
            "title": f"Pooler {pooler.get('name')} is unreachable",
            "detail": (pooler.get("error") or
                       "The pooler did not answer on its admin database.")
                      + " Reconnect it from the Architecture page (click PgDog).",
            "node": None,
        })
    elif cluster is not None and cluster.pooler is not None \
            and cluster.pooler.tls == "prefer":
        out.append({
            "id": "pooler-no-tls",
            "severity": "warning",
            "category": "security",
            "title": f"The admin connection to {cluster.pooler.name} is not encrypted",
            "detail": ("PgDog's admin port does not offer TLS, so the control "
                       "plane reads it in the clear. Keep PgDog on a private "
                       "network with the control plane, or give PgDog a "
                       "certificate ([general] tls_certificate / tls_private_key "
                       "in pgdog.toml) and reconnect it."),
            "node": None,
        })

    out += security_assessments(cluster, snap)
    return fixes_mod.annotate(cluster, out, {
        n["name"] for n in snap["nodes"] if n["reachable"]})


def security_assessments(cluster, snap: dict) -> list[dict]:
    """The security audit and the certificates that are about to expire.

    Read-only, cached for a few minutes, and never allowed to break the
    status: a failure here is reported as a finding, not raised.
    """
    reachable = {n["name"] for n in snap.get("nodes", []) if n.get("reachable")}
    try:
        out = security_mod.audit(cluster, reachable)
    except Exception as exc:  # noqa: BLE001
        out = [{"id": "security-audit-failed", "severity": "warning",
                "category": "security", "level": "low", "node": None,
                "title": "The security audit could not run",
                "detail": str(exc)[:300]}]
    try:
        ca = pki_mod.CA()
        if ca.exists():
            st = ca.status([n.name for n in cluster.nodes])
            certs = [("the cluster CA", st["ca"])] + list(st["nodes"].items())
            for label, info in certs:
                if info and info["days_left"] <= pki_mod.RENEW_WITHIN_DAYS:
                    out.append({
                        "id": f"security-cert-expiry-{label}",
                        "severity": "warning", "category": "security",
                        "level": "high", "node": None,
                        "title": f"The certificate for {label} expires in "
                                 f"{info['days_left']} days",
                        "detail": f"{info['path']} is valid until "
                                  f"{info['not_after']}. Re-issue it with "
                                  "'ha-control tls issue'.",
                    })
    except Exception:  # noqa: BLE001
        pass
    return out


# ---------------------------------------------------------------------------
# Jobs - a switch takes minutes, so it runs in the background
# ---------------------------------------------------------------------------


class Job:
    def __init__(self, action: str, target: str) -> None:
        self.id = uuid.uuid4().hex
        self.action = action
        self.target = target
        self.state = "running"
        self.log: list[str] = []
        self.result: dict | None = None
        self.error: str | None = None
        self.started = ops.now_iso()
        self.finished: str | None = None
        self.steps: list[dict] = []

    def view(self) -> dict:
        return {
            "id": self.id,
            "action": self.action,
            "target": self.target,
            "state": self.state,
            "log": list(self.log),
            "steps": [dict(s) for s in self.steps],
            "result": self.result,
            "error": self.error,
            "started": self.started,
            "finished": self.finished,
        }


class JobRegistry:
    def __init__(self, on_end=None) -> None:
        # Called when a job is over, before it says so: whoever sees "done"
        # and looks again must not get an answer from before it.
        self._on_end = on_end or (lambda: None)
        self._jobs: dict[str, Job] = {}
        self._lock = threading.Lock()

    def submit(self, action: str, target: str, fn) -> Job:
        job = Job(action, target)
        with self._lock:
            self._jobs[job.id] = job
            # Keep the table small - this is an operator console, not a
            # durable queue.
            if len(self._jobs) > 50:
                for old in sorted(self._jobs.values(),
                                  key=lambda j: j.started)[:10]:
                    self._jobs.pop(old.id, None)

        def run() -> None:
            state = "failed"
            try:
                job.result = fn(job)
                state = "ok"
            except Exception as exc:  # noqa: BLE001
                job.error = redact(str(exc))
                # The operator sees the message; the traceback is for
                # whoever reads the server log (Logs page, docker logs).
                job.log.append("stopped: " + job.error)
                print(f"job {job.id[:8]} ({action} {target}) failed:\n"
                      + redact(traceback.format_exc(limit=6)), flush=True)
            finally:
                self._on_end()
                job.finished = ops.now_iso()
                job.state = state

        threading.Thread(target=run, daemon=True,
                         name=f"job-{job.id[:8]}").start()
        return job

    def get(self, job_id: str) -> Job | None:
        with self._lock:
            return self._jobs.get(job_id)

    def running(self, action: str) -> Job | None:
        with self._lock:
            return next((j for j in self._jobs.values()
                         if j.action == action and j.state == "running"), None)


class ActivityLog:
    """Who did what, when - without a credential in sight.

    With a database (`history.audit_db`) every entry is also kept there,
    encrypted, so the record survives a restart and a redeploy.
    """

    def __init__(self, limit: int = 100, db=None) -> None:
        self._entries: list[dict] = []
        self._limit = limit
        self._lock = threading.Lock()
        self.db = None
        if db is not None:
            self.attach(db)

    def attach(self, db) -> None:
        self.db = db
        db.conn.create_function("kind_of", 1, history_mod.audit_kind,
                                deterministic=True)
        db.conn.create_function("result_of", 1, history_mod.audit_result,
                                deterministic=True)
        rows = db.read("SELECT at, actor, action, outcome, detail FROM audit "
                       "ORDER BY id DESC LIMIT ?", (self._limit,))
        with self._lock:
            self._entries = [dict(zip(("at", "actor", "action", "outcome",
                                       "detail"), r)) for r in reversed(rows)]

    def add(self, actor: str, action: str, outcome: str,
            detail: str = "") -> None:
        entry = {
            "at": ops.now_iso(),
            "actor": actor,
            "action": action,
            "outcome": outcome,
            "detail": redact(detail),
        }
        with self._lock:
            self._entries.append(entry)
            if len(self._entries) > self._limit:
                del self._entries[: len(self._entries) - self._limit]
        if self.db is not None:
            def write(c):
                c.execute("INSERT INTO audit (at, actor, action, outcome, detail) "
                          "VALUES (?, ?, ?, ?, ?)",
                          tuple(entry[k] for k in ("at", "actor", "action",
                                                   "outcome", "detail")))
                c.execute("DELETE FROM audit WHERE id <= (SELECT max(id) FROM "
                          "audit) - ?", (history_mod.AUDIT_KEEP,))
            try:
                self.db.write(write)
            except Exception as exc:  # noqa: BLE001 - the action itself stands
                print(f"ha-control: the audit log was not saved: "
                      f"{redact(str(exc))}", flush=True)

    def page(self, before: int | None = None, limit: int = 100,
             text: str = "") -> dict:
        """Older entries, newest first, from the kept log."""
        if self.db is None:
            return {"entries": self.entries(), "next": None}
        sql, args = "SELECT id, at, actor, action, outcome, detail FROM audit", []
        cond = []
        if before:
            cond.append("id < ?")
            args.append(before)
        if text:
            cond.append("instr(lower(actor || ' ' || action || ' ' || outcome "
                        "|| ' ' || detail), ?) > 0")
            args.append(text.lower())
        if cond:
            sql += " WHERE " + " AND ".join(cond)
        rows = self.db.read(sql + " ORDER BY id DESC LIMIT ?", (*args, limit + 1))
        keys = ("id", "at", "actor", "action", "outcome", "detail")
        return {"entries": [dict(zip(keys, r)) for r in rows[:limit]],
                "next": rows[limit - 1][0] if len(rows) > limit else None}

    def search(self, page: int = 1, size: int = 25, text: str = "",
               kind: str = "", result: str = "", actor: str = "",
               since: str = "") -> dict:
        """One page of the log, newest first, and how many of each kind
        there are with the other filters as they stand."""
        size = min(max(size, 1), 1000)
        rows = self._matching(text, result, actor, since)
        counts = {k: 0 for k in history_mod.KINDS}
        for r in rows:
            counts[r["kind"]] = counts.get(r["kind"], 0) + 1
        everything = len(rows)
        if kind:
            rows = [r for r in rows if r["kind"] == kind]
        pages = max(1, -(-len(rows) // size))
        page = min(max(page, 1), pages)
        return {"entries": rows[(page - 1) * size:page * size],
                "page": page, "pages": pages, "total": len(rows),
                "all": everything, "counts": counts,
                "failed": sum(r["result"] == "bad" for r in rows),
                "actors": self._actors()}

    def _actors(self) -> list[str]:
        if self.db is None:
            return sorted({e["actor"] for e in self.entries()})
        return [r[0] for r in self.db.read(
            "SELECT DISTINCT actor FROM audit ORDER BY actor LIMIT 50")]

    def _matching(self, text: str, result: str, actor: str, since: str) -> list[dict]:
        text = text.lower()
        if self.db is None:
            return [e | {"kind": history_mod.audit_kind(e["action"]),
                         "result": history_mod.audit_result(e["outcome"])}
                    for e in self.entries()
                    if (not actor or e["actor"] == actor)
                    and (not since or e["at"] >= since)
                    and (not result or history_mod.audit_result(e["outcome"]) == result)
                    and (not text or text in " ".join(
                        (e["actor"], e["action"], e["outcome"], e["detail"])).lower())]
        cond, args = ["1"], []
        for sql, val in (("actor = ?", actor), ("at >= ?", since),
                         ("result_of(outcome) = ?", result),
                         ("instr(lower(actor || ' ' || action || ' ' || outcome "
                          "|| ' ' || detail), ?) > 0", text)):
            if val:
                cond.append(sql)
                args.append(val)
        keys = ("id", "at", "actor", "action", "outcome", "detail", "kind", "result")
        return [dict(zip(keys, r)) for r in self.db.read(
            "SELECT id, at, actor, action, outcome, detail, kind_of(action), "
            "result_of(outcome) FROM audit WHERE " + " AND ".join(cond)
            + " ORDER BY id DESC", args)]

    def entries(self) -> list[dict]:
        with self._lock:
            return list(reversed(self._entries))


# ---------------------------------------------------------------------------
# The server
# ---------------------------------------------------------------------------


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler, auth=None) -> None:
        super().__init__(addr, handler)
        self.auth = auth or auth_mod.Authenticator()
        self.jobs = JobRegistry(self.forget)
        self.activity = ActivityLog()
        self.monitor: monitor_mod.Monitor | None = None
        self.trends: trends_mod.Trends | None = None
        self.perf: perf_mod.Collector | None = None
        self.backups: backup_mod.Scheduler | None = None
        self.read_only = os.environ.get(
            "HA_CONTROL_UI_READ_ONLY", ""
        ).strip().lower() in ("1", "true", "yes", "on")
        self.last_scan_pgdog: list[dict] = []
        # Open terminals: who, on which node (the count is capped).
        self.terminals: dict = {}
        self.terminal_lock = threading.Lock()
        self.traffic = pooltraffic.Meter()
        # Since when PgDog and the servers disagree about the primary.
        self._astray: tuple[str, float] | None = None
        self._snapshot_cache: tuple[float, dict] | None = None
        self._snapshot_lock = threading.Lock()
        self._server_cache: tuple[float, list] | None = None
        self._server_lock = threading.Lock()
        self._changes = 0

    def forget(self) -> None:
        """Something was changed. Nothing that was read before it, or is
        being read right now, is shown as the state after it."""
        with self._snapshot_lock, self._server_lock:
            self._changes += 1
            self._snapshot_cache = self._server_cache = None
        security_mod.forget()
        _SSH_CACHE.clear()

    def cached_snapshot(self, force: bool = False) -> dict:
        now = time.time()
        with self._snapshot_lock:
            if (not force and self._snapshot_cache
                    and now - self._snapshot_cache[0]
                    < settings_mod.number("HA_CONTROL_STATUS_TTL", SNAPSHOT_TTL)):
                return self._snapshot_cache[1]
        seen = self._changes
        snap = snapshot()
        with self._snapshot_lock:
            if seen == self._changes:
                self._snapshot_cache = (time.time(), snap)
        return snap

    def pool_traffic(self) -> dict:
        """The traffic through PgDog, set against who really is the
        primary: a switch shows up here within one look."""
        cluster = cfg.load()
        out = self.traffic.read(cluster)
        if not out.get("reachable") or not out.get("writes_to"):
            self._astray = None
            return out
        to = out["writes_to"]
        actual = self.cached_snapshot().get("actual_primary")
        if actual != to:
            # One of the two is behind. Ask the servers again, once per
            # disagreement and then at the usual pace.
            seen = self._astray
            if seen is None or seen[0] != to:
                self._astray = seen = (to, time.time())
                actual = self.cached_snapshot(True).get("actual_primary")
        if actual == to:
            self._astray = None
        out["primary"] = actual
        known = to in {n.name for n in cluster.nodes}
        # PgDog needs a few seconds to notice a switch: say so only after.
        out["astray"] = bool(known and actual and actual != to and self._astray
                             and time.time() - self._astray[1] > 20)
        return out

    def cached_servers(self, force: bool = False) -> list:
        """The per-server status, cached.

        Collecting it opens an SSH connection per node, so it is kept
        for longer than the cluster snapshot. The whole collection
        has a deadline - **the database included**: the cluster
        snapshot is a query, and a database that hangs must not hold
        the request open past the time it advertises. A node that does
        not answer is reported as timed out, and the rest of the
        cluster is still shown.
        """
        now = time.time()
        with self._server_lock:
            if (not force and self._server_cache
                    and now - self._server_cache[0]
                    < settings_mod.number("HA_CONTROL_SERVER_TTL", SERVER_TTL)):
                return self._server_cache[1]
        # The deadline is taken *before* the cluster snapshot is read,
        # so the snapshot is inside it.
        deadline = time.monotonic() + _server_timeout()
        seen = self._changes
        cluster = cfg.load()
        sql_by_node = {}
        try:
            for node in snap_of(cluster, deadline=deadline):
                sql_by_node[node["name"]] = node
        except Exception:  # noqa: BLE001
            sql_by_node = {}
        servers = serverstatus.collect(cluster, sql_by_node, deadline=deadline)
        if not any(s.get("timed_out") for s in servers):
            # A collection that ran out of time is not kept: the next
            # request tries again rather than repeating the timeout.
            with self._server_lock:
                if seen == self._changes:
                    self._server_cache = (time.time(), servers)
        return servers


class Handler(AccessRoutes, PerfRoutes, BackupRoutes, UpgradeRoutes, CloudRoutes,
              BaseHTTPRequestHandler):
    server_version = "ha-control"
    sys_version = ""

    # -- plumbing --------------------------------------------------------

    def log_message(self, fmt, *args):  # noqa: A003
        """Keep the container logs free of request detail.

        The default implementation writes the request line - which can
        carry a query string - to stderr. Nothing about a credential
        may end up in a log, so the default is replaced by a narrow,
        path-only log below.
        """

    def _access(self, code: int) -> None:
        path = self.path.split("?")[0]
        print(f"{self.command} {path} {code}", flush=True)

    def _send(self, code: int, body: bytes, ctype: str,
              headers: dict | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        # Scripts and styles only from this origin; no inline script,
        # no framing, nothing loaded from anywhere else.
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("Cache-Control", "no-store")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self._access(code)

    def _json(self, code: int, obj, headers: dict | None = None) -> None:
        # A change that was made right here, without a job: whoever hears that
        # it worked and looks again sees it. A preview changes nothing.
        if self.command != "GET" and code < 300 and not self.path.split(
                "?")[0].rstrip("/").endswith(("/plan", "/session")):
            self.server.forget()
        body = json.dumps(obj, indent=2, default=str).encode()
        self._send(code, body, "application/json", headers)

    def _error(self, status: int, message: str, **extra) -> None:
        payload = {"error": redact(message)}
        payload.update(extra)
        self._json(status, payload)

    def _read_json(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0:
            return {}
        if length > MAX_BODY_BYTES:
            raise ValueError("request body is too large")
        raw = self.rfile.read(length)
        if not raw:
            return {}
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError(f"the request body is not valid JSON: {exc}")
        if not isinstance(data, dict):
            raise ValueError("the request body must be a JSON object")
        return data

    def _cookie(self, name: str) -> str | None:
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        jar = SimpleCookie()
        try:
            jar.load(raw)
        except Exception:  # noqa: BLE001
            return None
        morsel = jar.get(name)
        return morsel.value if morsel else None

    def _trust_proxy(self) -> bool:
        return os.environ.get("HA_CONTROL_TRUST_PROXY", "").strip().lower() in (
            "1", "true", "yes", "on")

    def _address(self) -> str:
        """The client address, for the sign-in lockout.

        Behind a proxy the real client is in `X-Forwarded-For`, but
        only the entry the *closest* proxy added can be trusted: a
        client can send the header itself. Traefik appends the
        address it saw to whatever the client sent, so the right-most
        entry is the one the proxy added - the left-most one is the
        client's own claim and must not be used for the lockout.
        """
        if self._trust_proxy():
            fwd = self.headers.get("X-Forwarded-For")
            if fwd:
                entries = [e.strip() for e in fwd.split(",") if e.strip()]
                if entries:
                    return entries[-1]
        return self.client_address[0] if self.client_address else "unknown"

    def _is_secure(self) -> bool:
        """Should the session cookie carry the Secure flag?"""
        forced = self.server.auth.config.secure_cookie
        if forced is not None:
            return forced
        if not self._trust_proxy():
            # The proxy is not trusted, so its header is not either.
            return False
        proto = (self.headers.get("X-Forwarded-Proto") or "").lower()
        return proto == "https"

    def _session_cookie_header(self, value: str) -> str:
        parts = [
            f"{auth_mod.SESSION_COOKIE}={value}",
            "Path=/",
            "HttpOnly",
            "SameSite=Strict",
        ]
        if self._is_secure():
            parts.append("Secure")
        return "; ".join(parts)

    def _clear_cookie_header(self) -> str:
        parts = [
            f"{auth_mod.SESSION_COOKIE}=",
            "Path=/",
            "HttpOnly",
            "SameSite=Strict",
            "Max-Age=0",
        ]
        if self._is_secure():
            parts.append("Secure")
        return "; ".join(parts)

    # -- authentication --------------------------------------------------

    def _session(self):
        sid = self.server.auth.sessions.parse_cookie(
            self._cookie(auth_mod.SESSION_COOKIE)
        )
        return self.server.auth.sessions.get(sid)

    def _require_session(self):
        """Return the signed-in session, or raise AuthError."""
        if not self.server.auth.config.configured:
            raise NotConfigured(
                "no UI credential is configured - set "
                "HA_CONTROL_UI_PASSWORD (or HA_CONTROL_UI_PASSWORD_HASH) "
                "and restart the container"
            )
        sess = self.server.auth.require_session(
            self.server.auth.sessions.parse_cookie(
                self._cookie(auth_mod.SESSION_COOKIE)
            )
        )
        return sess

    def _require_session_and_csrf(self):
        """Return the signed-in session, and prove the caller has it.

        Every mutating endpoint goes through here. The CSRF token is
        what stops another site on the same domain - a sibling app
        behind the same proxy - from driving the control plane with
        the operator's cookie.
        """
        sess = self._require_session()
        self._require_csrf(sess)
        return sess

    def _require_csrf(self, sess) -> None:
        self.server.auth.check_csrf(sess, self.headers.get("X-CSRF-Token"))

    def _auth_error(self, exc: AuthError) -> None:
        if isinstance(exc, NotConfigured):
            self._error(503, str(exc), code="not_configured")
        elif isinstance(exc, NotAuthenticated):
            self._error(401, str(exc), code="not_authenticated")
        elif isinstance(exc, CsrfError):
            self._error(403, str(exc), code="bad_csrf")
        elif isinstance(exc, auth_mod.RateLimited):
            self._error(429, str(exc), code="rate_limited",
                        retry_after=exc.retry_after)
        else:
            self._error(403, str(exc), code="forbidden")

    # -- static files ----------------------------------------------------

    def _serve_static(self, rel: str) -> bool:
        """Serve a file from the static directory. True if it was sent."""
        target = (STATIC_DIR / rel).resolve()
        try:
            target.relative_to(STATIC_DIR.resolve())
        except ValueError:
            self._error(404, "not found")
            return True
        if not target.is_file():
            return False
        ctype, _ = mimetypes.guess_type(str(target))
        if target.suffix == ".woff2":
            ctype = "font/woff2"
        body = target.read_bytes()
        headers = {"Cache-Control": "public, max-age=3600"}
        self._send(200, body, ctype or "application/octet-stream", headers)
        return True

    # -- routing ---------------------------------------------------------

    def do_GET(self):  # noqa: N802
        """Route a GET, and never drop the connection on an error.

        A fresh install has no servers yet; a view that needs one says
        so with code `no_servers`, which the console turns into the
        "add your first server" screen.
        """
        try:
            self._do_get()
        except AuthError as exc:
            self._auth_error(exc)
        except cfg.ConfigError as exc:
            try:
                empty = cfg.load().is_empty
            except Exception:  # noqa: BLE001
                empty = False
            if empty:
                self._error(409, str(exc), code="no_servers")
            else:
                self._error(500, redact(str(exc)))
        except Exception as exc:  # noqa: BLE001
            self._error(500, redact(str(exc)))

    def _do_get(self) -> None:
        path = self.path.split("?")[0].rstrip("/") or "/"
        query = self.path.split("?")[1] if "?" in self.path else ""

        if path == "/healthz":
            # The revision lets the deploy check tell the new container
            # from the old one; it is the public commit id, nothing more.
            self._json(200, {"status": "ok", "revision": REVISION})
            return
        if path == "/readyz":
            self._api_ready()
            return
        if path == "/":
            self._send(302, b"", "text/plain",
                       {"Location": "/ui/"})
            return
        if path == "/ui" or path == "/ui/index.html":
            self._serve_static("index.html")
            return
        if path.startswith("/static/"):
            if not self._serve_static(path[len("/static/"):]):
                self._error(404, "not found")
            return
        if path == "/api/ws/terminal":
            self._ws_terminal()
            return
        if path == "/api/ws/logs":
            self._ws_logs()
            return
        if path == "/api/pooler/traffic":
            self._require_session()
            self._json(200, self.server.pool_traffic())
            return
        if path == "/api/logs/sources":
            self._api_log_sources(query)
            return
        if path == "/api/session":
            self._api_session()
            return
        if path == "/api/status":
            self._api_status(query)
            return
        if path == "/api/activity":
            self._api_activity()
            return
        if path == "/api/credentials":
            self._api_credentials()
            return
        if path == "/api/nodes":
            self._api_nodes()
            return
        if path == "/api/servers":
            self._api_servers()
            return
        if path in ("/api/servers/access", "/api/settings"):
            try:
                if path == "/api/settings":
                    self._api_settings()
                else:
                    self._api_access_state()
            except AuthError as exc:
                self._auth_error(exc)
            return
        if path == "/api/setup":
            self._api_setup()
            return
        if path == "/api/monitor":
            self._api_monitor(query)
            return
        if path == "/api/monitor/trends":
            self._api_monitor_trends(query)
            return
        if path == "/api/perf":
            self._api_perf(query)
            return
        if path == "/api/cloud":
            self._api_cloud()
            return
        if path == "/api/backup":
            self._api_backup()
            return
        if path == "/api/upgrade":
            self._api_upgrade(query)
            return
        if path == "/api/replication/sync-mode":
            self._api_sync_mode()
            return
        if path == "/api/perf/timeline":
            self._api_perf_timeline(query)
            return
        if path == "/api/perf/live":
            self._api_perf_live()
            return
        if path == "/api/replication/sync":
            self._api_sync()
            return
        if path == "/api/adoption":
            self._api_adoption()
            return
        if path == "/api/logical":
            self._api_logical()
            return
        if path == "/api/credentials/inventory":
            self._api_cred_inventory()
            return
        if path == "/api/mesh":
            self._api_mesh()
            return
        if path == "/api/failover/auto":
            self._api_autofail()
            return
        if path == "/api/topology":
            self._api_topology(query)
            return
        if path == "/api/tls/ca.crt":
            self._api_ca_cert()
            return
        if path == "/metrics":
            self._metrics()
            return
        if path.startswith("/api/jobs/"):
            self._api_job(path[len("/api/jobs/"):])
            return
        self._error(404, "not found")

    def do_HEAD(self):  # noqa: N802
        self.do_GET()

    def do_POST(self):  # noqa: N802
        path = self.path.split("?")[0].rstrip("/") or "/"
        try:
            if path == "/api/session":
                self._api_login()
                return
            if path == "/api/switch/plan":
                self._api_switch_plan()
                return
            access = {
                "/api/servers/keys": self._api_key_upload,
                "/api/servers/keys/remove": self._api_key_remove,
                "/api/servers/check": self._api_access_check,
                "/api/servers/access/plan": self._api_access_plan,
                "/api/servers/access": self._api_access_bootstrap,
                "/api/servers/exec": self._api_exec,
                "/api/settings": self._api_settings_save,
            }.get(path)
            if access is not None:
                access()
                return
            if path == "/api/switch":
                self._api_switch()
                return
            if path == "/api/replicas/plan":
                self._api_replica_plan()
                return
            if path == "/api/replicas":
                self._api_replica()
                return
            if path == "/api/rejoin/plan":
                self._api_rejoin_plan()
                return
            if path == "/api/rejoin":
                self._api_rejoin()
                return
            if path == "/api/logical/plan":
                self._api_logical_plan()
                return
            if path == "/api/logical":
                self._api_logical_create()
                return
            if path == "/api/logical/counts":
                self._api_logical_counts()
                return
            if path == "/api/logical/resync":
                self._api_logical_change("resync")
                return
            if path == "/api/logical/remove":
                self._api_logical_change("remove")
                return
            if path == "/api/failover/plan":
                self._api_failover_plan()
                return
            if path == "/api/failover":
                self._api_failover()
                return
            if path == "/api/failover/auto":
                self._api_autofail_set()
                return
            if path == "/api/mesh/key":
                self._api_mesh_key()
                return
            if path == "/api/mesh/key/remove":
                self._api_mesh_key_remove()
                return
            if path == "/api/mesh/plan":
                self._api_mesh_plan()
                return
            if path == "/api/mesh/run":
                self._api_mesh_run()
                return
            if path == "/api/credentials/rotate/plan":
                self._api_cred_rotate_plan()
                return
            if path == "/api/credentials/rotate":
                self._api_cred_rotate()
                return
            if path == "/api/credentials/app":
                self._api_cred_app()
                return
            if path == "/api/credentials/login":
                self._api_cred_login()
                return
            if path == "/api/credentials/pooler-admin":
                self._api_cred_pooler_admin()
                return
            if path == "/api/credentials/app/adopt":
                self._api_cred_app_adopt()
                return
            if path == "/api/credentials/app/remove":
                self._api_cred_app_remove()
                return
            if path == "/api/credentials/shared-key":
                self._api_shared_key()
                return
            if path == "/api/cluster/name":
                self._api_cluster_name()
                return
            if path == "/api/nodes":
                self._api_node_add()
                return
            if path == "/api/discover":
                self._api_discover()
                return
            if path == "/api/pooler":
                self._api_pooler_register()
                return
            if path == "/api/pooler/remove":
                self._api_pooler_remove()
                return
            if path == "/api/pooler/find":
                self._api_pooler_find()
                return
            if path == "/api/pooler/plan":
                self._api_pooler_plan()
                return
            if path == "/api/pooler/deploy":
                self._api_pooler_deploy()
                return
            if path == "/api/fix/plan":
                self._api_fix_plan()
                return
            if path == "/api/fix/run":
                self._api_fix_run()
                return
            if path == "/api/perf/enable/plan":
                self._api_perf_enable_plan()
                return
            if path == "/api/perf/enable":
                self._api_perf_enable()
                return
            if path == "/api/perf/plan":
                self._api_perf_plan()
                return
            if path == "/api/perf/apply":
                self._api_perf_apply()
                return
            if path.startswith("/api/cloud/"):
                route = {
                    "catalog": self._api_cloud_catalog,
                    "account": self._api_cloud_account,
                    "launch/plan": self._api_cloud_launch_plan,
                    "launch": self._api_cloud_launch,
                    "access/plan": self._api_cloud_access_plan,
                    "access": self._api_cloud_access,
                    "delete/plan": self._api_cloud_delete_plan,
                    "delete": self._api_cloud_delete,
                }.get(path[len("/api/cloud/"):])
                if route is not None:
                    route()
                    return
            if path == "/api/upgrade/check":
                self._api_upgrade_check()
                return
            if path == "/api/upgrade/plan":
                self._api_upgrade_plan()
                return
            if path == "/api/upgrade":
                self._api_upgrade_run()
                return
            if path == "/api/backup/plan":
                self._api_backup_plan()
                return
            if path == "/api/backup":
                self._api_backup_save()
                return
            if path == "/api/backup/run":
                self._api_backup_run()
                return
            if path == "/api/replication/sync-mode":
                self._api_sync_mode_save()
                return
            if path == "/api/removal/plan":
                self._api_removal_plan()
                return
            if path == "/api/removal":
                self._api_removal_run()
                return
            if path == "/api/perf/stop":
                self._api_perf_stop()
                return
            if path == "/api/monitor/test":
                self._api_monitor_test()
                return
            if path == "/api/setup/detect":
                self._api_setup_detect()
                return
            if path == "/api/setup/scan":
                self._api_setup_scan()
                return
            if path == "/api/setup/primary":
                self._api_setup_primary()
                return
            if path == "/api/setup/reopen":
                self._api_setup_reopen()
                return
            if path == "/api/setup/plan":
                self._api_setup_plan()
                return
            if path == "/api/setup/run":
                self._api_setup_run()
                return
            if path == "/api/nodes/bootstrap":
                self._api_bootstrap()
                return
            if path.startswith("/api/nodes/"):
                self._api_node_update(path[len("/api/nodes/"):])
                return
            if path == "/api/nodes/bootstrap":
                self._api_bootstrap()
                return
        except ValueError as exc:
            self._error(400, str(exc))
            return
        except AuthError as exc:
            self._auth_error(exc)
            return
        except (ops.SwitchBlocked, replicas.ReplicaError,
                replication.ReplicationError, logical_mod.LogicalError,
                creds_mod.CredentialError, mesh_mod.MeshError,
                failover_mod.FailoverError, onboarding.SetupError, upgrade_mod.UpgradeError,
                discover_mod.DiscoverError, pgdog_mod.PgDogError,
                perf_mod.PerfError, transport_mod.SQLError,
                backup_mod.BackupError, removal_mod.RemovalError,
                cloudapi_mod.CloudError,
                serveraccess_mod.AccessError, sshkeys.CredentialError) as exc:
            self._error(409, str(exc), code="blocked")
            return
        except transport_mod.SSHError as exc:
            # A missing key, a refused connection, a timeout: the
            # operation cannot go on, but nothing is broken either.
            self._error(409, redact(str(exc)), code="blocked")
            return
        except Exception as exc:  # noqa: BLE001
            self._error(500, redact(str(exc)))
            return
        self._error(404, "not found")

    def do_DELETE(self):  # noqa: N802
        path = self.path.split("?")[0].rstrip("/") or "/"
        try:
            if path == "/api/session":
                self._api_logout()
                return
            if path.startswith("/api/nodes/"):
                self._api_node_remove(path[len("/api/nodes/"):])
                return
        except AuthError as exc:
            self._auth_error(exc)
            return
        self._error(404, "not found")

    # -- the endpoints ---------------------------------------------------

    def _api_ready(self) -> None:
        """Is the app able to read its configuration?

        `/healthz` says the process is alive; this says the cluster
        configuration loads. It exposes no cluster data - only whether
        the file could be read and parsed - so it can stay open, and
        the deploy check can use it to catch a bad mount.
        """
        try:
            cluster = cfg.load()
        except Exception as exc:  # noqa: BLE001
            print(f"ha-control: the configuration could not be loaded: "
                  f"{redact(str(exc))}", flush=True)
            self._error(503, "the cluster configuration could not be loaded")
            return
        self._json(200, {"status": "ok", "nodes": len(cluster.nodes)})

    def _api_session(self) -> None:
        """Who am I, and the CSRF token for this session."""
        auth = self.server.auth
        sess = self._session()
        headers = {}
        if sess is None:
            sess = auth.sessions.create()
            headers["Set-Cookie"] = self._session_cookie_header(
                auth.sessions.cookie_value(sess.sid)
            )
        body = {
            "authenticated": sess.authenticated,
            "username": sess.username,
            "csrf": sess.csrf,
            "status": auth.status(),
            "read_only": self.server.read_only,
        }
        self._json(200, body, headers)

    def _api_login(self) -> None:
        auth = self.server.auth
        if not auth.config.configured:
            raise NotConfigured(
                "no UI credential is configured - set "
                "HA_CONTROL_UI_PASSWORD (or HA_CONTROL_UI_PASSWORD_HASH) "
                "and restart the container"
            )
        try:
            data = self._read_json()
        except ValueError as exc:
            self._error(400, str(exc))
            return

        sess = self._session()
        if sess is None:
            self._error(400, "no session - request GET /api/session first")
            return
        self._require_csrf(sess)

        username = str(data.get("username") or "")
        password = str(data.get("password") or "")
        if not username or not password:
            self._error(400, "a user name and a password are required")
            return

        try:
            new = auth.sign_in(username, password, self._address())
        except auth_mod.RateLimited as exc:
            self._error(429, str(exc), code="rate_limited",
                        retry_after=exc.retry_after)
            return
        except NotAuthenticated:
            self.server.activity.add("anonymous", "sign-in", "failed",
                                      "wrong user name or password")
            self._error(401, "wrong user name or password",
                        code="not_authenticated")
            return

        self.server.activity.add(new.username or username, "sign-in", "ok")
        self._json(200, {
            "authenticated": True,
            "username": new.username,
            "csrf": new.csrf,
        }, {"Set-Cookie": self._session_cookie_header(
            auth.sessions.cookie_value(new.sid))})

    def _api_logout(self) -> None:
        auth = self.server.auth
        sess = self._session()
        if sess is not None:
            self._require_csrf(sess)
            auth.sessions.destroy(sess.sid)
            self.server.activity.add(sess.username or "anonymous", "sign-out",
                                     "ok")
        self._json(200, {"authenticated": False},
                   {"Set-Cookie": self._clear_cookie_header()})

    def _api_status(self, query: str) -> None:
        try:
            sess = self._require_session()
        except AuthError as exc:
            self._auth_error(exc)
            return
        force = "refresh=1" in query
        try:
            if force:       # the warnings too, not only the servers
                self.server.forget()
            cluster = cfg.load()
            snap = self.server.cached_snapshot(force)
            notes = assessments(cluster, snap)
            fence = fencing_state(cluster)
        except Exception as exc:  # noqa: BLE001
            self._error(500, redact(str(exc)))
            return
        self._json(200, {
            **snap,
            "cluster": topology_mod.cluster_view(cluster),
            "fencing": fence,
            "assessments": notes,
            "read_only": self.server.read_only,
            "signed_in_as": sess.username,
        })

    def _api_credentials(self) -> None:
        """The state of the shared key and of every node.

        No secret is in this answer: a private key or a password is
        never sent back, only a fingerprint and whether something is
        set.
        """
        try:
            self._require_session()
        except AuthError as exc:
            self._auth_error(exc)
            return
        try:
            cluster = cfg.load()
        except Exception as exc:  # noqa: BLE001
            self._error(500, redact(str(exc)))
            return
        store = sshkeys.get_store()
        self._json(200, store.state(list(cluster.nodes)))

    def _api_servers(self) -> None:
        """Disk, memory, the PostgreSQL state and the logs, per node."""
        try:
            self._require_session()
        except AuthError as exc:
            self._auth_error(exc)
            return
        force = "refresh=1" in self.path.split("?")[1] if "?" in self.path \
            else False
        try:
            servers = self.server.cached_servers(force)
        except Exception as exc:  # noqa: BLE001
            self._error(500, redact(str(exc)))
            return
        timed_out = [s["name"] for s in servers if s.get("timed_out")]
        self._json(200, {
            "servers": servers,
            "timed_out": timed_out,
            "timeout_seconds": _server_timeout(),
        })

    def _api_shared_key(self) -> None:
        """Generate or import the shared key pair."""
        try:
            sess = self._require_session_and_csrf()
            data = self._read_json()
        except ValueError as exc:
            self._error(400, str(exc))
            return
        except AuthError as exc:
            self._auth_error(exc)
            return

        if self.server.read_only:
            # Replacing the shared key takes every node's access away
            # until it is re-bootstrapped, so read-only mode means
            # read-only here too.
            self._error(403, "the control plane is in read-only mode",
                        code="read_only")
            return

        store = sshkeys.get_store()
        action = str(data.get("action") or "")
        had_key = store.has_shared_key()
        if action not in ("generate", "import"):
            self._error(400, "the action has to be generate or import")
            return
        # Replacing the shared key takes every node's access away until
        # it is re-bootstrapped. Both ways of setting it are confirmed
        # the same way - the confirmation is about what it does to the
        # cluster, not about how the pair was made.
        if had_key and str(data.get("confirm") or "") != "replace":
            self._error(400,
                        "there is already a shared key. A new one "
                        "replaces it on every node, so type 'replace' "
                        "to confirm.")
            return
        try:
            if action == "generate":
                fingerprint = store.generate_shared_key()
            else:
                private_key = str(data.get("private_key") or "")
                public_key = str(data.get("public_key") or "")
                if not private_key:
                    raise sshkeys.CredentialError(
                        "a private key is needed - paste the private key, "
                        "and the public key if you have it"
                    )
                fingerprint = store.write_shared_keys(private_key, public_key)
        except sshkeys.CredentialError as exc:
            self._error(400, str(exc))
            return

        # The values are not in the log - only what was done.
        self.server.activity.add(
            sess.username or "operator", "shared SSH key", "ok",
            "the shared key pair was replaced" if had_key
            else "a new shared key pair was generated",
        )
        self._json(200, {
            "fingerprint": fingerprint,
            "public_key": store.read_shared_public_key(),
            "set": True,
            "replaced": had_key,
        })

    def _api_bootstrap(self) -> None:
        """Onboard a node onto the shared key."""
        try:
            sess = self._require_session_and_csrf()
            data = self._read_json()
        except ValueError as exc:
            self._error(400, str(exc))
            return
        except AuthError as exc:
            self._auth_error(exc)
            return

        if self.server.read_only:
            self._error(403, "the control plane is in read-only mode",
                        code="read_only")
            return

        node_name = str(data.get("node") or "").strip()
        confirm = str(data.get("confirm") or "").strip()
        password = data.get("password")
        bootstrap_key = data.get("bootstrap_key")
        if not node_name:
            self._error(400, "a node name is required")
            return
        if confirm != node_name:
            self._error(400,
                        f"type the node name ({node_name}) exactly to confirm")
            return

        store = sshkeys.get_store()
        if not password and not bootstrap_key:
            # The credential may already be in the store: staged as a
            # secret file, or handed over in the environment. Then the
            # operator does not have to paste it again.
            if store.read_initial_credential(node_name) is None:
                self._error(400,
                            "an initial credential is needed for the first "
                            "connection - a password or a bootstrap key")
                return

        try:
            cluster = cfg.load()
            node = cluster.node(node_name)
        except Exception as exc:  # noqa: BLE001
            self._error(400, str(exc))
            return

        actor = sess.username or "operator"

        def run(job):
            job.log.append(
                f"bootstrapping {node_name} onto the shared key"
            )
            try:
                result = bootstrap_mod.bootstrap_node(
                    cluster, node, store,
                    password=str(password) if password else None,
                    bootstrap_key=str(bootstrap_key) if bootstrap_key else None,
                )
            except Exception as exc:  # noqa: BLE001
                # The attempt is recorded too - a bootstrap that failed
                # is exactly the thing an operator has to see. The
                # message carries no credential: the bootstrap scrubs
                # it, and so does the redactor.
                self.server.activity.add(
                    actor, f"bootstrap -> {node_name}", "failed",
                    redact(str(exc)),
                )
                raise
            for line in result.get("steps", []):
                job.log.append(line)
            self.server.activity.add(
                actor, f"bootstrap -> {node_name}", "ok",
                f"{node_name} is now on the shared key",
            )
            return result

        job = self.server.jobs.submit("bootstrap", node_name, run)
        self._json(202, job.view())

    def _api_activity(self) -> None:
        try:
            self._require_session()
        except AuthError as exc:
            self._auth_error(exc)
            return
        query = urllib.parse.parse_qs(self.path.partition("?")[2])
        text = (query.get("q") or [""])[0][:200]
        try:
            before = int((query.get("before") or ["0"])[0])
        except ValueError:
            before = 0
        log = self.server.activity
        if "page" in query:
            def one(key: str) -> str:
                return (query.get(key) or [""])[0][:200]
            try:
                page = int(one("page") or 1)
                size = int(one("size") or 25)
                days = float(one("days") or 0)
            except ValueError:
                self._error(400, "page, size and days have to be numbers")
                return
            since = ""
            if 0 < days < 3650:
                since = time.strftime("%Y-%m-%dT%H:%M:%S",
                                      time.gmtime(time.time() - days * 86400))
            self._json(200, log.search(page, size, text, one("kind"), one("result"),
                                       one("actor"), since)
                       | {"durable": bool(log.db and log.db.durable)})
            return
        if text or before:
            self._json(200, log.page(before or None, text=text)
                       | {"durable": bool(log.db and log.db.durable)})
            return
        self._json(200, {"entries": log.entries(),
                         "durable": bool(log.db and log.db.durable)})

    # -- the node definitions --------------------------------------------

    def _api_nodes(self) -> None:
        """The node definitions, as the topology holds them."""
        try:
            self._require_session()
        except AuthError as exc:
            self._auth_error(exc)
            return
        try:
            cluster = cfg.load()
        except Exception as exc:  # noqa: BLE001
            self._error(500, redact(str(exc)))
            return
        self._json(200, {
            "nodes": [node_view(n) for n in cluster.nodes],
            "primary": cluster.primary,
            "editable": store_mod.store_path() is not None,
        })

    def _api_cluster_name(self) -> None:
        """Name the cluster. An empty name goes back to the worked out one."""
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        store = self._editable_store()
        if store is None:
            return
        name = _v.cluster_title(data.get("name"))
        cluster = store.mutate(lambda c: setattr(c, "name", name))
        self.server.activity.add(sess.username or "operator",
                                 f"cluster named -> {cluster.title}", "ok",
                                 "only what it is called here; nothing "
                                 "changed on the servers")
        self._json(200, topology_mod.cluster_view(cluster))

    def _api_node_add(self) -> None:
        """Add a node to the topology."""
        try:
            sess = self._require_session_and_csrf()
            data = self._read_json()
        except ValueError as exc:
            self._error(400, str(exc))
            return
        except AuthError as exc:
            self._auth_error(exc)
            return
        if self.server.read_only:
            self._error(403, "the control plane is in read-only mode",
                        code="read_only")
            return
        store = self._editable_store()
        if store is None:
            return

        name = str(data.get("name") or "").strip()
        if not NODE_NAME_RE.match(name):
            self._error(400, "the node name has to start with a letter or a "
                            "digit and may hold letters, digits, dots, dashes "
                            "and underscores")
            return
        try:
            fields = node_fields(data, {})
        except ValueError as exc:
            self._error(400, str(exc))
            return
        if "host" not in fields:
            self._error(400, "the host is required")
            return
        fields.setdefault("port", 5432)

        actor = sess.username or "operator"

        def change(cluster):
            if cluster.has_node(name):
                raise ValueError(f"there is already a node named {name!r}")
            first = cluster.is_empty
            node = Node(name=name, **fields)
            if first:
                # A fresh install: the first server is the primary.
                cluster.primary = name
                if "primary" not in node.allowed_roles:
                    node.allowed_roles = ["primary", "replica"]
            cluster.nodes.append(node)

        try:
            cluster = store.mutate(change)
        except ValueError as exc:
            self._error(409, str(exc), code="conflict")
            return
        except cfg.ConfigError as exc:
            self._error(400, str(exc))
            return
        except Exception as exc:  # noqa: BLE001
            self._error(500, redact(str(exc)))
            return

        self.server.activity.add(actor, f"node added -> {name}", "ok",
                                 f"{name} was added to the topology")
        self._json(200, {
            "node": node_view(cluster.node(name)),
            "primary": cluster.primary,
        })

    def _api_node_update(self, name: str) -> None:
        """Change a node's details."""
        try:
            sess = self._require_session_and_csrf()
            data = self._read_json()
        except ValueError as exc:
            self._error(400, str(exc))
            return
        except AuthError as exc:
            self._auth_error(exc)
            return
        if self.server.read_only:
            self._error(403, "the control plane is in read-only mode",
                        code="read_only")
            return
        store = self._editable_store()
        if store is None:
            return

        try:
            fields = node_fields(data, {})
        except ValueError as exc:
            self._error(400, str(exc))
            return

        actor = sess.username or "operator"
        changed: list[str] = []

        def change(cluster):
            node = cluster.node(name)          # KeyError -> 404
            before = node_view(node)
            for key, value in fields.items():
                if getattr(node, key) != value:
                    changed.append(key)
                    setattr(node, key, value)

        try:
            cluster = store.mutate(change)
        except KeyError:
            self._error(404, f"there is no node named {name!r}")
            return
        except cfg.ConfigError as exc:
            self._error(400, str(exc))
            return
        except Exception as exc:  # noqa: BLE001
            self._error(500, redact(str(exc)))
            return

        # The log records *what* changed, never the values.
        self.server.activity.add(
            actor, f"node updated -> {name}", "ok",
            f"{name}: {', '.join(changed) if changed else 'no change'}"
        )
        self._json(200, {
            "node": node_view(cluster.node(name)),
            "changed": changed,
        })

    def _api_node_remove(self, name: str) -> None:
        """Take a node out of the topology."""
        try:
            sess = self._require_session_and_csrf()
            data = self._read_json()
        except ValueError as exc:
            self._error(400, str(exc))
            return
        except AuthError as exc:
            self._auth_error(exc)
            return
        if self.server.read_only:
            self._error(403, "the control plane is in read-only mode",
                        code="read_only")
            return
        store = self._editable_store()
        if store is None:
            return

        confirm = str(data.get("confirm") or "").strip()
        if confirm != name:
            self._error(400,
                        f"type the node name ({name}) exactly to confirm")
            return

        actor = sess.username or "operator"

        def change(cluster):
            if name == cluster.primary:
                raise ValueError(
                    f"{name!r} is the primary. Promote another node before "
                    "taking it out of the topology."
                )
            cluster.nodes = [n for n in cluster.nodes if n.name != name]

        try:
            cluster = store.mutate(change)
        except ValueError as exc:
            self._error(409, str(exc), code="conflict")
            return
        except cfg.ConfigError as exc:
            self._error(400, str(exc))
            return
        except Exception as exc:  # noqa: BLE001
            self._error(500, redact(str(exc)))
            return

        self.server.activity.add(actor, f"node removed -> {name}", "ok",
                                 f"{name} was taken out of the topology")
        self._json(200, {"removed": name, "primary": cluster.primary})

    # -- the architecture ------------------------------------------------

    def _api_topology(self, query: str) -> None:
        """The whole architecture as one tree: the control plane, PgDog,
        the databases and the read copies, with the traffic between
        them. Addresses and login names only - never a secret."""
        try:
            sess = self._require_session()
        except AuthError as exc:
            self._auth_error(exc)
            return
        del sess
        try:
            cluster = cfg.load()
            snap = self.server.cached_snapshot("refresh=1" in query)
            try:
                mesh_state = mesh_mod.state(cluster)
            except Exception:  # noqa: BLE001
                mesh_state = {}
            try:
                logins = sorted(pgdog_mod.Credentials().users().keys())
            except Exception:  # noqa: BLE001
                logins = []
            try:
                ca = pki_mod.CA().exists()
            except Exception:  # noqa: BLE001
                ca = False
            out = topology_mod.build(
                cluster, snap, mesh_state=mesh_state, app_logins=logins,
                fencing=fencing_state(cluster), revision=REVISION,
                read_only=self.server.read_only, ca_available=ca)
        except Exception as exc:  # noqa: BLE001
            self._error(500, redact(str(exc)))
            return
        out["editable"] = store_mod.store_path() is not None
        self._json(200, out)

    def _api_ca_cert(self) -> None:
        """The cluster CA's certificate - public by nature, it is what a
        client needs for sslmode=verify-full. Never the CA's key."""
        try:
            self._require_session()
        except AuthError as exc:
            self._auth_error(exc)
            return
        ca = pki_mod.CA()
        if not ca.exists():
            self._error(404, "there is no cluster CA yet")
            return
        body = ca.cert_path.read_bytes()
        if b"PRIVATE KEY" in body:      # a second wall; never sent
            self._error(500, "the CA certificate file is not a certificate")
            return
        self._send(200, body, "application/x-pem-file", {
            "Content-Disposition":
                f'attachment; filename="{topology_mod.CA_FILE}"'})

    def _api_discover(self) -> None:
        """Read a server's networking over SSH (read-only)."""
        sess = self._require_session_and_csrf()
        data = self._read_json()
        cluster = cfg.load()
        name = str(data.get("node") or "").strip()
        if name:
            node = cluster.node(_v.node_name(name)) if cluster.has_node(name) else None
            if node is None:
                self._error(404, f"there is no node named {name!r}")
                return
            host, user, key = node.host, node.ssh_user, transport_mod._key_for(node)
        else:
            host = _v.host(str(data.get("host") or "").strip())
            user = _v.unix_user(str(data.get("ssh_user") or "root").strip())
            store = sshkeys.get_store()
            key = (str(store.shared_key_path) if store.has_shared_key()
                   else cluster.ssh_key_override)
        out = discover_mod.run(host, user, key,
                               cluster if not name else _without(cluster, name))
        if not name:
            discover_mod.place(out["facts"], cluster)
        self.server.activity.add(sess.username or "operator",
                                 f"discover -> {host}", "ok",
                                 "read the server's addresses (read-only)")
        self._json(200, out)

    def _pooler_fields(self, data: dict, cluster, existing: bool = False) -> dict:
        # A stock PgDog's admin database and user are both "admin"; the
        # PgDog we install uses pgdog_admin.
        default_admin = "admin" if existing else "pgdog_admin"
        host = _v.host(str(data.get("host") or "").strip())
        try:
            port = int(data.get("port") or onboarding.DEFAULT_POOLER_PORT)
        except (TypeError, ValueError):
            raise ValueError("the port has to be a number") from None
        _v.port(port)
        for n in cluster.nodes:
            if port == n.port and host in (n.host, n.public_host, n.mesh_ip):
                raise ValueError(f"{n.name} already uses {host}:{port}")
        return {
            "name": _v.node_name(str(data.get("name") or "pgdog").strip()),
            "host": host, "port": port,
            "admin_db": _v.pg_ident(str(data.get("admin_db") or default_admin).strip(),
                                    "the admin database"),
            "admin_user": _v.pg_ident(str(data.get("admin_user") or default_admin).strip(),
                                      "the admin user"),
        }

    def _api_pooler_register(self) -> None:
        """Point the control plane at a PgDog that already runs. The
        admin password, if given, goes to the pgpass file and nowhere
        else: not the topology, not the log, not the answer."""
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        store = self._editable_store()
        if store is None:
            return
        cluster = cfg.load()
        f = self._pooler_fields(data, cluster, existing=True)
        password = str(data.get("admin_password") or "")
        if password and ("\n" in password or "\r" in password or len(password) > 1024):
            raise ValueError("the admin password cannot hold a line break")
        if password and not pgpass_mod().writable():
            raise ValueError("the pgpass file is not writable, so the "
                             "password cannot be kept")
        # Sign in first, with the strongest TLS mode PgDog accepts. The
        # password is tried from a one-off passfile and kept only if it
        # works, so a typo never lands in the pgpass file.
        import copy
        trial = copy.deepcopy(cluster)
        trial.pooler = cfg.Pooler(enabled=True, managed=False, **f)
        cfg.apply_pooler_tls(trial)
        result = poolerfind.negotiate(trial, password or None)
        if not result["ok"] and not data.get("save_anyway"):
            password = ""
            self._json(200, {"connected": False, "pooler": None,
                             "problem": result["problem"],
                             "message": result["message"],
                             "detail": redact(result.get("detail") or "")})
            return
        if password and result["ok"]:
            pgpass_mod().write_entry(f["host"], f["port"], f["admin_user"], password)
            pgpass_mod().ensure_env()
        password = ""
        tls = result.get("tls")

        def change(c):
            c.pooler = cfg.Pooler(enabled=True, managed=False, tls=tls, **f)
        store.mutate(change)
        self.server.cached_snapshot(force=True)
        self.server.activity.add(sess.username or "operator",
                                 f"pooler -> {f['host']}:{f['port']}", "ok",
                                 "an existing PgDog was connected"
                                 + (f" (TLS {tls})" if tls else " (not answering yet)")
                                 + (" (admin password stored)" if data.get("admin_password")
                                    and result["ok"] else ""))
        self._json(200, {"connected": bool(result["ok"]),
                         "pooler": {k: f[k] for k in ("name", "host", "port")},
                         "tls": tls, "verified": bool(result.get("verified")),
                         "reachable": bool(result["ok"]),
                         "message": result["message"],
                         "problem": result.get("problem"),
                         "error": None if result["ok"] else result["message"]})

    def _api_pooler_find(self) -> None:
        """Look for a running PgDog from where the control plane runs."""
        self._require_session_and_csrf()
        data = self._read_json()
        typed = str(data.get("host") or "").strip() or None
        if typed:
            typed = _v.host(typed)
        try:
            cluster = cfg.load()
        except Exception:  # noqa: BLE001
            cluster = None
        hits = poolerfind.find(cluster, self.server.last_scan_pgdog, typed)
        self._json(200, {"found": hits})

    def _api_pooler_remove(self) -> None:
        """Take PgDog out of the topology. Nothing on its server changes."""
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        store = self._editable_store()
        if store is None:
            return
        cluster = cfg.load()
        if cluster.pooler is None:
            self._error(404, "there is no pooler in the topology")
            return
        name = cluster.pooler.name
        if str(data.get("confirm") or "").strip() != name:
            self._error(400, f"type the pooler's name ({name}) to confirm")
            return

        def change(c):
            c.pooler = None
        store.mutate(change)
        self.server.cached_snapshot(force=True)
        self.server.activity.add(sess.username or "operator",
                                 f"pooler removed -> {name}", "ok",
                                 "taken out of the topology; the server is untouched")
        self._json(200, {"removed": name})

    def _pooler_trial(self, data: dict):
        import copy
        cluster = cfg.load()
        f = self._pooler_fields(data, cluster)
        image = pgdog_mod.check_image(str(data.get("image") or "").strip())
        trial = copy.deepcopy(cluster)
        trial.pooler = cfg.Pooler(enabled=True, sslmode=cluster.sslmode,
                                  sslrootcert=cluster.ssl_root_cert, **f)
        return trial, f, image

    def _api_pooler_plan(self) -> None:
        self._require_session_and_csrf()
        data = self._read_json()
        trial, f, image = self._pooler_trial(data)
        p = pgdog_mod.plan_deploy(trial, image)
        self._json(200, {"name": f["name"], "host": f["host"], "port": f["port"],
                         "image": image, "steps": [s.view() for s in p.steps],
                         "warnings": p.warnings, "confirm": "pgdog"})

    def _api_pooler_deploy(self) -> None:
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        if self._editable_store() is None:
            return
        trial, f, image = self._pooler_trial(data)
        p = pgdog_mod.plan_deploy(trial, image)
        if str(data.get("confirm") or "").strip() != "pgdog":
            self._error(400, "type pgdog to confirm")
            return
        actor = sess.username or "operator"

        def run(job):
            job.log.append(f"installing PgDog on {f['host']}:{f['port']}")
            try:
                out = pgdog_mod.execute(trial, p,
                                        log=lambda m: job.log.append(redact(str(m))))
            except Exception as exc:  # noqa: BLE001
                self.server.activity.add(actor, "pooler install", "failed", str(exc))
                raise

            def change(c):
                c.pooler = cfg.Pooler(enabled=True, managed=True, **f)
            store_mod.get_store().mutate(change)
            self.server.cached_snapshot(force=True)
            self.server.activity.add(actor, f"pooler install -> {f['host']}", "ok",
                                     f"PgDog {image} runs on {f['host']}:{f['port']}")
            return out

        job = self.server.jobs.submit("pooler", f["name"], run)
        self._json(202, job.view())

    # -- first-run setup -------------------------------------------------

    def _api_setup(self) -> None:
        """What the setup needs, what it can install, and the topology."""
        try:
            self._require_session()
        except AuthError as exc:
            self._auth_error(exc)
            return
        try:
            cluster = cfg.load()
        except Exception as exc:  # noqa: BLE001
            cluster = None
            load_error = redact(str(exc))
        else:
            load_error = None
        editable = store_mod.get_store() is not None
        checks = onboarding.readiness(cluster, editable)
        nodes = []
        if cluster is not None:
            nodes = [{"name": n.name, "host": n.host, "port": n.port,
                      "primary": n.name == cluster.primary,
                      "service": n.service or None,
                      "login": n.admin_user or n.superuser,
                      "password_saved": pgpass_mod().read_entry(
                          n.host, n.port, n.admin_user or n.superuser) is not None}
                     for n in cluster.nodes]
        self._json(200, {
            "checks": [c.view() for c in checks],
            "ready": all(c.ok for c in checks if c.blocking),
            "versions": onboarding.versions_view(),
            "nodes": nodes,
            "primary": cluster.primary if cluster else None,
            "pg_version": cluster.pg_version if cluster else None,
            "sslmode": cluster.sslmode if cluster else None,
            "pooler": ({"host": cluster.pooler.host, "port": cluster.pooler.port}
                       if cluster and cluster.pooler else None),
            "configured": bool(cluster and cluster.is_set_up),
            "adopted": bool(cluster and cluster.is_set_up
                            and not cluster.hardened),
            "read_only": self.server.read_only,
            "error": load_error,
        })

    def _api_setup_detect(self) -> None:
        """Connect to the existing primary and say where it stands."""
        self._require_session_and_csrf()
        cluster = cfg.load()
        d = upgrade_mod.detect(cluster.primary_node)
        found = replfind_mod.find(cluster)
        self._json(200, d.view() | {"replication": found})

    def _api_setup_scan(self) -> None:
        """Read every server (read-only) and say what is on them."""
        sess = self._require_session_and_csrf()
        cluster = cfg.load()
        out = journey_mod.scan(cluster)
        # Kept for "Find PgDog": the PgDogs the servers reported.
        self.server.last_scan_pgdog = list(out.get("pgdog") or [])
        self.server.activity.add(
            sess.username or "operator", "setup scan", "ok",
            f"read {len(out['servers'])} server(s): "
            + {"found_primary": "found the main database",
               "ask_which": "more than one database could be the main one",
               "only_replicas": "only standby copies found",
               "unreachable": "could not sign in",
               "none": "no PostgreSQL yet"}.get(out["state"], out["state"]))
        self._json(200, out)

    def _api_setup_primary(self) -> None:
        """Before the build: say which server holds the primary."""
        sess = self._require_session_and_csrf()
        data = self._read_json()
        if self.server.read_only:
            self._error(403, "the control plane is in read-only mode",
                        code="read_only")
            return
        store = self._editable_store()
        if store is None:
            return
        name = _v.node_name(str(data.get("node") or "").strip())
        port = data.get("port")
        if port is not None:
            try:
                port = int(port)
            except (TypeError, ValueError):
                raise ValueError("the port has to be a number") from None
        # Which of the databases found there, when a server has several.
        label = str(data.get("name") or "").strip()[:128] or None
        chosen = {"node": name, "port": port, "name": label}
        try:
            cluster = store.mutate(
                lambda c: journey_mod.choose_primary(c, name, port, chosen))
        except KeyError:
            self._error(404, f"there is no node named {name!r}")
            return
        except cfg.ConfigError as exc:
            self._error(400, str(exc))
            return
        self.server.activity.add(sess.username or "operator",
                                 f"primary chosen -> {name}", "ok",
                                 "before the setup: the primary is on this server")
        self._json(200, {"primary": cluster.primary,
                         "port": cluster.node(name).port})

    def _api_setup_reopen(self) -> None:
        """Open the setup again for a cluster that was adopted as it is."""
        sess = self._require_session_and_csrf()
        if self.server.read_only:
            self._error(403, "the control plane is in read-only mode",
                        code="read_only")
            return
        store = self._editable_store()
        if store is None:
            return
        store.mutate(lambda c: c.setup.pop("adopted", None))
        self.server.activity.add(sess.username or "operator",
                                 "setup reopened", "ok",
                                 "nothing on the servers changed")
        self._json(200, {"ok": True})

    def _setup_from(self, data: dict):
        choices = onboarding.choices_from(data.get("choices") or data)
        cluster = cfg.load()
        return cluster, onboarding.build(cluster, choices,
                                         persist=store_mod.save_cluster,
                                         replication=replfind_mod.find)

    def _api_setup_plan(self) -> None:
        sess = self._require_session_and_csrf()
        data = self._read_json()
        try:
            _cluster, setup = self._setup_from(data)
        except onboarding.SetupError as exc:
            self.server.activity.add(sess.username or "operator",
                                     "setup preview", "blocked", str(exc))
            raise
        out = setup.view()
        out["plan"] = setup.render()
        out["confirm"] = _cluster.primary
        self._json(200, out)

    def _api_setup_run(self) -> None:
        sess = self._require_session_and_csrf()
        data = self._read_json()
        if self.server.read_only:
            self._error(403, "the control plane is in read-only mode",
                        code="read_only")
            return
        if self._editable_store() is None:
            return
        cluster, setup = self._setup_from(data)
        confirm = str(data.get("confirm") or "").strip()
        if confirm != cluster.primary:
            self._error(400, f"type the primary's name ({cluster.primary}) "
                             "exactly to confirm")
            return
        actor = sess.username or "operator"

        def run(job):
            try:
                result = onboarding.run(setup,
                                        log=lambda m: job.log.append(redact(str(m))))
            except Exception as exc:  # noqa: BLE001
                self.server.activity.add(actor, "setup", "failed", str(exc))
                raise
            self.server.activity.add(
                actor, "setup", "ok",
                f"PostgreSQL {setup.version}: " + ", ".join(result["completed"]))
            self.server.cached_snapshot(force=True)
            return result

        self.server.activity.add(actor, "setup", "started",
                                 f"{len(setup.ops)} operations")
        job = self.server.jobs.submit("setup", cluster.primary, run)
        self._json(202, job.view())

    # -- monitoring ------------------------------------------------------

    def _api_monitor(self, query: str) -> None:
        try:
            self._require_session()
        except AuthError as exc:
            self._auth_error(exc)
            return
        mon = self.server.monitor
        if mon is None:
            self._json(200, {"enabled": False, "firing": [], "events": [],
                             "lag_series": {}, "webhook": False})
            return
        window = 3600
        for part in query.split("&"):
            if part.startswith("window="):
                try:
                    window = min(max(int(part[7:]), 300), 7 * 24 * 3600)
                except ValueError:
                    pass
        self._json(200, mon.view(window=window))

    def _api_monitor_trends(self, query: str) -> None:
        """The graphs of one period, from what was recorded: no server is
        asked, so changing the period is instant."""
        self._require_session()
        if self.server.trends is None:
            self._error(409, "monitoring is turned off in Settings", code="blocked")
            return
        q = {k: v[0] for k, v in urllib.parse.parse_qs(query).items()}
        now = time.time()
        try:
            if q.get("range"):
                start, end = now - trends_mod.RANGES[q["range"]], now
            else:
                start, end = float(q["from"]), float(q["to"])
            if not (math.isfinite(start) and math.isfinite(end)):
                raise ValueError
        except (KeyError, ValueError):
            self._error(400, "choose 1h, 6h, 24h, 7d or 30d, or a from and a to")
            return
        cluster = cfg.load()
        try:
            out = self.server.trends.view(start, end, cluster, now)
        except ValueError as exc:
            self._error(400, str(exc))
            return
        self._json(200, out)

    def _metrics(self) -> None:
        """Prometheus exposition, behind its own bearer token.

        Scrapers cannot do the console's cookie and CSRF dance, so the
        endpoint has a separate, read-only credential. Without one
        configured it does not exist.
        """
        token = settings_mod.raw("HA_CONTROL_METRICS_TOKEN").strip()
        if not token or self.server.monitor is None:
            self._error(404, "not found")
            return
        got = self.headers.get("Authorization", "")
        want = f"Bearer {token}"
        if not hmac.compare_digest(got.encode(), want.encode()):
            self._send(401, b"unauthorized\n", "text/plain",
                       {"WWW-Authenticate": 'Bearer realm="metrics"'})
            return
        body = monitor_mod.metrics_text(self.server.monitor).encode()
        self._send(200, body, "text/plain; version=0.0.4")

    def _api_monitor_test(self) -> None:
        sess = self._require_session_and_csrf()
        mon = self.server.monitor
        if mon is None or mon.notifier is None:
            self._error(409, "nowhere to send alerts yet: set a webhook or an "
                             "email server in Settings", code="not_configured")
            return
        ok = mon.notifier.send({
            "source": "ha-control", "event": "test", "at": ops.now_iso(),
            "alert": {"id": "test", "severity": "warning",
                      "title": "Test notification",
                      "detail": f"sent from the console by "
                                f"{sess.username or 'operator'}"}}, attempts=1)
        self.server.activity.add(sess.username or "operator",
                                 "alert test", "ok" if ok else "failed")
        if not ok:
            why = next((x.last_error for x in mon.notifier.targets
                        if getattr(x, "last_error", None)), None)
            self._error(502, f"the mail server refused it: {why}" if why else
                        "the webhook did not accept the test notification")
            return
        self._json(200, {"sent": True})

    def _editable_store(self):
        """The node store, or an error when the topology cannot be edited.

        The topology is only editable when it lives in the encrypted
        store. While it is still in `cluster.yaml` - which the compose
        mounts read-only - the console says so instead of pretending.
        """
        store = store_mod.get_store()
        if store is None:
            self._error(
                409,
                "the node definitions are still in cluster.yaml, which is "
                "mounted read-only. Configure HA_CONTROL_STORE to make "
                "them editable from the console.",
                code="not_editable",
            )
            return None
        return store

    def _api_job(self, job_id: str) -> None:
        try:
            self._require_session()
        except AuthError as exc:
            self._auth_error(exc)
            return
        job = self.server.jobs.get(job_id)
        if job is None:
            self._error(404, "no such job")
            return
        self._json(200, job.view())

    def _api_switch_plan(self) -> None:
        try:
            sess = self._require_session_and_csrf()
            data = self._read_json()
        except ValueError as exc:
            self._error(400, str(exc))
            return
        except AuthError as exc:
            self._auth_error(exc)
            return

        target = str(data.get("target") or "").strip()
        if not target:
            self._error(400, "a target node name is required")
            return
        try:
            cluster = cfg.load()
            plan = ops.plan_switch(cluster, target)
        except (ops.SwitchBlocked, cfg.ConfigError) as exc:
            self.server.activity.add(sess.username or "operator",
                                     f"switch preview -> {target}", "blocked",
                                     str(exc))
            self._error(409, str(exc), code="blocked", target=target)
            return
        self._json(200, {
            "target": plan.target,
            "current_primary": plan.current_primary,
            "steps": [
                {"name": s.name, "description": s.description,
                 "commands": s.commands, "destructive": s.destructive}
                for s in plan.steps
            ],
            "warnings": plan.warnings,
            "plan": plan.render(),
        })

    def _api_switch(self) -> None:
        try:
            sess = self._require_session_and_csrf()
            data = self._read_json()
        except ValueError as exc:
            self._error(400, str(exc))
            return
        except AuthError as exc:
            self._auth_error(exc)
            return

        if self.server.read_only:
            self._error(403, "the control plane is in read-only mode",
                        code="read_only")
            return

        target = str(data.get("target") or "").strip()
        confirm = str(data.get("confirm") or "").strip()
        if not target:
            self._error(400, "a target node name is required")
            return
        if confirm != target:
            self._error(400,
                        f"type the node name ({target}) exactly to confirm")
            return

        try:
            cluster = cfg.load()
            ops.plan_switch(cluster, target)
        except (ops.SwitchBlocked, cfg.ConfigError) as exc:
            self.server.activity.add(sess.username or "operator",
                                     f"switch -> {target}", "blocked", str(exc))
            self._error(409, str(exc), code="blocked", target=target)
            return

        actor = sess.username or "operator"

        old = cluster.primary

        def run(job):
            job.log.append(f"switching the primary from {old} to {target}")
            job.steps = [{"name": n, "state": "pending"} for n in ops.SWITCH_STEPS]
            result = ops.execute_switch(
                cluster, target, dry_run=False,
                log=lambda m: None,
                progress=self._progress(job),
            )
            # The topology follows reality: from here on the app treats
            # the promoted node as the primary.
            if store_mod.get_store() is not None:
                def set_primary(c):
                    c.primary = target
                    c.fenced = sorted((set(c.fenced or []) | {old}) - {target})
                store_mod.get_store().mutate(set_primary)
                job.log.append(f"saved {target} as the primary; {old} waits "
                               "to be rejoined")
                self._reapply_pooler(job, result)
            if cluster.logical:
                result.setdefault("warnings", []).append(
                    "read copies were fed by the old primary; resync each one "
                    "(Read copies > Resync) so it follows " + target)
            self.server.cached_snapshot(force=True)
            self.server.activity.add(
                actor, f"switch -> {target}", "ok",
                f"the primary is now {result.get('new_primary', target)}",
            )
            return result

        job = self.server.jobs.submit("switch", target, run)
        self._json(202, job.view())

    # -- replicas: add, rejoin, in sync ----------------------------------

    def _mutating(self):
        """Session + CSRF, refused in read-only mode. The session, or None."""
        sess = self._require_session_and_csrf()
        if self.server.read_only:
            self._error(403, "the control plane is in read-only mode",
                        code="read_only")
            return None
        return sess

    def _api_replica_plan(self) -> None:
        sess = self._require_session_and_csrf()
        data = self._read_json()
        try:
            cluster = cfg.load()
            trial, node, plan = replication.plan_add(cluster, data)
        except (replication.ReplicationError, cfg.ConfigError) as exc:
            self.server.activity.add(sess.username or "operator",
                                     f"add replica preview -> {data.get('name')}",
                                     "blocked", str(exc))
            self._error(409, str(exc), code="blocked")
            return
        self._json(200, {
            "name": node.name, "host": node.host, "port": node.port,
            "pg_cluster": node.pg_cluster, "version": trial.pg_version,
            "allowed_roles": node.allowed_roles,
            "public_host": node.public_host, "mesh_ip": node.mesh_ip, "private_ip": node.private_ip,
            "network": node.network or "auto",
            "same_server": any(n.host == node.host for n in cluster.nodes),
            "steps": [st.view() for st in plan.steps],
            "warnings": plan.warnings, "plan": plan.render(),
            "confirm": node.name,
        })

    def _api_replica(self) -> None:
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        if self._editable_store() is None:
            return
        try:
            cluster = cfg.load()
            trial, node, plan = replication.plan_add(cluster, data)
        except (replication.ReplicationError, cfg.ConfigError) as exc:
            self.server.activity.add(sess.username or "operator",
                                     f"add replica -> {data.get('name')}",
                                     "blocked", str(exc))
            self._error(409, str(exc), code="blocked")
            return
        if str(data.get("confirm") or "").strip() != node.name:
            self._error(400, f"type the node name ({node.name}) exactly to confirm")
            return
        actor = sess.username or "operator"

        def run(job):
            job.log.append(f"adding {node.name} at {node.host}:{node.port} as "
                           f"cluster {trial.pg_version}/{node.pg_cluster}")
            try:
                def save(_trial):
                    store_mod.get_store().mutate(
                        lambda c: c.nodes.append(node)
                        if not c.has_node(node.name) else None)
                result = replication.execute_add(
                    trial, node, plan, save,
                    log=lambda m: job.log.append(redact(str(m))))
            except Exception as exc:  # noqa: BLE001
                self.server.activity.add(actor, f"add replica -> {node.name}",
                                         "failed", str(exc))
                raise
            self.server.activity.add(actor, f"add replica -> {node.name}", "ok",
                                     f"{node.name} is streaming")
            self.server.cached_snapshot(force=True)
            return result

        job = self.server.jobs.submit("add-replica", node.name, run)
        self._json(202, job.view())

    def _rejoin_args(self, data: dict) -> tuple[str, str]:
        name = str(data.get("name") or "").strip()
        method = str(data.get("method") or "rewind").strip()
        if not name:
            raise ValueError("name the node to rejoin")
        return name, method

    def _api_rejoin_plan(self) -> None:
        sess = self._require_session_and_csrf()
        name, method = self._rejoin_args(self._read_json())
        try:
            plan = replication.plan_rejoin(cfg.load(), name, method)
        except (replication.ReplicationError, cfg.ConfigError) as exc:
            self.server.activity.add(sess.username or "operator",
                                     f"rejoin preview -> {name}", "blocked",
                                     str(exc))
            self._error(409, str(exc), code="blocked")
            return
        self._json(200, plan.view())

    def _api_rejoin(self) -> None:
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        name, method = self._rejoin_args(data)
        try:
            cluster = cfg.load()
            plan = replication.plan_rejoin(cluster, name, method)
        except (replication.ReplicationError, cfg.ConfigError) as exc:
            self.server.activity.add(sess.username or "operator",
                                     f"rejoin -> {name}", "blocked", str(exc))
            self._error(409, str(exc), code="blocked")
            return
        if str(data.get("confirm") or "").strip() != plan.node:
            self._error(400, f"type the node name ({plan.node}) exactly to confirm")
            return
        actor = sess.username or "operator"

        def run(job):
            job.log.append(f"rejoining {plan.node} to {plan.primary} ({method})")
            try:
                result = replication.execute_rejoin(
                    cluster, plan, log=lambda m: job.log.append(redact(str(m))))
            except Exception as exc:  # noqa: BLE001
                self.server.activity.add(actor, f"rejoin -> {plan.node}",
                                         "failed", str(exc))
                raise
            self.server.activity.add(actor, f"rejoin -> {plan.node}", "ok",
                                     f"streaming from {plan.primary} ({method})")
            store = store_mod.get_store()
            if store is not None and plan.node in (cluster.fenced or []):
                def unfence(c):
                    c.fenced = [f for f in c.fenced if f != plan.node]
                store.mutate(unfence)
                job.log.append(f"{plan.node} is no longer fenced")
                fresh = cfg.load()
                if fresh.pooler is not None and fresh.pooler.enabled:
                    try:
                        from . import pgdog
                        pgdog.execute(fresh, pgdog.plan_apply(fresh),
                                      log=lambda m: None)
                        job.log.append("PgDog routes reads to it again")
                    except Exception as exc:  # noqa: BLE001
                        result.setdefault("warnings", []).append(
                            f"PgDog was not updated: {exc}")
            self.server.cached_snapshot(force=True)
            return result

        job = self.server.jobs.submit("rejoin", plan.node, run)
        self._json(202, job.view())

    # -- step progress, shared by the switch and the failover -------------

    @staticmethod
    def _progress(job):
        def cb(name, state, detail, seconds):
            for st in job.steps:
                if st["name"] == name:
                    st.update(state=state, detail=redact(str(detail or "")))
                    if seconds is not None:
                        st["seconds"] = seconds
                    break
            else:
                job.steps.append({"name": name, "state": state,
                                  "detail": redact(str(detail or "")),
                                  **({"seconds": seconds} if seconds is not None
                                     else {})})
            if state != "running":
                job.log.append(f"{name}: {state}"
                               + (f" ({seconds}s)" if seconds is not None else "")
                               + (f" - {redact(str(detail))}" if detail else ""))
        return cb

    def _reapply_pooler(self, job, result) -> None:
        fresh = cfg.load()
        if fresh.pooler is None or not fresh.pooler.enabled:
            return
        try:
            from . import pgdog
            pgdog.execute(fresh, pgdog.plan_apply(fresh), log=lambda m: None)
            job.log.append("PgDog no longer routes to the old primary")
        except Exception as exc:  # noqa: BLE001
            result.setdefault("warnings", []).append(
                f"PgDog was not re-applied ({exc}); it still finds the new "
                "primary on its own, but lists the old one")

    # -- automatic failover ------------------------------------------------

    def _api_autofail(self) -> None:
        try:
            self._require_session()
        except AuthError as exc:
            self._auth_error(exc)
            return
        cluster = cfg.load()
        af = getattr(self.server, "autofail", None)
        out = af.state(cluster) if af else autofail_mod.settings(cluster)
        out["monitoring"] = af is not None
        out["read_only"] = bool(self.server.read_only)
        self._json(200, out)

    def _api_autofail_set(self) -> None:
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        store = self._editable_store()
        if store is None:
            return
        enabled = bool(data.get("enabled"))
        try:
            grace = int(data.get("grace") or autofail_mod.DEFAULT_GRACE)
        except (TypeError, ValueError):
            raise ValueError("the grace period is a number of seconds") from None
        if not autofail_mod.MIN_GRACE <= grace <= 3600:
            raise ValueError(f"the grace period has to be between "
                             f"{autofail_mod.MIN_GRACE} and 3600 seconds")
        if enabled and str(data.get("confirm") or "").strip() != "automatic":
            self._error(400, "type automatic to confirm")
            return
        if enabled and getattr(self.server, "autofail", None) is None:
            self._error(409, "monitoring is off (HA_CONTROL_MONITOR_INTERVAL=0), "
                             "so nothing would watch the primary", code="blocked")
            return
        new = {"enabled": enabled, "grace": grace,
               "unfenced_ok": bool(data.get("unfenced_ok"))}

        def put(c):
            c.auto_failover = new
        store.mutate(put)
        self.server.activity.add(
            sess.username or "operator", "auto-failover -> settings", "ok",
            ("on" if enabled else "off") + f", grace {grace}s"
            + (", promotes even if the old server cannot be stopped"
               if new["unfenced_ok"] else ""))
        self._json(200, new)

    # -- emergency failover --------------------------------------------------

    def _api_failover_plan(self) -> None:
        self._require_session_and_csrf()
        data = self._read_json()
        p = failover_mod.plan(cfg.load(), str(data.get("target") or "") or None)
        self._json(200, p.view())

    def _api_failover(self) -> None:
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        if self._editable_store() is None:
            return
        cluster = cfg.load()
        p = failover_mod.plan(cluster, str(data.get("target") or "") or None)
        if str(data.get("confirm") or "").strip() != p.confirm:
            self._error(400, f"type '{p.confirm}' exactly to confirm")
            return
        actor = sess.username or "operator"
        self.server.activity.add(
            actor, f"failover -> {p.target}", "started",
            f"{p.old_primary} unreachable"
            + ("" if p.ssh_fence else f"; operator confirmed '{p.confirm}'"))

        def run(job):
            job.log.append(f"failing over from {p.old_primary} to {p.target}")
            job.steps = [{"name": s["name"], "state": "pending"}
                         for s in failover_mod.steps_view(p)]
            try:
                result = failover_mod.execute(cluster, p, progress=self._progress(job),
                                              log=lambda m: job.log.append(redact(str(m))))
            except Exception as exc:  # noqa: BLE001
                self.server.activity.add(actor, f"failover -> {p.target}",
                                         "failed", str(exc))
                raise
            def save(c):
                c.primary = p.target
                c.fenced = sorted((set(c.fenced or []) | {p.old_primary}) - {p.target})
            store_mod.get_store().mutate(save)
            self._reapply_pooler(job, result)
            if cluster.logical:
                result.setdefault("warnings", []).append(
                    "read copies were fed by the old primary; resync each one")
            self.server.cached_snapshot(force=True)
            self.server.activity.add(actor, f"failover -> {p.target}", "ok",
                                     f"the primary is now {p.target} "
                                     f"({result.get('seconds')}s)")
            return result

        job = self.server.jobs.submit("failover", p.target, run)
        self._json(202, job.view())

    # -- the private network (Tailscale) ---------------------------------

    def _api_mesh(self) -> None:
        try:
            self._require_session()
        except AuthError as exc:
            self._auth_error(exc)
            return
        self._json(200, mesh_mod.state(cfg.load()))

    def _api_mesh_key(self) -> None:
        """Store the auth key. Write-only: only its fingerprint comes back."""
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        fp = mesh_mod.set_auth_key(str(data.get("key") or ""))
        self.server.activity.add(sess.username or "operator", "mesh key -> stored",
                                 "ok", f"fingerprint {fp}")
        self._json(200, {"stored": True, "fingerprint": fp})

    def _api_mesh_key_remove(self) -> None:
        sess = self._mutating()
        if sess is None:
            return
        removed = mesh_mod.clear_auth_key()
        self.server.activity.add(sess.username or "operator", "mesh key -> removed",
                                 "ok", "servers already joined stay joined")
        self._json(200, {"removed": removed})

    def _mesh_plan(self, data: dict):
        return mesh_mod.plan(cfg.load(), data, lambda f: None)

    def _api_mesh_plan(self) -> None:
        self._require_session_and_csrf()
        data = self._read_json()
        p = self._mesh_plan(data)
        self._json(200, {"steps": [st.view() for st in p.steps],
                         "warnings": p.warnings, "confirm": "mesh"})

    def _api_mesh_run(self) -> None:
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        if self._editable_store() is None:
            return
        cluster = cfg.load()

        def save(fn):
            store_mod.get_store().mutate(fn)
        p = mesh_mod.plan(cluster, data, save)
        if str(data.get("confirm") or "").strip() != "mesh":
            self._error(400, "type mesh to confirm")
            return
        actor = sess.username or "operator"

        def run(job):
            job.log.append("building the private network")
            try:
                out = mesh_mod.execute(cluster, p,
                                       log=lambda m: job.log.append(redact(str(m))))
            except Exception as exc:  # noqa: BLE001
                self.server.activity.add(actor, "mesh -> cluster", "failed", str(exc))
                raise
            self.server.activity.add(actor, "mesh -> cluster", "ok",
                                     "servers talk over the private network")
            return out

        job = self.server.jobs.submit("mesh", "network", run)
        self._json(202, job.view())

    # -- database credentials --------------------------------------------

    def _api_cred_inventory(self) -> None:
        """Every database credential: stored or not, a fingerprint, when
        it was set and where it is used. Never a password."""
        try:
            self._require_session()
        except AuthError as exc:
            self._auth_error(exc)
            return
        cluster = cfg.load()
        out = creds_mod.inventory(cluster)
        out["logins"] = creds_mod.logins(cluster)
        from . import vault
        out["encrypted_store"] = vault.available()
        out["pooler_managed"] = pgdog_mod.is_managed(cluster)
        dbs = list(cluster.primary_node.databases)
        if not dbs:
            # Nothing chosen yet: offer what the database actually holds,
            # when the control plane can sign in to it.
            primary = cluster.primary_node
            r = transport_mod.try_query(primary.admin_dsn(), creds_mod.DB_LIST_SQL,
                                timeout=5)
            dbs = [row[0] for row in (r.rows if r else []) if row and row[0]
                   and row[0] != "postgres"]
        out["databases"] = dbs
        out["pooler"] = bool(cluster.pooler is not None and cluster.pooler.enabled)
        self._json(200, out)

    def _api_cred_rotate_plan(self) -> None:
        self._require_session_and_csrf()
        data = self._read_json()
        role = str(data.get("role") or "")
        plan = creds_mod.plan_rotate(cfg.load(), role)
        self._json(200, {"role": role, "confirm": role,
                         "used_for": creds_mod.ROLES.get(role),
                         "steps": [st.view() for st in plan.steps],
                         "warnings": plan.warnings})

    def _api_cred_rotate(self) -> None:
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        role = str(data.get("role") or "")
        cluster = cfg.load()
        plan = creds_mod.plan_rotate(cluster, role)
        if str(data.get("confirm") or "").strip() != role:
            self._error(400, f"type the role ({role}) exactly to confirm")
            return
        actor = sess.username or "operator"

        def run(job):
            job.log.append(f"rotating {role}'s password")
            try:
                out = creds_mod.rotate(cluster, plan,
                                       log=lambda m: job.log.append(redact(str(m))))
            except Exception as exc:  # noqa: BLE001
                self.server.activity.add(actor, f"rotate -> {role}", "failed",
                                         str(exc))
                raise
            self.server.activity.add(actor, f"rotate -> {role}", "ok",
                                     "new password set and verified")
            return out

        job = self.server.jobs.submit("rotate", role, run)
        self._json(202, job.view())

    def _api_cred_login(self) -> None:
        """Test and save the password of a database login. The password
        is in this request only: never in the answer, a log or the
        activity feed (which gets a fingerprint)."""
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        login = str(data.get("login") or "").strip()
        server = str(data.get("server") or "").strip() or None
        password = data.get("password")
        if not isinstance(password, str):
            password = ""
        replaces = str(data.get("replaces") or "").strip()
        store = None
        if replaces and replaces != login:
            # Checked before anything is saved, so a refused switch
            # never leaves a password behind for a login nobody uses.
            replaces = _v.pg_ident(replaces, "the old login")
            store = self._editable_store()
            if store is None:
                return
        cluster = cfg.load()
        out = creds_mod.save_login(cluster, login, password, node_name=server,
                                   save_untested=bool(data.get("save_untested")))
        password = ""
        if out.get("saved") and store is not None:
            # The control plane signs in with a different login from now
            # on: wherever a server used the old one, it uses this one.
            def switch_login(c):
                for n in c.nodes:
                    if n.superuser == replaces:
                        n.superuser = login
                    if n.admin_user == replaces:
                        n.admin_user = login
            store.mutate(switch_login)
            out["signs_in_as"] = login
        if out.get("saved"):
            self.server.cached_snapshot(force=True)
            self.server.activity.add(
                sess.username or "operator", f"password saved -> {login}", "ok",
                f"fingerprint {out['fingerprint']}; "
                + ("tested on " + out["tested_on"] if out.get("tested")
                   else "saved untested, " + out["tested_on"] + " was unreachable"))
        else:
            self.server.activity.add(
                sess.username or "operator", f"password check -> {login}",
                "failed", out.get("message") or "refused")
        self._json(200, out)

    def _api_cred_pooler_admin(self) -> None:
        """Test and save PgDog's admin login. A new username replaces the
        old one in the topology, only once the test passes."""
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        login = str(data.get("login") or "").strip()
        password = data.get("password") if isinstance(data.get("password"), str) else ""
        cluster = cfg.load()
        store = None
        if cluster.pooler is not None and login and login != cluster.pooler.admin_user:
            store = self._editable_store()
            if store is None:
                return
        out = creds_mod.save_pooler_admin(cluster, login, password,
                                          save_untested=bool(data.get("save_untested")))
        password = ""
        if out.get("saved") and store is not None:
            def switch(c):
                if c.pooler is not None:
                    c.pooler.admin_user = login
            store.mutate(switch)
            out["signs_in_as"] = login
        if out.get("saved"):
            self.server.cached_snapshot(force=True)
        self.server.activity.add(
            sess.username or "operator", f"PgDog admin login -> {login}",
            "ok" if out.get("saved") else "failed",
            f"fingerprint {out['fingerprint']}" if out.get("saved")
            else (out.get("message") or "refused"))
        self._json(200, out)

    def _api_cred_app_adopt(self) -> None:
        """Keep an app login that already exists (tested, never changed)."""
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        name = str(data.get("name") or "").strip()
        database = str(data.get("database") or "").strip()
        password = data.get("password") if isinstance(data.get("password"), str) else ""
        cluster = cfg.load()
        if not self._ensure_routed(cluster, database):
            return
        cluster = cfg.load()
        out = creds_mod.adopt_app_login(cluster, name, database, password)
        password = ""
        if out.get("saved"):
            out["pooler_updated"] = self._reapply_pgdog(cluster)
        self.server.activity.add(
            sess.username or "operator", f"app login add existing -> {name}",
            "ok" if out.get("saved") else "failed",
            f"{database}; fingerprint {out['fingerprint']}" if out.get("saved")
            else (out.get("message") or "refused"))
        self._json(200, out)

    def _reapply_pgdog(self, cluster) -> bool | None:
        """Push the logins to a PgDog the control plane deployed."""
        from . import pgdog
        if cluster.pooler is None or not cluster.pooler.enabled:
            return None
        if not pgdog.is_managed(cluster):
            return False
        try:
            pgdog.execute(cluster, pgdog.plan_apply(cluster), log=lambda m: None)
        except Exception as exc:  # noqa: BLE001
            raise creds_mod.CredentialError(
                f"the login is saved, but PgDog was not updated: {redact(str(exc))}. "
                "Run 'ha-control pgdog apply --yes'") from exc
        return True

    def _ensure_routed(self, cluster, database: str) -> bool:
        """A database that is on the server but not chosen for routing
        yet joins the topology - only if the primary really holds it."""
        known = {d for n in cluster.nodes for d in n.databases}
        if not database or database in known:
            return True
        database = _v.pg_ident(database, "database")
        primary = cluster.primary_node
        r = transport_mod.try_query(primary.admin_dsn(),
                                    creds_mod.DB_LIST_SQL, timeout=10)
        live = {row[0] for row in (r.rows if r else []) if row}
        if database not in live:
            self._error(409, f"there is no database called {database} on "
                             f"{primary.name}" + ("" if r else
                             " (or the control plane cannot sign in to it: "
                             "save its password above first)"), code="blocked")
            return False
        store = self._editable_store()
        if store is None:
            return False

        def add_db(c):
            for n in c.nodes:
                if database not in n.databases:
                    n.databases.append(database)
        store.mutate(add_db)
        return True

    def _api_cred_app(self) -> None:
        """Create or re-key an application login. The password is in this
        one response (TLS, no-store) and nowhere else the browser sees:
        not in the job log, not in the activity log, not in a later GET."""
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        name = str(data.get("name") or "").strip()
        database = str(data.get("database") or "").strip()
        from . import pgdog
        exists = name in pgdog.Credentials().users()
        if exists and str(data.get("confirm") or "").strip() != name:
            self._error(400, f"{name} already exists and a new password breaks "
                             f"every app using the old one: type {name} to "
                             "confirm")
            return
        cluster = cfg.load()
        if not self._ensure_routed(cluster, database):
            return
        cluster = cfg.load()
        own = data.get("password") if isinstance(data.get("password"), str) else ""
        try:
            password = creds_mod.app_login(cluster, name, database,
                                           password=own or None)
        except pgdog.PgDogError as exc:
            raise creds_mod.CredentialError(str(exc)) from exc
        self.server.activity.add(sess.username or "operator",
                                 f"app login {'re-key' if exists else 'create'}"
                                 f" -> {name}", "ok",
                                 f"CONNECT on {database}; fingerprint "
                                 f"{creds_mod.fingerprint(password)}")
        # The operator's own password is never sent back; a generated
        # one is shown this once.
        self._json(200, {"name": name, "database": database,
                         "password": None if own else password,
                         "own_password": bool(own),
                         "fingerprint": creds_mod.fingerprint(password),
                         "rekeyed": exists})

    def _api_cred_app_remove(self) -> None:
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        name = str(data.get("name") or "").strip()
        if str(data.get("confirm") or "").strip() != name or not name:
            self._error(400, f"type the login ({name}) exactly to confirm")
            return
        msg = creds_mod.remove_app_login(cfg.load(), name)
        self.server.activity.add(sess.username or "operator",
                                 f"app login remove -> {name}", "ok", msg)
        self._json(200, {"ok": True, "message": msg})

    # -- read copies (logical replication) -----------------------------

    def _api_logical(self) -> None:
        try:
            self._require_session()
        except AuthError as exc:
            self._auth_error(exc)
            return
        cluster = cfg.load()
        primary = cluster.primary_node
        dbs, read = logical_mod.databases(primary)
        self._json(200, {"copies": logical_mod.status(cluster),
                         **logical_mod.followers(cluster),
                         "databases": dbs, "databases_read": read,
                         "blocked": logical_mod.blocked(cluster),
                         "adopting": adoption_mod.applies(cluster),
                         "asks_readers": not cluster.app_cidrs,
                         "clients": ([] if cluster.app_cidrs
                                     else logical_mod.clients(primary)),
                         "primary": primary.name,
                         "pg_version": cluster.pg_version})

    def _api_adoption(self) -> None:
        """What an adopted cluster still needs, one by one."""
        try:
            self._require_session()
        except AuthError as exc:
            self._auth_error(exc)
            return
        try:
            self._json(200, adoption_mod.view(cfg.load()))
        except (cfg.ConfigError, transport_mod.SQLError, transport_mod.SSHError,
                fixes_mod.FixError) as exc:
            self._error(409, redact(str(exc)), code="blocked")

    def _api_logical_plan(self) -> None:
        sess = self._require_session_and_csrf()
        data = self._read_json()
        try:
            _trial, lc, _solo, plan = logical_mod.plan_create(cfg.load(), data)
        except (logical_mod.LogicalError, cfg.ConfigError) as exc:
            self.server.activity.add(sess.username or "operator",
                                     f"read copy preview -> {data.get('name')}",
                                     "blocked", str(exc))
            self._error(409, str(exc), code="blocked")
            return
        self._json(200, {**lc.view(), "steps": [st.view() for st in plan.steps],
                         "warnings": plan.warnings, "confirm": lc.name,
                         "restart": any(st.name.startswith("logical decoding")
                                        for st in plan.steps)})

    def _api_logical_create(self) -> None:
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        if self._editable_store() is None:
            return
        try:
            trial, lc, solo, plan = logical_mod.plan_create(cfg.load(), data)
        except (logical_mod.LogicalError, cfg.ConfigError) as exc:
            self._error(409, str(exc), code="blocked")
            return
        if str(data.get("confirm") or "").strip() != lc.name:
            self._error(400, f"type the name ({lc.name}) exactly to confirm")
            return
        actor = sess.username or "operator"

        def save(_trial):
            store_mod.get_store().mutate(
                lambda c: c.logical.append(lc)
                if not any(x.name == lc.name for x in c.logical) else None)

        def run(job):
            job.log.append(f"creating the read copy {lc.name} of "
                           f"{', '.join(lc.databases)} on {lc.host}:{lc.port}")
            try:
                out = logical_mod.execute_create(
                    trial, lc, solo, plan, save,
                    log=lambda m: job.log.append(redact(str(m))))
            except Exception as exc:  # noqa: BLE001
                self.server.activity.add(actor, f"read copy -> {lc.name}",
                                         "failed", str(exc))
                raise
            self.server.activity.add(actor, f"read copy -> {lc.name}", "ok",
                                     f"{', '.join(lc.databases)} streaming")
            return out

        job = self.server.jobs.submit("read-copy", lc.name, run)
        self._json(202, job.view())

    def _api_logical_counts(self) -> None:
        self._require_session_and_csrf()
        data = self._read_json()
        try:
            out = logical_mod.compare_counts(cfg.load(),
                                             str(data.get("name") or ""), wait=20)
        except (logical_mod.LogicalError, cfg.ConfigError, transport_mod.SQLError,
                transport_mod.SSHError) as exc:
            self._error(409, str(exc), code="blocked")
            return
        self._json(200, out)

    def _api_logical_change(self, action: str) -> None:
        """Resync or remove a copy: typed name, then a job."""
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        if self._editable_store() is None:
            return
        name = str(data.get("name") or "").strip()
        try:
            cluster = cfg.load()
            lc = logical_mod.find(cluster, name)
            plan = (logical_mod.plan_resync if action == "resync"
                    else logical_mod.plan_remove)(cluster, name)
        except (logical_mod.LogicalError, cfg.ConfigError) as exc:
            self._error(409, str(exc), code="blocked")
            return
        if str(data.get("confirm") or "").strip() != lc.name:
            self._error(400, f"type the name ({lc.name}) exactly to confirm")
            return
        actor = sess.username or "operator"
        primary = cluster.primary

        def after_resync(c):
            for x in c.logical:
                if x.name == lc.name:
                    x.source = primary

        def after_remove(c):
            c.logical = [x for x in c.logical if x.name != lc.name]

        def run(job):
            try:
                out = logical_mod.run(cluster, lc, plan,
                                      log=lambda m: job.log.append(redact(str(m))))
            except Exception as exc:  # noqa: BLE001
                self.server.activity.add(actor, f"read copy {action} -> {lc.name}",
                                         "failed", str(exc))
                raise
            store_mod.get_store().mutate(
                after_resync if action == "resync" else after_remove)
            self.server.activity.add(actor, f"read copy {action} -> {lc.name}", "ok",
                                     "fed by " + primary if action == "resync"
                                     else "no longer fed; its data stays on its server")
            return out

        job = self.server.jobs.submit(f"read-copy-{action}", lc.name, run)
        self._json(202, job.view())

    def _api_sync(self) -> None:
        try:
            self._require_session()
        except AuthError as exc:
            self._auth_error(exc)
            return
        try:
            result = replication.sync_check(cfg.load(), wait=5.0)
        except (replication.ReplicationError, cfg.ConfigError) as exc:
            self._error(409, str(exc), code="blocked")
            return
        self._json(200, result)

def serve() -> None:
    # Keep the last lines of this process's own log for the Logs page
    # (they still go to stdout, so `docker logs` is unchanged).
    from . import console
    console.install_log_buffer()
    # The node store is seeded from the configuration file the first
    # time the app starts with one configured. The seed file stays
    # read-only; the store is what the console edits.
    try:
        store = store_mod.get_store()
        if store is not None and store.seed_if_missing():
            seeded = Path(cfg.DEFAULT_CONFIG_PATH).is_file()
            print(f"ha-control: created the node store {store.path} "
                  + (f"from {cfg.DEFAULT_CONFIG_PATH}" if seeded else
                     "with no servers yet - add the first one in the console"),
                  flush=True)
    except Exception as exc:  # noqa: BLE001
        print(f"ha-control: the node store could not be seeded: "
              f"{redact(str(exc))}", flush=True)
    from . import vault as vault_mod
    vault_mod.cleanup_stale()
    # Passwords typed into the console keep an encrypted copy in the
    # store; put back any that a replaced pgpass file lost.
    try:
        n = creds_mod.restore_saved_logins(cfg.load())
        if n:
            print(f"ha-control: restored {n} saved database password(s) "
                  "to the pgpass file", flush=True)
    except Exception as exc:  # noqa: BLE001
        print(f"ha-control: saved database passwords were not restored: "
              f"{redact(str(exc))}", flush=True)
    authenticator = auth_mod.Authenticator()
    for warning in authenticator.config.warnings:
        print(f"ha-control: {warning}", flush=True)
    if not authenticator.config.configured:
        print(
            "ha-control: the management API is CLOSED - no UI credential is "
            "configured. /healthz still answers.",
            flush=True,
        )
    srv = Server(("0.0.0.0", PORT), Handler, authenticator)
    try:
        srv.activity.attach(history_mod.audit_db())
        if srv.activity.db.error:
            print(f"ha-control: audit log: {srv.activity.db.error}", flush=True)
    except Exception as exc:  # noqa: BLE001 - never a reason not to start
        print(f"ha-control: the audit log is kept in memory only: "
              f"{redact(str(exc))}", flush=True)
    interval = settings_mod.number("HA_CONTROL_MONITOR_INTERVAL", 30.0)
    if interval > 0:
        notifier = monitor_mod.Fanout.from_env(lambda m: print(m, flush=True))

        def guard(cluster, writers):
            # An old primary that comes back writable is stopped again.
            if srv.read_only:
                return
            failover_mod.fence_strays(
                cluster, writers,
                log=lambda name, st, msg: srv.activity.add(
                    "monitor", f"fence -> {name}", st, msg))
        def af_save(fn):
            store = store_mod.get_store()
            if store is None:
                raise RuntimeError("the topology is read-only (no node store)")
            store.mutate(fn)
            fresh = cfg.load()
            if fresh.pooler is not None and fresh.pooler.enabled:
                try:
                    from . import pgdog
                    pgdog.execute(fresh, pgdog.plan_apply(fresh), log=lambda m: None)
                except Exception as exc:  # noqa: BLE001
                    srv.activity.add("auto-failover", "pgdog", "failed", str(exc))
            srv.cached_snapshot(force=True)

        def af_notify(ev):
            # The Settings page can replace it while we run.
            target = srv.monitor.notifier if srv.monitor else notifier
            if target is None:
                return
            payload = {"source": "ha-control", **ev,
                       "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
            threading.Thread(target=target.send, args=(payload,),
                             daemon=True, name="failover-webhook").start()

        srv.autofail = autofail_mod.AutoFailover(af_save, activity=srv.activity.add,
                                                 notify=af_notify)

        def cloud_save(fn):
            store = store_mod.get_store()
            if store is None:
                raise RuntimeError("the topology is read-only (no node store)")
            store.mutate(fn)
            return cfg.load()
        firewalls = cloud_mod.Follower(cloud_save, srv.activity.add)

        def on_sample(cluster, sample):
            if srv.read_only:
                return
            firewalls.observe(cluster)
            srv.autofail.observe(cluster, sample)
            syncrep.apply(cluster, sample, log=lambda name, value: srv.activity.add(
                "monitor", f"zero-loss replication -> {name}", "ok",
                value or "off: no standby to wait for"))

        def enrich(cluster, sample):
            b = cluster.backup or {}
            if not b.get("enabled") or srv.backups is None:
                return
            sample.backup = srv.backups.health() | {
                "enabled": True, "since": b.get("since"),
                "archive_failing": backup_mod.archive_failing(cluster)}
        srv.monitor = monitor_mod.Monitor(
            cfg.load, interval=interval, notifier=notifier,
            activity=srv.activity.add, guard=guard, on_sample=on_sample,
            enrich=enrich)
        srv.monitor.start()
        try:
            srv.trends = trends_mod.Trends(cfg.load, srv.monitor)
            srv.trends.start()
        except Exception as exc:  # noqa: BLE001
            print(f"ha-control: the monitoring graphs are off: {redact(str(exc))}",
                  flush=True)
        print(f"ha-control: monitoring every {interval:g}s"
              + (", alerts are sent on" if notifier else ""), flush=True)
    if not srv.read_only and vault_mod.available():
        srv.backups = backup_mod.Scheduler(cfg.load, activity=srv.activity.add)
        srv.backups.start()
    every = settings_mod.number("HA_CONTROL_PERF_INTERVAL", 300.0)
    if every > 0:
        try:
            srv.perf = perf_mod.Collector(cfg.load, interval=max(60.0, every))
            srv.perf.start()
        except Exception as exc:  # noqa: BLE001
            print(f"ha-control: query history is off: {redact(str(exc))}",
                  flush=True)
    print(f"ha-control: listening on 0.0.0.0:{PORT}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    serve()
