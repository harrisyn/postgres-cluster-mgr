"""Find a PgDog that already runs, and connect to it the way it is set up.

Two things made connecting an existing PgDog hard:

- Nobody knew which address to type. When the control plane runs next
  to PgDog (the same Docker host, Compose project or Swarm network),
  the right address is a container or service name, the Docker host's
  gateway, or `localhost` - none of which the servers' SSH scan finds.
  `find()` tries the likely ones from where the control plane runs and
  lists the ones that answer like PostgreSQL does.
- A PgDog that was not installed by us has no certificate from the
  cluster CA. Once setup moved the cluster to `verify-full`, the admin
  connection failed and PgDog showed as "not answering" although the
  applications were fine. `negotiate()` finds the strongest TLS mode
  the PgDog accepts and records it on the pooler, so the rest of the
  cluster keeps verify-full.

Nothing here writes to PgDog or to a server; the probes are a TCP
connection and PostgreSQL's 8-byte SSLRequest, then closed.
"""
from __future__ import annotations

import socket
import struct
from concurrent.futures import ThreadPoolExecutor

from . import transport as t
from . import validate as v
from .config import VERIFYING_SSLMODES, Cluster

# PostgreSQL's SSLRequest: length 8, code 80877103.
_SSL_REQUEST = struct.pack("!ii", 8, 80877103)
DEFAULT_PORT = 6432
# Names a PgDog is commonly reachable by from a container next to it.
_NAMES = ("pgdog", "pgdog-pgdog", "pooler", "host.docker.internal")


def _gateway() -> str | None:
    """The default gateway as this process sees it (the Docker host,
    when the control plane runs in a container)."""
    try:
        with open("/proc/net/route") as fh:
            next(fh)
            for line in fh:
                parts = line.split()
                if len(parts) > 2 and parts[1] == "00000000":
                    gw = int(parts[2], 16)
                    if gw:
                        return socket.inet_ntoa(struct.pack("<I", gw))
    except (OSError, ValueError, StopIteration):
        return None
    return None


def probe(host: str, port: int, timeout: float = 1.5) -> dict:
    """Does something speak PostgreSQL's protocol at host:port?

    `tls`: True when it offers TLS ('S'), False when it says no ('N').
    """
    out = {"host": host, "port": port, "open": False, "postgres": False,
           "tls": None, "error": None}
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            out["open"] = True
            s.settimeout(timeout)
            s.sendall(_SSL_REQUEST)
            b = s.recv(1)
            if b in (b"S", b"N"):
                out["postgres"] = True
                out["tls"] = b == b"S"
    except socket.gaierror:
        out["error"] = "no such name here"
    except (OSError, socket.timeout) as exc:
        out["error"] = str(exc)[:120] or "no answer"
    return out


def candidates(cluster: Cluster | None, found: list[dict] | None = None,
               typed: str | None = None) -> list[dict]:
    """The addresses worth trying, most likely first, without repeats."""
    out: list[dict] = []
    seen: set[tuple[str, int]] = set()

    def add(host, port, why):
        try:
            host = v.host(str(host))
            port = v.port(int(port or DEFAULT_PORT))
        except (v.ValidationError, TypeError, ValueError):
            return
        if (host, port) in seen:
            return
        seen.add((host, port))
        out.append({"host": host, "port": port, "why": why})

    if typed:
        add(typed, DEFAULT_PORT, "the address you typed")
    if cluster is not None and cluster.pooler is not None:
        add(cluster.pooler.host, cluster.pooler.port, "the PgDog already in the topology")
    for f in found or []:
        node_host = f.get("host")
        port = f.get("port") or DEFAULT_PORT
        if f.get("container"):
            add(f["container"], DEFAULT_PORT,
                f"PgDog container {f['container']} on {f.get('node')}, by its name")
        if node_host:
            add(node_host, port, f"PgDog found on {f.get('node')} ({f.get('how')})")
    for name in _NAMES:
        add(name, DEFAULT_PORT, "a common name for PgDog next to the control plane")
    gw = _gateway()
    if gw:
        add(gw, DEFAULT_PORT, "the Docker host this control plane runs on")
    add("127.0.0.1", DEFAULT_PORT, "this machine")
    if cluster is not None:
        for n in cluster.nodes:
            add(n.host, DEFAULT_PORT, f"the server {n.name}")
    return out[:24]


def find(cluster: Cluster | None, found: list[dict] | None = None,
         typed: str | None = None) -> list[dict]:
    """Every candidate that answers like PostgreSQL, with why it was tried."""
    cands = candidates(cluster, found, typed)
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda c: probe(c["host"], c["port"]), cands))
    hits = []
    for c, r in zip(cands, results):
        if r["postgres"]:
            hits.append(c | {"tls": r["tls"]})
    return hits


# -- connecting ---------------------------------------------------------

def _dsn(pooler, mode: str, root: str | None) -> str:
    tls = f"sslmode={mode}" + (f" sslrootcert={root}" if root and mode in VERIFYING_SSLMODES else "")
    return (f"host={pooler.host} port={pooler.port} dbname={pooler.admin_db} "
            f"user={pooler.admin_user} {tls} connect_timeout=5 application_name=ha-control")


def modes_for(cluster: Cluster) -> list[str]:
    """Strongest first. verify-full only once the cluster has a CA."""
    modes = []
    if cluster.sslmode in VERIFYING_SSLMODES and cluster.ssl_root_cert:
        modes.append(cluster.sslmode)
    modes += ["require", "prefer"]
    return modes


def classify(message: str) -> str:
    m = message.lower()
    if "is wrong, or the database does not exist" in m:
        # PgDog's own wording: it does not say which.
        return "login_or_database"
    if "database" in m and "does not exist" in m:
        return "no_such_database"
    if "server does not support ssl" in m or "ssl" in m or "certificate" in m:
        return "tls"
    from .credentials import _classify
    return _classify(message)


PROBLEMS = {
    "no_such_database": ("PgDog has no admin database by that name. A stock PgDog "
                         "calls it admin (the [admin] section of pgdog.toml)."),
    "login_or_database": ("PgDog refused the admin login: the password is wrong, or "
                          "there is no admin database by that name. Both are in "
                          "the [admin] section of pgdog.toml; a stock PgDog calls "
                          "the database and the user admin."),
    "wrong_password": ("PgDog refused the admin login: check the admin user and "
                       "password in the [admin] section of pgdog.toml."),
    "no_such_login": "PgDog has no admin user by that name.",
    "unreachable": ("Nothing answers at that address from where the control plane "
                    "runs. Use Find PgDog, or the name or address of its container."),
    "tls": "PgDog refused every TLS mode the control plane tried.",
    "not_allowed": "PgDog refused the connection.",
    "other": "PgDog refused the connection.",
}


def negotiate(cluster: Cluster, password: str | None = None) -> dict:
    """Sign in to the pooler's admin database with the strongest TLS mode
    it accepts. `password`: a password being tested (a one-off passfile);
    None uses the saved pgpass entry.

    Returns {"ok", "tls", "problem", "message", "detail", "verified"}.
    """
    pooler = cluster.pooler
    if pooler is None:
        raise ValueError("there is no pooler in the topology")
    last = {"ok": False, "tls": None, "problem": "other",
            "message": PROBLEMS["other"], "detail": ""}
    for mode in modes_for(cluster):
        dsn = _dsn(pooler, mode, cluster.ssl_root_cert)
        if password:
            from .credentials import _try_password
            r = _try_password(pooler.host, pooler.port, pooler.admin_user,
                              password, dsn, "SHOW POOLS")
            ok, detail = r["ok"], r.get("detail") or ""
        else:
            try:
                t.query(dsn, "SHOW POOLS", timeout=10)
                ok, detail = True, ""
            except t.SQLError as exc:
                ok, detail = False, str(exc)[:500]
        if ok:
            return {"ok": True, "tls": mode, "problem": None,
                    "verified": mode in VERIFYING_SSLMODES,
                    "message": _tls_note(mode), "detail": ""}
        problem = classify(detail)
        last = {"ok": False, "tls": None, "problem": problem,
                "message": PROBLEMS.get(problem, PROBLEMS["other"]),
                "detail": detail}
        # Only a TLS refusal is worth a weaker mode; a wrong password or
        # an unknown database fails the same way in every mode.
        if problem not in ("tls", "other"):
            break
    return last


def _tls_note(mode: str) -> str:
    if mode in VERIFYING_SSLMODES:
        return "Connected over TLS, and PgDog's certificate checks out against the cluster CA."
    if mode == "require":
        return ("Connected over TLS. PgDog's certificate is not from the cluster CA, "
                "so it is not checked; the rest of the cluster stays on verify-full.")
    return ("Connected. PgDog's admin port does not offer TLS, so this one "
            "connection is not encrypted. Keep PgDog on a private network "
            "with the control plane (a Docker network, a LAN or the tailnet), "
            "or give it a certificate.")
