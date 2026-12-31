"""One-click fixes for what the Overview page warns about.

Every warning that the control plane can put right itself carries a
`fix`, and every other one a `link` to the page where it is handled.
The browser sends back the warning's id, never a command: the plan is
worked out here, shown step by step, and run as a job.

What each fix may do is kept narrow on purpose, so that it is safe on a
cluster that was adopted as it is:

- it never rewrites the rules in `pg_hba.conf`, a login or replication (our
  own marked block is separate, see `accessrules.py`);
- a new server certificate is only kept once a certificate-checked
  connection to that server works, and is taken back when it does not;
- whatever restarts PostgreSQL has to be confirmed by typing the
  primary's name, and goes standby first, primary last.
"""
from __future__ import annotations

import base64
import copy
import os
import shlex
import time

from . import advisor
from . import perf
from . import pki
from . import provision as pv
from . import runtimes
from . import transport as t
from .config import VERIFYING_SSLMODES, Cluster, Node

FixError = perf.PerfError

LABELS = {
    "audit-access": "Allow the check",
    "rewind": "Turn it on",
    "certificates": "Set up certificates",
    "min-tls": "Require TLS 1.2",
    "scram": "Use SCRAM from now on",
    "runtime": "Correct it",
}

# (what the id starts with, the fix)
_FIXES = (
    ("security-hba-unreadable-", "audit-access"),
    ("no-rewind-", "rewind"),
    ("security-tls-", "certificates"),
    ("security-ssl-off-", "certificates"),
    ("security-ssl-old-", "min-tls"),
    ("security-pwenc-", "scram"),
    ("runtime-", "runtime"),
    # From the "finish adopting" list (adoption.py).
    ("adopt-certificates", "certificates"),
    ("adopt-access", "adopt-access"),
    ("adopt-settings", "adopt-settings"),
    ("adopt-all", "adopt-all"),
)

# (what the id starts with, where to go, what the link says)
_LINKS = (
    ("adopting", "#/replication/copies", "See what is missing"),
    ("no-servers", "#/setup", "Start the setup"),
    ("ssh-fencing", "#/architecture", "Fix the server's access"),
    ("unreachable-", "#/logs?node={node}&source=postgres", "Look at its log"),
    ("state-unknown-", "#/credentials", "Check the database login"),
    ("eol", "#/upgrades", "Open Upgrades"),
    ("primary-mismatch", "#/replication/switch", "Open Replication"),
    ("no-primary", "#/replication/switch", "Open Replication"),
    ("pooler-", "#/architecture", "Open PgDog's settings"),
    ("security-hba-", "#/terminal?node={node}", "Open a terminal on {node}"),
)


def kind_of(fid: str, cluster: Cluster) -> str | None:
    if fid.startswith("security-cert-expiry-"):
        # The CA itself is not replaced from here: everything trusts it.
        name = fid[len("security-cert-expiry-"):]
        return "certificates" if cluster.has_node(name) else None
    return next((k for p, k in _FIXES if fid.startswith(p)), None)


def annotate(cluster: Cluster, found: list[dict], reachable: set[str]) -> list[dict]:
    """Add the way out to each warning, and the ones only we can tell."""
    out = [dict(a) for a in found]
    for name, how in runtimes.known(
            [n for n in cluster.nodes if n.name in reachable]).items():
        node = cluster.node(name)
        was = (runtimes.words({"runtime": node.runtime_kind, "service": node.service})
               if node.service else "installed on the server itself")
        out.append({
            "id": f"runtime-{name}", "severity": "warning", "node": name,
            "title": f"PostgreSQL on {name} runs in a container",
            "detail": f"It runs in {runtimes.words(how)}, but is recorded here as "
                      f"{was}. Reading its log, changing its "
                      "settings and stopping it during a switch look in the wrong "
                      "place until this is corrected. Nothing on the server changes."})
    from . import accessrules
    if cluster.setup.get("adopted") and not cluster.hardened and not (
            accessrules.allowed(cluster) and cluster.sslmode == "verify-full"):
        out.append({
            "id": "adopting", "severity": "info", "node": None,
            "title": "This cluster is not fully adopted yet",
            "detail": "It is watched as it is. Read copies need a few settings first; "
                      "see what is there and what is missing, and turn it on from "
                      "there. Your replica and your own rules stay as they are."})
    for a in out:
        kind = kind_of(a["id"], cluster)
        if kind:
            a["fix"] = {"kind": kind, "label": LABELS[kind]}
            continue
        for start, href, label in _LINKS:
            if a["id"].startswith(start) and ("{node}" not in href or a.get("node")):
                node = a.get("node") or ""
                a["link"] = {"href": href.format(node=node),
                             "label": label.format(node=node)}
                break
    return out


def plan(cluster: Cluster, fid: str) -> tuple[pv.Plan, str | None]:
    """The steps for one warning, and what has to be typed, if anything."""
    kind = kind_of(fid, cluster)
    if cluster.is_empty or kind is None:
        raise FixError("there is nothing to run for this one")
    if kind.startswith("adopt-"):
        from . import adoption
        return {"adopt-access": adoption.plan_access,
                "adopt-settings": adoption.plan_settings,
                "adopt-all": adoption.plan_all}[kind](cluster, fid)
    return {"audit-access": _audit_access, "rewind": _rewind,
            "certificates": _certificates, "min-tls": _min_tls,
            "scram": _scram, "runtime": _runtime}[kind](cluster, fid)


def _new(cluster: Cluster, what: str) -> pv.Plan:
    p = cluster.primary_node
    return pv.Plan(node=p.name, host=p.host, version=int(cluster.pg_version or 0),
                   role=what)


def _named(cluster: Cluster, fid: str) -> Node:
    for n in cluster.nodes:
        if fid.endswith(f"-{n.name}"):
            return n
    raise FixError("that server is not part of the cluster any more")


def _nodes(cluster: Cluster) -> list[Node]:
    """Standbys first, the primary last; not the fenced ones."""
    return perf._restart_order(cluster)  # noqa: SLF001


def _settings(node: Node, names: tuple[str, ...]) -> dict[str, dict]:
    quoted = ", ".join(f"'{n}'" for n in names)
    return {r["name"]: r for r in perf._rows(  # noqa: SLF001
        node, "SELECT name, setting, source = 'command line' AS fixed "
        f"FROM pg_settings WHERE name IN ({quoted})", limit=8)}


def _need_ssh(nodes: list[Node]) -> None:
    bad = [n.name for n in nodes if not perf._ssh_ok(n)]  # noqa: SLF001
    if bad:
        raise FixError(f"this console cannot sign in to {', '.join(bad)} over SSH. "
                       "Connect the server on the Architecture page first")


def _way_in(nodes: list[Node]) -> list[pv.Step]:
    """Make sure SQL can be run as a superuser on each: with the saved
    login when it is one, else on the server itself."""
    remote = [n for n in nodes if not perf._sql_super(n)]  # noqa: SLF001
    _need_ssh(remote)
    return perf.runtime_steps(remote)


# -- the small ones ---------------------------------------------------------

def _runtime(cluster: Cluster, fid: str):
    node = _named(cluster, fid)
    p = _new(cluster, f"how PostgreSQL runs on {node.name}")
    p.steps = perf.runtime_steps([node])
    if not p.steps:
        raise FixError("this is already right; refresh the page")
    return p, None


def _audit_access(cluster: Cluster, _fid: str):
    primary = cluster.primary_node
    logins = list(dict.fromkeys(n.admin_user or n.superuser for n in cluster.nodes))
    p = _new(cluster, "access rules can be checked")
    p.steps = _way_in([primary])
    who = " and ".join(logins)

    def grant() -> str:
        perf.run_super(primary, "postgres", "\n".join(
            f"GRANT SELECT ON pg_catalog.pg_hba_file_rules TO {advisor.q(r)};\n"
            f"GRANT EXECUTE ON FUNCTION pg_catalog.pg_hba_file_rules() TO {advisor.q(r)};"
            for r in logins) + "\n")
        return "done; the standbys receive it from the primary"

    def check() -> str:
        end = time.time() + 20
        while True:
            left = [n.name for n in _nodes(cluster) if t.try_query(
                n.admin_dsn(), "SELECT count(*) FROM pg_hba_file_rules",
                timeout=8) is None]
            if not left:
                return "the access rules of every server can be read"
            if time.time() > end:
                raise perf.Unfinished(f"{', '.join(left)} still refuses")
            time.sleep(2)
    p.steps += [
        pv.Step("allow reading the access rules",
                f"let {who} read the rules in pg_hba.conf, on {primary.name}. Read "
                "only: it cannot change them, and it sees no passwords", local=grant),
        pv.Step("read the rules", "read them on every server", changes=False, local=check)]
    p.warnings.append("the check may then find rules worth tightening, and list them "
                      "here. That is the check working, not something new going wrong")
    return p, None


def _reload_setting(cluster: Cluster, fid: str, name: str, value: str,
                    what: str, warning: str):
    node = _named(cluster, fid)
    now = _settings(node, (name,)).get(name)
    if now and now["fixed"]:
        raise FixError(f"on {node.name}, {name} is set on the container's start "
                       "command, which wins over anything set from here. Change it there")
    p = _new(cluster, f"{name} on {node.name}")
    p.steps = _way_in([node])

    def go() -> str:
        perf.run_super(node, "postgres", perf._alter_system({name: value})  # noqa: SLF001
                       + "SELECT pg_reload_conf();\n")
        end = time.time() + 10
        while _settings(node, (name,))[name]["setting"] != value:
            if time.time() > end:
                raise FixError(f"{node.name} did not take the new value")
            time.sleep(0.5)
        return "in use"
    p.steps.append(pv.Step(what, f"set {name} to {value} on {node.name} and reload; "
                           "no restart", local=go))
    p.warnings.append(warning)
    return p, None


def _min_tls(cluster: Cluster, fid: str):
    return _reload_setting(
        cluster, fid, "ssl_min_protocol_version", "TLSv1.2", "refuse old encryption",
        "an application too old for TLS 1.2 can no longer connect. That is rare: "
        "TLS 1.2 dates from 2008")


def _scram(cluster: Cluster, fid: str):
    return _reload_setting(
        cluster, fid, "password_encryption", "scram-sha-256", "store passwords safely",
        "this counts for passwords set from now on. Existing ones keep working and "
        "stay as they are until each is set again")


# -- being able to rewind ---------------------------------------------------

def _rewind(cluster: Cluster, _fid: str):
    primary = cluster.primary_node
    todo: list[Node] = []
    p = _new(cluster, "quick rejoin after a switch")
    for n in _nodes(cluster):
        try:
            s = _settings(n, ("wal_log_hints", "data_checksums"))
        except t.SQLError as exc:
            if n.name == primary.name:
                raise FixError(f"{n.name} does not answer") from exc
            p.warnings.append(f"{n.name} does not answer, so it is left as it is")
            continue
        if any(s[k]["setting"] == "on" for k in s):
            continue
        why = None
        if s["wal_log_hints"]["fixed"]:
            why = ("sets wal_log_hints on its container's start command, which wins "
                   "over anything set from here")
        elif not perf._ssh_ok(n):  # noqa: SLF001
            why = "cannot be reached over SSH to restart it"
        if why and n.name == primary.name:
            raise FixError(f"{n.name} {why}")
        if why:
            p.warnings.append(f"{n.name} {why}, so it is left as it is")
            continue
        todo.append(n)
    if not any(n.name == primary.name for n in todo):
        raise FixError("this is already on; refresh the page")
    p.steps = perf.runtime_steps(todo)
    for n in todo:
        p.steps.append(perf._configure_step(  # noqa: SLF001
            cluster, n, f"turn it on for {n.name}",
            "set wal_log_hints = on and restart PostgreSQL there"
            + (" (a few seconds without the database)" if n.name == primary.name
               else " (it catches up by itself)"),
            {"wal_log_hints": "on"}, True))
    p.warnings.append("applications lose their connection for a few seconds when "
                      f"{primary.name} restarts; pick a quiet moment")
    return p, primary.name


# -- certificates -----------------------------------------------------------

_TLS_NAMES = ("ssl", "ssl_cert_file", "ssl_key_file")
_INSIDE = "ha-control-tls"      # in the data directory of a container


def _verifies(node: Node, root: str) -> str | None:
    """None when a certificate-checked connection works, else why not."""
    n = copy.copy(node)
    n.sslmode, n.sslrootcert = "verify-full", root
    try:
        t.query(n.dsn(), "SELECT 1", timeout=8)
        return None
    except t.SQLError as exc:
        return " ".join(str(exc).split())[:240]


def _install_files(node: Node, ca: pki.CA) -> dict[str, str]:
    """Put the certificate and key where PostgreSQL can read them. They
    travel on stdin. Returns the two settings that point at them."""
    script, stdin = pv._tls_bundle(ca, node)  # noqa: SLF001 - issues it too
    if not node.is_service:
        d = pv.tls_dir(node)
        t.ssh_exec(node.host, script, user=node.ssh_user, key=t._key_for(node),  # noqa: SLF001
                   timeout=60, input=stdin)
        return {"ssl_cert_file": f"{d}/server.crt", "ssl_key_file": f"{d}/server.key"}
    crt, key = ca.node_paths(node.name)
    data = t.query(node.dsn(), "SHOW data_directory", timeout=8).rows[0][0]
    inner = ('umask 077; mkdir -p "$1"; '
             'for f in server.crt server.key; do IFS= read -r l; '
             'printf %s "$l" | base64 -d > "$1/$f.tmp"; mv -f "$1/$f.tmp" "$1/$f"; done')
    t.ssh_exec(node.host, pv._script(  # noqa: SLF001
        f"c=$({node.container_query()})",
        '[ -n "$c" ] || { echo "the container is not running" >&2; exit 7; }',
        f'docker exec -i -u postgres "$c" sh -c {shlex.quote(inner)} sh '
        f"{shlex.quote(data + '/' + _INSIDE)}"),
        user=node.ssh_user, key=t._key_for(node), timeout=60,  # noqa: SLF001
        input="".join(base64.b64encode(f.read_bytes()).decode() + "\n"
                      for f in (crt, key)))
    # Relative to the data directory.
    return {"ssl_cert_file": f"{_INSIDE}/server.crt",
            "ssl_key_file": f"{_INSIDE}/server.key"}


def _certify(node: Node, ca: pki.CA) -> str:
    """Install, switch over with a reload, prove it, or take it back."""
    if _verifies(node, str(ca.cert_path)) is None and not _due(ca, node):
        return "already has a certificate that checks out"
    where = "', '".join(_TLS_NAMES)
    before = perf.run_super(node, "postgres", (
        "SELECT name || '|' || setting || '|' || (coalesce(sourcefile, '') LIKE "
        f"'%postgresql.auto.conf') FROM pg_settings WHERE name IN ('{where}');\n"))
    new = _install_files(node, ca) | {"ssl": "on"}
    perf.run_super(node, "postgres", perf._alter_system(new)  # noqa: SLF001
                   + "SELECT pg_reload_conf();\n")
    end = time.time() + 12
    while True:
        time.sleep(1)
        problem = _verifies(node, str(ca.cert_path))
        if problem is None:
            return "installed, and a certificate-checked connection works"
        if time.time() > end:
            break
    undo = []
    for line in before.splitlines():
        name, value, saved = line.strip().split("|")
        if name not in _TLS_NAMES:
            continue
        undo.append(perf._alter_system({name: value}) if saved in ("t", "true")  # noqa: SLF001
                    else f"ALTER SYSTEM RESET {name};\n")
    perf.run_super(node, "postgres", "".join(undo) + "SELECT pg_reload_conf();\n")
    raise FixError(f"a certificate-checked connection to {node.name} did not work, so "
                   f"its old certificate is back in use. It said: {problem}")


def _due(ca: pki.CA, node: Node) -> bool:
    crt, _ = ca.node_paths(node.name)
    return not crt.is_file() or pki.describe(crt).days_left <= pki.RENEW_WITHIN_DAYS


def _certificates(cluster: Cluster, _fid: str):
    from . import store as store_mod

    if os.environ.get("HA_CONTROL_PG_SSLMODE", "").strip() \
            and cluster.sslmode != "verify-full":
        raise FixError("HA_CONTROL_PG_SSLMODE is set in the environment and wins over "
                       "anything saved here. Remove it there and come back")
    st = store_mod.get_store()
    if st is None:
        raise FixError("this needs the encrypted store (HA_CONTROL_STORE), to "
                       "remember that connections are checked from now on")
    if cluster.fenced:
        raise FixError(f"{', '.join(cluster.fenced)} is taken out after a switch. "
                       "Bring it back on the Replication page first")
    nodes = _nodes(cluster)
    ca = pki.CA()
    for n in nodes:
        try:
            s = _settings(n, _TLS_NAMES)
            wal = perf._rows(n, "SELECT conninfo FROM pg_stat_wal_receiver", limit=8)  # noqa: SLF001
        except t.SQLError as exc:
            raise FixError(f"{n.name} does not answer. Every server has to, because "
                           "from then on only checked connections are made") from exc
        if any(r["fixed"] for r in s.values()):
            raise FixError(f"on {n.name}, the certificate is set on the container's "
                           "start command, which wins over anything set from here")
        info = " ".join(str(r["conninfo"] or "") for r in wal)
        if not cluster.hardened and any(f"sslmode={m}" in info for m in VERIFYING_SSLMODES):
            raise FixError(
                f"{n.name} already checks the primary's certificate against an "
                "authority of its own, and a new certificate would cut it off")
    p = _new(cluster, "certificates checked")
    # The files are written on the server, so SSH is needed either way.
    _need_ssh(nodes)
    p.steps = perf.runtime_steps(nodes)
    if not ca.exists():
        p.steps.append(pv.Step(
            "create the authority", "make the certificate authority of this cluster. "
            "Its key stays in this control plane", local=lambda: (
                ca.init(cluster.primary), "ready")[1]))
    for n in nodes:
        p.steps.append(pv.Step(
            f"certificate for {n.name}", "issue it, install it and reload (no "
            "restart). If a checked connection does not work, the old one is put back",
            local=lambda n=n: _certify(n, ca)))
    old = cluster.sslmode

    def switch() -> str:
        def change(c: Cluster) -> None:
            if not c.hardened:
                c.setup["tls_only"] = True
            if c.pooler is not None and c.pooler.tls is None and old != "verify-full":
                c.pooler.tls = old      # PgDog has no certificate from us
            c.sslmode, c.ssl_root_cert = "verify-full", str(ca.cert_path)
        st.mutate(change)
        return "from now on this console refuses a server it cannot recognise"
    p.steps.append(pv.Step("check from now on", "make this console verify every "
                           "server's certificate and name", local=switch))
    p.warnings.append("your applications, PgDog and replication carry on as they are. "
                      "Only a program that was given your current certificate to "
                      "compare against has to be given the new authority")
    return p, None
