"""ha-control - the PostgreSQL HA control plane CLI.

Destructive operations print a plan and refuse to proceed without
`--yes`. A switch additionally requires the target node's name to be
typed out, so a mistyped flag cannot promote the wrong node.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from . import config as cfg
from . import advisor, backup, liveup, logical, onboarding, ops, perf, pgdog, pki, provision, removal, replfind, replicas, replication, security, upgrade
from . import transport as t
from . import validate as v
from .config import ConfigError

# ANSI colours, disabled when not a tty.
_TTY = sys.stdout.isatty()


def _c(code: str, s: str) -> str:
    return f"\033[{code}m{s}\033[0m" if _TTY else s


BOLD = lambda s: _c("1", s)          # noqa: E731
DIM = lambda s: _c("2", s)           # noqa: E731
RED = lambda s: _c("31", s)          # noqa: E731
GREEN = lambda s: _c("32", s)        # noqa: E731
YELLOW = lambda s: _c("33", s)       # noqa: E731
BLUE = lambda s: _c("36", s)         # noqa: E731


def human_bytes(n: int | None) -> str:
    if n is None:
        return "-"
    f = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if f < 1024 or unit == "TiB":
            return f"{f:.1f} {unit}" if unit != "B" else f"{int(f)} B"
        f /= 1024
    return f"{f:.1f} TiB"


def cmd_status(args) -> int:
    cluster = cfg.load(args.config)
    st = ops.inspect_cluster(cluster)

    print(BOLD(f"\n  Cluster: {cluster.primary} is primary"))
    print(DIM(f"  config: {args.config or cfg.DEFAULT_CONFIG_PATH}\n"))

    print(BOLD("  NODES"))
    for ns in st.nodes:
        node = cluster.node(ns.name)
        if not ns.reachable:
            print(f"    {RED('●')} {ns.name:<14} {DIM('unreachable')}  {node.address}")
            if ns.error:
                print(DIM(f"        {ns.error[:120]}"))
            continue

        role = "PRIMARY" if ns.in_recovery is False else "replica"
        colour = GREEN if ns.in_recovery is False else BLUE
        print(f"    {colour('●')} {ns.name:<14} {role:<8} {node.address}")
        print(DIM(f"        version {ns.version}   wal_log_hints={ns.wal_log_hints}"
                  f"   checksums={'on' if ns.data_checksums else 'off'}"))
        if ns.lag_bytes is not None:
            print(DIM(f"        replica lag {human_bytes(ns.lag_bytes)}"
                      f" ({ns.lag_seconds:.1f}s)" if ns.lag_seconds is not None
                      else f"        replica lag {human_bytes(ns.lag_bytes)}"))
        elif ns.in_recovery:
            print(DIM(f"        replaying {ns.replay_lsn}"))
        ok, why = ns.can_rewind()
        if not ok:
            print(YELLOW(f"        ! {why}"))
        print(DIM(f"        databases: {', '.join(ns.databases) or '-'}"))

    if st.pooler:
        p = st.pooler
        print()
        print(BOLD("  POOLER"))
        state = "reachable" if p["reachable"] else RED("unreachable")
        print(f"    {p['name']} {p['host']}:{p['port']}  {state}")
        print(DIM(f"    the pooler thinks the primary is: {p['primary'] or 'unknown'}"))
        if p.get("error"):
            print(YELLOW(f"    ! {p['error']}"))
        for pool in p.get("pools", []):
            mark = GREEN("primary") if pool["role"] == "primary" else DIM("replica")
            print(DIM(f"      - {pool['database']:<16} "
                      f"{pool['host']}:{pool['port']:<6} ") + mark)

    if st.errors:
        print()
        for e in st.errors:
            print(RED(f"  error: {e}"))

    print()
    return 0


def cmd_plan(args) -> int:
    cluster = cfg.load(args.config)
    if args.switch_to:
        try:
            plan = ops.plan_switch(cluster, args.switch_to)
        except ops.SwitchBlocked as exc:
            print(RED(f"\n  Switch blocked: {exc}\n"))
            return 2
        print(plan.render())
        return 0

    st = ops.inspect_cluster(cluster)
    print(BOLD("  Cluster state"))
    for ns in st.nodes:
        role = "primary" if ns.in_recovery is False else "replica"
        print(f"    {ns.name:<14} {role:<10} "
              f"{'reachable' if ns.reachable else 'UNREACHABLE'}")
    print()
    print(DIM("  The configuration already matches the running cluster "
              "unless a node is listed above with a different role than "
              "the one in cluster.yaml."))
    print()
    return 0


def cmd_switch(args) -> int:
    cluster = cfg.load(args.config)
    target = args.to

    try:
        plan = ops.plan_switch(cluster, target)
    except ops.SwitchBlocked as exc:
        print(RED(f"\n  Switch blocked: {exc}\n"))
        return 2

    print()
    print(plan.render())
    print()

    if plan.warnings:
        for w in plan.warnings:
            print(YELLOW(f"  ! {w}"))
        print()

    if args.dry_run or not args.yes:
        print(BOLD("  This was a dry run. Nothing was changed."))
        print(DIM(f"  Re-run with --yes to perform the switch, or with "
                  f"--yes --force to skip the confirmation."))
        print()
        return 0

    # Typed confirmation unless --force.
    if not args.force:
        try:
            typed = input(f"  Type the target node name ({target}) to confirm: ")
        except (EOFError, KeyboardInterrupt):
            print()
            print(RED("  Aborted."))
            return 1
        if typed.strip() != target:
            print(RED(f"  '{typed.strip()}' does not match '{target}'. Aborted."))
            return 1

    print()
    print(BOLD("  Performing the switch..."))
    try:
        result = ops.execute_switch(
            cluster, target, dry_run=False,
            log=lambda m: print(DIM(f"    {m}")),
        )
    except ops.SwitchBlocked as exc:
        print()
        print(RED(f"  Switch failed and was stopped: {exc}"))
        print(RED("  The cluster state is now whatever the last completed "
                  "step left behind - check `ha-control status`."))
        return 3

    for s in result["steps"]:
        print(GREEN(f"    ok  {s}"))
    for w in result.get("warnings", []):
        print(YELLOW(f"    !   {w}"))

    print()
    print(GREEN(f"  The primary is now {result.get('new_primary', target)}."))
    if result.get("note"):
        print(DIM(f"  {result['note']}"))
    print()
    return 0


def _save_new_node(node):
    """Add a node to wherever the topology lives."""
    from . import store as store_mod
    store = store_mod.get_store()
    if store is None:
        raise replication.ReplicationError(
            "the topology is in cluster.yaml; add the node there (or configure "
            "HA_CONTROL_STORE) and run 'ha-control provision' for it")
    store.mutate(lambda c: c.nodes.append(node)
                 if not c.has_node(node.name) else None)


def cmd_add_replica(args) -> int:
    cluster = cfg.load(args.config)
    data = {"name": args.name, "host": args.host, "port": args.port}
    if args.cluster_name:
        data["pg_cluster"] = args.cluster_name
    if args.ssh_user:
        data["ssh_user"] = args.ssh_user
    try:
        trial, node, plan = replication.plan_add(cluster, data)
    except replication.ReplicationError as exc:
        print(RED(f"\n  {exc}\n"))
        return 2
    print()
    print(plan.render())
    print()
    if not args.yes:
        print(BOLD("  Dry run. Re-run with --yes to do it.\n"))
        return 0
    try:
        result = replication.execute_add(
            trial, node, plan, lambda _c: _save_new_node(node),
            log=lambda m: print(DIM(f"    {m}")))
    except replication.ReplicationError as exc:
        print(RED(f"\n  {exc}\n"))
        return 2
    for w in result.get("warnings", []):
        print(YELLOW(f"  ! {w}"))
    print(GREEN(f"\n  {node.name} is streaming as a replica "
                f"({trial.pg_version}/{node.pg_cluster}).\n"))
    return 0


def cmd_rejoin(args) -> int:
    cluster = cfg.load(args.config)
    try:
        plan = replication.plan_rejoin(cluster, args.name, args.method)
    except replication.ReplicationError as exc:
        print(RED(f"\n  {exc}\n"))
        return 2
    print(BOLD(f"\n  Rejoin {plan.node} as a replica of {plan.primary} "
               f"({plan.method})\n"))
    for w in plan.warnings:
        print(YELLOW(f"  ! {w}"))
    for i, st in enumerate(plan.steps, 1):
        print(f"  {i}. {st.name} - {st.description}")
    print()
    if not args.yes:
        print(BOLD("  Dry run. Re-run with --yes to do it.\n"))
        return 0
    try:
        replication.execute_rejoin(cluster, plan,
                                   log=lambda m: print(DIM(f"    {m}")))
    except replication.ReplicationError as exc:
        print(RED(f"\n  {exc}\n"))
        return 2
    print(GREEN(f"\n  {plan.node} is streaming from {plan.primary}.\n"))
    return 0


def _store_or_fail():
    from . import store as store_mod
    store = store_mod.get_store()
    if store is None:
        raise logical.LogicalError("read copies are kept in the encrypted node "
                                   "store; configure HA_CONTROL_STORE")
    return store


def _print_plan(p, yes: bool) -> bool:
    print()
    print(p.render())
    print()
    if not yes:
        print(BOLD("  Dry run. Re-run with --yes to do it.\n"))
    return yes


def cmd_copy(args) -> int:
    cluster = cfg.load(args.config)
    try:
        if args.copy_cmd == "list":
            rows = logical.status(cluster)
            if args.json:
                print(json.dumps(rows, indent=2))
                return 0
            if not rows:
                print(DIM("\n  No read copies.\n"))
            for r in rows:
                head = GREEN("current") if r["in_sync"] else RED("needs attention")
                print(f"\n  {BOLD(r['name'])}  {r['host']}:{r['port']}  fed by "
                      f"{r['source']}  {head}")
                for d in r["databases"]:
                    lag = "" if d.get("lag_bytes") is None else f", {d['lag_bytes']} bytes behind"
                    print(f"    {d['database']}: {d['state']}{lag}")
                for prob in r["problems"]:
                    print(YELLOW(f"    ! {prob}"))
            print()
            return 0 if all(r["in_sync"] for r in rows) else 1
        if args.copy_cmd == "counts":
            r = logical.compare_counts(cluster, args.name)
            for db in r["databases"]:
                for tb in db["tables"]:
                    line = f"    {db['database']}.{tb['table']}: {tb['primary']} / {tb['copy']}"
                    print(GREEN(line) if tb["match"] else RED(line))
            return 0 if r["match"] else 1
        if args.copy_cmd == "add":
            data = {"name": args.name, "host": args.host, "port": args.port,
                    "databases": args.database, "restart_ok": args.restart_ok}
            if args.cluster_name:
                data["pg_cluster"] = args.cluster_name
            trial, lc, solo, p = logical.plan_create(cluster, data)
            if not _print_plan(p, args.yes):
                return 0
            store = _store_or_fail()
            logical.execute_create(
                trial, lc, solo, p,
                lambda _t: store.mutate(lambda c: c.logical.append(lc)
                                        if not any(x.name == lc.name for x in c.logical)
                                        else None),
                log=lambda m: print(DIM(f"    {m}")))
            print(GREEN(f"\n  {lc.name} holds {', '.join(lc.databases)} and is streaming.\n"))
            return 0
        lc = logical.find(cluster, args.name)
        p = (logical.plan_resync if args.copy_cmd == "resync"
             else logical.plan_remove)(cluster, args.name)
        if not _print_plan(p, args.yes):
            return 0
        store = _store_or_fail()
        logical.run(cluster, lc, p, log=lambda m: print(DIM(f"    {m}")))
        if args.copy_cmd == "resync":
            def fix(c):
                for x in c.logical:
                    if x.name == lc.name:
                        x.source = cluster.primary
            store.mutate(fix)
        else:
            store.mutate(lambda c: setattr(c, "logical",
                                           [x for x in c.logical if x.name != lc.name]))
        print(GREEN(f"\n  {args.copy_cmd} of {lc.name}: done.\n"))
        return 0
    except logical.LogicalError as exc:
        print(RED(f"\n  {exc}\n"))
        return 2


def cmd_failover(args) -> int:
    from . import failover
    cluster = cfg.load(args.config)
    try:
        p = failover.plan(cluster, args.to)
        print(BOLD(f"\n  Emergency failover: {p.old_primary} -> {p.target}"))
        for c in p.candidates:
            print(f"    {c.name:<14} " + (f"received {c.received_lsn}, receiver "
                                          f"{c.receiver or 'stopped'}" if c.reachable
                                          else "unreachable"))
        for w in p.warnings:
            print(YELLOW(f"  ! {w}"))
        for i, st in enumerate(failover.steps_view(p), 1):
            print(f"  {i}. {st['name']} - {st['description']}")
        if not args.yes:
            print(DIM("\n  Re-run with --yes to do it.\n"))
            return 0
        typed = input(f"\n  Type '{p.confirm}' to confirm: ").strip()
        if typed != p.confirm:
            print(RED("  not confirmed; nothing changed\n"))
            return 2
        store = _store_or_fail()
        r = failover.execute(cluster, p, progress=lambda n, s, d, sec: print(
            DIM(f"    {n}: {s}" + (f" ({sec}s)" if sec is not None else "")
                + (f" - {d}" if d and s != "running" else ""))))
        store.mutate(lambda c: (setattr(c, "primary", p.target),
                                setattr(c, "fenced", sorted((set(c.fenced) | {p.old_primary})
                                                            - {p.target}))))
        print(GREEN(f"\n  {p.target} is the primary ({r['seconds']}s). {r['note']}.\n"))
        return 0
    except failover.FailoverError as exc:
        print(RED(f"\n  {exc}\n"))
        return 2


def cmd_mesh(args) -> int:
    from . import mesh
    cluster = cfg.load(args.config)
    try:
        if args.mesh_cmd == "status":
            st = mesh.state(cluster)
            print(BOLD("\n  Private network (Tailscale)"))
            print(f"    auth key: " + (GREEN("stored ") + st["key"]["fingerprint"]
                                      if st["key"]["stored"] else YELLOW("not set")))
            print(f"    tags: {', '.join(st['tags'])}")
            for m in st["members"]:
                print(f"    {m['name']:<14} {m['host']:<16} {m['mesh_ip'] or '-':<16} {m['state']}")
            print()
            return 0
        if args.mesh_cmd == "key":
            # Never from argv: read it from stdin, or a hidden prompt.
            if sys.stdin.isatty():
                import getpass
                key = getpass.getpass("  Tailscale auth key: ")
            else:
                key = sys.stdin.readline()
            print(GREEN(f"\n  stored, fingerprint {mesh.set_auth_key(key)}\n"))
            return 0
        store = _store_or_fail() if args.yes else None
        save = (lambda f: store.mutate(f)) if store else (lambda f: None)
        p = mesh.plan(cluster, {"tags": args.tag or None,
                                "restart_ok": args.restart_ok}, save)
        print(BOLD("\n  Build the private network"))
        for w in p.warnings:
            print(YELLOW(f"  ! {w}"))
        for i, st in enumerate(p.steps, 1):
            print(f"  {i}. {st.name} - {st.description}")
        if not args.yes:
            print(DIM("\n  Re-run with --yes to do it.\n"))
            return 0
        mesh.execute(cluster, p, log=lambda m: print(DIM(f"    {m}")))
        print(GREEN("\n  The servers talk over the private network.\n"))
        return 0
    except mesh.MeshError as exc:
        print(RED(f"\n  {exc}\n"))
        return 2


def cmd_credentials(args) -> int:
    from . import credentials as creds
    cluster = cfg.load(args.config)
    try:
        if args.cred_cmd == "list":
            inv = creds.inventory(cluster)
            if args.json:
                print(json.dumps(inv, indent=2))
                return 0
            print(BOLD("\n  Database roles") + DIM("  (fingerprints, never passwords)"))
            for r in inv["roles"]:
                state = (GREEN("stored ") + r["fingerprint"]) if r["stored"] \
                    else DIM("not managed here")
                print(f"    {r['role']:<12} {state}  {DIM(r['used_for'])}"
                      + (DIM(f"  set {r['set_at']}") if r.get("set_at") else ""))
            print(BOLD("\n  App logins"))
            for a in inv["apps"] or []:
                print(f"    {a['name']:<12} {a['database']}  {a['fingerprint']}")
            if not inv["apps"]:
                print(DIM("    none"))
            print()
            return 0
        p = creds.plan_rotate(cluster, args.role)
        print(BOLD(f"\n  Rotate {args.role}'s password"))
        for w in p.warnings:
            print(YELLOW(f"  ! {w}"))
        for i, st in enumerate(p.steps, 1):
            print(f"  {i}. {st.name} - {st.description}")
        if not args.yes:
            print(DIM("\n  Re-run with --yes to do it.\n"))
            return 0
        creds.rotate(cluster, p, log=lambda m: print(DIM(f"    {m}")))
        print(GREEN(f"\n  {args.role} has a new password, in use everywhere.\n"))
        return 0
    except creds.CredentialError as exc:
        print(RED(f"\n  {exc}\n"))
        return 2


def cmd_sync_check(args) -> int:
    cluster = cfg.load(args.config)
    try:
        r = replication.sync_check(cluster, wait=args.wait)
    except replication.ReplicationError as exc:
        print(RED(f"\n  {exc}\n"))
        return 2
    if args.json:
        print(json.dumps(r, indent=2))
        return 0 if r["all_in_sync"] else 1
    print(BOLD(f"\n  {r['primary']} at {r['lsn']} (timeline {r['timeline']})\n"))
    for row in r["replicas"]:
        if row["in_sync"]:
            print(GREEN(f"    in sync   {row['name']}  ({row.get('sync_state') or 'async'})"))
        else:
            print(RED(f"    behind    {row['name']}: " + "; ".join(row["problems"])))
    print()
    return 0 if r["all_in_sync"] else 1


def cmd_remove_replica(args) -> int:
    cluster = cfg.load(args.config)

    def save(fn):
        _store_or_fail().mutate(fn)
        return cfg.load(args.config)
    return _perf_plan(cluster, removal.plan(cluster, args.name, save), args.name,
                      args.yes)


def cmd_add_database(args) -> int:
    cluster = cfg.load(args.config)
    try:
        result = replicas.add_database(cluster, args.name, dry_run=not args.yes)
    except replicas.ReplicaError as exc:
        print(RED(f"\n  {exc}\n"))
        return 2
    if result["status"] == "dry-run":
        print(BOLD("\n  Dry run. Re-run with --yes to do it.\n"))
        print(result["plan"])
        return 0
    for s in result["steps"]:
        print(GREEN(f"    ok  {s}"))
    print()
    return 0


def cmd_apply(args) -> int:
    """Reconcile the config with the running cluster.

    The only mutation is rewriting cluster.yaml so its `primary` field
    matches reality, and adding any node in the file that the cluster
    does not have yet (which is reported, not done silently).
    """
    cluster = cfg.load(args.config)
    st = ops.inspect_cluster(cluster)

    actual_primary = None
    for ns in st.nodes:
        if ns.reachable and ns.in_recovery is False:
            actual_primary = ns.name
            break

    if actual_primary is None:
        print(RED("\n  Could not determine the actual primary - no node "
                  "reported itself as out of recovery.\n"))
        return 2

    if actual_primary == cluster.primary:
        print(GREEN("\n  cluster.yaml already matches the running cluster.\n"))
        return 0

    print(YELLOW(f"\n  cluster.yaml says {cluster.primary!r} is the primary, "
                 f"but {actual_primary!r} is actually out of recovery."))
    if args.dry_run or not args.yes:
        print(BOLD("  Dry run. Re-run with --yes to rewrite the config.\n"))
        return 0

    old = cluster.primary
    cluster.primary = actual_primary
    path = Path(args.config or cfg.DEFAULT_CONFIG_PATH)
    cfg.dump(cluster, path)
    print(GREEN(f"\n  Rewrote {path}: primary {old} -> {actual_primary}\n"))
    return 0


def cmd_validate(args) -> int:
    try:
        cluster = cfg.load(args.config)
    except ConfigError as exc:
        print(RED(f"\n  Configuration is not usable: {exc}\n"))
        return 2
    print(GREEN(f"\n  Configuration is valid: {len(cluster.nodes)} nodes, "
                f"primary={cluster.primary}"))
    print(DIM(f"  replicas: {[n.name for n in cluster.replicas]}"))
    if cluster.pooler:
        print(DIM(f"  pooler: {cluster.pooler.name} "
                  f"{cluster.pooler.host}:{cluster.pooler.port}"))
    print()
    return 0


def cmd_tls_init_ca(args) -> int:
    info = pki.CA().init(force=args.force)
    print(GREEN(f"\n  CA created: {info.path}"))
    print(DIM(f"  valid until {info.not_after}; the key stays in "
              f"{pki.pki_dir()} (0600)"))
    print(f"  Point the control plane at it with tls.root_cert: {info.path}\n")
    return 0


def cmd_tls_issue(args) -> int:
    cluster = cfg.load(args.config)
    names = [n.name for n in cluster.nodes] if args.all else (args.node or [])
    if not names:
        print(RED("\n  name a node with --node, or pass --all\n"))
        return 2
    ca = pki.CA()
    for name in names:
        node = cluster.node(name)
        info = ca.issue_server(name, pki.node_hosts(node))
        crt, key = ca.node_paths(name)
        print(GREEN(f"  {name}: ") + f"{crt}  (valid for {', '.join(info.sans)};"
              f" until {info.not_after})")
    print(DIM("\n  Install each .crt/.key on its node (owned by postgres, key "
              "0600), set ssl_cert_file / ssl_key_file / ssl_ca_file, and "
              "reload.\n"))
    return 0


def cmd_tls_status(args) -> int:
    cluster = cfg.load(args.config)
    st = pki.CA().status([n.name for n in cluster.nodes])
    print(BOLD(f"\n  PKI in {st['dir']}"))
    print(f"  client sslmode: {cluster.sslmode}"
          + (f", root cert {cluster.ssl_root_cert}" if cluster.ssl_root_cert else ""))

    def line(label, info):
        if not info:
            return f"  {label:<18} " + YELLOW("none")
        colour = RED if info["days_left"] <= pki.RENEW_WITHIN_DAYS else GREEN
        return (f"  {label:<18} " + colour(f"{info['days_left']} days left")
                + DIM(f"  ({info['not_after']})"))
    print(line("CA", st["ca"]))
    for name, info in st["nodes"].items():
        print(line(name, info))
    print()
    return 0


def cmd_security_audit(args) -> int:
    cluster = cfg.load(args.config)
    findings = security.audit(cluster, now=0)  # never served from the cache
    if not findings:
        print(GREEN("\n  No findings.\n"))
        return 0
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    print()
    for f in sorted(findings, key=lambda f: order.get(f["level"], 9)):
        colour = RED if f["level"] in ("critical", "high") else YELLOW
        print(colour(f"  [{f['level']}] {f['title']}"))
        print(DIM(f"      {f['detail']}"))
    print()
    return 1 if any(f["level"] in ("critical", "high") for f in findings) else 0


def cmd_security_roles_sql(args) -> int:
    print(security.roles_sql(args.monitor, args.admin, args.replicator))
    return 0


def cmd_security_hba(args) -> int:
    cluster = cfg.load(args.config)
    try:
        print(security.hba_conf(cluster, args.control_cidr, args.app_cidr,
                                replicator=args.replicator))
    except v.ValidationError as exc:
        print(RED(f"\n  {exc}\n"))
        return 2
    return 0


def cmd_provision(args) -> int:
    cluster = cfg.load(args.config)
    p = provision.plan(cluster, args.node, args.version, args.control_cidr,
                       args.app_cidr, role=args.role)
    print()
    for line in p.render().splitlines():
        print(f"  {line}")
    if not args.yes:
        print(BOLD("\n  Dry run. Re-run with --yes to do it.\n"))
        return 0
    print()
    result = provision.execute(cluster, p,
                               log=lambda m: print(DIM(f"  {m}")))
    print(GREEN(f"\n  {result['node']} is running PostgreSQL "
                f"{result['version']} as a {result['role']}.\n"))
    return 0


def _perf_plan(cluster, p, confirm: str | None, yes: bool) -> int:
    print()
    for i, st in enumerate(p.steps, 1):
        print(f"  {i}. {st.name} - {st.description}")
    for w in p.warnings:
        print(YELLOW(f"  ! {w}"))
    if not yes:
        print(BOLD("\n  Dry run. Re-run with --yes to do it.\n"))
        return 0
    if confirm:
        typed = input(f"\n  Type '{confirm}' to confirm: ").strip()
        if typed != confirm:
            print(RED("  not confirmed; nothing changed\n"))
            return 2
    perf.execute(p, log=lambda m: print(DIM(f"  {m}")))
    print(GREEN("\n  Done.\n"))
    return 0


def cmd_perf(args) -> int:
    cluster = cfg.load(args.config)
    if args.perf_command == "enable":
        p = perf.plan_enable(cluster)
        restart = any(s.name.startswith("load on") for s in p.steps)
        return _perf_plan(cluster, p, cluster.primary if restart else None, args.yes)
    if args.perf_command == "apply":
        f = perf.find(cluster, args.db, args.id)
        print(BOLD(f"\n  {f.title}"))
        return _perf_plan(cluster, perf.plan_apply(cluster, f),
                          perf.confirm_text(cluster, f), args.yes)
    r = perf.report(cluster, args.db)
    s = r["summary"]
    print(BOLD(f"\n  {r['db']}: {advisor.size(s['bytes'])}, "
               f"query tracking {r['tracking']['state']}"))
    for x in r["findings"]:
        paint = RED if x["level"] == "now" else (
            YELLOW if x["level"] == "soon" else DIM)
        print(paint(f"\n  {x['title']}") + DIM(
            f"  [{x['id']}]" if x["action"] else "  [guide]"))
        print(f"    {x['why']}")
        for e in x["evidence"]:
            print(DIM(f"    - {e}"))
    if not r["findings"]:
        print(GREEN("\n  Nothing to improve."))
    if r["queries"]:
        print(BOLD("\n  Where the time goes"))
        for x in r["queries"][:args.top]:
            print(f"    {x['share']:>5.0%}  {advisor.ms(x['mean_ms']):>8} x "
                  f"{x['calls']:<8,} {x['title'][:90]}"
                  + DIM(f"  ({x['version_count']} versions)" if x["version_count"] > 1 else ""))
    print()
    return 0


def cmd_backup(args) -> int:
    cluster = cfg.load(args.config)
    if not (cluster.backup or {}).get("enabled"):
        print(YELLOW("\n  Backups are off. Turn them on in the console, Backups page.\n"))
        return 1
    node = cluster.primary_node
    if args.backup_command == "run":
        kind = "full" if args.full else "diff"
        backup.run_backup(node, kind)
        print(GREEN(f"\n  {kind} backup finished.\n"))
        return 0
    got = backup.info(node)["backups"]
    if args.backup_command == "test":
        r = backup.run_test(cluster, got)
        print(GREEN(f"\n  Restored {r['backup']} on {r['node']} and read every table of "
                    f"{', '.join(r['databases'])}.\n"))
        return 0
    print()
    for b in got:
        print(f"  {time.strftime('%Y-%m-%d %H:%M', time.gmtime(b['at']))} UTC  "
              f"{b['type']:<5} {human_bytes(b['bytes']):>10}  {b['label']}")
    print("" if got else YELLOW("  No backup yet.\n"))
    return 0 if got else 1


def _run_pooler_plan(cluster, p, yes: bool) -> int:
    print()
    for line in p.render().splitlines():
        print(f"  {line}")
    if not yes:
        print(BOLD("\n  Dry run. Re-run with --yes to do it.\n"))
        return 0
    print()
    pgdog.execute(cluster, p, log=lambda m: print(DIM(f"  {m}")))
    print(GREEN("\n  Done.\n"))
    return 0


def cmd_pgdog_deploy(args) -> int:
    cluster = cfg.load(args.config)
    return _run_pooler_plan(cluster, pgdog.plan_deploy(
        cluster, args.image, metrics_port=args.metrics_port), args.yes)


def cmd_pgdog_apply(args) -> int:
    cluster = cfg.load(args.config)
    return _run_pooler_plan(cluster, pgdog.plan_apply(
        cluster, metrics_port=args.metrics_port), args.yes)


def cmd_pgdog_user_add(args) -> int:
    cluster = cfg.load(args.config)
    if not args.yes:
        print(BOLD(f"\n  Would create login {args.name} on the primary "
                   f"(CONNECT on {args.database}, no other privileges) with a "
                   "generated password stored as a SCRAM verifier, and record "
                   "it for PgDog. Re-run with --yes.\n"))
        return 0
    password = pgdog.add_user(cluster, args.name, args.database)
    print(GREEN(f"\n  {args.name} created."))
    if args.show_password:
        # Only on request, and only to a terminal.
        if not sys.stdout.isatty():
            print(RED("  refusing to print a password to a pipe or file\n"))
            return 2
        print(f"  password: {password}")
    else:
        print(DIM("  The password is in the credential store (pgdog/users.json, "
                  "0600). Pass --show-password to print it once."))
    print(DIM("  Run 'ha-control pgdog apply --yes' to give it to PgDog.\n"))
    return 0


def cmd_pgdog_user_list(args) -> int:
    users = pgdog.Credentials().users()
    print()
    for name, u in sorted(users.items()):
        print(f"  {name:<24} {u['database']}")
    print() if users else print(DIM("  no application logins\n"))
    return 0


def cmd_adopt(args) -> int:
    cluster = cfg.load(args.config)
    d = upgrade.detect(cluster.node(args.node))
    a = d.assessment
    print(BOLD(f"\n  {d.node}: {d.version}"))
    colour = RED if not a.supported else (YELLOW if a.majors_behind or
                                           a.minors_behind else GREEN)
    print(colour(f"  {a.summary()}"))
    print(DIM(f"  (release data: {a.source})"))
    print(f"  databases: {', '.join(d.databases) or '-'}   size: {d.size}")
    print(f"  extensions: {', '.join(d.extensions) or '-'}")
    print(f"  checksums: {d.checksums}   wal_log_hints: {d.wal_log_hints}   "
          f"ssl: {d.ssl}")
    for n in d.notes:
        print(YELLOW(f"  ! {n}"))
    print()
    print("  Choose one:")
    print(f"    keep {a.major}:  ha-control adopt --node {d.node} --maintain --yes")
    if a.majors_behind:
        print(f"    upgrade:  ha-control upgrade check --to {a.latest_major}")
    print()
    if args.maintain:
        if not args.yes:
            print(BOLD(f"  Would pin the cluster to PostgreSQL {a.major}. "
                       "Re-run with --yes.\n"))
            return 0
        upgrade.maintain(cluster, d)
        cfg.dump(cluster, args.config or cfg.DEFAULT_CONFIG_PATH)
        print(GREEN(f"  The cluster is pinned to PostgreSQL {a.major}; new "
                    "nodes will be provisioned with it.\n"))
    return 0


def _save_cluster(args):
    """Change the topology where it is kept, one change at a time."""
    from . import store as store_mod

    def save(change):
        store = store_mod.get_store()
        if store is not None:
            store.mutate(change)
        else:
            cluster = cfg.load(args.config)
            change(cluster)
            cfg.dump(cluster, args.config or cfg.DEFAULT_CONFIG_PATH)
        return cfg.load(args.config)
    return save


def _upgrade_check(cluster, args) -> int:
    r = liveup.check(cluster, args.to, args.image)
    print(BOLD(f"\n  {r['node']}: PostgreSQL {r['version']} to {r['to']}\n"))
    for i in r["items"]:
        mark = {"block": RED("  x"), "warn": YELLOW("  !"), "ok": GREEN("  ok")}[i["level"]]
        print(f"{mark} {i['title']}")
        if i["detail"] and i["level"] != "ok":
            print(DIM(f"     {i['detail']}"))
    names = {"live": "while everything keeps running", "pause": "with a pause"}
    print()
    for way, w in r["ways"].items():
        print(f"  --method {way:<6} {names[way]}: "
              + (GREEN("possible") if w["ok"] else RED("not possible")))
    print()
    return 0 if r["best"] else 1


def _upgrade_status(cluster) -> int:
    v = liveup.view(cluster)
    u = v["upgrade"]
    if not u:
        print(f"\n  No upgrade under way. {v['primary']} runs PostgreSQL {v['version']}.")
        newest = max(v["versions"])
        print("  That is the newest one.\n" if v["version"] == newest else
              f"  Start with: ha-control upgrade check --to {newest}\n")
        return 0
    print(BOLD(f"\n  {u['node']}: PostgreSQL {u['old']} to {u['new']}, {u['phase']}"))
    if u["result"]:
        print(f"  writes waited {u['result']['seconds']} seconds at the switch")
    if u["phase"] == "ready" and u["method"] == "live":
        st = liveup.status(cluster)
        print(f"  {st['ready']} of {st['tables']} tables are copied, "
              f"{human_bytes(st['lag'])} behind")
    for name, how in u["standbys"].items():
        print(f"  {name}: " + ("on the new version" if how == "new" else "has to be rebuilt"))
    for s in u.get("snippets", []):
        print(YELLOW(f"\n  In the {'stack' if s['by'] == 'swarm' else 'Compose'} file of "
                     f"{s['service']}, from now on:"))
        print("\n".join("    " + x for x in s["text"].splitlines()))
    print()
    return 0


def cmd_upgrade(args) -> int:
    cluster = cfg.load(args.config)
    act = args.action
    if act == "status":
        return _upgrade_status(cluster)
    if act in ("check", "prepare") and not args.to:
        print(RED("\n  Say which version: --to 18\n"))
        return 2
    if act == "check":
        return _upgrade_check(cluster, args)
    p, word = liveup.plan(cluster, act, {"to": args.to, "method": args.method,
                                         "image": args.image, "name": args.name},
                          _save_cluster(args))
    print()
    for w in p.warnings:
        print(YELLOW(f"  ! {w}"))
    for i, s in enumerate(p.steps, 1):
        print(f"  {i}. {s.name}: {s.description}")
    if not args.yes:
        print(BOLD("\n  Nothing has been done yet. To do it, add --yes"
                   + (f" --confirm {word}" if word else "") + "\n"))
        return 0
    if word and args.confirm != word:
        print(RED(f"\n  Type the name to go ahead: --confirm {word}\n"))
        return 2
    print()

    def progress(name, how, detail, seconds):
        colour = {"ok": GREEN, "failed": RED, "warn": YELLOW}.get(how, DIM)
        print(colour(f"  {name}: {detail}"))
    out = perf.execute(p, log=lambda m: None, progress=progress)
    print(YELLOW("\n  Done, with something left to look at.\n") if out["unfinished"]
          else GREEN("\n  Done.\n"))
    return 1 if out["unfinished"] else 0


def cmd_upgrade_rollback(args) -> int:
    cluster = cfg.load(args.config)
    new = cluster.pg_version
    if not new or new <= args.old:
        print(RED(f"\n  the cluster is not recorded as upgraded from "
                  f"{args.old}\n"))
        return 2
    print(BOLD(f"\n  Roll {args.node} back from {new} to {args.old}: stop {new}, "
               f"swap the ports, start {args.old}. Writes made on {new} since "
               "the upgrade are NOT carried back."))
    if not args.yes:
        print(BOLD("  Dry run. Re-run with --yes to do it.\n"))
        return 0
    upgrade.run_simple(cluster, args.node, upgrade.rollback_script(args.old, new),
                       log=lambda m: print(DIM(m)))
    cluster.pg_version = args.old
    cfg.dump(cluster, args.config or cfg.DEFAULT_CONFIG_PATH)
    print(GREEN(f"\n  {args.node} is back on PostgreSQL {args.old}.\n"))
    return 0


def cmd_upgrade_finalize(args) -> int:
    cluster = cfg.load(args.config)
    new = cluster.pg_version
    if not new or new <= args.old:
        print(RED(f"\n  the cluster is not recorded as upgraded from "
                  f"{args.old}\n"))
        return 2
    if args.confirm != args.node:
        print(RED(f"\n  This drops the old {args.old} cluster on {args.node}, and "
                  f"with it the rollback. Type the node name: --confirm "
                  f"{args.node}\n"))
        return 2
    upgrade.run_simple(cluster, args.node, upgrade.finalize_script(args.old, new),
                       log=lambda m: print(DIM(m)))
    print(GREEN(f"\n  The old {args.old} cluster on {args.node} is gone.\n"))
    return 0


def _ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        got = input(f"  {prompt}{suffix}: ").strip()
    except EOFError:
        got = ""
    return got or default


def _yes(prompt: str, default: bool = False) -> bool:
    got = _ask(prompt + (" (Y/n)" if default else " (y/N)")).lower()
    return default if not got else got in ("y", "yes")


def _interview(cluster) -> dict:
    primary = cluster.primary_node
    others = [n.name for n in cluster.nodes if n.name != primary.name]
    answers: dict = {}
    print(BOLD("\n  Answer a few questions; nothing runs until you confirm.\n"))
    if _yes(f"Is there already a PostgreSQL database on {primary.name} "
            f"({primary.address})?"):
        answers["mode"] = "existing"
        d = upgrade.detect(primary)
        a = d.assessment
        print(BOLD(f"\n  {d.node} runs {d.version}"))
        print(f"  {a.summary()}")
        print(DIM(f"  databases: {', '.join(d.databases) or '-'}   size: {d.size}"))
        for n in d.notes:
            print(YELLOW(f"  ! {n}"))
        print()
        found = replfind.find(cluster)
        for line in replfind.names(found):
            print(f"  already in place: {line}")
        if found["error"]:
            print(YELLOW(f"  ! could not read replication: {found['error']}"))
        if _yes("Keep everything as it is (nothing on the servers changes; "
                "monitoring only)?", default=found["state"] != "none"):
            answers["action"] = "adopt"
            return answers
        keep = _yes(f"Keep PostgreSQL {a.major} (new nodes match it)? "
                    "Answer n to upgrade side by side", default=a.supported)
        answers["action"] = "maintain" if keep else "upgrade"
        if not keep:
            options = [m for m in provision.SUPPORTED_VERSIONS if m > a.major]
            answers["upgrade_to"] = _ask(
                f"Upgrade to ({', '.join(map(str, options))})",
                str(max(options)) if options else "")
            answers["upgrade_method"] = _ask(
                "Method: upgrade (copy), clone (reflinks) or dump", "upgrade")
    else:
        answers["mode"] = "new"
        view = onboarding.versions_view()
        answers["version"] = _ask(
            "PostgreSQL version to install ("
            + ", ".join(str(r["major"]) for r in view["versions"]) + ")",
            str(view["recommended"] or ""))
    if others:
        got = _ask("Replicas to clone (comma-separated, '-' for none)",
                   ",".join(others))
        answers["replicas"] = [] if got == "-" else \
            [x.strip() for x in got.split(",") if x.strip()]
    answers["control_cidrs"] = _ask(
        "The control plane's address (CIDR, e.g. 10.0.0.10/32)")
    answers["app_cidrs"] = _ask("Application networks (CIDR, optional)")
    if _yes("Put PgDog in front of the cluster?"):
        answers["pooler"] = {
            "host": _ask("Pooler host"),
            "port": _ask("Pooler port", str(onboarding.DEFAULT_POOLER_PORT)),
            "image": _ask("PgDog image (pinned tag or digest)",
                          "ghcr.io/pgdogdev/pgdog:"),
            "app_user": _ask("Application login"),
            "app_database": _ask("Application database"),
        }
    return answers


def cmd_init(args) -> int:
    """The guided first-run setup (the console's Setup view, in a terminal)."""
    path = args.config or cfg.DEFAULT_CONFIG_PATH
    cluster = cfg.load(args.config)
    from . import store as store_mod
    editable = store_mod.get_store() is not None or os.access(
        Path(path) if Path(path).exists() else Path(path).parent, os.W_OK)
    print(BOLD("\n  Readiness"))
    blocked = False
    for c in onboarding.readiness(cluster, editable):
        mark = GREEN("ok") if c.ok else (RED("no") if c.blocking else YELLOW("--"))
        print(f"  {mark:>4}  {c.label}: {DIM(c.detail)}")
        blocked |= c.blocking and not c.ok
    if args.answers:
        answers = json.loads(Path(args.answers).read_text())
    elif sys.stdin.isatty():
        answers = _interview(cluster)
    else:
        print(RED("\n  no terminal to ask in: pass --answers FILE (JSON)\n"))
        return 2
    try:
        choices = onboarding.choices_from(answers)
        setup = onboarding.build(cluster, choices,
                                 persist=lambda c: cfg.dump(c, path),
                                 replication=replfind.find)
    except onboarding.SetupError as exc:
        print(RED(f"\n  {exc}\n"))
        return 2
    print()
    for line in setup.render().splitlines():
        print(f"  {line}")
    if blocked:
        print(RED("\n  Fix the readiness items marked 'no' first.\n"))
        return 2
    if not args.yes:
        if not sys.stdin.isatty():
            print(BOLD("\n  Dry run. Re-run with --yes to do it.\n"))
            return 0
        typed = _ask(f"\n  Type the primary's name ({cluster.primary}) to run it")
        if typed != cluster.primary:
            print(BOLD("\n  Not confirmed; nothing was changed.\n"))
            return 0
    print()
    try:
        result = onboarding.run(setup, log=lambda m: print(DIM(f"  {m}")))
    except onboarding.SetupError as exc:
        print(RED(f"\n  {exc}\n"))
        return 2
    print(GREEN(f"\n  Done: PostgreSQL {result['version']}, "
                f"{len(result['completed'])} operations.\n"))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ha-control",
        description="PostgreSQL HA control plane for a PostgreSQL cluster.",
    )
    p.add_argument("--config", help="path to cluster.yaml")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("status", help="show the cluster as it is right now")
    s.set_defaults(func=cmd_status)

    s = sub.add_parser("plan", help="show what would change")
    s.add_argument("--switch-to", help="plan a switch to this node")
    s.set_defaults(func=cmd_plan)

    s = sub.add_parser("switch", help="promote a replica to primary")
    s.add_argument("--to", required=True, help="the node to promote")
    s.add_argument("--yes", action="store_true", help="actually do it")
    s.add_argument("--force", action="store_true",
                   help="skip the typed confirmation")
    s.add_argument("--dry-run", action="store_true", default=False,
                   help="print the plan only (the default without --yes)")
    s.set_defaults(func=cmd_switch)

    s = sub.add_parser("add-replica", help="clone the primary onto a new node")
    s.add_argument("--name", required=True)
    s.add_argument("--host", required=True)
    s.add_argument("--port", type=int, default=5432)
    s.add_argument("--cluster-name", help="Debian cluster name; defaults to "
                   "main, or r_<name> on a server that already runs one")
    s.add_argument("--ssh-user", help="defaults to the primary's SSH user")
    s.add_argument("--yes", action="store_true", help="actually do it")
    s.set_defaults(func=cmd_add_replica)

    s = sub.add_parser("rejoin", help="turn an old primary (or a broken "
                       "replica) back into a replica of the primary")
    s.add_argument("name")
    s.add_argument("--method", choices=replication.REJOIN_METHODS,
                   default="rewind", help="pg_rewind (default), or set the "
                   "data aside and clone afresh")
    s.add_argument("--yes", action="store_true", help="actually do it")
    s.set_defaults(func=cmd_rejoin)

    s = sub.add_parser("copy", help="read copies of chosen databases "
                       "(logical replication; never promoted)")
    csub = s.add_subparsers(dest="copy_cmd", required=True)
    c = csub.add_parser("list", help="every copy, per database: state and lag")
    c.add_argument("--json", action="store_true")
    c = csub.add_parser("add", help="create a read copy")
    c.add_argument("--name", required=True)
    c.add_argument("--host", required=True)
    c.add_argument("--port", type=int, default=5432)
    c.add_argument("--database", action="append", required=True,
                   help="a database to copy (repeatable)")
    c.add_argument("--cluster-name")
    c.add_argument("--restart-ok", action="store_true",
                   help="allow restarting every node once to turn on logical decoding")
    c.add_argument("--yes", action="store_true")
    for name, text in (("counts", "compare exact row counts, table by table"),
                       ("resync", "follow the current primary and copy afresh"),
                       ("remove", "stop feeding a copy (its data stays)")):
        c = csub.add_parser(name, help=text)
        c.add_argument("name")
        if name != "counts":
            c.add_argument("--yes", action="store_true")
    s.set_defaults(func=cmd_copy)

    s = sub.add_parser("failover", help="the primary's server is dead: promote "
                       "the most up-to-date replica")
    s.add_argument("--to", help="a specific replica (default: the most advanced)")
    s.add_argument("--yes", action="store_true", help="actually do it")
    s.set_defaults(func=cmd_failover)

    s = sub.add_parser("mesh", help="a private Tailscale network between the servers")
    msub = s.add_subparsers(dest="mesh_cmd", required=True)
    msub.add_parser("status", help="the auth key and each server's mesh address")
    msub.add_parser("key", help="store the auth key (read from stdin, never argv)")
    c = msub.add_parser("up", help="join every server and move the cluster onto the mesh")
    c.add_argument("--tag", action="append", help="tailnet tag (default tag:ha-control)")
    c.add_argument("--restart-ok", action="store_true",
                   help="allow one PostgreSQL restart per server")
    c.add_argument("--yes", action="store_true", help="actually do it")
    s.set_defaults(func=cmd_mesh)

    s = sub.add_parser("credentials", help="database credentials: fingerprints "
                       "and rotation")
    crsub = s.add_subparsers(dest="cred_cmd", required=True)
    c = crsub.add_parser("list", help="every credential, by fingerprint")
    c.add_argument("--json", action="store_true")
    c = crsub.add_parser("rotate", help="new password for a control-plane role, "
                         "rolled out everywhere it is used")
    c.add_argument("role", choices=["ha_monitor", "ha_admin", "replicator",
                                    "ha_logical"])
    c.add_argument("--yes", action="store_true", help="actually do it")
    s.set_defaults(func=cmd_credentials)

    s = sub.add_parser("sync-check", help="prove every replica is a complete, "
                       "current copy of the primary")
    s.add_argument("--wait", type=float, default=10.0,
                   help="seconds each replica gets to catch up (default 10)")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_sync_check)

    s = sub.add_parser("remove-replica", help="take a replica out: stop it, free its slot")
    s.add_argument("--name", required=True)
    s.add_argument("--yes", action="store_true", help="actually do it")
    s.set_defaults(func=cmd_remove_replica)

    s = sub.add_parser("add-database", help="check a database has reached every replica")
    s.add_argument("--name", required=True)
    s.add_argument("--yes", action="store_true", help="actually do it")
    s.set_defaults(func=cmd_add_database)

    s = sub.add_parser("apply", help="reconcile the config with reality")
    s.add_argument("--yes", action="store_true", help="actually rewrite it")
    s.add_argument("--dry-run", action="store_true", default=False,
                   help="print the plan only (the default without --yes)")
    s.set_defaults(func=cmd_apply)

    s = sub.add_parser("validate", help="check the configuration")
    s.set_defaults(func=cmd_validate)

    s = sub.add_parser("init", help="guided first-run setup: install or adopt "
                                    "PostgreSQL, harden it, add replicas and PgDog")
    s.add_argument("--answers", help="a JSON file with the answers, instead of "
                                     "asking (same fields as the console)")
    s.add_argument("--yes", action="store_true",
                   help="run without the typed confirmation")
    s.set_defaults(func=cmd_init)

    s = sub.add_parser("provision",
                       help="install a PostgreSQL version on a node, hardened")
    s.add_argument("--node", required=True, help="a node in the topology")
    s.add_argument("--version", required=True, type=int,
                   help=f"major version ({', '.join(map(str, provision.SUPPORTED_VERSIONS))})")
    s.add_argument("--control-cidr", action="append", required=True,
                   help="the control plane's address, e.g. 10.0.0.10/32")
    s.add_argument("--app-cidr", action="append",
                   help="an application or pooler network (repeatable)")
    s.add_argument("--role", choices=["primary", "replica"],
                   help="default: primary for the topology's primary")
    s.add_argument("--yes", action="store_true", help="actually do it")
    s.set_defaults(func=cmd_provision)

    s = sub.add_parser("adopt", help="inspect an existing primary; keep its "
                                     "version or plan an upgrade")
    s.add_argument("--node", required=True)
    s.add_argument("--maintain", action="store_true",
                   help="pin the cluster to the running major version")
    s.add_argument("--yes", action="store_true")
    s.set_defaults(func=cmd_adopt)

    s = sub.add_parser("upgrade", help="move the primary to a newer major version: check, "
                                       "prepare, switch, standby, finish (or back, cancel)")
    s.add_argument("action", nargs="?", default="status",
                   choices=["status", "check", *liveup.ACTIONS])
    s.add_argument("name", nargs="?", help="the standby to rebuild (standby)")
    s.add_argument("--to", type=int, help="the target major (check, prepare)")
    s.add_argument("--method", choices=liveup.METHODS,
                   help="live: copy while everything keeps running (default where "
                        "possible); pause: copy at the switch")
    s.add_argument("--image", help="the image of the new version, for a container")
    s.add_argument("--yes", action="store_true", help="actually do it")
    s.add_argument("--confirm", help="the primary's name, typed out")
    s.set_defaults(func=cmd_upgrade)

    s = sub.add_parser("upgrade-rollback",
                       help="go back after an upgrade that was part of the setup")
    s.add_argument("--node", required=True)
    s.add_argument("--from", dest="old", required=True, type=int)
    s.add_argument("--yes", action="store_true")
    s.set_defaults(func=cmd_upgrade_rollback)

    s = sub.add_parser("upgrade-finalize",
                       help="drop the old cluster after an upgrade that was part "
                            "of the setup (ends the rollback)")
    s.add_argument("--node", required=True)
    s.add_argument("--from", dest="old", required=True, type=int)
    s.add_argument("--confirm", help="the node name, typed out")
    s.set_defaults(func=cmd_upgrade_finalize)

    s = sub.add_parser("backup", help="the backups, and proof that they restore")
    s.set_defaults(func=cmd_backup)
    fsub = s.add_subparsers(dest="backup_command", required=True)
    fsub.add_parser("list", help="the backups there are")
    c = fsub.add_parser("run", help="make one now")
    c.add_argument("--full", action="store_true", help="everything, not only what changed")
    fsub.add_parser("test", help="restore the newest one into a scratch copy and read it")

    s = sub.add_parser("perf", help="slow queries and what to do about them")
    s.set_defaults(func=cmd_perf)
    fsub = s.add_subparsers(dest="perf_command", required=True)
    c = fsub.add_parser("report", help="recommendations and the slowest queries")
    c.add_argument("--db", help="the database (default: the first)")
    c.add_argument("--top", type=int, default=10, help="how many queries to show")
    c = fsub.add_parser("enable", help="turn on pg_stat_statements on every server")
    c.add_argument("--yes", action="store_true", help="do it, after a typed confirmation")
    c = fsub.add_parser("apply", help="apply one recommendation")
    c.add_argument("id", help="the id that `perf report` prints next to it")
    c.add_argument("--db", required=True)
    c.add_argument("--yes", action="store_true", help="do it")

    pg = sub.add_parser("pgdog", help="the PgDog pooler")
    pgsub = pg.add_subparsers(dest="pgdog_command", required=True)
    s = pgsub.add_parser("deploy", help="install PgDog on the pooler host")
    s.add_argument("--image", required=True,
                   help="pinned image, e.g. ghcr.io/pgdogdev/pgdog:v0.1.65")
    s.add_argument("--metrics-port", type=int, help="OpenMetrics port")
    s.add_argument("--yes", action="store_true", help="actually do it")
    s.set_defaults(func=cmd_pgdog_deploy)
    s = pgsub.add_parser("apply", help="re-render the config and reload")
    s.add_argument("--metrics-port", type=int, help="OpenMetrics port")
    s.add_argument("--yes", action="store_true", help="actually do it")
    s.set_defaults(func=cmd_pgdog_apply)
    u = pgsub.add_parser("user", help="application logins")
    usub = u.add_subparsers(dest="user_command", required=True)
    s = usub.add_parser("add", help="create or re-key an application login")
    s.add_argument("--name", required=True)
    s.add_argument("--database", required=True)
    s.add_argument("--show-password", action="store_true")
    s.add_argument("--yes", action="store_true", help="actually do it")
    s.set_defaults(func=cmd_pgdog_user_add)
    s = usub.add_parser("list", help="the application logins")
    s.set_defaults(func=cmd_pgdog_user_list)

    tls = sub.add_parser("tls", help="the cluster's certificate authority")
    tsub = tls.add_subparsers(dest="tls_command", required=True)
    s = tsub.add_parser("init-ca", help="create the cluster CA")
    s.add_argument("--force", action="store_true",
                   help="replace an existing CA (untrusts every certificate)")
    s.set_defaults(func=cmd_tls_init_ca)
    s = tsub.add_parser("issue", help="issue node server certificates")
    s.add_argument("--node", action="append", help="a node (repeatable)")
    s.add_argument("--all", action="store_true", help="every node")
    s.set_defaults(func=cmd_tls_issue)
    s = tsub.add_parser("status", help="the CA, the certificates, expiry")
    s.set_defaults(func=cmd_tls_status)

    sec = sub.add_parser("security", help="audit and hardened configuration")
    ssub = sec.add_subparsers(dest="security_command", required=True)
    s = ssub.add_parser("audit", help="audit TLS, password hashing, pg_hba")
    s.set_defaults(func=cmd_security_audit)
    s = ssub.add_parser("roles-sql",
                        help="print SQL for least-privilege roles")
    s.add_argument("--monitor", default="ha_monitor")
    s.add_argument("--admin", default="ha_admin")
    s.add_argument("--replicator", default="replicator")
    s.set_defaults(func=cmd_security_roles_sql)
    s = ssub.add_parser("hba", help="print a hardened pg_hba.conf")
    s.add_argument("--control-cidr", action="append", required=True,
                   help="the control plane's address, e.g. 10.0.0.10/32")
    s.add_argument("--app-cidr", action="append",
                   help="an application or pooler network (repeatable)")
    s.add_argument("--replicator", default="replicator")
    s.set_defaults(func=cmd_security_hba)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ConfigError as exc:
        print(RED(f"\n  Configuration error: {exc}\n"))
        return 2
    except ops.SwitchBlocked as exc:
        print(RED(f"\n  Switch blocked: {exc}\n"))
        return 2
    except (replicas.ReplicaError, pki.PKIError, v.ValidationError,
            provision.ProvisionError, pgdog.PgDogError,
            upgrade.UpgradeError, perf.PerfError, t.SQLError, t.SSHError,
            backup.BackupError, removal.RemovalError) as exc:
        print(RED(f"\n  {exc}\n"))
        return 2
    except KeyboardInterrupt:
        print()
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
