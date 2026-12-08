"""ha-control - the PostgreSQL HA control plane CLI.

Destructive operations print a plan and refuse to proceed without
`--yes`. A switch additionally requires the target node's name to be
typed out, so a mistyped flag cannot promote the wrong node.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import config as cfg
from . import ops, replicas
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


def cmd_add_replica(args) -> int:
    cluster = cfg.load(args.config)
    try:
        result = replicas.execute_add_replica(
            cluster, args.name, args.host, args.port,
            databases=args.database or None,
            dry_run=not args.yes,
            log=lambda m: print(DIM(f"    {m}")),
        )
    except (replicas.ReplicaError, ops.SwitchBlocked) as exc:
        print(RED(f"\n  {exc}\n"))
        return 2

    if result["status"] == "dry-run":
        print(BOLD("\n  Dry run. Re-run with --yes to do it.\n"))
        return 0
    for s in result["steps"]:
        print(GREEN(f"    ok  {s}"))
    print()
    print(GREEN(f"  {args.name} is now streaming as a replica."))
    if result.get("note"):
        print(DIM(f"  {result['note']}"))
    print()
    return 0


def cmd_remove_replica(args) -> int:
    cluster = cfg.load(args.config)
    try:
        result = replicas.remove_replica(cluster, args.name, dry_run=not args.yes)
    except replicas.ReplicaError as exc:
        print(RED(f"\n  {exc}\n"))
        return 2
    if result["status"] == "dry-run":
        print(BOLD("\n  Dry run. Re-run with --yes to do it.\n"))
        print(result["plan"])
        return 0
    for s in result["steps"]:
        print(GREEN(f"    ok  {s}"))
    if result.get("note"):
        print(DIM(f"  {result['note']}"))
    print()
    return 0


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
    s.add_argument("--database", action="append",
                   help="limit to these databases (repeatable)")
    s.add_argument("--yes", action="store_true", help="actually do it")
    s.set_defaults(func=cmd_add_replica)

    s = sub.add_parser("remove-replica", help="stop managing a replica")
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
    except replicas.ReplicaError as exc:
        print(RED(f"\n  {exc}\n"))
        return 2
    except KeyboardInterrupt:
        print()
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
