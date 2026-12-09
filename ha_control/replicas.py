"""Removing replicas, and checking a new database reached them.

Adding a replica lives in `replication.plan_add`: it installs
PostgreSQL in the Debian layout and clones over verify-full TLS as the
replicator (see `provision`).
"""
from __future__ import annotations


from . import transport as t
from . import validate as v
from .config import Cluster, Node


class ReplicaError(RuntimeError):
    """The replica operation failed."""


def _drop_slot(primary: Node, slot: str, check: bool = False) -> None:
    """Drop a physical slot if it exists. `slot` comes from slot_name()."""
    try:
        t.execute(
            primary.admin_dsn(),
            f"SELECT pg_drop_replication_slot('{slot}') "
            f"WHERE EXISTS (SELECT 1 FROM pg_replication_slots "
            f"WHERE slot_name = '{slot}')",
        )
    except t.SQLError:
        if check:
            raise


def remove_replica(cluster: Cluster, name: str, dry_run: bool = True) -> dict:
    """Remove a replica from the cluster.

    The node's data is left alone - this only stops managing it and
    drops its replication slot, so it can be re-added later.
    """
    try:
        name = v.node_name(name)
    except v.ValidationError as exc:
        raise ReplicaError(str(exc)) from None
    if not cluster.has_node(name):
        raise ReplicaError(f"no node named {name!r} in the configuration")
    if name == cluster.primary:
        raise ReplicaError(
            f"{name!r} is the primary - switch away from it before removing it"
        )

    primary = cluster.primary_node
    steps = [
        f"stop PostgreSQL on {name}",
        f"drop the replication slot for {name} on {primary.name}",
        f"remove {name!r} from cluster.yaml",
    ]
    if dry_run:
        return {"status": "dry-run", "plan": "\n".join(f"  {s}" for s in steps)}

    # Drop the slot if it exists.
    try:
        _drop_slot(primary, v.slot_name(name), check=True)
    except t.SQLError as exc:
        return {
            "status": "partial",
            "steps": ["could not drop the replication slot: " + str(exc)],
            "note": f"remove {name!r} from cluster.yaml by hand",
        }
    return {
        "status": "ok",
        "steps": steps,
        "note": f"remove {name!r} from cluster.yaml (the data on the node is "
                f"left intact)",
    }


def add_database(cluster: Cluster, database: str, dry_run: bool = True) -> dict:
    """Check that a database is replicated to every replica.

    Streaming replication is physical: a replica is a byte copy of the
    whole primary, so every database on the primary is on every replica
    once the WAL that created it has been replayed. There is nothing to
    create - a replica is read-only, and `CREATE DATABASE` on one fails.
    This therefore only checks, on the primary and then on each replica,
    and reports which replicas have not replayed it yet.
    """
    try:
        database = v.pg_ident(database, "database")
    except v.ValidationError as exc:
        raise ReplicaError(str(exc)) from None
    primary = cluster.primary_node
    probe = f"SELECT 1 FROM pg_database WHERE datname = '{database}'"
    exists = t.try_query(primary.dsn(), probe)
    if exists is None or not exists.rows:
        raise ReplicaError(
            f"database {database!r} does not exist on the primary "
            f"{primary.name!r} - create it there first"
        )

    steps = []
    for n in cluster.nodes:
        if n.name == primary.name:
            continue
        r = t.try_query(n.dsn(), probe)
        if r is None:
            steps.append(f"{n.name} could not be reached to check")
        elif r.rows:
            steps.append(f"{n.name} has {database}")
        else:
            steps.append(f"{n.name} has not replayed {database} yet - "
                         "check its replication lag")
    report = "\n".join(f"  {s}" for s in steps)
    if dry_run:
        return {"status": "dry-run", "plan": report}
    return {"status": "ok", "steps": steps}
