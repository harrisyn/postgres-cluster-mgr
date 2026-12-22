"""Checking that a new database reached every replica.

Adding a replica lives in `replication.plan_add`: it installs
PostgreSQL in the Debian layout and clones over verify-full TLS as the
replicator (see `provision`). Removing one is `removal.plan`.
"""
from __future__ import annotations


from . import transport as t
from . import validate as v
from .config import Cluster, Node


class ReplicaError(RuntimeError):
    """The replica operation failed."""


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
