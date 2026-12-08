"""Adding, removing and repointing replicas.

`add_replica` is the operation that makes the cluster extensible: it
takes a base backup from the current primary, configures the new node
as a standby, and starts streaming. The new node is discovered by
address, so it can live on any host in the cluster.
"""
from __future__ import annotations

import time
from dataclasses import dataclass

from . import transport as t
from .config import Cluster, Node, ROLE_PRIMARY, ROLE_REPLICA


class ReplicaError(RuntimeError):
    """The replica operation failed."""


@dataclass
class AddReplicaPlan:
    name: str
    host: str
    port: int
    steps: list[str]
    warnings: list[str]

    def render(self) -> str:
        out = [f"Add {self.name!r} at {self.host}:{self.port} as a replica", ""]
        if self.warnings:
            out.append("WARNINGS")
            out += [f"  ! {w}" for w in self.warnings]
            out.append("")
        out.append("STEPS")
        for i, s in enumerate(self.steps, 1):
            out.append(f"  {i}. {s}")
        return "\n".join(out)


def plan_add_replica(
    cluster: Cluster,
    name: str,
    host: str,
    port: int = 5432,
    databases: list[str] | None = None,
) -> AddReplicaPlan:
    """Check everything that can be checked before cloning a node."""
    if cluster.has_node(name):
        raise ReplicaError(f"a node named {name!r} already exists in the config")
    for n in cluster.nodes:
        if n.host == host and n.port == port:
            raise ReplicaError(
                f"{host}:{port} is already configured as node {n.name!r}"
            )

    primary = cluster.primary_node
    dbs = databases if databases is not None else (primary.databases or [])

    plan = AddReplicaPlan(name=name, host=host, port=port, steps=[], warnings=[])

    # The primary must be reachable and writable.
    pstat_check = t.try_query(primary.dsn(), "SELECT 1")
    if pstat_check is None:
        raise ReplicaError(
            f"the current primary {primary.name!r} is not reachable at "
            f"{primary.address}, so a base backup cannot be taken"
        )

    # Does the target already have postgres on it?
    # The SSH check comes first: without it, "the host has no data
    # directory" and "the app cannot log in to the host" look the
    # same, and the operator only finds out after the base backup
    # has already been started.
    if not t.ssh_reachable(host, user="root",
                           key=cluster.ssh_key_override, timeout=8):
        raise ReplicaError(
            f"cannot reach {host} over SSH, so the app cannot clone the "
            "primary onto it. Check the firewall and make sure the app's "
            "public key is in the new host's authorized_keys."
        )

    probe = t.ssh_exec(
        host,
        "ls -d /var/lib/postgresql/*/main 2>/dev/null || ls -d "
        "/srv/pg-replica/17-main 2>/dev/null || true",
        user="root",
        key=cluster.ssh_key_override,
        timeout=20,
        check=False,
    )
    if probe.ok and probe.out.strip():
        plan.warnings.append(
            f"the target {host} already has a PostgreSQL data directory "
            f"({probe.out.strip()}). pg_basebackup refuses to write into a "
            "directory that is not empty, so it has to be emptied first - "
            "that is a manual step and it destroys whatever is in it."
        )

    plan.steps = [
        f"take a base backup of {', '.join(dbs) or 'postgres'} from "
        f"{primary.name} ({primary.address})",
        f"install the data directory on {host}:{port} from that backup",
        f"write standby.signal and primary_conninfo "
        f"(host={primary.host} port={primary.port})",
        f"start PostgreSQL on {host}",
        f"create the replication slot for {name} on the primary",
        f"wait for the new replica to start streaming",
        f"add {name!r} to the topology with allowed_roles: [replica]",
    ]
    return plan


def execute_add_replica(
    cluster: Cluster,
    name: str,
    host: str,
    port: int = 5432,
    databases: list[str] | None = None,
    dry_run: bool = True,
    log=None,
) -> dict:
    """Clone the primary onto a new node and start streaming to it."""
    plan = plan_add_replica(cluster, name, host, port, databases)
    if log:
        for line in plan.render().splitlines():
            log(f"  {line}")
    if dry_run:
        return {"status": "dry-run", "plan": plan.render()}

    primary = cluster.primary_node
    dbs = databases if databases is not None else (primary.databases or [])

    # 1. base backup -----------------------------------------------------
    # The replication slot is created first. pg_basebackup's -S option
    # expects the slot to exist, and creating it here keeps the
    # behaviour the same on every PostgreSQL version.
    slot = f"{name}_slot"
    try:
        t.execute(
            primary.dsn(),
            "SELECT pg_create_physical_replication_slot("
            f"'{slot}') WHERE NOT EXISTS (SELECT 1 FROM "
            f"pg_replication_slots WHERE slot_name = '{slot}')",
        )
    except t.SQLError as exc:
        raise ReplicaError(
            f"could not create the replication slot {slot} on "
            f"{primary.name}: {exc}"
        ) from exc

    remote_dir = f"/var/lib/postgresql/ha-control/{name}"
    try:
        t.ssh_exec(
            host,
            f"mkdir -p {remote_dir} && "
            f"pg_basebackup -h {primary.host} -p {primary.port} "
            f"-U {primary.superuser} -D {remote_dir} -Fp -Xs -P -R "
            f"-S {slot}",
            user="root", key=cluster.ssh_key_override, timeout=3600,
        )
    except Exception:
        # The slot keeps the primary's WAL for a replica that does not
        # exist. Drop it, or a failed clone fills the primary's disk.
        try:
            t.execute(
                primary.dsn(),
                "SELECT pg_drop_replication_slot("
                f"'{slot}') WHERE EXISTS (SELECT 1 FROM "
                f"pg_replication_slots WHERE slot_name = '{slot}')",
            )
        except t.SQLError:
            pass
        raise

    # 2. start it --------------------------------------------------------
    # primary_slot_name is what makes the standby keep using the slot
    # after the base backup has finished. Without it the slot is left
    # behind and the primary keeps WAL for it forever.
    t.ssh_exec(
        host,
        f"chown -R postgres:postgres {remote_dir} && "
        f"printf 'host={primary.host} port={primary.port} "
        f"user={primary.superuser} application_name={name}\\n"
        f"primary_slot_name={slot}\\n' "
        f"> {remote_dir}/postgresql.auto.conf && "
        f"touch {remote_dir}/standby.signal && "
        f"pg_ctl -D {remote_dir} -o '-p {port}' -w start",
        user="root", key=cluster.ssh_key_override, timeout=300,
    )

    # 3. wait for streaming ---------------------------------------------
    deadline = time.time() + 180
    streaming = False
    while time.time() < deadline:
        r = t.try_query(
            primary.dsn(),
            "SELECT application_name FROM pg_stat_replication "
            f"WHERE application_name = '{name}'",
        )
        if r is not None and r.rows:
            streaming = True
            break
        time.sleep(5)
    if not streaming:
        raise ReplicaError(
            f"{name} was started but is not streaming from the primary after "
            f"180s. Check its log on {host}."
        )

    return {
        "status": "ok",
        "node": name,
        "streaming": True,
        "note": (
            f"add {name!r} to cluster.yaml (host={host}, port={port}, "
            f"allowed_roles: [replica]) so the app manages it from now on"
        ),
    }


def remove_replica(cluster: Cluster, name: str, dry_run: bool = True) -> dict:
    """Remove a replica from the cluster.

    The node's data is left alone - this only stops managing it and
    drops its replication slot, so it can be re-added later.
    """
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
        t.execute(
            primary.admin_dsn(),
            f"SELECT pg_drop_replication_slot('{name}_slot') "
            f"WHERE EXISTS (SELECT 1 FROM pg_replication_slots "
            f"WHERE slot_name = '{name}_slot')",
        )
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
    """Add a database to the replication set.

    The database must exist on the primary first; this creates it on
    every replica that does not have it yet.
    """
    primary = cluster.primary_node
    exists = t.try_query(
        primary.dsn(),
        "SELECT 1 FROM pg_database WHERE datname = "
        f"'{database}'",
    )
    if exists is None or not exists.rows:
        raise ReplicaError(
            f"database {database!r} does not exist on the primary "
            f"{primary.name!r} - create it there first"
        )

    steps = []
    for n in cluster.nodes:
        if n.name == primary.name:
            continue
        r = t.try_query(
            n.dsn(),
            "SELECT 1 FROM pg_database WHERE datname = "
            f"'{database}'",
        )
        if r is not None and r.rows:
            steps.append(f"{n.name} already has {database}")
        else:
            steps.append(f"create {database} on {n.name}")

    if dry_run:
        return {"status": "dry-run", "plan": "\n".join(f"  {s}" for s in steps)}

    done = []
    for n in cluster.nodes:
        if n.name == primary.name:
            continue
        r = t.try_query(
            n.dsn(),
            "SELECT 1 FROM pg_database WHERE datname = "
            f"'{database}'",
        )
        if r is not None and r.rows:
            done.append(f"{n.name} already had {database}")
            continue
        try:
            t.execute(n.admin_dsn(), f'CREATE DATABASE "{database}"')
            done.append(f"created {database} on {n.name}")
        except t.SQLError as exc:
            done.append(f"FAILED to create {database} on {n.name}: {exc}")
    return {"status": "ok", "steps": done}
