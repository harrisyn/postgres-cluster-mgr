"""Take a server out of the cluster and leave nothing behind.

Forgetting a node is not enough: PgDog keeps sending it reads, and its
replication slot makes the primary keep every change for it until the
disk is full. This does the whole job, in an order where nothing breaks
half way: out of the topology and PgDog first, so no application is
using it, then stopped, then its slot dropped. Its data stays on it.
"""
from __future__ import annotations

import re

from . import perf
from . import pgdog
from . import provision as pv
from . import transport as t
from . import validate as v
from .config import Cluster
from .replication import fence_script, run_on


class RemovalError(RuntimeError):
    """The server cannot be removed."""


def plan(cluster: Cluster, name: str, save, stop: bool = True) -> pv.Plan:
    """`save(fn)` changes the topology and returns the new cluster."""
    if not cluster.has_node(name):
        raise RemovalError(f"there is no server named {name!r}")
    if name == cluster.primary:
        raise RemovalError(f"{name} is the primary. Switch to another server first")
    node, primary = cluster.node(name), cluster.primary_node
    writing = t.try_query(node.dsn(), "SELECT NOT pg_is_in_recovery()", timeout=8)
    ours = t.try_query(primary.dsn(), "SELECT NOT pg_is_in_recovery()", timeout=8)
    if ours is None or not ours.rows:
        raise RemovalError(f"the primary {primary.name} does not answer. Bring it back, "
                           "or fail over, before removing a server")
    if ours.rows[0][0] != "t":
        raise RemovalError(f"{primary.name} is not accepting writes, so {name} may be "
                           "the one that does. Sort that out first")
    p = pv.Plan(node=name, host=node.host, version=0, role="removal")

    def forget() -> str:
        def change(c: Cluster) -> None:
            if name == c.primary:
                raise RemovalError(f"{name} has become the primary")
            c.nodes = [n for n in c.nodes if n.name != name]
            c.fenced = [x for x in c.fenced or [] if x != name]
            if c.mesh.get("moved"):
                c.mesh["moved"] = [x for x in c.mesh["moved"] if x != name]
        state["cluster"] = save(change)
        return "saved"

    state: dict = {"cluster": cluster}
    p.steps.append(pv.Step("take it out of the cluster",
                           "no longer watched, and never chosen as a new primary",
                           local=forget))
    pool = cluster.pooler
    if pool is not None and pool.enabled:
        if pgdog.is_managed(cluster):
            def route() -> str:
                c = state["cluster"]
                pgdog.execute(c, pgdog.plan_apply(c), log=lambda m: None)
                return "PgDog no longer sends it anything"
            p.steps.append(pv.Step("tell PgDog", "stop sending reads to it",
                                   local=route))
        else:
            p.warnings.append(f"PgDog was set up outside this tool, so take {name} "
                              f"({node.address}) out of its pgdog.toml yourself, before "
                              "you continue")
    if stop and not perf._ssh_ok(node):  # noqa: SLF001
        stop = False
        p.warnings.append(f"{name} can not be reached over SSH, so it can not be "
                          "stopped from here. If it is still running, stop PostgreSQL on "
                          "it yourself, or it will show older and older data")
    if stop:
        p.steps.append(pv.Step(
            "stop it", f"stop PostgreSQL on {name} and keep it from starting again; its "
            "data stays on the server",
            local=lambda: run_on(node, fence_script(node)).splitlines()[-1]))
    slots, stray = _slots(cluster, name)
    if slots:
        def drop() -> str:
            for slot in slots:
                # The walsender goes away a moment after the replica stops.
                # One that was not stopped has to be disconnected.
                perf.run_super(primary, "postgres", (
                    "SELECT pg_terminate_backend(active_pid) FROM pg_replication_slots "
                    f"WHERE slot_name = '{slot}' AND active;\n"
                    "SELECT pg_sleep(1);\n"
                    "SELECT pg_drop_replication_slot(slot_name) FROM "
                    f"pg_replication_slots WHERE slot_name = '{slot}';\n"))
            return f"dropped {', '.join(slots)}"
        p.steps.append(pv.Step(
            "free its place", f"drop its replication slot ({', '.join(slots)}) on "
            f"{primary.name}, or the primary would keep every change for it until the "
            "disk is full", local=drop))
    elif stray:
        p.warnings.append(
            f"no replication slot carries the name of {name}, but {primary.name} has "
            f"unused ones: {', '.join(stray)}. If one belonged to {name}, drop it by hand, "
            "or it fills the disk")
    left = [n for n in cluster.replicas if n.name != name
            and n.name not in (cluster.fenced or [])]
    if not left and name not in (cluster.fenced or []):
        p.warnings.append("this is your last standby. Without one, a failure of "
                          f"{primary.name} means downtime until you repair it or restore "
                          "a backup")
    return p


def _slots(cluster: Cluster, name: str) -> tuple[list[str], list[str]]:
    """The slots this server uses, and the unused ones nobody claims.

    A cluster that was built elsewhere has its own slot names, so ask
    both ends rather than trust ours.
    """
    primary = cluster.primary_node
    r = t.query(primary.dsn(), (
        "SELECT s.slot_name, s.active, coalesce(r.application_name, '') "
        "FROM pg_replication_slots s LEFT JOIN pg_stat_replication r "
        "ON r.pid = s.active_pid WHERE s.slot_type = 'physical'"), timeout=10)
    # A slot name can only hold these characters; anything else is not one.
    have = {x[0]: (x[1] == "t", x[2]) for x in r.rows
            if re.fullmatch(r"[a-z0-9_]{1,63}", x[0])}
    used = {}
    for n in cluster.replicas:
        said = t.try_query(n.dsn(), "SHOW primary_slot_name", timeout=8)
        mine = {v.slot_name(n.name)}
        if said is not None and said.rows and said.rows[0]:
            mine.add(said.rows[0][0])
        mine |= {s for s, (_, app) in have.items() if app == n.name}
        used[n.name] = mine & set(have)
    others = set().union(*(x for k, x in used.items() if k != name), set())
    slots = sorted(used.get(name, set()) - others)
    stray = sorted(s for s, (active, _) in have.items()
                   if not active and s not in others and s not in slots)
    return slots, stray
