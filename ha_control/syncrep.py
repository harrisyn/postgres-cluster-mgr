"""Zero-loss replication: a write counts once a standby has it too.

Normally the primary confirms a write at once and the standbys follow a
moment later, so a primary that dies can take its last fraction of a
second with it. With this on, `synchronous_standby_names` makes every
commit wait until any one standby has stored it.

A write then needs a standby, so losing the last one would stop all
writes. The monitor prevents that: it lists only the standbys that are
streaming, and clears the list when there are none, so the database goes
on without the guarantee and an alert says so. Servers that are not the
primary always have it empty, so one that is promoted never waits for a
standby that is not there.
"""
from __future__ import annotations

from . import perf
from . import validate as v
from .config import Cluster


def enabled(cluster: Cluster) -> bool:
    return bool((cluster.sync or {}).get("enabled"))


def wanted(cluster: Cluster, sample) -> dict[str, str]:
    """What each answering node's synchronous_standby_names should be."""
    writers = sample.writers()
    out = {name: "" for name, st in sample.nodes.items() if st.get("reachable")}
    if len(writers) != 1 or writers[0] != cluster.primary:
        return {}               # nobody is clearly the primary: touch nothing
    if enabled(cluster):
        ready = sorted(
            n.name for n in cluster.replicas
            if n.name not in (cluster.fenced or [])
            and (rep := sample.replication.get(n.name) or {}).get("state") == "streaming"
            # PostgreSQL matches the name the standby gives itself. Listing
            # one that says something else would make every write wait.
            and rep.get("app", n.name) == n.name)
        if ready:
            names = ", ".join(f'"{v.node_name(x)}"' for x in ready)
            out[writers[0]] = f"ANY 1 ({names})"
    return out


def apply(cluster: Cluster, sample, log=None, setter=None) -> list[str]:
    """Bring every node in line. Returns the nodes that were changed."""
    setter = setter or _set
    changed = []
    # A cluster that never used this is left alone, whatever it holds.
    if cluster.sync is None or "enabled" not in cluster.sync:
        return changed
    for name, value in wanted(cluster, sample).items():
        have = sample.nodes[name].get("sync")
        if have is None or have == value:
            continue
        setter(cluster.node(name), value)
        sample.nodes[name]["sync"] = value
        changed.append(name)
        if log:
            log(name, value)
    return changed


def _set(node, value: str) -> None:
    quoted = "'" + value.replace("'", "''") + "'"
    perf.run_super(node, "postgres", f"ALTER SYSTEM SET synchronous_standby_names = {quoted};\n"
                   "SELECT pg_reload_conf();\n", timeout=20)
