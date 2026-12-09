"""Emergency failover: the primary is gone, promote the best replica.

The planned switch needs the old primary alive enough to be made
read-only and stopped. When its server has died, that switch cannot run,
and this is what takes over. The risk it guards against is the same
one, two primaries, so it trades the old primary's cooperation for other
evidence:

1. The primary must really be unreachable over SQL. If it answers, this
   refuses, and the planned switch is the way.
2. No replica may still be streaming from it. A replica's WAL receiver
   that is "streaming" means the old primary is alive, whatever the
   control plane can or cannot see.
3. If its server still answers SSH, PostgreSQL there is stopped and set
   to manual start (fenced). If SSH is dead too, the operator has to
   type that the server is down. That is the operator's statement that
   it is powered off or cut off, and it goes in the activity log.
4. The most advanced replica is chosen, the one that received the most
   WAL. It replays what it has, then it is promoted.
5. The old primary is marked fenced. PgDog stops routing to it, and if
   it ever comes back up writable, the monitor fences it on sight.

Data loss is bounded by what the old primary had not yet sent to any
replica. With asynchronous replication that is usually well under a
second of writes, and the result reports the replica's position so it
can be compared.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from . import ops
from . import replication
from . import transport as t
from .config import Cluster, Node


class FailoverError(RuntimeError):
    pass


@dataclass
class Candidate:
    name: str
    reachable: bool
    in_recovery: bool | None = None
    receiver: str | None = None       # pg_stat_wal_receiver status
    received_lsn: str | None = None
    replayed_lsn: str | None = None
    error: str | None = None

    def view(self) -> dict:
        return self.__dict__.copy()


@dataclass
class FailoverPlan:
    old_primary: str
    target: str
    ssh_fence: bool
    candidates: list[Candidate] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    confirm: str = ""

    def view(self) -> dict:
        return {"old_primary": self.old_primary, "target": self.target,
                "ssh_fence": self.ssh_fence, "confirm": self.confirm,
                "candidates": [c.view() for c in self.candidates],
                "warnings": self.warnings,
                "steps": steps_view(self)}


def steps_view(p: FailoverPlan) -> list[dict]:
    fence = (f"stop PostgreSQL on {p.old_primary} over SSH and set it to manual "
             "start" if p.ssh_fence else
             f"{p.old_primary}'s server does not answer SSH: you confirm it is "
             "down, and it is marked fenced")
    return [
        {"name": "check", "description": f"{p.old_primary} does not answer SQL and "
                                         "no replica is streaming from it",
         "changes": False},
        {"name": "fence", "description": fence},
        {"name": "catch-up", "description": f"{p.target} replays everything it "
                                            "received"},
        {"name": "promote", "description": f"promote {p.target}"},
        {"name": "writable", "description": f"wait for {p.target} to accept "
                                            "writes"},
        {"name": "repoint", "description": f"point the other replicas at "
                                           f"{p.target}"},
        {"name": "record", "description": f"save {p.target} as the primary and "
                                          f"{p.old_primary} as fenced, so PgDog "
                                          "and the monitor keep it out"},
    ]


def lsn_int(lsn: str | None) -> int:
    if not lsn or "/" not in lsn:
        return -1
    hi, lo = lsn.split("/", 1)
    return (int(hi, 16) << 32) + int(lo, 16)


CANDIDATE_SQL = (
    "SELECT pg_is_in_recovery() AS rec, "
    "pg_last_wal_receive_lsn()::text AS received, "
    "pg_last_wal_replay_lsn()::text AS replayed, "
    "(SELECT status FROM pg_stat_wal_receiver LIMIT 1) AS receiver")


def inspect(node: Node) -> Candidate:
    try:
        r = t.query(node.dsn(), CANDIDATE_SQL, timeout=8)
    except t.SQLError as exc:
        return Candidate(node.name, False, error=str(exc)[:200])
    row = r.dicts()[0] if r.rows else {}
    return Candidate(node.name, True, in_recovery=row.get("rec") == "t",
                     receiver=row.get("receiver") or None,
                     received_lsn=row.get("received") or None,
                     replayed_lsn=row.get("replayed") or None)


def plan(cluster: Cluster, target: str | None = None) -> FailoverPlan:
    old = cluster.primary_node
    if t.try_query(old.dsn(), "SELECT 1", timeout=8) is not None:
        raise FailoverError(
            f"{old.name} still answers, so this is not a failover: use the "
            "planned switch, which makes it read-only first and loses nothing")
    cands = [inspect(n) for n in cluster.nodes if n.name != old.name]
    streaming = [c.name for c in cands if c.receiver == "streaming"]
    if streaming:
        raise FailoverError(
            f"{', '.join(streaming)} is still streaming from {old.name}, so "
            f"{old.name} is alive even though the control plane cannot reach "
            "it. Promoting now could leave two primaries. Check the network "
            "between the control plane and it")
    writable = [c.name for c in cands if c.reachable and c.in_recovery is False]
    if writable:
        raise FailoverError(
            f"{', '.join(writable)} is already out of recovery; sort out the "
            "topology before failing over")
    eligible = [c for c in cands if c.reachable and c.in_recovery
                and cluster.node(c.name).can_be("primary")
                and c.name not in (cluster.fenced or [])]
    if not eligible:
        raise FailoverError("no reachable replica that is allowed to be the "
                            "primary")
    best = max(eligible, key=lambda c: lsn_int(c.received_lsn))
    chosen = best
    p_warn = []
    if target:
        named = [c for c in eligible if c.name == target]
        if not named:
            raise FailoverError(f"{target} is not an eligible replica "
                                f"({', '.join(c.name for c in eligible)})")
        chosen = named[0]
        if lsn_int(chosen.received_lsn) < lsn_int(best.received_lsn):
            p_warn.append(
                f"{best.name} received more WAL than {chosen.name} "
                f"({best.received_lsn} against {chosen.received_lsn}); "
                f"promoting {chosen.name} loses that difference, and "
                f"{best.name} will need a rejoin")
    try:
        ssh_ok = bool(t.ssh_reachable(old.host, user=old.ssh_user,
                                      key=t._key_for(old), timeout=8))
    except t.SSHError:
        ssh_ok = False
    p = FailoverPlan(old_primary=old.name, target=chosen.name, ssh_fence=ssh_ok,
                     candidates=cands, warnings=p_warn)
    p.confirm = chosen.name if ssh_ok else f"{old.name} is down"
    if not ssh_ok:
        p.warnings.append(
            f"{old.name}'s server does not answer SSH either, so it cannot be "
            "stopped from here. Make sure it is powered off or cut off from "
            "the network (your provider's console) before you confirm. If it "
            "comes back, the monitor fences it on sight, and PgDog no longer "
            "routes to it")
    p.warnings.append(
        "writes the old primary had not sent to any replica are lost; "
        f"{chosen.name} has everything up to {chosen.received_lsn}")
    if cluster.pooler is not None and cluster.pooler.enabled:
        p.warnings.append("PgDog's configuration is re-applied without "
                          f"{old.name}; if PgDog ran on that server, start it "
                          "elsewhere")
    return p


def execute(cluster: Cluster, p: FailoverPlan, progress=None, log=print) -> dict:
    pg = ops._Progress(progress)
    old = cluster.node(p.old_primary)
    target = cluster.node(p.target)
    # Only what still matters afterwards: not the "before you confirm".
    result: dict = {"status": "ok", "old_primary": old.name,
                    "new_primary": target.name,
                    "warnings": [w for w in p.warnings if "before you confirm" not in w]}
    started = time.monotonic()
    try:
        pg.start("check", "re-check that the old primary is gone")
        again = plan(cluster, target.name)
        if again.target != target.name:
            raise FailoverError("the replicas changed since the preview; "
                                "preview again")
        pg.done("the old primary is gone and nothing streams from it")

        pg.start("fence", f"keep {old.name} from coming back as a primary")
        if again.ssh_fence:
            try:
                out = replication.run_on(old, replication.fence_script(old))
                log(out.strip().splitlines()[-1] if out.strip() else "fenced")
                pg.done(f"{old.name} is stopped and set to manual start")
            except t.SSHError as exc:
                raise FailoverError(f"could not fence {old.name}: {exc}") from exc
        else:
            pg.done(f"the operator confirmed {old.name} is down", "skipped")

        pg.start("catch-up", f"{target.name} replays what it received")
        deadline = time.time() + 60
        while time.time() < deadline:
            c = inspect(target)
            if c.received_lsn and c.replayed_lsn and \
                    lsn_int(c.replayed_lsn) >= lsn_int(c.received_lsn):
                break
            time.sleep(1)
        else:
            raise FailoverError(f"{target.name} did not finish replaying "
                                "within 60s; nothing was promoted")
        result["position"] = c.replayed_lsn
        pg.done(f"replayed up to {c.replayed_lsn}")

        pg.start("promote", f"promote {target.name}")
        try:
            t.execute(target.admin_dsn(), "SELECT pg_promote(true, 60)", timeout=90)
        except t.SQLError as exc:
            raise FailoverError(f"promotion failed: {exc}") from exc
        pg.done()

        pg.start("writable", f"wait for {target.name} to accept writes")
        for _ in range(30):
            c = inspect(target)
            if c.reachable and c.in_recovery is False:
                break
            time.sleep(1)
        else:
            raise FailoverError(f"{target.name} did not leave recovery")
        pg.done(f"{target.name} accepts writes")

        others = [n for n in cluster.nodes if n.name not in (old.name, target.name)]
        pg.start("repoint", f"point {len(others)} replica(s) at {target.name}")
        for other in others:
            try:
                replication.ensure_slot(target, other.name)
                replication.run_on(other, *replication.repoint_script(
                    cluster, other, target))
            except (t.SSHError, t.SQLError, replication.ReplicationError) as exc:
                result["warnings"].append(f"could not repoint {other.name}: {exc}")
        pg.done(f"{len(others)} replica(s)" if others else "no other replicas",
                "ok" if others else "skipped")

        pg.start("record", "save the new topology")
        cluster.primary = target.name
        cluster.fenced = sorted((set(cluster.fenced or []) | {old.name})
                                - {target.name})
        pg.done(f"{target.name} is the primary; {old.name} is fenced")
    except FailoverError as exc:
        pg.fail(str(exc))
        raise
    result["seconds"] = round(time.monotonic() - started, 2)
    result["note"] = (f"when {old.name}'s server is back, rejoin it as a replica "
                      f"of {target.name} (Replication > Rejoin)")
    return result


def fence_strays(cluster: Cluster, writers: list[str], log=None) -> list[str]:
    """Fence any node marked fenced that is up and writable again.

    Called by the monitor every round. Only nodes the control plane took
    out itself are touched, and only when they accept writes while
    another node is the primary.
    """
    done = []
    for name in writers:
        if name == cluster.primary or name not in (cluster.fenced or []):
            continue
        node = cluster.node(name)
        try:
            replication.run_on(node, replication.fence_script(node))
            done.append(name)
            if log:
                log(name, "ok", f"{name} came back writable while fenced; "
                                "stopped it again")
        except t.SSHError as exc:
            if log:
                log(name, "failed", f"{name} came back writable while fenced "
                                    f"and could not be stopped: {exc}")
    return done
