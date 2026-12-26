"""Automatic failover: opt-in, with witnesses.

Off unless an operator turns it on. When it is on, the monitor hands
every sample to `AutoFailover.observe`, and it promotes a replica only
when all of these hold:

1. The primary has failed every check from the control plane for the
   whole grace period (30 seconds by default, never under 15), so a
   blip or a slow query is not a failure.
2. The witnesses agree. Each replica's own server is asked over SSH
   whether it can reach the primary's PostgreSQL port (`pg_isready`).
   A majority of the witnesses that answer must say "down", and there
   must be at least one. The control plane alone never decides: if its
   own network is the broken part, the replicas still see the primary,
   and nothing happens.
3. The emergency failover's own checks pass. No replica may still be
   streaming from the primary, the most advanced replica is chosen, and
   so on (see failover.py).
4. The old primary can be stopped over SSH. If its server is dead too,
   it only goes ahead when the operator allowed it ("unfenced_ok"). The
   protection then is the witnesses, PgDog leaving the old primary out,
   and the monitor stopping it if it comes back writable.
5. There was no automatic failover in the last 10 minutes. A cluster
   that keeps failing needs a person, not a loop.

Every decision, including "not now, because...", is written to the
activity log, and the failover itself goes to the alert webhook.
"""
from __future__ import annotations

import re
import shlex
import threading
import time

from . import failover
from . import provision as pv
from . import transport as t
from .config import Cluster

MIN_GRACE = 15
DEFAULT_GRACE = 30
COOLDOWN = 600


def settings(cluster: Cluster) -> dict:
    af = cluster.auto_failover or {}
    grace = int(af.get("grace") or DEFAULT_GRACE)
    return {"enabled": bool(af.get("enabled")),
            "grace": max(MIN_GRACE, grace),
            "unfenced_ok": bool(af.get("unfenced_ok"))}


def witness_script(host: str, port: int) -> str:
    return pv._script(
        "if ! command -v pg_isready >/dev/null 2>&1; then echo vote=unknown; exit 0; fi",
        # The script runs under set -e, so the exit code is caught, not fatal.
        f"rc=0; pg_isready -q -h {shlex.quote(host)} -p {int(port)} -t 3 || rc=$?",
        # 0 accepting, 1 rejecting (starting or shutting down: alive),
        # 2 no response, 3 no attempt.
        'if [ "$rc" -le 1 ]; then echo vote=up; else echo vote=down; fi',
    )


def witness_votes(cluster: Cluster) -> dict[str, str]:
    """Ask each replica's server whether it can reach the primary."""
    primary = cluster.primary_node
    votes = {}
    for n in cluster.nodes:
        if n.name == primary.name or n.service or n.name in (cluster.fenced or []):
            continue
        try:
            res = t.ssh_exec(n.host, witness_script(pv.peer_address(primary, n),
                                                    primary.port),
                             user=n.ssh_user, key=t._key_for(n), timeout=20)
            vote = next((line.split("=", 1)[1] for line in res.out.splitlines()
                         if line.startswith("vote=")), "unknown")
        except t.SSHError:
            vote = "unreachable"
        votes[n.name] = vote
    return votes


def quorum(votes: dict[str, str]) -> tuple[bool, str]:
    answered = {k: v for k, v in votes.items() if v in ("up", "down")}
    down = [k for k, v in answered.items() if v == "down"]
    if not answered:
        return False, "no witness answered, so there is no second opinion"
    if len(down) * 2 <= len(answered):
        up = [k for k, v in answered.items() if v == "up"]
        return False, (f"{', '.join(up)} can still reach the primary"
                       if up else "the witnesses are split")
    return True, f"{len(down)} of {len(answered)} witness(es) cannot reach it"


class AutoFailover:
    def __init__(self, save, activity=None, notify=None, clock=time.time) -> None:
        # save(mutator) persists a topology change; activity(actor,
        # action, outcome, detail); notify(event dict) for the webhook.
        self.save = save
        self.activity = activity
        self.notify = notify
        self.clock = clock
        self.down_since: float | None = None
        self.last_failover: float | None = None
        self.last_decision: str | None = None
        self._last_gist: str | None = None
        self.running = False
        self._lock = threading.Lock()

    def _say(self, outcome: str, text: str) -> None:
        # Log a decision once, not every tick: the same reason with a
        # bigger "unreachable for Ns" is not news.
        gist = re.sub(r"\d+", "#", text)
        if gist != self._last_gist and self.activity:
            self.activity("auto-failover", "decision", outcome, text)
        self._last_gist = gist
        self.last_decision = text

    def state(self, cluster: Cluster) -> dict:
        s = settings(cluster)
        now = self.clock()
        return {**s, "down_for": round(now - self.down_since, 1)
                if self.down_since else None,
                "last_decision": self.last_decision,
                "running": self.running,
                "cooldown_left": max(0, round(COOLDOWN - (now - self.last_failover)))
                if self.last_failover else 0}

    def observe(self, cluster: Cluster, sample) -> None:
        s = settings(cluster)
        if (cluster.upgrade or {}).get("phase") == "switching":
            # The primary is down on purpose, for a moment.
            self.down_since = None
            return
        primary_ok = (sample.nodes.get(cluster.primary) or {}).get("reachable")
        if primary_ok:
            if self.down_since is not None:
                self._say("ok", f"{cluster.primary} answers again; nothing to do")
            self.down_since = None
            return
        now = self.clock()
        if self.down_since is None:
            self.down_since = now
        if not s["enabled"] or self.running:
            return
        waited = now - self.down_since
        if waited < s["grace"]:
            return
        if self.last_failover and now - self.last_failover < COOLDOWN:
            self._say("blocked", "the primary is down, but there was an automatic "
                                 "failover attempt less than 10 minutes ago; waiting "
                                 "for a person")
            return
        with self._lock:
            if self.running:
                return
            self.running = True
        try:
            self._decide(cluster, waited, s)
        finally:
            self.running = False

    def _decide(self, cluster: Cluster, waited: float, s: dict) -> None:
        old = cluster.primary
        votes = witness_votes(cluster)
        ok, why = quorum(votes)
        if not ok:
            self._say("blocked", f"{old} has been unreachable for {int(waited)}s, "
                                 f"but {why}; not failing over")
            return
        try:
            p = failover.plan(cluster)
        except failover.FailoverError as exc:
            self._say("blocked", f"{old} is down ({why}), but: {exc}")
            return
        if not p.ssh_fence and not s["unfenced_ok"]:
            self._say("blocked", f"{old} is down ({why}) and its server cannot be "
                                 "reached to stop it; automatic failover is set to "
                                 "wait for a person in that case")
            return
        self._say("started", f"{old} unreachable for {int(waited)}s and {why}; "
                             f"promoting {p.target}")
        try:
            result = failover.execute(cluster, p, log=lambda m: None)
        except failover.FailoverError as exc:
            # No retry loop: a failover that broke half-way needs a person
            # to look, so a failed attempt starts the cooldown as well.
            self.last_failover = self.clock()
            self._say("failed", f"automatic failover to {p.target} stopped: {exc}; "
                                "not retrying, a person needs to look")
            return
        self.last_failover = self.clock()
        self.down_since = None

        def put(c):
            c.primary = p.target
            c.fenced = sorted((set(c.fenced or []) | {old}) - {p.target})
        self.save(put)
        self._say("ok", f"the primary is now {p.target} ({result['seconds']}s); "
                        f"{old} is fenced and waits to be rejoined")
        if self.notify:
            self.notify({"event": "failover", "automatic": True,
                         "old_primary": old, "new_primary": p.target,
                         "witnesses": votes, "position": result.get("position"),
                         "seconds": result.get("seconds")})
