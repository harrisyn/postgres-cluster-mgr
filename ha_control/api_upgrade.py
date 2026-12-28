"""The console routes for moving to a newer major version.

Every action is a plan first (what will happen, and what to know), then
the same plan as a job with live steps, after typing the primary's name
wherever applications notice or something is deleted. What the plans do
is in `liveup`.
"""
from __future__ import annotations

import urllib.parse

from . import config as cfg
from . import liveup
from . import transport
from . import versions


class UpgradeRoutes:
    """Mixed into `api.Handler`, next to `PerfRoutes`."""

    def _api_upgrade(self, query: str) -> None:
        """Where it stands. `?live=1` asks the servers how the copy does."""
        self._require_session()
        cluster = cfg.load()
        job = self.server.jobs.running("upgrade")
        out = liveup.view(cluster) | {
            "read_only": self.server.read_only, "job": job.view() if job else None,
            "container": bool(not cluster.is_empty and cluster.primary_node.is_service),
            "latest": versions.assess(100000).latest_major, "copy": None}
        u = out["upgrade"]
        if u and job is None:
            # Nobody is working on it, so the console was restarted.
            u["interrupted"] = u["phase"] in ("preparing", "switching")
        want = "1" in (urllib.parse.parse_qs(query).get("live") or [])
        if want and u and u["method"] == "live" and u["phase"] == "ready":
            try:
                out["copy"] = liveup.status(cluster)
            except (liveup.LiveUpError, transport.SSHError) as exc:
                out["copy"] = {"error": str(exc)[:300]}
        self._json(200, out)

    def _api_upgrade_check(self) -> None:
        self._require_session_and_csrf()
        data = self._read_json()
        if not str(data.get("to") or "").isdigit():
            raise liveup.LiveUpError("choose the version to upgrade to")
        self._json(200, liveup.check(cfg.load(), int(data["to"]), data.get("image") or None))

    def _upgrade_job(self, data: dict, store):
        def save(change):
            store.mutate(change)
            return cfg.load()
        if self.server.jobs.running("upgrade"):
            raise liveup.LiveUpError("a step of the upgrade is running; wait until it is done")
        return liveup.plan(cfg.load(), str(data.get("act") or ""), data, save)

    def _api_upgrade_plan(self) -> None:
        self._require_session_and_csrf()
        data = self._read_json()
        store = self._editable_store()
        if store is not None:
            self._json(200, self._plan_view(*self._upgrade_job(data, store)))

    def _api_upgrade_run(self) -> None:
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        store = self._editable_store()
        if store is None:
            return
        plan, confirm = self._upgrade_job(data, store)
        if not self._confirmed(data, confirm):
            return
        what = liveup.ACTIONS[data["act"]]
        self._run_perf(sess, "upgrade", plan.node,
                       f"upgrade -> {what} (PostgreSQL {plan.version})", plan)
