"""The console routes of the Performance page.

Reads need a session. Changes need a session, the CSRF token and a
control plane that is not read-only, and run as a job with live steps.
The browser names a recommendation by its id and never sends SQL (see
`perf.find`).
"""
from __future__ import annotations

import urllib.parse

from . import config as cfg
from . import perf
from . import transport


class PerfRoutes:
    """Mixed into `api.Handler`."""

    def _api_perf(self, query: str) -> None:
        self._require_session()
        q = urllib.parse.parse_qs(query)
        db = (q.get("db") or [""])[0] or None
        window = (q.get("window") or ["all"])[0]
        try:
            out = perf.report(cfg.load(), db, window, self.server.perf)
        except (perf.PerfError, transport.SQLError, transport.SSHError) as exc:
            self._error(409, _text(exc), code="blocked")
            return
        self._json(200, out | {
            "read_only": self.server.read_only,
            "history": self.server.perf is not None,
            "history_error": self.server.perf.error if self.server.perf else None})

    def _api_perf_live(self) -> None:
        self._require_session()
        self._json(200, perf.live(cfg.load()))

    @staticmethod
    def _plan_view(plan, confirm) -> dict:
        return {"steps": [s.view() for s in plan.steps], "warnings": plan.warnings,
                "confirm": confirm}

    def _api_perf_enable_plan(self) -> None:
        self._require_session_and_csrf()
        self._read_json()
        cluster = cfg.load()
        plan = perf.plan_enable(cluster)
        restart = any(s.name.startswith("load on") for s in plan.steps)
        self._json(200, self._plan_view(plan, cluster.primary if restart else None)
                   | {"restart": restart})

    def _run_perf(self, sess, action: str, target: str, what: str, plan,
                  detail: str = "", undo: list | None = None) -> None:
        actor = sess.username or "operator"

        def run(job):
            for s in plan.steps:
                job.steps.append({"name": s.name, "state": "pending",
                                  "detail": s.description})
            try:
                out = perf.execute(plan, log=lambda m: None,
                                   progress=self._progress(job))
            except Exception as exc:  # noqa: BLE001
                self.server.activity.add(actor, what, "failed", str(exc))
                raise
            self.server.activity.add(actor, what, "ok", detail)
            return out | {"undo": undo or []}
        self._json(202, self.server.jobs.submit(action, target, run).view())

    def _confirmed(self, data: dict, want: str | None) -> bool:
        if want and str(data.get("confirm") or "").strip() != want:
            self._error(400, f"type {want} exactly to confirm")
            return False
        return True

    def _api_perf_enable(self) -> None:
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        cluster = cfg.load()
        plan = perf.plan_enable(cluster)
        restart = any(s.name.startswith("load on") for s in plan.steps)
        if not self._confirmed(data, cluster.primary if restart else None):
            return
        self._run_perf(sess, "perf-enable", cluster.primary,
                       "query tracking -> on", plan, "pg_stat_statements")

    def _finding(self, data: dict):
        cluster = cfg.load()
        f = perf.find(cluster, str(data.get("db") or ""), str(data.get("id") or ""))
        return cluster, f, perf.plan_apply(cluster, f)

    def _api_perf_plan(self) -> None:
        self._require_session_and_csrf()
        cluster, f, plan = self._finding(self._read_json())
        self._json(200, self._plan_view(plan, perf.confirm_text(cluster, f))
                   | {"finding": f.view()})

    def _api_perf_apply(self) -> None:
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        cluster, f, plan = self._finding(data)
        if not self._confirmed(data, perf.confirm_text(cluster, f)):
            return
        # The way back goes in the audit log, next to what was done.
        self._run_perf(sess, "perf-apply", f.db or cluster.primary,
                       f.title, plan,
                       " ".join(f.sql) + (f" Undo: {' '.join(f.undo)}"
                                          if f.undo else ""), f.undo)

    def _api_perf_stop(self) -> None:
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        try:
            node = cfg.load().node(str(data.get("node") or "")).name
        except KeyError as exc:
            raise ValueError("there is no such server") from exc
        hard = data.get("close") is True
        done = perf.stop(cfg.load(), node, data.get("pid"),
                         str(data.get("started") or ""), hard)
        self.server.activity.add(sess.username or "operator",
                                 f"query {done} -> {node}", "ok",
                                 f"process {int(data['pid'])}")
        self._json(200, {"result": done})


def _text(exc: Exception) -> str:
    from .api import redact
    return redact(str(exc))[:600]
