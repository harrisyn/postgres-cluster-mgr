"""The console routes for backups, zero-loss replication and removing a server.

The same shape as `api_perf`: a plan that changes nothing, then the same
plan run as a job with live steps, after a typed confirmation where a
restart or a removal is involved.
"""
from __future__ import annotations

import threading
import time

from . import backup
from . import config as cfg
from . import perf
from . import removal
from . import syncrep


class BackupRoutes:
    """Mixed into `api.Handler`, next to `PerfRoutes`."""

    # -- backups ----------------------------------------------------------

    def _api_backup(self) -> None:
        self._require_session()
        cluster = cfg.load()
        s = dict(cluster.backup or {})
        ready = set(s.pop("servers", []))
        sched = self.server.backups
        hosts = [] if cluster.is_empty else backup.servers(cluster)
        self._json(200, {
            "settings": s, "enabled": bool(s.get("enabled")),
            "read_only": self.server.read_only,
            "new_passphrase": backup.needs_passphrase(),
            "possible": bool(hosts) and not cluster.primary_node.is_service,
            "primary": cluster.primary,
            "scheduler": sched is not None,
            # A server added after backups were turned on.
            "not_ready": [n.name for n in hosts if n.name not in ready]
            if s.get("enabled") else [],
            "in_containers": [n.name for n in cluster.nodes if n.is_service],
        } | (sched.view() if sched else {"backups": [], "running": None,
                                         "error": None, "test": None}))

    def _api_backup_plan(self) -> None:
        self._require_session_and_csrf()
        data = self._read_json()
        cluster = cfg.load()
        if data.get("off") is True:
            plan, confirm = backup.plan_disable(cluster), "stop backups"
        else:
            plan = backup.plan_enable(cluster, backup.check_settings(data))
            confirm = self._restart_confirm(cluster, plan)
        self._json(200, self._plan_view(plan, confirm))

    @staticmethod
    def _restart_confirm(cluster, plan) -> str | None:
        return cluster.primary if any("one restart" in s.description
                                      for s in plan.steps) else None

    def _api_backup_save(self) -> None:
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        store = self._editable_store()
        if store is None:
            return
        cluster = cfg.load()
        if data.get("off") is True:
            plan = backup.plan_disable(cluster)
            if not self._confirmed(data, "stop backups"):
                return

            def finish():
                store.mutate(lambda c: c.backup.update(enabled=False))
                return "off"
            plan.steps.insert(0, backup.pv.Step("stop the schedule", "no new backups",
                                                local=finish))
            self._run_perf(sess, "backups", cluster.primary, "backups -> off", plan)
            return
        s = backup.check_settings(data)
        plan = backup.plan_enable(cluster, s)
        if not self._confirmed(data, self._restart_confirm(cluster, plan)):
            return
        backup.save_secrets(data, s["type"])
        old = cluster.backup or {}
        s |= {"enabled": True, "servers": [n.name for n in backup.servers(cluster)],
              "since": old.get("since") if old.get("enabled") else int(time.time())}

        def finish():
            store.mutate(lambda c: setattr(c, "backup", s))
            if self.server.backups is not None:
                self.server.backups.wake()
            return "the first backup starts now"
        plan.steps.append(backup.pv.Step("schedule", "a backup every day, a full one every "
                                         f"{s['full_every']} days", local=finish))
        self._run_perf(sess, "backups", cluster.primary, "backups -> on", plan,
                       f"{s['type']} {s.get('bucket', '')}{s['path']}")

    def _api_backup_run(self) -> None:
        sess = self._mutating()
        if sess is None:
            return
        what = str(self._read_json().get("what") or "")
        if what not in ("backup", "test"):
            raise ValueError("ask for a backup or a test")
        if self.server.backups is None or not (cfg.load().backup or {}).get("enabled"):
            raise backup.BackupError("backups are not turned on")
        self.server.backups.ask(what)
        self.server.activity.add(sess.username or "operator",
                                 f"{what} -> asked for now", "ok")
        self._json(202, {"asked": what})

    # -- zero-loss replication --------------------------------------------

    def _api_sync_mode(self) -> None:
        self._require_session()
        cluster = cfg.load()
        last = self.server.monitor.latest() if self.server.monitor else None
        value = None
        if last is not None and cluster.primary in last.nodes:
            value = last.nodes[cluster.primary].get("sync")
        self._json(200, {
            "enabled": syncrep.enabled(cluster), "standbys": len(cluster.replicas),
            "active": bool(value), "monitor": last is not None,
            "read_only": self.server.read_only})

    def _api_sync_mode_save(self) -> None:
        sess = self._mutating()
        if sess is None:
            return
        on = self._read_json().get("enabled")
        if not isinstance(on, bool):
            raise ValueError("enabled has to be true or false")
        cluster = cfg.load()
        if self.server.monitor is None:
            raise perf.PerfError("this needs the background monitoring, which is off "
                                 "in Settings: it keeps writes going when a standby "
                                 "disappears")
        if on and not cluster.replicas:
            raise perf.PerfError("add a standby first; there is nobody to wait for")
        store = self._editable_store()
        if store is None:
            return
        store.mutate(lambda c: setattr(c, "sync", {"enabled": on}))
        self.server.activity.add(sess.username or "operator",
                                 f"zero-loss replication -> {'on' if on else 'off'}", "ok")
        # The next look applies it; do that now rather than in half a minute.
        threading.Thread(target=self.server.monitor.tick, daemon=True).start()
        self._json(200, {"enabled": on})

    # -- removing a server ------------------------------------------------

    def _removal(self, data: dict, store) -> "removal.pv.Plan":
        def save(fn):
            store.mutate(fn)
            return cfg.load()
        return removal.plan(cfg.load(), str(data.get("name") or ""), save,
                            stop=data.get("stop") is not False)

    def _api_removal_plan(self) -> None:
        self._require_session_and_csrf()
        data = self._read_json()
        store = self._editable_store()
        if store is not None:
            self._json(200, self._plan_view(self._removal(data, store), data.get("name")))

    def _api_removal_run(self) -> None:
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        store = self._editable_store()
        if store is None:
            return
        plan = self._removal(data, store)
        if not self._confirmed(data, plan.node):
            return
        self._run_perf(sess, "remove", plan.node, f"server removed -> {plan.node}", plan,
                       "its data was left on the server")
