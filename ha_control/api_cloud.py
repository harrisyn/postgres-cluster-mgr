"""The console routes for servers at a cloud provider (see cloud.py).

A key goes in and never comes out: the page sees its fingerprint. A
launch costs money and a deletion cannot be undone, so both are a plan
first and then need the server's name typed.
"""
from __future__ import annotations

from . import cloud
from . import config as cfg


class CloudRoutes:
    """Mixed into `api.Handler`, next to `PerfRoutes`."""

    def _api_cloud(self) -> None:
        self._require_session()
        self._json(200, cloud.view(cfg.load()) | {"read_only": self.server.read_only})

    def _api_cloud_catalog(self) -> None:
        self._require_session_and_csrf()
        self._json(200, cloud.catalog(cfg.load(), self._read_json().get("provider")))

    def _api_cloud_account(self) -> None:
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        name = str(data.get("provider") or "")
        if data.get("remove") is True:
            cloud.disconnect(cfg.load(), name)
            what = "disconnected"
        else:
            cloud.connect(name, data.get("key"))
            what = "connected"
        self.server.activity.add(sess.username or "operator",
                                 f"cloud account {name} -> {what}", "ok")
        self._json(200, {"accounts": cloud.accounts()})

    def _cloud_plan(self, make) -> None:
        self._require_session_and_csrf()
        data = self._read_json()
        store = self._editable_store()
        if store is not None:
            plan = make(data, store)
            self._json(200, self._plan_view(plan, plan.node or None))

    def _cloud_run(self, make, action: str, what: str) -> None:
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        store = self._editable_store()
        if store is None:
            return
        plan = make(data, store)
        if self._confirmed(data, plan.node or None):
            self._run_perf(sess, action, plan.node or "cloud",
                           f"{what} -> {plan.node}" if plan.node else what, plan)

    @staticmethod
    def _cloud_save(store):
        def save(fn):
            store.mutate(fn)
            return cfg.load()
        return save

    def _cloud_launch(self, data, store):
        return cloud.plan_launch(cfg.load(), data, self._cloud_save(store))

    def _cloud_access(self, data, store):
        return cloud.plan_access(cfg.load(), self._cloud_save(store))

    def _cloud_delete(self, data, store):
        return cloud.plan_delete(cfg.load(), str(data.get("provider") or ""),
                                 str(data.get("id") or ""), self._cloud_save(store))

    def _api_cloud_launch_plan(self) -> None:
        self._cloud_plan(self._cloud_launch)

    def _api_cloud_launch(self) -> None:
        self._cloud_run(self._cloud_launch, "cloud-launch", "cloud server launched")

    def _api_cloud_access_plan(self) -> None:
        self._cloud_plan(self._cloud_access)

    def _api_cloud_access(self) -> None:
        self._cloud_run(self._cloud_access, "cloud-access", "cloud firewall -> this console")

    def _api_cloud_delete_plan(self) -> None:
        self._cloud_plan(self._cloud_delete)

    def _api_cloud_delete(self) -> None:
        self._cloud_run(self._cloud_delete, "cloud-delete", "cloud server deleted")
