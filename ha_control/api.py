"""A small read-only HTTP endpoint for the cluster.

Monitoring only. It never mutates anything - the switch and the
topology changes go through the CLI, where there is a plan, a
confirmation and an audit trail.
"""
from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from . import config as cfg
from . import ops

PORT = int(os.environ.get("HA_CONTROL_API_PORT", "8080"))


def snapshot() -> dict:
    cluster = cfg.load()
    st = ops.inspect_cluster(cluster)
    nodes = []
    for ns in st.nodes:
        node = cluster.node(ns.name)
        nodes.append({
            "name": ns.name,
            "host": node.host,
            "port": node.port,
            "public_host": node.public_host,
            "reachable": ns.reachable,
            "in_recovery": ns.in_recovery,
            "role": "primary" if ns.in_recovery is False else "replica",
            "version": ns.version,
            "lag_bytes": ns.lag_bytes,
            "lag_seconds": ns.lag_seconds,
            "databases": ns.databases,
            "wal_log_hints": ns.wal_log_hints,
            "data_checksums": ns.data_checksums,
            "can_rewind": ns.can_rewind()[0],
            "error": ns.error,
        })
    return {
        "primary": cluster.primary,
        "actual_primary": next(
            (n["name"] for n in nodes
             if n["reachable"] and n["in_recovery"] is False),
            None,
        ),
        "nodes": nodes,
        "pooler": st.pooler,
        "generated_at": ops.now_iso(),
    }


class Handler(BaseHTTPRequestHandler):
    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?")[0].rstrip("/") or "/"
        if path in ("/healthz", "/"):
            self._send(200, b'{"status":"ok"}', "application/json")
            return
        if path == "/api/status":
            try:
                body = json.dumps(snapshot(), indent=2).encode()
            except Exception as exc:  # noqa: BLE001
                self._send(500, json.dumps({"error": str(exc)}).encode(),
                           "application/json")
                return
            self._send(200, body, "application/json")
            return
        self._send(404, b'{"error":"not found"}', "application/json")

    def log_message(self, fmt, *args):  # noqa: A003
        pass  # keep the container logs clean


def serve() -> None:
    srv = HTTPServer(("0.0.0.0", PORT), Handler)
    srv.serve_forever()


if __name__ == "__main__":
    serve()
