"""The console routes for reaching servers, running commands and settings.

Kept apart from `api.py` so the handler stays readable. Every route
here needs a signed-in session; every route that changes something
also needs the CSRF token and is refused in read-only mode. Two of
them are dangerous enough to ask for the console password again:
running a command on a server, and changing settings.

Nothing secret ever goes back to the browser: an uploaded key is
answered with its fingerprint, a secret setting with whether it is
set, and command output is capped and scrubbed of credentials.
"""
from __future__ import annotations

import json
import time

from . import config as cfg
from . import runtimes
from . import serveraccess as sa
from . import settings as settings_mod
from . import sshkeys
from . import store as store_mod
from . import transport as t
from . import validate as _v
from . import vault
from . import auth as auth_mod
from .auth import NotAuthenticated


def _cred(data: dict) -> sa.Credential:
    auth = data.get("auth") or {}
    if not isinstance(auth, dict):
        raise ValueError("auth has to be an object")
    kind = str(auth.get("kind") or "").strip()
    if kind == "password":
        pw = auth.get("password")
        if not isinstance(pw, str) or not pw:
            raise ValueError("type the password for this connection")
        if len(pw) > 1024:
            raise ValueError("that password is too long")
        return sa.Credential("password", password=pw)
    if kind == "key":
        return sa.Credential("key", key_id=str(auth.get("key_id") or ""))
    if kind == "shared":
        return sa.Credential("shared")
    raise ValueError("choose how to connect: the shared key, a password or "
                     "an uploaded key")


class AccessRoutes:
    """Mixed into `api.Handler`."""

    # -- helpers ---------------------------------------------------------

    def _reauth(self, sess, password) -> bool:
        """Ask for the console password again. False (answered) on a miss.

        The sign-in lockout covers it too, so it cannot be used to guess
        the password from inside a stolen session.
        """
        auth = self.server.auth
        address, user = self._address(), sess.username or ""
        try:
            auth.limiter.check(address, user)
        except Exception as exc:  # RateLimited
            self._auth_error(exc)
            return False
        if not isinstance(password, str) or not password or \
                not auth.check_password(password):
            auth.limiter.fail(address, user)
            self._error(403, "the console password is wrong",
                        code="bad_password")
            return False
        auth.limiter.success(address, user)
        return True

    # -- what the add-a-server flow needs --------------------------------

    def _api_access_state(self) -> None:
        self._require_session()
        store = sshkeys.get_store()
        try:
            cidrs = list(cfg.load().control_cidrs)
        except Exception:  # noqa: BLE001
            cidrs = []
        try:
            keys = sa.list_login_keys()
        except Exception:  # noqa: BLE001
            keys = []
        self._json(200, {
            "shared": {"set": store.has_shared_key(),
                       "fingerprint": store.shared_fingerprint(),
                       "public_key": store.read_shared_public_key()},
            "keys": keys,
            "vault": vault.available(),
            "accounts": sa.accounts_view(),
            "service_account": sa.service_user(),
            "control_cidrs": cidrs,
            "commands": {
                "enabled": settings_mod.flag("HA_CONTROL_CONSOLE_COMMANDS",
                                             True),
                "timeout": int(settings_mod.number(
                    "HA_CONTROL_COMMAND_TIMEOUT", 30)),
            },
            "read_only": self.server.read_only,
        })

    def _api_key_upload(self) -> None:
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        text = data.get("private_key")
        if not isinstance(text, str) or not text.strip():
            raise ValueError("choose a private key file, or paste one")
        passphrase = data.get("passphrase")
        if passphrase is not None and not isinstance(passphrase, str):
            raise ValueError("the passphrase has to be text")
        if not vault.available():
            self._error(409, "uploaded keys are kept encrypted in the store, "
                        "and no store is configured (HA_CONTROL_STORE and "
                        "HA_CONTROL_STORE_KEY)", code="not_editable")
            return
        try:
            view = sa.save_login_key(text, passphrase or None,
                                     str(data.get("label") or ""))
        except sshkeys.CredentialError as exc:
            self._error(400, str(exc))
            return
        finally:
            # Drop the references as soon as possible.
            text = passphrase = None
            data.clear()
        self.server.activity.add(sess.username or "operator", "SSH key upload",
                                 "ok", f"{view['type']} {view['fingerprint']} "
                                 "kept encrypted")
        self._json(200, {"key": view})

    def _api_key_remove(self) -> None:
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        if str(data.get("confirm") or "") != "remove":
            raise ValueError("type 'remove' to confirm")
        kid = str(data.get("id") or "")
        try:
            gone = sa.delete_login_key(kid)
        except sa.AccessError as exc:
            raise ValueError(str(exc)) from None
        self.server.activity.add(sess.username or "operator",
                                 "SSH key removed", "ok" if gone else "missing",
                                 f"uploaded key {kid}")
        self._json(200, {"removed": gone})

    def _api_access_check(self) -> None:
        sess = self._require_session_and_csrf()
        data = self._read_json()
        host = _v.host(str(data.get("host") or "").strip())
        user = _v.unix_user(str(data.get("user") or "root").strip())
        cred = _cred(data)
        try:
            out = sa.check(host, user, cred)
        except sa.AccessError as exc:
            self.server.activity.add(sess.username or "operator",
                                     f"connect -> {host}", "failed", str(exc))
            self._error(409, str(exc), code="blocked")
            return
        if cred.kind == "shared" and not self.server.read_only:
            # It signed in with the shared key, so that account holds it:
            # remember it, so every later connection uses the shared key
            # (and sudo, when it has passwordless sudo) without asking.
            store = sshkeys.get_store()
            if store.account(user, host) is None:
                try:
                    store.record_account(host, user, mode="login",
                                         sudo=out.get("sudo") == "nopasswd")
                    out["recorded"] = True
                except Exception:  # noqa: BLE001 - the check itself passed
                    pass
        self.server.activity.add(sess.username or "operator",
                                 f"connect -> {host}", "ok",
                                 f"signed in as {user} ({cred.kind})")
        self._json(200, out)

    def _api_access_plan(self) -> None:
        self._require_session_and_csrf()
        data = self._read_json()
        mode = str(data.get("mode") or "service")
        user = str(data.get("user") or "root").strip()
        cidrs = self._pin(data)
        try:
            self._json(200, sa.plan(mode, user, cidrs))
        except (sa.AccessError, _v.ValidationError) as exc:
            raise ValueError(str(exc)) from None

    def _pin(self, data: dict) -> list[str]:
        if data.get("pin") is False:
            return []
        try:
            return list(cfg.load().control_cidrs)
        except Exception:  # noqa: BLE001
            return []

    def _api_access_bootstrap(self) -> None:
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        host = _v.host(str(data.get("host") or "").strip())
        user = _v.unix_user(str(data.get("user") or "root").strip())
        mode = str(data.get("mode") or "service")
        if mode not in sa.MODES:
            raise ValueError("choose service (a dedicated account) or login")
        if str(data.get("confirm") or "").strip() != host:
            raise ValueError(f"type the server address ({host}) to confirm")
        cred = _cred(data)
        cidrs = self._pin(data)
        actor = sess.username or "operator"

        def run(job):
            try:
                result = sa.bootstrap(host, user, cred, mode, cidrs=cidrs,
                                      log=job.log.append)
            except Exception as exc:  # noqa: BLE001
                self.server.activity.add(actor, f"install shared key -> {host}",
                                         "failed", cred.scrub(str(exc)))
                raise sa.AccessError(cred.scrub(str(exc))) from None
            finally:
                cred.password = None
            moved = self._adopt_account(host, user, result["account"])
            if moved:
                job.log.append("the topology now signs in as "
                               f"{result['account']} on: {', '.join(moved)}")
            result["moved"] = moved
            self.server.activity.add(
                actor, f"install shared key -> {host}", "ok",
                f"{result['account']} ({mode}"
                + (", passwordless sudo" if mode == "service" else "") + ")")
            return result

        job = self.server.jobs.submit("access", host, run)
        self._json(202, job.view())

    def _adopt_account(self, host: str, old_user: str, new_user: str) -> list:
        """Nodes on this server switch to the account that now holds the
        shared key. Only nodes that used the account we connected with
        (or root) move; nothing else in the topology changes."""
        if old_user == new_user:
            return []
        store = store_mod.get_store()
        if store is None:
            return []
        moved: list[str] = []

        def change(cluster):
            for n in cluster.nodes:
                if n.host == host and n.ssh_user in (old_user, "root"):
                    n.ssh_user = new_user
                    moved.append(n.name)
            for lc in cluster.logical:
                if lc.host == host and lc.ssh_user in (old_user, "root"):
                    lc.ssh_user = new_user

        try:
            store.mutate(change)
        except Exception:  # noqa: BLE001 - the key is installed either way
            return []
        return moved

    # -- running a command -----------------------------------------------

    def _api_exec(self) -> None:
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        if not settings_mod.flag("HA_CONTROL_CONSOLE_COMMANDS", True):
            self._error(403, "running commands from the console is turned "
                        "off in Settings", code="disabled")
            return
        name = str(data.get("node") or "").strip()
        cluster = cfg.load()
        if not cluster.has_node(name):
            self._error(404, f"there is no node named {name!r}")
            return
        node = cluster.node(name)
        command = data.get("command")
        try:
            command = sa.check_command(command)
        except sa.AccessError as exc:
            raise ValueError(str(exc)) from None
        if str(data.get("confirm") or "").strip() != name:
            raise ValueError(f"type the node name ({name}) to confirm")
        if not self._reauth(sess, data.get("password")):
            return
        data.pop("password", None)
        timeout = int(settings_mod.number("HA_CONTROL_COMMAND_TIMEOUT", 30))
        actor = sess.username or "operator"
        shown = command if len(command) <= 300 else command[:300] + "..."
        try:
            out = sa.run_command(node, command, timeout)
        except sa.AccessError as exc:
            self.server.activity.add(actor, f"command -> {name}", "failed",
                                     f"$ {shown} :: {exc}")
            print(f"audit: {actor} command on {name} failed", flush=True)
            self._error(409, str(exc), code="blocked")
            return
        outcome = ("timed out" if out["timed_out"] else
                   "ok" if out["exit"] == 0 else f"exit {out['exit']}")
        self.server.activity.add(actor, f"command -> {name}", outcome,
                                 f"$ {shown}")
        # The container log is the durable trail. The command is
        # redacted by the same rules as the activity log; the output is
        # never logged.
        from .api import redact
        print(f"audit: {actor} ran a command on {name} as {node.ssh_user} "
              f"({outcome}, {out['seconds']}s): {redact(shown)}", flush=True)
        out["at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        out["node"] = name
        self._json(200, out)

    # -- the terminal and the logs (WebSocket) ---------------------------

    def _ws_upgrade(self):
        """Check the request and switch it to a WebSocket. (sess, ws) or
        None, having answered with an HTTP error."""
        from . import console
        h = self.headers
        if "websocket" not in (h.get("Upgrade") or "").lower() or \
                "upgrade" not in (h.get("Connection") or "").lower():
            self._error(400, "this address only takes a WebSocket")
            return None
        key = h.get("Sec-WebSocket-Key") or ""
        if h.get("Sec-WebSocket-Version") != "13" or len(key) > 64 or not key:
            self._error(400, "unsupported WebSocket version")
            return None
        if not console.origin_ok(h.get("Origin"), h.get("Host"),
                                 h.get("X-Forwarded-Host"),
                                 h.get("X-Forwarded-Proto")):
            print("audit: refused a console WebSocket from another origin",
                  flush=True)
            self._error(403, "this connection did not come from the console",
                        code="bad_origin")
            return None
        sess = self._require_session()
        # Written by hand: the handler speaks HTTP/1.0, and an upgrade
        # is an HTTP/1.1 answer.
        self.wfile.write((
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {console.accept_key(key)}\r\n"
            "\r\n").encode())
        self.wfile.flush()
        self.close_connection = True
        self._access(101)
        return sess, console.WebSocket(self.rfile, self.wfile, self.connection)

    def _ws_first(self, ws, sess) -> dict | None:
        """The opening message: it carries the CSRF token (a WebSocket
        cannot send headers from a browser)."""
        from . import console
        try:
            op, data = ws.recv()
            msg = json.loads(data.decode() or "{}") if op == console.OP_TEXT else {}
        except (console.WSError, OSError, ValueError):
            ws.close(1002, "bad opening message")
            return None
        try:
            self.server.auth.check_csrf(sess, msg.get("csrf"))
        except Exception:  # noqa: BLE001
            ws.send_text({"type": "error", "text": "missing or invalid CSRF token"})
            ws.close(1008, "csrf")
            return None
        return msg

    def _ws_signed_in(self, sess):
        token = self.server.auth.sessions.parse_cookie(
            self._cookie(auth_mod.SESSION_COOKIE))

        def check() -> bool:
            try:
                self.server.auth.require_session(token)
                return True
            except Exception:  # noqa: BLE001
                return False
        return check

    def _ws_reauth(self, ws, sess, password) -> bool:
        auth = self.server.auth
        address, user = self._address(), sess.username or ""
        try:
            auth.limiter.check(address, user)
        except Exception as exc:  # RateLimited
            ws.send_text({"type": "error", "text": str(exc)})
            return False
        if not isinstance(password, str) or not password or \
                not auth.check_password(password):
            auth.limiter.fail(address, user)
            ws.send_text({"type": "error", "code": "bad_password",
                          "text": "the console password is wrong"})
            return False
        auth.limiter.success(address, user)
        return True

    def _ws_terminal(self) -> None:
        from . import console
        up = self._ws_upgrade()
        if up is None:
            return
        sess, ws = up
        msg = self._ws_first(ws, sess)
        if msg is None:
            return
        actor = sess.username or "operator"

        def refuse(text, code="refused"):
            ws.send_text({"type": "error", "code": code, "text": text})
            ws.close(1008, code)

        if self.server.read_only:
            return refuse("the control plane is in read-only mode")
        if not settings_mod.flag("HA_CONTROL_CONSOLE_TERMINAL", True):
            return refuse("the terminal is turned off in Settings", "disabled")
        name = str(msg.get("node") or "").strip()
        cluster = cfg.load()
        if not cluster.has_node(name):
            return refuse(f"there is no node named {name!r}")
        node = cluster.node(name)
        if not self._ws_reauth(ws, sess, msg.get("password")):
            ws.close(1008, "password")
            return
        msg.pop("password", None)
        idle = int(settings_mod.number("HA_CONTROL_TERMINAL_IDLE", 900))
        run, where = {}, ""
        if msg.get("inside") is True:
            try:
                place = runtimes.look(node)
            except t.SSHError as exc:
                return refuse(f"{name} could not be reached: {exc}")
            if not place["container"]:
                return refuse(place["problem"] or
                              f"PostgreSQL on {name} does not run in a container")
            run = {"run": console.container_shell(place, idle)}
            where = f" in the container {place['container']}"
        terms = self.server.terminals
        with self.server.terminal_lock:
            if len(terms) >= 8:
                return refuse("eight terminals are open already; close one first")
            key = object()
            terms[key] = (actor, name)
        try:
            argv, env = console.terminal_argv(node, msg.get("cols") or 80,
                                              msg.get("rows") or 24, **run)
            relay = console.Relay(
                ws, argv, env, framed=True,
                limits=console.Limits(
                    idle=idle,
                    total=int(settings_mod.number("HA_CONTROL_TERMINAL_MAX", 7200))),
                still_signed_in=self._ws_signed_in(sess),
                resizer=console.resizer_for(node))
            self.server.activity.add(actor, f"terminal -> {name}", "opened",
                                     f"as {node.ssh_user}@{node.host}{where}")
            print(f"audit: {actor} opened a terminal on {name} as "
                  f"{node.ssh_user}@{node.host}{where}", flush=True)
            ws.send_text({"type": "ready", "node": name, "where": where,
                          "user": node.ssh_user, "host": node.host})
            relay.run()
            self.server.activity.add(
                actor, f"terminal -> {name}", "closed",
                f"after {relay.seconds}s: {relay.reason}")
            print(f"audit: {actor} closed the terminal on {name} after "
                  f"{relay.seconds}s ({relay.reason})", flush=True)
        finally:
            with self.server.terminal_lock:
                terms.pop(key, None)

    def _ws_logs(self) -> None:
        from . import console
        up = self._ws_upgrade()
        if up is None:
            return
        sess, ws = up
        msg = self._ws_first(ws, sess)
        if msg is None:
            return
        actor = sess.username or "operator"
        name = str(msg.get("node") or "").strip()
        source = str(msg.get("source") or "").strip()
        signed_in = self._ws_signed_in(sess)
        if name == "control-plane":
            console.stream_buffer(ws, still_signed_in=signed_in)
            return
        cluster = cfg.load()
        alone = console.pooler_host(cluster)
        if alone and name == alone.name:
            node, offered = alone, ["pgdog"]
        elif cluster.has_node(name):
            node = cluster.node(name)
            offered = [s["id"] for s in console.log_sources(cluster, node)]
        else:
            ws.send_text({"type": "error", "text": f"there is no node named {name!r}"})
            ws.close(1008, "node")
            return
        if source not in offered:
            ws.send_text({"type": "error", "text": f"{name} has no log {source!r}"})
            ws.close(1008, "source")
            return
        argv, env = console.log_argv(cluster, node, source)
        relay = console.Relay(ws, argv, env, framed=False, read_only=True,
                              limits=console.Limits(idle=0, total=4 * 3600),
                              still_signed_in=signed_in)
        self.server.activity.add(actor, f"logs -> {name}", "opened", source)
        relay.run()

    def _api_log_sources(self, query: str) -> None:
        from urllib.parse import parse_qs
        from . import console
        self._require_session()
        name = (parse_qs(query).get("node") or [""])[0]
        out = [{"node": "control-plane", "id": "control-plane",
                "label": "This control plane"}]
        try:
            cluster = cfg.load()
            nodes = cluster.nodes
        except Exception:  # noqa: BLE001
            cluster, nodes = None, []
        nodes = [n for n in nodes if not name or n.name == name]
        places = runtimes.places(nodes)
        for n in nodes:
            for s in console.log_sources(cluster, n):
                out.append({"node": n.name} | s)
        alone = console.pooler_host(cluster)
        if alone and not name:
            out.append({"node": alone.name, "id": "pgdog", "label": "PgDog"})
        self._json(200, {"sources": out,
                         "places": {k: {x: p[x] for x in ("kind", "service", "container")}
                                    for k, p in places.items()},
                         "terminal": settings_mod.flag("HA_CONTROL_CONSOLE_TERMINAL", True)
                         and not self.server.read_only,
                         "idle": int(settings_mod.number("HA_CONTROL_TERMINAL_IDLE", 900))})

    # -- settings --------------------------------------------------------

    def _api_settings(self) -> None:
        self._require_session()
        self._json(200, settings_mod.view())

    def _api_settings_save(self) -> None:
        sess = self._mutating()
        if sess is None:
            return
        data = self._read_json()
        changes = data.get("changes") or {}
        clear = data.get("clear") or []
        if not isinstance(changes, dict) or not isinstance(clear, list):
            raise ValueError("changes has to be an object and clear a list")
        locked = [k for k in list(changes) + list(clear)
                  if settings_mod.source(str(k)) == "env"]
        if locked:
            raise ValueError(
                f"{', '.join(map(str, locked))} is set in the environment, "
                "which wins; change it there")
        if not self._reauth(sess, data.get("password")):
            return
        try:
            changed = settings_mod.save(changes, clear)
        except settings_mod.SettingsError as exc:
            raise ValueError(str(exc)) from None
        # Who gets the alerts is the one live object built from settings.
        mon = getattr(self.server, "monitor", None)
        if mon is not None and any(
                c.startswith(("HA_CONTROL_ALERT_WEBHOOK", "HA_CONTROL_ALERT_EMAIL",
                              "HA_CONTROL_SMTP_")) for c in changed):
            from . import monitor as monitor_mod
            mon.notifier = monitor_mod.Fanout.from_env(lambda m: None)
        self.server.activity.add(sess.username or "operator", "settings",
                                 "ok", "changed: " + (", ".join(changed)
                                                      or "nothing"))
        out = settings_mod.view()
        out["changed"] = changed
        out["restart"] = sorted(c for c in changed
                                if settings_mod.BY_NAME[c].applies == "restart")
        self._json(200, out)


__all__ = ["AccessRoutes", "NotAuthenticated"]
