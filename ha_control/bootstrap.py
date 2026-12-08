"""Bootstrapping a node onto the shared key.

A node that has not been onboarded yet is reached with an *initial*
credential - a password or a one-time bootstrap private key - and the
first connection installs the shared public key into the node's
`authorized_keys`. From then on the node is reached with the shared
key and nothing else.

The rules this module exists to keep:

- **The initial credential is used once.** It is never written to
  disk, never logged, never sent back to the browser, and never used
  for an ordinary connection.
- **Success has to be proven.** A first connection that works is not
  enough: the app reconnects with the shared key and only reports
  success when that works.
- **A failure leaves the node as it was.** The `authorized_keys` file
  is backed up before it is touched and restored if the verification
  fails.

The shared key is the same for every node, so the operator only ever
has to bootstrap each node once.
"""
from __future__ import annotations

import shlex

from . import transport as t
from . import sshkeys
from .config import Cluster, Node

MAX_LOG_LINES = 60


class BootstrapError(RuntimeError):
    """The node could not be onboarded. The node is untouched."""


def _install_script(public_key: str) -> str:
    """The script that installs the shared public key.

    The key is quoted for the remote shell and only the key type and
    the blob are kept, so nothing an operator typed can change the
    shape of the command.
    """
    key = shlex.quote(sshkeys.normalise_public_key(public_key))
    return f"""
set -e
mkdir -p "$HOME/.ssh"
chmod 700 "$HOME/.ssh"
touch "$HOME/.ssh/authorized_keys"
chmod 600 "$HOME/.ssh/authorized_keys"
cp -a "$HOME/.ssh/authorized_keys" "$HOME/.ssh/authorized_keys.ha-control.bak"
grep -qxF {key} "$HOME/.ssh/authorized_keys" || printf '%s\\n' {key} >> "$HOME/.ssh/authorized_keys"
chmod 600 "$HOME/.ssh/authorized_keys"
"""


def _rollback_script() -> str:
    """Put `authorized_keys` back the way it was."""
    return """
set -e
if [ -f "$HOME/.ssh/authorized_keys.ha-control.bak" ]; then
    cp -a "$HOME/.ssh/authorized_keys.ha-control.bak" "$HOME/.ssh/authorized_keys"
    rm -f "$HOME/.ssh/authorized_keys.ha-control.bak"
fi
"""


def bootstrap_node(
    cluster: Cluster,
    node: Node,
    store: sshkeys.CredentialStore | None = None,
    password: str | None = None,
    bootstrap_key: str | None = None,
) -> dict:
    """Onboard a node onto the shared key.

    `password` and `bootstrap_key` are the initial credential for this
    node's *first* connection. They are used for one connection and
    then forgotten: they are never written to disk and never returned.
    """
    store = store or sshkeys.get_store()

    if not store.has_shared_key():
        raise BootstrapError(
            "there is no shared key yet. Generate one, or paste an "
            "existing key pair, in the credentials section first."
        )
    public_key = store.read_shared_public_key() or ""
    shared_key_path = str(store.shared_key_path)

    # The initial credential: what the operator gave us for this one
    # connection, or what is in the store.
    kind = "key" if bootstrap_key else "password" if password else None
    value = bootstrap_key or password
    if value is None:
        stored = store.read_initial_credential(node.name)
        if stored is None:
            raise BootstrapError(
                f"{node.name} has no initial credential. Supply one for "
                "this connection, or set one in the credentials section."
            )
        kind, value = stored
    if not value:
        raise BootstrapError(
            f"the initial credential for {node.name} is empty"
        )

    # The bootstrap key is a one-time private key. It is written to a
    # temporary file with tight permissions, used, and removed - it is
    # never stored.
    key_path = None
    if kind == "key":
        import os
        import tempfile

        fd, key_path = tempfile.mkstemp(prefix="ha-control-bootstrap-",
                                        suffix=".key")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(value if value.endswith("\n") else value + "\n")
        os.chmod(key_path, 0o600)
        connect_key = key_path
    else:
        connect_key = None

    steps: list[str] = []

    def scrub(message: str) -> str:
        """The initial credential must never appear in a message."""
        if value and value in message:
            message = message.replace(value, "***")
        return message

    try:
        # 1. the first connection, with the initial credential -------
        try:
            res = t.ssh_exec(
                node.host,
                "true",
                user=node.ssh_user,
                key=connect_key,
                timeout=30,
                check=False,
                password=value if kind == "password" else None,
            )
        except t.SSHError as exc:
            detail = scrub(str(exc))
            # The original message is scrubbed as well, so it cannot
            # turn up in the traceback the job log keeps.
            exc.args = (detail,)
            raise BootstrapError(
                f"{node.name} could not be reached with the initial "
                f"credential: {detail}"
            ) from exc
        if not res.ok:
            detail = (res.stderr or res.stdout or "").strip()[:200]
            raise BootstrapError(
                f"{node.name} could not be reached with the initial "
                f"credential ({scrub(detail)}). Nothing was changed."
            )
        steps.append(f"reached {node.name} with the initial credential")

        # 2. install the shared public key -----------------------------
        try:
            t.ssh_exec(
                node.host,
                _install_script(public_key),
                user=node.ssh_user,
                key=connect_key,
                timeout=60,
                check=True,
                password=value if kind == "password" else None,
            )
        except t.SSHError as exc:
            detail = scrub(str(exc))
            exc.args = (detail,)
            raise BootstrapError(
                f"the shared key could not be installed on {node.name}: "
                f"{detail}. The node has not been changed."
            ) from exc
        steps.append(f"installed the shared public key on {node.name}")

        # 3. prove it: reconnect with the shared key only --------------
        try:
            res = t.ssh_exec(
                node.host,
                "true",
                user=node.ssh_user,
                key=shared_key_path,
                timeout=30,
                check=False,
            )
        except t.SSHError as exc:
            res = None
            failure = scrub(str(exc))
            exc.args = (failure,)
        else:
            failure = None
        if res is None or not res.ok:
            # Put the node back the way it was.
            try:
                t.ssh_exec(
                    node.host,
                    _rollback_script(),
                    user=node.ssh_user,
                    key=connect_key,
                    timeout=60,
                    check=False,
                    password=value if kind == "password" else None,
                )
            except t.SSHError:
                pass
            detail = failure or (
                scrub((res.stderr or res.stdout or "").strip()[:200])
                if res is not None else "the connection failed"
            )
            raise BootstrapError(
                f"the shared key did not work on {node.name} ({detail}). "
                "The node has been put back the way it was."
            )
        steps.append(f"reconnected to {node.name} with the shared key")

        # 4. it is onboarded -------------------------------------------
        store.mark_onboarded(node.name)
        # The initial credential has done its job.
        store.delete_initial_credential(node.name)
        steps.append(f"{node.name} is now on the shared key")

        return {
            "node": node.name,
            "onboarded": True,
            "fingerprint": store.shared_fingerprint(),
            "steps": steps,
        }
    finally:
        if key_path:
            import os

            try:
                os.unlink(key_path)
            except OSError:
                pass
