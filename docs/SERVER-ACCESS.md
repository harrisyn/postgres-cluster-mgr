# Adding servers, running commands, and settings

## Adding a server

**Architecture → Add a node** asks two things before anything else:
which server, and how the control plane gets in **the first time**.

| First way in | What happens to it |
|---|---|
| The shared key is already there | Nothing to install; the server is read straight away. |
| A password, once | Used for this one connection (handed to `sshpass` through its environment, never on a command line), then dropped. With *Forget initial passwords* on (the default) it is never written anywhere. If the account needs sudo with a password, the same password answers sudo on stdin. |
| Upload a private key | Parsed and checked (OpenSSH or PEM; ed25519, ECDSA, RSA ≥ 2048; DSA, short RSA, public keys and `.ppk` files are refused with a reason). A passphrase opens the key once and is dropped. The key is re-encoded without the passphrase and **encrypted in the store** (see the vault below). It is decrypted only into a 0600 file in a private 0700 directory under `/dev/shm` for the length of one connection, then overwritten and removed. The console only ever sees its type and fingerprint. Remove it on **Credentials → Server access**. |

**Test the connection** signs in and reports the account, the OS and
whether it can get root (`root`, sudo without a password, sudo with
the password, or none). Nothing changes on the server.

### Installing the shared key, with least privilege

The console then shows exactly what each option grants, before it runs:

**A dedicated account (recommended)** - `ha-control` by default (a setting):

- created if missing, password **locked** (`passwd -l`): it can only sign in with the shared key;
- the key is installed with `restrict` (no port, agent or X11 forwarding, no pty, no `~/.ssh/rc`) and, when Setup knows the control plane's networks, `from="<those CIDRs>"`;
- `/etc/sudoers.d/ha-control` holds `ha-control ALL=(ALL:ALL) NOPASSWD: ALL`, written to a temp file, checked with `visudo -cf`, then moved into place 0440 root:root.

Why full sudo rather than a list of commands: installing PostgreSQL,
PgDog and Tailscale, editing `pg_hba.conf` and fencing a primary need
root, and the control plane runs whole scripts. A sudo rule limited to
`apt-get`, `systemctl` or `bash` is root anyway, so a "scoped" rule
would only pretend. What the account does buy: root never has to accept
SSH logins, there is no password to steal or guess, the key only runs
commands and only from the control plane, every command is in the
server's sudo log under its own name, and `rm /etc/sudoers.d/ha-control`
revokes it.

**This account** - adds the key (also `restrict`ed) to the account you
signed in with. Nothing else changes. That is what older versions did.

Either way, success has to be proven: the control plane signs back in
with the shared key alone (and, for the service account, checks that
`sudo -n id -u` prints `0`). Any failure rolls the server back with the
first credential - the sudoers file removed, `authorized_keys` restored,
a freshly created account deleted - and the error says whether the
rollback worked. Nodes already in the topology on that server move to
the new account.

Which `user@host` is a service account is recorded in
`HA_CONTROL_SSH_SECRET_DIR/accounts.json`; commands for those accounts
run through `sudo -n -H -- /bin/bash -c '<script>'` (stdin still reaches
the script, so secrets keep travelling on stdin, not on a command line).

## The terminal

The **Terminal** page (and a node's **Terminal** tab) opens a real
interactive shell on a server in the browser: keys go straight to the
server as you type, so `psql`, `top`, `less`, `vim`, tab completion and
Ctrl-C all work, and the window size follows the browser. Several can be
open at once, one tab each.

- It is a WebSocket on `/api/ws/terminal`. The upgrade needs a signed-in
  session and a same-site `Origin` (checked against `Host`, or
  `X-Forwarded-Host`/`X-Forwarded-Proto` behind a proxy); the first message
  carries the CSRF token. Refused in read-only mode.
- **Your console password is asked again for each terminal**, through the
  same lockout as sign-in.
- It signs in with the shared key as the server's account (the service
  account if you chose it), which can use `sudo`. The key itself stays
  `restrict`ed: the PTY is made on the server by a small Python relay sent
  over the SSH command (or by `script` where there is no `python3`), not by
  sshd.
- Where PostgreSQL runs in Docker there is a second button, **in its
  container**: a shell inside the container that runs it now, with `psql`
  ready to use (`docker exec -it`, through `sudo -n` when the account may
  not use Docker itself). The server looks the container up; the browser
  never names one. It has the container's own default user, often root.
- It closes after `HA_CONTROL_TERMINAL_IDLE` seconds without a keystroke
  (900 by default), after `HA_CONTROL_TERMINAL_MAX` seconds in total (7200),
  and when you sign out. At most 8 are open at once.
- Who opened it, on which server, for how long and why it closed go to
  Activity and the container log. **What you type and what it prints are
  not recorded.**
- **Settings → Terminal in the console** (`HA_CONTROL_CONSOLE_TERMINAL=0`)
  turns it off.

## Logs

The **Logs** page follows a log live, like `tail -f`: the PostgreSQL
server log, PgDog's log (container or systemd unit) on the server it runs
on, the system journal and the authentication log, and the control plane's
own output. PostgreSQL in Docker is followed across restarts and deploys: when
the container ends, the one that takes its place is followed next. Pause, clear and follow again are on the page.

The server picks the command for each source from a fixed list (a source
name from the browser is only looked up, never run), the stream is
read-only (input is ignored) and it has the same sign-in, origin, CSRF and
time limits as the terminal, without the password re-check.

## Running a command on a server

The terminal is the usual way in. The older one-off command (a node's
**Command** tab, under the terminal links) is still there for a single
reviewed command run as root, so:

- it needs a signed-in session and the CSRF token, and is refused in read-only mode;
- the console asks for **your password again for every command** (the sign-in lockout counts misses);
- you review the exact command, target account and limits before it runs;
- it is stopped after the time limit (30 s by default, at most 300) on the server too (`timeout -k 5`), with stdin closed;
- output is capped at 64 KiB per stream and scrubbed: `password=`, `token=`, `secret=`, URL credentials, md5/SCRAM verifiers, private key blocks, `.pgpass` lines and the control plane's own secrets become `***`;
- the command (redacted, truncated) and its outcome go to Activity and to the container log; the output never does;
- **Settings → Run commands from the console** turns the whole feature off.

## Settings, and what stays in the environment

Most environment variables are now **settings**, kept in the encrypted
store and edited on the **Settings** page. For every setting the order is:

1. the environment variable, if it is set - so existing deployments keep working, and an operator can pin a value the console cannot change (it shows as locked);
2. the value saved from the Settings page;
3. the built-in default.

Saving needs your password again. Secret settings (webhook signing
secret, metrics token) are write-only: the page says whether one is set,
never what it is. The session-signing key is generated on first start
and kept in the vault, so restarts no longer sign everyone out (unless
`HA_CONTROL_UI_SESSION_SECRET` is set, which still wins).

What stays in the environment, and why:

| Variable | Why it cannot move |
|---|---|
| `HA_CONTROL_STORE` | where the store is - needed to open it |
| `HA_CONTROL_STORE_KEY` / `_FILE` | the key cannot live inside what it unlocks |
| `HA_CONTROL_UI_USERNAME`, `HA_CONTROL_UI_PASSWORD` / `_HASH` / `_FILE` | needed before anything can be read |
| `HA_CONTROL_UI_READ_ONLY` | break-glass: a stolen session must not be able to turn it off |
| `HA_CONTROL_TRUST_PROXY`, `HA_CONTROL_UI_SECURE_COOKIE` | properties of the deployment; they feed the lockout and the cookie |
| `HA_CONTROL_API_PORT`, `HA_CONTROL_CONFIG` | process start-up |
| `HA_CONTROL_SSH_SECRET_DIR`, `HA_CONTROL_PKI_DIR`, `HA_CONTROL_KNOWN_HOSTS`, `HA_CONTROL_PGPASSFILE` / `_SEED`, `HA_CONTROL_SSH_KEY` | paths of mounted volumes |
| `HA_CONTROL_INITIAL_CREDENTIAL[_<NODE>]`, `HA_CONTROL_ALERT_WEBHOOK_SECRET_FILE` | secrets handed over by the deployment without touching the store |
| `HA_CONTROL_REVISION` | set by the image build |

Moved into Settings: the console caches and deadlines, session length
and lockout, monitoring interval, every alert threshold, the alert
webhook and its secret, the metrics token, max lag and backup directory,
the service-account name, *Forget initial passwords*, the command switch
and time limit, and the PGDG and Tailscale signing-key fingerprints.

## The vault

Secrets in the store are encrypted twice. The store file is AES-256-GCM
under a key from `HA_CONTROL_STORE_KEY` (PBKDF2, 600 000 rounds). Inside
it, each secret is encrypted again with AES-256-GCM under a key derived
from the store key with HKDF (`ha-control vault v1`), with its own nonce
and **its name as associated data**, so a ciphertext cannot be moved to
another name, and a decrypted copy of the database still holds no secret
in the clear. Saving the topology never touches the settings or secrets.

## A fresh install

With no `cluster.yaml`, the app now creates the store with an **empty
topology** instead of failing. The console says "No servers yet"; the
first server added becomes the primary, and Setup continues from there
(install or adopt PostgreSQL). A `cluster.yaml` that is present is still
imported the first time, as before.
