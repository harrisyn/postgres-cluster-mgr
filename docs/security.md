# Security model

How HA Control protects the console, the credentials it holds, and the
connections it makes. If you only read one thing: **the secrets volume and
the store key together are root access to every database server.** Keep
them, and their backups, as safe as a root password.

- [The console](#the-console)
- [The encrypted node store](#the-encrypted-node-store)
- [Server access, the vault and console commands](#server-access-the-vault-and-console-commands)
- [The SSH credential bootstrap](#the-ssh-credential-bootstrap)
- [Host keys](#host-keys)
- [TLS, the cluster CA and the audit](#tls-the-cluster-ca-and-the-audit)
- [Design rules](#design-rules)
- [Safety rails](#safety-rails)

## The console

**The console is behind credentials that come from the environment.**

| Property | How it is handled |
|---|---|
| Credential source | `HA_CONTROL_UI_PASSWORD` (or a hash, or a file) — never `cluster.yaml` |
| Session | an httpOnly cookie holding a random id, signed with an HMAC |
| Session storage | server-side, in memory; a restart signs everybody out |
| CSRF | a per-session token in a header on every mutating call |
| Cookies | `HttpOnly`, `SameSite=Strict`; `Secure` when a trusted proxy says the request came over HTTPS, or when `HA_CONTROL_UI_SECURE_COOKIE=1` |
| Secrets in the browser | none — the browser never holds the password, only the session cookie |
| Credentials in a URL | none — they are posted in the request body |
| Credentials in a log | none — the access log records the method and the path only |
| Failed sign-ins | locked out after `HA_CONTROL_UI_MAX_ATTEMPTS` tries |
| No credential configured | the management API answers `503` and refuses everything |
| Sensitive actions | saving Settings and running a console command ask for the password again; misses count toward the lockout |
| Session key | generated on first start and kept in the store's vault, unless `HA_CONTROL_UI_SESSION_SECRET` pins one |

`/healthz` stays **open** on purpose: the container healthcheck calls
it, so it has to answer `200` whatever the console is doing.

`/readyz` is open as well: it answers `200` when the topology loads
and `503` when it does not. It exposes no cluster data, only whether
the configuration could be read, so a deploy check can use it to catch
a bad mount or a missing store key.

To turn the console on, set at least one of these and restart the
container:

```bash
HA_CONTROL_UI_USERNAME=admin
HA_CONTROL_UI_PASSWORD=$(openssl rand -base64 24)
```

A hash instead of the plaintext, so the password itself never exists
in the environment:

```bash
python -m ha_control.auth --hash   # prints pbkdf2_sha256$...
HA_CONTROL_UI_PASSWORD_HASH=pbkdf2_sha256$240000$...
```

[configuration.md](configuration.md) lists every variable. An unset
password leaves the console closed rather than open.

Every response also carries a strict `Content-Security-Policy`
(`script-src 'self'`, `frame-ancestors 'none'`). The app itself speaks
plain HTTP, so serve it through a TLS reverse proxy and set
`HA_CONTROL_TRUST_PROXY=1` there, or keep it on localhost.

## The encrypted node store

| Property | How it is handled |
|---|---|
| Storage | SQLite, in `/var/lib/ha-control/cluster.db.enc` (a volume) |
| Encryption | AES-256-GCM over the whole database; the plaintext only exists in memory |
| Key | `HA_CONTROL_STORE_KEY` (or `HA_CONTROL_STORE_KEY_FILE`) — PBKDF2, 600 000 rounds, with the salt in the file header |
| Seed | optional: `cluster.yaml` is imported the first time the app starts with a key, if it exists; otherwise the store starts empty |
| What else is in it | the settings, and a vault of secrets (uploaded SSH keys, the session key, the webhook secret, the metrics token), each encrypted again with AES-256-GCM under an HKDF-derived key, with its name as associated data |
| Without a key | and without a store file yet: the seed file remains the source of truth and the console says the topology cannot be edited — so setting the path alone changes nothing. Once the store file exists the key is what opens it, and without it the app fails closed rather than falling back to the seed |
| Other secrets | the shared SSH key, the pgpass file and the CA stay in the secrets volume, a root-owned directory with 0600 files |
| A broken change | refused: the topology is validated before it is written, so a change that would leave the cluster without a primary is never saved |
| Activity log | the change is recorded with the *names* of the fields that changed, never their values |

The store is read from disk on every request, so a change made by the
CLI is picked up by the running app.

The **Nodes** panel in the console edits the definitions. Removing a
node takes it out of the topology — it does not touch the server:
PostgreSQL keeps running and the app stops managing it. The primary
cannot be removed; promote another node first.


## Server access, the vault and console commands

Adding a server can use a one-time password, the shared key, or an
**uploaded private key** that is kept in the vault and decrypted only into
a 0600 file under `/dev/shm` for one connection. The shared key is then
installed either for the login account or, as recommended, for a dedicated
**service account** (`ha-control`): password locked, key `restrict`ed and
limited with `from=` to the control plane's networks, with passwordless
sudo through a `visudo`-checked drop-in. The sudo rule is full sudo on
purpose: installs and fencing need root, and a "scoped" rule over `bash`
or `systemctl` would be root anyway. What the account buys is no root SSH
login, no password to steal, per-command sudo logging, and one file to
delete to revoke it.

A node's **Command** tab runs a reviewed one-off command as root. It needs
your password each time, a typed confirmation and a server-enforced time
limit. Its output is capped and scrubbed of secrets, and only the command
(never the output) is logged. It can be turned off in Settings.

The **terminal** is an interactive shell over a WebSocket. It needs a
session, a same-site Origin, the CSRF token and your password again; it
closes on idle (15 min), on a total limit (2 h) and at sign-out; it is
recorded in Activity by who, where and how long, never by content. The
key stays `restrict`ed, because the PTY is made on the server by the
relay rather than by sshd. **Logs** stream read-only from a fixed list of
commands chosen by the server. Both can be limited in Settings.

[SERVER-ACCESS.md](SERVER-ACCESS.md) has the full detail.

## The SSH credential bootstrap

Every node ends up on **one shared key pair**. A node that has not
been onboarded yet is reached with an *initial* credential — a password
or a one-time bootstrap private key — and that first connection
installs the shared public key into the node's `authorized_keys`.

| Rule | Why |
|---|---|
| The initial credential is used for one connection only | it is a credential that more people know than the shared key |
| A password is never written to disk | `HA_CONTROL_SSH_INITIAL_EPHEMERAL=1` — the console never persists it, and `sshpass` gets it through the environment |
| A bootstrap *key* is written to a temporary file | ssh can only read a key from a file, so it goes into a 0600 temporary file that is deleted straight after the connection |
| It is never logged | the password reaches `sshpass` through the environment, never on a command line |
| It is never sent back to the browser | the console shows "set" / "not set" and a fingerprint, nothing else |
| A failed bootstrap says what state the node is in | `authorized_keys` is backed up before it is touched and restored when anything fails afterwards; the result of the restore is checked, and if the restore itself fails — the command errors, or the node cannot be reached — the error says the node may have been changed and what to do about it |
| Success has to be proven | the app reconnects with the shared key before it reports success |

**Where the password is visible.** It is never written to a file, and
it never appears on a command line, in `ps`, or in a log line. It is
handed to `sshpass` through the environment, and `sshpass` blanks
`SSHPASS` in its own environment as soon as it has read it — so the
value is *not* in `/proc/<sshpass-pid>/environ` while the connection
runs.

The exposure that is left is the app's own environment. When the
credential comes from `HA_CONTROL_INITIAL_CREDENTIAL` (or
`..._<NODE>`), the value sits in the app's environment for as long as
the app runs, and `/proc/<app-pid>/environ` is readable by root on the
host the whole time. The `sshpass` child inherits that variable too,
because the app hands it a copy of its own environment; only `SSHPASS`
is blanked. A credential that was typed into the browser is not in the
app's environment at all — it only ever reaches `SSHPASS`.

Treat the host as trusted for root, or use a bootstrap key instead of a
password.

After the onboarding the node is reached with the shared key **and
nothing else** — the key named in `cluster.yaml` is not used for it any
more. The fencing guard is unchanged: the app still refuses a switch
when it cannot reach the old primary.

The credential store is a root-owned directory outside the repository:

```
/etc/ha-control/secrets/      HA_CONTROL_SSH_SECRET_DIR
  id_rsa                      the shared private key   0600
  id_rsa.pub                  the shared public key    0644
  initial_<node>.pass|.key    an initial credential    0600
  known_hosts                 the host keys ssh records
  onboarded/<node>            a marker: the node is on the shared key
```

The directory is 0700 and it is a Docker volume, so it survives a
redeploy and it is never part of the image or of the repository.

An initial credential can also come from outside the console — an
environment variable or a mounted secret file that the app reads and
never copies. With `HA_CONTROL_SSH_INITIAL_EPHEMERAL=0` the console
may keep one in the secret directory instead; the bootstrap deletes it
as soon as the node is onboarded.

The environment variable is read as `HA_CONTROL_INITIAL_CREDENTIAL`, or
as `HA_CONTROL_INITIAL_CREDENTIAL_<NODE>` for one node only — the node
name upper-cased, with anything that is not a letter or a digit turned
into an underscore (`primary-1` becomes `PRIMARY_1`). A value that
holds a private key is used as one; anything else is a password.

## Host keys

ssh records the key of every host it connects to. That file has to be
somewhere the app can **write**, and the compose mounts `/root/.ssh`
read-only — so ssh cannot keep its own file there. With
`StrictHostKeyChecking=accept-new` and nowhere to write, the host key
is accepted for that one connection and forgotten: the first
connection (the one that carries the initial password) would go to a
host nobody has checked, and a later change of the key would go
unnoticed.

The app therefore points ssh at a file it owns, inside the secrets
volume:

```
HA_CONTROL_KNOWN_HOSTS=/etc/ha-control/secrets/known_hosts
```

The first connection records the key, and a later change is refused
rather than accepted.

**When a host key changes** — a rebuilt node, a restored image, a
different machine at the same address — ssh refuses the connection and
the console says the node cannot be reached. That is the intended
behaviour, so do not delete the file to get past it. Check the new key
out of band first (from the node's console, with
`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`), then remove only
that host's line from `known_hosts`:

```bash
ssh-keygen -R <host> -f /etc/ha-control/secrets/known_hosts
```

The next connection records the new key. If you cannot check the key
out of band, treat the node as untrusted and do not reconnect to it
with a password.

A server launched from **Cloud servers** never relies on that first
connection. The console makes the server's first key itself, accepts only
that one (its line ends in `ha-control-pinned`), and has the server make a
new one straight after, because a provider keeps what a server was created
with.

## TLS, the cluster CA and the audit

### Certificate-checked connections

Every connection the control plane makes - to each node and to the
pooler - uses the cluster's TLS policy:

```yaml
tls:
  sslmode: verify-full                         # prefer | require | verify-ca | verify-full
  root_cert: /etc/ha-control/secrets/pki/ca.crt
```

`HA_CONTROL_PG_SSLMODE` and `HA_CONTROL_PG_SSLROOTCERT` override it.
`disable` and `allow` are refused, and `verify-ca` / `verify-full`
refuse to load without a root certificate. A topology with no `tls:`
section keeps `prefer` - encrypted when the server offers it, never
verified - so an existing deployment keeps working, and the console
shows it as a security finding until it moves to `verify-full`.

### The cluster CA

Nodes are usually reached by private IP, which no public CA signs, so
the control plane can run its own:

```bash
ha-control tls init-ca          # once; the key stays in the secrets volume (0600)
ha-control tls issue --all      # a server certificate per node
ha-control tls status           # what exists and when it expires
```

Each certificate names the node's `host`, its `public_host` and its
name, so `verify-full` succeeds whichever one a client dials. Keys are
ECDSA P-256; node certificates last 397 days, and the `cert` alert
warns 21 days (critical at 7) before any of them, or the CA, expires.
Setup and provisioning install each node's certificate for you
(`/etc/postgresql-tls`, key 0600, owned by postgres) and move the
cluster to `verify-full`. The commands above are for doing it by hand.

### The audit

`ha-control security audit` - and the console's attention panel,
refreshed every five minutes - checks each reachable node for:

| Finding | Level |
|---|---|
| the control plane does not verify certificates | high |
| `ssl = off` on a node | critical |
| `ssl_min_protocol_version` below TLSv1.2 | medium |
| `password_encryption` not `scram-sha-256` | high |
| a `trust` rule for a network address | critical |
| a `password` / `md5` rule | critical / high |
| a `host` (not `hostssl`) rule that accepts logins over the network | high |

Reading `pg_hba_file_rules` needs a superuser or an explicit grant to
the admin role; `roles-sql` below includes it. The audit is read-only.

### What hardened looks like

```bash
ha-control security roles-sql      # monitor, admin and replication roles, least privilege
ha-control security hba --control-cidr 10.0.0.10/32 --app-cidr 10.0.1.0/24
```

`roles-sql` prints idempotent SQL with no passwords in it - you set
them with `\password`, which hashes on the client. `hba` prints a
`pg_hba.conf` that accepts only `scram-sha-256` over `hostssl` from
the named networks and rejects everything else; it refuses `0.0.0.0/0`.
Both print for review and change nothing.

## Design rules

These are deliberate and should not be relaxed casually.

### 1. A switch is a two-phase operation, never one

The unsafe part of a PostgreSQL switchover is the window where neither
node is a writable primary. So the sequence is always:

1. **Prepare** — verify the target is a healthy replica, catch up, and
   make sure the old primary can be rewound and demoted.
2. **Quiesce** — stop writes to the current primary.
3. **Promote** — `pg_promote()` on the target.
4. **Repoint** — update `primary_conninfo` on every other replica so
   they follow the new primary.
5. **Verify** — confirm the new primary accepts writes and the old one
   is read-only and in recovery.

If any step fails, the app stops and tells you exactly which step and
what the state is. It does **not** roll forward automatically past a
failure — a partial switch needs a human, because guessing at the
recovery is how you get split brain.

### 2. Split brain is worse than downtime

The app refuses to promote a node unless it can prove the old primary
is unreachable or fenced. If it cannot reach the old primary, it
stops. An unreachable primary might still be running and accepting
writes.

This is why the app needs the ability to **fence** a node (stop its
PostgreSQL) rather than just "check if it's down". Fencing stops only
the cluster on the node's port and sets it to manual start, so a
reboot cannot bring an old primary back as a writer; a rejoin turns
automatic start back on once the node is a replica.

### 3. `wal_log_hints` or checksums are required for a cheap reversal

Without `wal_log_hints` or data checksums, `pg_rewind` can't be used, so
an old primary can only rejoin as a replica through a full fresh copy.
The app checks this before a switch and says so plainly, rather than
finding out halfway through. Clusters HA Control installs have both, and
Setup turns `wal_log_hints` on for an adopted primary (one restart).

### 4. The pooler is switched last

PgDog's `role = "auto"` backends follow the primary automatically. The
app still verifies the pooler afterwards and reports it.

### 5. Every mutation is visible in the console's activity log

The console records every operation it runs: who asked, what was
attempted, and how it ended. The last 10,000 entries are kept in
`audit.db.enc` next to the store, under the same encryption, so the
trail survives a restart and a redeploy. Without a store it covers the
lifetime of the process, and the page says so.

### 6. The Performance page shows queries, never the values in them

`pg_stat_statements` replaces most values itself, but not all of them,
and `pg_stat_activity` replaces none. Every literal and comment is
removed on the server side before the text is sent to the browser or
written to the query history. Where a quote is ambiguous, the rest of
the statement is hidden. The browser names a recommendation by id and
never sends SQL: the server works the recommendation out again from the
catalog before it applies it. An application's own query text is never
run or planned with our rights. Statements that can hold a password are
kept out of the tracking.

### 7. Backups are encrypted before they leave the server

pgBackRest encrypts with AES-256 on the database server, so the storage never
sees patient or customer data in the clear, and storage must be reached over
https. The passphrase and the storage keys live in the vault; on the servers
they are in one file that only root and `postgres` can read. They travel
over SSH on standard input, never on a command line, and no page or API
answer returns them. Backup settings are checked against an allow-list,
because they end up in that file and in shell commands. The restore test runs
with no network listener and no archiving, and deletes its copy afterwards.

### 8. A cloud server is closed before it exists

The provider's key is in the vault. It is sent only to that provider's fixed
address, over checked TLS, never after a redirect, and never to the browser.
The firewall is made first and the server is created inside it. For the first
sign-in only, port 22 accepts any address, with our key and no password; it
is then narrowed to the console's own address. The database port is open to
the console, the cluster's servers and the application networks you allowed,
and `pg_hba.conf` and `verify-full` TLS apply on the private network too,
because providers do not encrypt it. A server is only deleted when it carries
this cluster's tag, which is checked again at that moment. A request that
creates something is never repeated, because a lost answer may still have
cost you money; such a server shows up as "not in the cluster".

## Safety rails

- **Validated input.** A node name, host, port, SSH user, role,
  database or service name is checked against an allow-list wherever
  it enters - `cluster.yaml`, the encrypted store, the console and the
  CLI - because these values end up in remote shell commands run as
  root, in libpq DSNs and in SQL. ssh is always given `--` before the
  destination, so no value can be read as an ssh option. A stored
  config that fails the check makes the app fail closed with the
  field named, rather than run with it.

- **Dry run by default** for anything destructive. The CLI prints the
  plan and needs `--yes`; the console shows the plan first.
- **Typed confirmation** for a switch, a failover, a setup run, a key
  replacement and other one-way steps.
- **Refuses to promote** a node that is not a known replica, or whose
  lag exceeds the configured threshold.
- **Refuses to promote** if the old primary is reachable and not
  fenced.
- **Backup before a switch**: every database is dumped on the old
  primary's own server (`/var/backups/ha-control/`) before any promotion.
- **The old primary is left fenced.** It is stopped and set to manual
  start, and marked fenced in the topology. It only comes back through
  **Rejoin**, as a replica. If it starts up writable anyway, the monitor
  stops it again.
- **Automatic failover is opt-in** and needs a majority of replica
  servers to agree the primary is unreachable, plus a 10-minute cooldown.

