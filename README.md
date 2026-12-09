# HA Control — PostgreSQL HA control plane

A small, focused application for the production PostgreSQL
cluster. It does three things:

1. **Monitor** the cluster (primary, replicas, replication lag, pooler).
2. **Configure** the cluster topology (add/remove replicas, set the
   primary) declaratively in a single YAML file.
3. **Switch** which node is primary, with a dry-run preview and a
   typed confirmation — the operation is destructive and one-way
   unless the prerequisites are met.

## The cluster it manages

| Role | Example host | Notes |
|---|---|---|
| primary | `192.0.2.1` | PostgreSQL 17.x, a host install |
| standby | `192.0.2.2` | PostgreSQL 17.x, often a Docker Swarm service |
| pooler | `192.0.2.2` | pgdog, on port 6545 |

The example values are placeholders - edit `cluster.yaml` for your
cluster.

pgdog already has both backends configured with `role = "auto"`, so it
follows the primary automatically after a switch. The control plane
therefore does **not** need to rewrite pgdog config to perform a
switch — it needs to move the primary.

## Why this is not pgdog

pgdog is a **connection pooler**. It routes reads to whichever backend
is primary and shields the app from failover, but it does not manage
topology and cannot promote a replica.

This app is the **control plane** for the cluster itself. It talks to
the PostgreSQL nodes directly (over the private VLAN for SQL, over SSH
for the operations that need filesystem access).

## Architecture

```
                    ┌──────────────────────────┐
                    │      HA Control          │
                    │  (HTTP API + console     │
                    │   + CLI)                 │
                    └────────────┬─────────────┘
                                 │
         ┌───────────────────────┼───────────────────────┐
         │                       │                       │
    SQL over VLAN          SSH over LAN          SQL over VLAN
         │                       │                       │
   ┌─────▼──────┐          ┌─────▼──────┐          ┌─────▼──────┐
   │  primary   │◄────────►│  standby   │◄────────►│  replica N │
   │ 10.0.0.1   │  replica │ 10.0.0.2  │  replica │    ...     │
   │  :5432     │    of    │  :6544     │    of    │            │
   └────────────┘          └────────────┘          └────────────┘
```

- **SQL** — read-only monitoring queries, plus `pg_promote()` /
  `pg_basebackup()` / `pg_rewind` as needed.
- **SSH** — anything that needs the filesystem: `standby.signal`,
  `primary_conninfo`, `postgresql.auto.conf`, the data directory.

Every node is described in one YAML file. The app is a **declarative
reconciler**: you edit the file, run `apply`, and it converges the
cluster to match.

## The management console

The app serves a web console on the same port as the API. It shows
the cluster at a glance, and it runs the two operations that matter:
switching the primary and adding a replica — each with the same
dry-run preview and typed confirmation the CLI has.

**The console is behind credentials that come from the environment.**

| Property | How it is handled |
|---|---|
| Credential source | `HA_CONTROL_UI_PASSWORD` (or a hash, or a file) — never `cluster.yaml` |
| Session | an httpOnly cookie holding a random id, signed with an HMAC |
| Session storage | server-side, in memory; a restart signs everybody out |
| CSRF | a per-session token in a header on every mutating call |
| Cookies | `HttpOnly`, `SameSite=Strict`, `Secure` when the request arrived over TLS |
| Secrets in the browser | none — the browser never holds the password, only the session cookie |
| Credentials in a URL | none — they are posted in the request body |
| Credentials in a log | none — the access log records the method and the path only |
| Failed sign-ins | locked out after `HA_CONTROL_UI_MAX_ATTEMPTS` tries |
| No credential configured | the management API answers `503` and refuses everything |

`/healthz` stays **open** on purpose: the container healthcheck calls
it, so it has to answer `200` whatever the console is doing.

`/readyz` is open as well: it answers `200` when `cluster.yaml` loads
and `503` when it does not. It exposes no cluster data — only whether
the configuration could be read — so the deploy check can use it to
catch a bad mount.

To turn the console on, set at least one of these and restart the
container:

```bash
HA_CONTROL_UI_USERNAME=admin
HA_CONTROL_UI_PASSWORD=$(openssl rand -base64 24)
HA_CONTROL_UI_SESSION_SECRET=$(openssl rand -hex 32)
```

A hash instead of the plaintext, so the password itself never exists
in the environment:

```bash
python -m ha_control.auth --hash   # prints pbkdf2_sha256$...
HA_CONTROL_UI_PASSWORD_HASH=pbkdf2_sha256$240000$...
```

`deploy/.env.example` lists every variable with its default. The
compose file passes them through with `${VAR:-}` - an unset variable
leaves the console closed rather than open.

### The console in use

The console is a light, sidebar-led app: Inter for text, Roboto Mono for
values, white cards on a grey page. Its design language follows the
open-source Airbyte web app (no Airbyte name, logo or artwork is used).
The fonts are bundled under `ha_control/static/fonts/` with their
licences, so the console makes no third-party requests.

The sidebar has a page per job, and the address keeps your place
(`/ui/#/servers`). A badge counts what needs you: blocked conditions on
Overview, firing alerts on Monitoring, and Setup until the cluster is
configured, which is also where a fresh install opens.

| Page | What is on it |
| --- | --- |
| Overview | headline numbers, Attention, and a compact architecture tree |
| Architecture | the whole system as a tree: the control plane around PgDog, the databases and the read copies, with the traffic animated (writes to the primary, reads across every healthy server, streaming and logical replication). Click any part for its connection details (addresses, TLS mode, CA file, login names, a connection string; never a password) and, on the tailnet, its tailnet details. Edit a node, or add one: the console reads the server over SSH (interfaces, Tailscale, PostgreSQL clusters, read-only) and suggests whether it should talk to the others over the LAN, the tailnet or public addresses. Each node says how PostgreSQL runs: bare metal, a plain Docker container or a Swarm service, by name; discovery lists the PostgreSQL containers it finds. A container is fenced by turning its restart policy off and stopping it, a Swarm service by scaling it to 0. Without a pooler, connect an existing PgDog or install one from here |
| Servers | Nodes and per-node health |
| Replication | Switch primary, Add replica, In sync and Rejoin |
| Read copies | copies of chosen databases: state, lag, row counts, resync, remove |
| Monitoring | Alerts, the lag history and recent alert changes |
| Setup | the guided build (also `ha-control init`) |
| Credentials | the shared SSH key |
| Activity | the audit trail of this console |

- **Topology** — every node with its role, address, version, lag,
  `wal_log_hints`, checksums and whether it can be rewound, plus the
  pooler and which backend it thinks is the primary.
- **Attention** — the conditions the control plane cannot work
  around, ranked. The two that matter most are shown here rather
  than buried in a log:
  - *cannot fence the primary over SSH* → a switch is **refused**,
    because an unreachable primary may still be accepting writes;
  - *`wal_log_hints` is off* → demoting the old primary after a
    switch needs a full base backup, not a rewind.
- **Switch primary** — pick a target, read the plan (every step, with
  the destructive ones marked), then type the node name to confirm.
- **Add replica** — another server, or a second cluster on the same
  one. The same shape: a preview, then the typed confirmation.
- **In sync** — whether each replica is a complete, current copy of
  the primary (see Replication below).
- **Rejoin** — an old primary after a switch, or a replica that
  stopped streaming: pg_rewind, or a fresh clone.
- **Nodes** — the definitions themselves: the address, the port, the
  SSH user and key, the roles a node may hold. A node can be added,
  changed and removed here.
- **Credentials** — the shared key pair, and which nodes are still on
  an initial credential. The private key is never sent back to the
  browser: the console shows a fingerprint and the public key.
  Replacing the key — whether it is generated or pasted over the
  existing one — takes every node's access away until it is
  re-bootstrapped, so the console asks you to type `replace` before it
  does, and the API insists on the same `confirm` field.
- **Servers** — per node: disk usage, memory usage, whether PostgreSQL
  is running, whether it is in recovery or read-only, its version, the
  replication lag where it applies, and the last few lines of the
  PostgreSQL log.
- **Activity** — who signed in and which operation was attempted,
  with the outcome.

The console can be put in read-only mode with
`HA_CONTROL_UI_READ_ONLY=1`: the cluster can be looked at, but nothing
can be changed — the primary cannot be switched, no replica can be
added, the topology cannot be edited, the shared key cannot be
replaced and no node can be bootstrapped.

To run it against a simulated cluster, without touching a real one:

```bash
HA_CONTROL_CONFIG=tools/mock-cluster.yaml \
HA_CONTROL_UI_PASSWORD=demo-password-for-the-mock \
python tools/mock_cluster.py
```

`MOCK_SSH_OK=1` makes the mock pretend the primary can be reached
over SSH, which is how the dry-run preview and the typed confirmation
are exercised. `MOCK_BOOTSTRAP=1` makes the mock accept only an
initial credential on the primary, and only the shared key once the
key has been installed — that is how the credential bootstrap is
exercised.

### The node store

The node definitions - the addresses, the ports, the SSH users and
keys, the roles a node may hold - used to live in `cluster.yaml`,
which the compose mounts **read-only** into the container. That made
them impossible to change from the console: an IP that moved, a port
that changed, a node that had to be taken out of the cluster. The
operator had to edit a file on the host.

They live in an **encrypted SQLite store** now, and the console owns
them: a node can be added, changed and removed there.

| Property | How it is handled |
|---|---|
| Storage | SQLite, in `/var/lib/ha-control/cluster.db.enc` (a volume) |
| Encryption | AES-256-GCM over the whole database; the plaintext only exists in memory |
| Key | `HA_CONTROL_STORE_KEY` (or `HA_CONTROL_STORE_KEY_FILE`) — PBKDF2, 600 000 rounds, with the salt in the file header |
| Seed | `cluster.yaml` stays the seed: the store is seeded from it the first time the app starts with a key, and stays read-only |
| Without a key | and without a store file yet: the seed file remains the source of truth and the console says the topology cannot be edited — so setting the path alone changes nothing. Once the store file exists the key is what opens it, and without it the app fails closed rather than falling back to the seed |
| Secrets | none. The SSH private keys and the initial credentials stay in the credential store, which is a root-owned directory with 0600 files |
| A broken change | refused: the topology is validated before it is written, so a change that would leave the cluster without a primary is never saved |
| Activity log | the change is recorded with the *names* of the fields that changed, never their values |

The store is read from disk on every request, so a change made by the
CLI is picked up by the running app.

The **Nodes** panel in the console edits the definitions. Removing a
node takes it out of the topology — it does not touch the server:
PostgreSQL keeps running and the app stops managing it. The primary
cannot be removed; promote another node first.

### The credential bootstrap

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

### The host keys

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

### The per-server status

The **Servers** view shows, for each node: disk usage, memory usage,
whether PostgreSQL is running, whether it is in recovery or read-only,
its version, the replication lag where it applies, and the last few
lines of the PostgreSQL log.

It is collected over the same SSH transport the rest of the app uses,
and it is read-only — nothing in the collector can change the cluster.
It is cached for `HA_CONTROL_SERVER_TTL` seconds (30 by default) and
it has its own endpoint (`/api/servers`), so the main status stays
cheap.

The whole collection has a deadline, `HA_CONTROL_SERVER_TIMEOUT`
(45 seconds by default). **The database is inside it too**: the
cluster snapshot that goes with the per-server status is a query, and a
query that hangs is given the time that is left rather than its own
timeout. A node that does not answer in time is reported as timed out,
and the rest of the cluster is still shown — one slow node, or one slow
database, cannot hold the whole answer up.

A node that cannot be reached says so. It does not show zeroes.

**Where the log comes from**, in this order:

1. a node that runs PostgreSQL in a container (`service:` in
   `cluster.yaml`) → `docker logs --tail N <container>`;
2. otherwise the file PostgreSQL itself reports, `pg_current_logfile()`,
   read with `tail -n N`;
3. otherwise the systemd journal, `journalctl -u postgresql -n N`.

At most 60 lines are *shown*, each one is truncated to 400 characters,
and anything that looks like a credential — `password=`, a URL with a
password in it, an MD5 or SHA-256 digest, a private key block — is
redacted before the line leaves the process.

More is *read* than is shown (1000 lines), and the redaction runs on
that whole text before the window is cut. A private key that starts
above the 60 lines the console displays is still a private key, and
the block can only be recognised — and removed as a whole — if the text
above the window was read too. The markers are matched without regard
to their case.

One consequence is worth knowing: a block whose `END` marker is
missing — a truncated log — has no end that can be found, so
**everything from the `BEGIN` marker onwards is dropped**, including
the log lines that came after it. That is a lot of log to lose over
one truncated key, and it is the safe way round: a key that is not
shown is better than a key that is.


## Setting up a cluster: the Setup view and `ha-control init`

The fastest path from a few hosts to a hardened, replicated cluster is
the **Setup** panel at the top of the console (or `ha-control init` in
a terminal, which asks the same questions). Define the hosts in the
Nodes panel and give the control plane SSH access first; then:

1. **Readiness** - the topology can be saved (`HA_CONTROL_STORE` *and*
   `HA_CONTROL_STORE_KEY`: the store is ignored without a key), the
   pgpass file is writable, every node has an SSH key, and whether a
   CA exists yet (the setup creates one if not).
2. **Is there already a database on the primary?**
   - *No* - choose the version to install (the newest supported one is
     recommended; the list comes from postgresql.org's release data).
   - *Yes* - the console connects to it and shows its version, how many
     minor and major releases it is behind, its end-of-life date, its
     databases, size and extensions. Then either **keep** it (new nodes
     are installed with the same major) or **upgrade side by side**:
     the new version is installed next to it, `pg_upgradecluster`
     copies everything onto the original port, and the old cluster is
     kept, stopped, on a spare port for rollback (see below).
3. **Which nodes become replicas** - each is installed with the same
   version and cloned from the primary.
4. **Who may connect** - the control plane's address and, optionally,
   the application networks. `pg_hba.conf` accepts only `hostssl` +
   `scram-sha-256` from these and between the nodes.
5. **A pooler (optional)** - the PgDog host, a pinned image, and an
   application login and database. The database is created (and owned
   by that login) if it does not exist.

Then **Review the plan**: every operation and the steps inside it,
with the warnings, before anything runs. Typing the primary's name
runs it as a background job with a live log. The operations, in order:

| Operation | What happens |
|---|---|
| CA | create the cluster CA, if there is none |
| pin / upgrade | record the version every node is installed with, or upgrade the existing primary first |
| primary | provision (new) or harden (existing) it: TLS, scram, pg_hba, the three least-privilege roles |
| least privilege | the control plane switches to `ha_monitor` / `ha_admin` and `sslmode=verify-full` against the CA |
| replicas | clone each one over verify-full TLS and wait for it to stream |
| application login | create the database if needed and the login, password kept in the credential store |
| PgDog | deploy it with TLS required from clients and verify-full to the nodes |

Every answer is checked again on the server, and the whole plan is
built before anything runs, so a refusal (an unsupported or end-of-life
version, a container primary, a replica that is not in the topology)
shows on the review screen rather than half way through. A run stops at
the first failure and names what completed; every step checks before
it changes, so it is safe to run again after fixing the cause. Run it
again later to add replicas or the pooler.

`ha-control init --answers answers.json` takes the same fields as the
console (`mode`, `version`, `action`, `upgrade_to`, `upgrade_method`,
`replicas`, `control_cidrs`, `app_cidrs`, `pooler`) for scripted
setups; without `--yes` it prints the plan and stops.

## Monitoring and alerts

The app samples the cluster in the background every
`HA_CONTROL_MONITOR_INTERVAL` seconds (30 by default; `0` turns it
off) and keeps 24 hours of history in memory. Each sample records:

* every node: whether it answers, and whether it is a writable primary;
* every replica's state and lag in bytes and seconds, read from the primary;
* every physical slot and the WAL it holds back;
* each node's disk usage (over SSH, every tenth sample);
* certificate and CA expiry.

The console's **Alerts** panel shows what is firing, each replica's lag
against the limit over the last hour or 24 hours, and the recent alert
changes.

| Alert | When | Severity |
|---|---|---|
| `primary-down` | no node accepts writes | critical |
| `split-brain` | more than one node accepts writes | critical |
| `node-down:<n>` | a node does not answer | critical for the configured primary, warning otherwise |
| `not-streaming:<n>` | a replica answers but is not streaming from the primary | critical |
| `lag:<n>` | replay lag over `HA_CONTROL_ALERT_LAG_BYTES` (default: the cluster's `max_lag_bytes`) or `HA_CONTROL_ALERT_LAG_SECONDS` (60) | warning |
| `slot-wal:<s>` | an inactive slot holds more than `HA_CONTROL_ALERT_SLOT_BYTES` (8 GiB), or over 80% of `max_slot_wal_keep_size` | warning / critical |
| `slot-lost:<s>` | a slot's WAL was removed (`wal_status = lost`) | critical |
| `disk:<n>` | over `HA_CONTROL_ALERT_DISK_WARN` (85%) / `_CRIT` (95%) | warning / critical |
| `connections:<n>` | over 90% of `max_connections` | warning |
| `cert:<n>` | a node certificate or the CA expires within 21 / 7 days | warning / critical |
| `eol` | the major version is within 180 days of, or past, end of life | warning / critical |

An alert fires only after its condition holds for `HA_CONTROL_ALERT_FOR`
samples in a row (2), so one slow query does not page anyone. It
resolves on the first clean sample. Firing and resolving go to the
activity log and, when `HA_CONTROL_ALERT_WEBHOOK` is set, to a webhook.

**The webhook** must be `https://` (plain `http` is accepted only for
localhost), and its URL may not carry credentials. Each POST is JSON
(`event`, `at`, `cluster`, `alert`) and is signed:

```
X-HA-Control-Timestamp: 1796766766
X-HA-Control-Signature: sha256=HMAC_SHA256(secret, "<timestamp>.<body>")
```

The receiver should recompute the signature with
`HA_CONTROL_ALERT_WEBHOOK_SECRET` (or `..._SECRET_FILE`) and reject old
timestamps. Delivery is retried three times. The panel's **Send a test
notification** button checks the wiring.

**Prometheus**: `GET /metrics` serves the latest sample:
`ha_control_node_up`, `_node_writable`, `_replication_streaming`,
`_replication_lag_bytes`, `_replication_lag_seconds`,
`_slot_retained_bytes`, `_disk_used_percent`,
`_certificate_days_left`, `_alerts_firing{severity}`, and the sample's
timestamp and duration. It needs its own read-only credential, because
a scraper cannot do the console's cookie and CSRF exchange: set
`HA_CONTROL_METRICS_TOKEN` and scrape with
`Authorization: Bearer <token>`. Without a token the endpoint does not
exist. The console session does not open it.

## Installing PostgreSQL on a node

```bash
ha-control tls init-ca                     # once, if there is no CA yet
ha-control provision --node db-1 --version 17 --control-cidr 10.0.0.10/32 \
                     --app-cidr 10.0.1.0/24          # the plan
ha-control provision ... --yes                       # do it
```

The node has to be in the topology and reachable over SSH as root.
Debian and Ubuntu are supported; PostgreSQL 15 to 19 (14 is past end of life).

| Step | What happens |
|---|---|
| preflight | the OS, the architecture, what is installed already |
| repository | the PGDG apt repository; its signing key is fetched over HTTPS and refused unless its fingerprint is the pinned `B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8` |
| packages | `postgresql-<version>`; a primary's cluster is created with data checksums, a replica's is cloned (below) |
| tls | the node's certificate from the cluster CA, sent over SSH stdin into `/etc/postgresql-tls` (key 0600, owned by postgres) |
| configuration | a `conf.d` drop-in (TLS 1.2+, `scram-sha-256`, `wal_log_hints`, replication, connection logging, `listen_addresses` limited to the node) and a `hostssl`-only `pg_hba.conf`; the old one is kept as a timestamped backup |
| restart | the cluster's unit, enabled |
| roles | `ha_monitor`, `ha_admin`, `replicator` with least privilege; passwords generated here, sent only as SCRAM verifiers, saved to the pgpass file (0600) |
| verify | a connection with the cluster's TLS policy, checking TLS, `wal_log_hints`, `password_encryption` and the version |

A **replica** (`--role replica`, the default for a non-primary node)
gets the same packages, certificate, configuration and `pg_hba.conf`,
but its data comes from the primary:

| Step | What happens |
|---|---|
| primary access | the same `pg_hba.conf` is installed on the primary (backed up) and reloaded, so it accepts replication from the new node |
| slot | a physical replication slot for the node on the primary |
| clone | `pg_createcluster`, then `pg_basebackup -R` over verify-full TLS as `replicator`; the password is in a 0600 passfile on the replica, never in `primary_conninfo` or on a command line. An existing cluster that is not a replica is refused, never overwritten; a failed clone drops its slot |
| configuration, restart | as on the primary |
| verify | the node is `streaming` in the primary's `pg_stat_replication`, in recovery, and reachable over TLS |

It stops at the first failed step and says which steps completed;
every step checks before it changes, so it is safe to run again.
Running it again also rotates the three role passwords. The pgpass
file has to be writable for a primary. The compose mounts
`/etc/ha-control/pgpass` read-only as a seed and points
`HA_CONTROL_PGPASSFILE` at `/etc/ha-control/secrets/pgpass`, which is
copied from the seed on first start; an older compose that still points
it at the read-only file has to be updated before provisioning from the
container.

## Adopting an existing database, or upgrading it

```bash
ha-control adopt --node db-1                    # version, how far behind, databases, extensions
ha-control adopt --node db-1 --maintain --yes   # keep it: new nodes get the same major
ha-control upgrade --node db-1 --to 19          # or upgrade: the plan
ha-control upgrade --node db-1 --to 19 --yes
ha-control upgrade-rollback --node db-1 --from 16 --yes
ha-control upgrade-finalize --node db-1 --from 16 --confirm db-1
```

`adopt` compares the running version with PostgreSQL's release data
(fetched from postgresql.org, with a built-in snapshot when the control
plane cannot reach it): minor releases behind, major versions behind,
and whether it is still supported. *Maintaining* pins the cluster to
that major, and provisioning then refuses any other major for a new
node - streaming replicas have to match their primary.

`upgrade` is side by side, with `pg_upgradecluster` from the PGDG
packages:

1. install the new major next to the old one (the old one keeps running);
2. record the databases, roles and extensions;
3. `pg_upgradecluster -m upgrade`: a new cluster on a spare port,
   `pg_upgrade` in **copy** mode (it checks compatibility before it
   changes anything, and never modifies the old data directory), then
   the new cluster takes the original port and the old one is kept,
   stopped and set to manual start, on the spare port;
4. make sure the hardened configuration and `pg_hba.conf` came across;
5. verify the new version answers on the original port, over TLS, with
   every database, role and extension that was there before;
6. `vacuumdb --analyze-in-stages`.

| Option | |
|---|---|
| `--method upgrade` | copy mode (default): writes stop while it copies |
| `--method clone` | reflinks on XFS/Btrfs: as safe as copy, nearly instant |
| `--method dump` | pg_dumpall/restore: slowest, most tolerant; pause the pooler, writes during the dump are lost |
| link mode | **refused** - the old cluster is unusable once the new one starts, so there would be no rollback |
| `--detach-replicas` | required when the node has replicas: they cannot follow a newer primary and are rebuilt afterwards |

**Rollback** stops the new cluster, swaps the ports back, starts the
old one and restores its autostart. Writes made on the new version are
not carried back. **Finalize** drops the old cluster - it refuses while
the new one is not online, and asks for the node name to be typed.

## Replication: adding, switching, rejoining, in sync

```bash
ha-control add-replica --name db-3 --host 10.1.0.7              # the plan
ha-control add-replica --name db-3 --host 10.1.0.7 --yes
ha-control add-replica --name copy --host 10.1.0.5 --port 5433 --yes   # on the primary's server
ha-control switch --to db-3
ha-control rejoin db-1 --yes                    # pg_rewind, the default
ha-control rejoin db-1 --method reclone --yes   # set the data aside, clone afresh
ha-control sync-check                           # exits 1 unless every replica is in sync
```

**Physical replicas copy the whole server and are the failover
targets.** A replica copy of only some databases is a different kind
(logical replication), which can be read but not promoted.

**Adding a replica** installs the cluster's PostgreSQL major from
PGDG, gives the node a certificate from the cluster CA, and clones the
primary with `pg_basebackup` over verify-full TLS as the `replicator`
role. The password sits in a 0600 passfile on the replica, never in
`primary_conninfo`. Each replica has its own slot. The node is saved to
the topology before the clone, so a clone that stops half way can be
run again, and the clone never overwrites data it did not create. If
PgDog is configured, its config is re-applied so it starts sending the
new replica reads.

**A replica on the same server** runs as its own Debian cluster
(`/etc/postgresql/<major>/<name>`, default `r_<node>`), with its own
port, data directory, systemd unit and certificate directory
(`/etc/postgresql-tls/<name>/`). It protects against a broken cluster,
not a lost server, so it is not offered as a failover target unless you
say so, and the plan says why.

**A switch** now:

1. dumps every database **on the primary itself** as the local
   `postgres` user, into `/var/backups/ha-control/<time>-<node>/`
   (0700). The control plane's least-privilege roles cannot read
   application tables, and the data never crosses the network;
2. sets the old primary read-only and **fences** it: only the cluster
   on that node's port is stopped (a same-server replica keeps
   running), and it is set to manual start, so a reboot cannot bring
   it back as a second primary;
3. waits for the target to replay everything, then promotes it;
4. gives every other replica a slot on the new primary and repoints it
   as the `replicator` over verify-full TLS, then reloads (no restart);
5. saves the new primary to the topology.

**Rejoining** turns the old primary back into a replica of the new one:

- `rewind` (default) runs `pg_rewind` against the new primary, as the
  replicator over verify-full TLS, then marks the node a standby on its
  own slot and turns the read-only flag off. It needs `wal_log_hints` or
  data checksums, which provisioned clusters have.
- `reclone` moves the old data directory aside (renamed with a
  timestamp, **kept, not deleted**) and clones afresh.

pg_rewind reads data files through four functions
(`pg_ls_dir`, `pg_stat_file`, `pg_read_binary_file` ×2). They are
granted to the replicator, together with a `hostssl postgres
replicator` pg_hba row for the nodes' addresses only. That adds no
access to data: the REPLICATION attribute already lets the role copy
every data file with a base backup. A cluster set up before this gets
the grants and the row in the rejoin's first step.

**In sync** is proven from WAL, which for physical replication is
exact. A replica is in sync when it has:

- the primary's system identifier (it is a copy of this cluster);
- the primary's timeline;
- `streaming` in `pg_stat_replication`;
- every database the primary has;
- replayed up to the primary's WAL position at the moment the check
  began (it gets a few seconds to get there).

The console runs the check on the Replication page, and the
Replication badge counts the replicas that fail it.

Verified against real PostgreSQL 16 clusters: a same-server replica,
a switch to it, a pg_rewind rejoin of the old primary, a third replica,
a switch back (repointing the third), and a fresh-clone rejoin. All
three clusters ended with identical data.

## When the primary dies: emergency failover

The planned switch needs the old primary to cooperate: it is made
read-only, stopped, and only then is the replica promoted. A real switch
on PostgreSQL 16 paused writes for about 0.6 seconds and lost nothing.
The Replication page shows each step live, with its timing and the
measured write pause, and offers to rejoin the old primary straight
from the result.

When the primary's server is gone, that cooperation is impossible. The
Replication page then shows an emergency failover (also `ha-control
failover`). It works from other evidence:

- The primary must not answer SQL. If it does, the planned switch is
  the way.
- No replica may still be streaming from it. A streaming WAL receiver
  means it is alive, whatever the control plane can see.
- If its server answers SSH, PostgreSQL there is stopped and set to
  manual start. If not, you type `<name> is down`, your statement that
  it is powered off or cut off, and it is recorded in the activity log.
- The replica that received the most WAL is promoted, after it replays
  everything it has. Only writes that never reached any replica are
  lost, and the result shows the position it got to.

Either way, the old primary is then **fenced** in the topology:

- PgDog's configuration leaves it out.
- The monitor checks every round, and if a fenced node starts up
  writable, it stops it again. On a real test this took under two
  seconds.
- Rejoining it as a replica clears the mark, and PgDog sends it reads
  again.

### Automatic failover (opt-in, with witnesses)

Off by default. On the Replication page, the Automatic failover panel
turns it on (you type `automatic` to confirm), sets the grace period
(30 seconds by default, never under 15) and one choice: what to do when
the old primary's server can't be reached to stop it.

When it is on, it promotes a replica by itself only when every one of
these holds:

1. The primary failed every monitor check for the whole grace period.
2. The **witnesses agree**: each replica's own server is asked over SSH
   whether it can reach the primary's port (`pg_isready`), and a
   majority of those that answer must say no. The control plane alone
   never decides, so a broken link between the control plane and the
   primary does nothing while the replicas still see it.
3. The emergency failover's own checks pass (no replica still
   streaming, the most advanced replica is chosen).
4. The old primary was stopped over SSH, unless you ticked "fail over
   even if the old server can't be reached". Without the tick, a server
   that is completely gone still waits for your one click.
5. No automatic attempt in the last 10 minutes, successful or not. A
   cluster that keeps failing needs a person, not a loop.

Every decision, including "not now, because...", goes to the activity
log once, and a failover goes to the alert webhook with the witness
votes. On a real test (PostgreSQL 16, primary killed with
`stop -m immediate`, grace 15s) the replica was primary 27 seconds after
the crash, the promotion itself took 0.45s, and the old primary was left
stopped and set to manual start.

## Read copies of chosen databases (logical replication)

```bash
ha-control copy add --name reports --host 10.1.0.9 --database appdb            # the plan
ha-control copy add --name reports --host 10.1.0.9 --database appdb --restart-ok --yes
ha-control copy list            # per database: streaming / copying / stopped, and lag
ha-control copy counts reports  # exact row counts, table by table, on both sides
ha-control copy resync reports --yes   # after a switch or a schema change
ha-control copy remove reports --yes   # stop feeding it; its data stays on its server
```

A read copy is the second kind of replica. It is its own PostgreSQL
cluster, on any server (or a second cluster on one you already use).
It holds only the databases you choose and is kept current by logical
replication. It can be read and **is never promoted**. It lives in its
own list in the topology, not among the nodes, so the switch, the
monitor's physical rules and PgDog's automatic primary detection never
mistake a writable copy for a primary.

How it is built (the Read copies page shows each step before it runs):

1. **The copy** is installed and hardened like a primary: PGDG
   packages, a CA certificate, TLS 1.2+, scram-sha-256, a hostssl-only
   pg_hba, and its own ha_monitor and ha_admin.
2. **Logical decoding**: `wal_level = logical` in a drop-in on every
   node. If it was off, each node is restarted once, replicas first and
   the primary last (a few seconds without writes). The plan refuses
   until you accept that.
3. **One role, `ha_logical`**: LOGIN REPLICATION plus
   `pg_read_all_data`, and nothing else. Its password is generated and
   sent only as a SCRAM verifier. pg_hba lets it reach only the copied
   databases, only from the copies' addresses, only over TLS.
4. **The schema** is dumped on the primary as the local postgres user
   and restored into a fresh database on the copy. A database that
   ha-control did not create is never dropped.
5. **A publication** of every table on the primary, and **a
   subscription** on the copy over verify-full TLS. The password is in
   a 0600 passfile, so it is in neither the catalog nor a command. Each
   database has its own slot.
6. It waits until every table is copied and streaming.

Logical replication carries row changes, not DDL or sequence values.
After a schema change on the primary, resync the copy. After a switch,
the copy's slots are left on the old primary, so the console flags it
("fed by db-1, which is no longer the primary") and **Resync** points
it at the new one. A resync empties the copied tables and fills them
again.

Verified against real PostgreSQL 16: a copy of one database out of two,
live inserts arriving, matching row counts per table, a resync, and a
remove that left no slot behind.

## A private network between the servers (Tailscale)

Use this when the servers have no private network to reach each other
on (different providers, different regions). The Network page, or
`ha-control mesh`, joins every server to your tailnet and moves the
server-to-server traffic onto it: streaming replication, pg_rewind,
read copies and PgDog. The control plane keeps reaching the servers on
their own addresses, over SSH and TLS as before, so it does not have to
join the tailnet.

1. In the Tailscale admin console, make a **reusable, pre-approved auth
   key** for a tag that only these servers carry (`tag:ha-control` by
   default). Your tailnet policy should let that tag reach itself on the
   PostgreSQL ports.
2. Store it on the Network page (or `ha-control mesh key`, which reads it
   from stdin). It is written 0600 on the app host, and only its
   fingerprint is shown from then on.
3. Preview, tick "restart is OK", type `mesh`, and build it.

What runs, per server:

- **install:** Tailscale is installed from its apt repository after the
  signing key is checked against a pinned fingerprint. Override it with
  `HA_CONTROL_TAILSCALE_FINGERPRINT` if Tailscale rotates its key.
  There is no `curl | sh`.
- **join:** `tailscale up` with the key read from a file in a 0700
  directory under /run. The key arrives on stdin, so it never appears on
  a command line, and it is deleted on exit. The server joins with
  Tailscale SSH, DNS and routes off, and gets its 100.x address
  recorded.
- **move:** the certificate is reissued to name the mesh address, so
  verify-full keeps working. PostgreSQL listens on the mesh address as
  well, and pg_hba admits each server's mesh /32 as well as its own
  address, still hostssl with scram-sha-256. This takes one restart per
  server: replicas go first and the primary last.
- **then:** the passfiles learn the mesh addresses, replicas are
  repointed with a reload, read copies' subscriptions are re-pointed,
  and PgDog's config is re-rendered if its server is on the mesh.
- **verify:** every replica must be streaming from its mesh address.

Running it again is safe. A server that is already on the tailnet is
left alone, and servers that have already moved are not restarted. A
replica added later clones over the primary's own address; Re-apply
puts it on the mesh.

## Credentials

The Credentials page (and `ha-control credentials`) lists every login
ha-control holds, and never shows a password: each one appears as a
12-digit fingerprint (the start of its SHA-256), when it was last set,
and where it is used.

**Control-plane roles** (`ha_monitor`, `ha_admin`, `replicator`, and
`ha_logical` once there are read copies) can be rotated. A rotation:

1. generates a new 256-bit random password and sets it on the primary
   as a SCRAM verifier (PostgreSQL never receives the password itself;
   replication carries the verifier to every replica),
2. saves it to the control plane's pgpass file for every node,
3. for `replicator` and `ha_logical`, rewrites the 0600 passfile the
   servers themselves read (sent base64 on stdin, never on a command
   line), and
4. proves it works: a fresh login for the control-plane roles, every
   replica back to streaming for `replicator`.

Open connections keep working, and replicas reconnect on their own.
The role's name has to be typed to confirm.

**App logins** are the logins your applications use through PgDog. A
new login gets CONNECT on one database and nothing else. Its password
is shown once, in the response to the request that made it (TLS,
`Cache-Control: no-store`), and never again: not in the job log, the
activity log or any later page. It is cleared if you leave the page.
Giving a login a new password, or removing it, needs its name typed.
Removing revokes the database grants ha-control made and drops the
role; if it still owns tables, the drop is refused rather than taking
the data with it.

The SSH key panel below manages the one shared key pair every server
is reached with (see The credential bootstrap).

## PgDog

```bash
ha-control pgdog user add --name app --database appdb --yes     # an application login
ha-control pgdog deploy --image ghcr.io/pgdogdev/pgdog:v0.1.65  # the plan
ha-control pgdog deploy --image ghcr.io/pgdogdev/pgdog:v0.1.65 --yes
ha-control pgdog apply --yes        # after a topology change: re-render and RELOAD
```

The config is generated from the topology: one `[[databases]]` entry
per database per node, all `role = "auto"`, so PgDog follows the
primary through a switch by itself. TLS is required both ways -
`tls_client_required = true` for applications, and
`tls_verify = "verify_full"` against the cluster CA for the servers.
PgDog listens on the pooler's own address, never `0.0.0.0`.

| Property | How it is handled |
|---|---|
| Image | pinned to a release tag or a digest; `main` and `latest` are refused |
| Service | `pgdog.service`: Docker with `--read-only`, `--cap-drop ALL`, `no-new-privileges`, as an unprivileged `pgdog` user |
| Application logins | created on the primary with only `CONNECT` on their database; PostgreSQL stores a SCRAM verifier, PgDog gets the password in `users.toml` (0600) |
| Passwords | generated, never on a command line, kept in the credential store (`pgdog/`, 0600); `--show-password` prints one only to a terminal |
| Admin database | password generated and written to the pgpass file, so the console can read PgDog's view |

## TLS and the security audit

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
ECDSA P-256; node certificates last 397 days, and the console warns 30
days before any of them (or the CA) expires. Install each node's
`.crt`/`.key` (owned by postgres, key 0600), point `ssl_cert_file` /
`ssl_key_file` at them, reload, then switch the policy to
`verify-full`. The provisioning step (next on the roadmap) does this
for you.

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

### 3. `wal_log_hints` or checksums are required before a reversal

The current primary has `wal_log_hints = off` and no data checksums.
That means the old primary **cannot** be rewound after a switch — it
would need a full 48 GB base backup. The app detects this and says so
plainly rather than discovering it mid-switch.

Enabling `wal_log_hints` on the primary is a prerequisite for smooth
role reversal. It requires a restart of the primary.

### 4. The pooler is switched last

pgdog's `role = "auto"` backends follow the primary automatically. The
app still verifies the pooler afterwards and reports it.

### 5. Every mutation is visible in the console's activity log

The console records every operation it runs - who asked, what was
attempted, and how it ended. The log lives in the app process, so it
covers the lifetime of the container rather than being a durable
audit trail. If the audit trail has to survive a restart, it needs a
database behind it - that is not built yet.

## Repository layout

```
ha_control/            the application
  config.py            the cluster topology model (cluster.yaml)
  store.py             the encrypted node store the console edits
  transport.py         SQL and SSH transports
  ops.py               inspection and the switch
  replicas.py          adding and removing replicas
  secrets.py           .pgpass handling
  auth.py              the console's credentials and sessions
  sshkeys.py           the credential store and the shared key
  bootstrap.py         onboarding a node onto the shared key
  serverstatus.py      disk, memory, the PostgreSQL state and the log
  validate.py          the allow-lists for anything that reaches a shell, a DSN or SQL
  pki.py               the cluster CA and the node certificates
  security.py          the security audit, and the hardened roles and pg_hba
  provision.py         installing a PostgreSQL version on a node
  pgdog.py             PgDog's config, service and application logins
  versions.py          PostgreSQL release data: latest minors, end of life
  upgrade.py           adopting an existing server; the side-by-side upgrade
  api.py               the HTTP surface: the console, the status API
  cli.py               the command line
  static/              the console itself (no build step, no CDN)
cluster.yaml           the topology - the source of truth
deploy/
  docker-compose.yml   the compose Dokploy deploys
  .env.example         every environment variable, with its default
tools/                 a mock cluster, for working on the console
tests/                 the test suite
sql/                   the SQL and scripts for one-time setup
.github/workflows/
  build-and-deploy.yml build the image, push it, redeploy Dokploy
```

## Continuous deployment

A push to `main` runs `.github/workflows/build-and-deploy.yml`:

1. **build** the image and push it to `ghcr.io/harrisyn/ha-control:latest`
   (and `:${sha}` for traceability)
2. **test** that the package imports, the CLI parses, and `cluster.yaml`
   is valid
3. **deploy** by calling Dokploy's compose deploy webhook:
   `POST <dokploy>/api/deploy/compose/<refreshToken>`

The webhook only redeploys the container - it does **not** rebuild it.
The image comes from the registry, and the compose row's `command`
column in the Dokploy database carries `--force-recreate`, which is
what makes Compose replace the running container instead of leaving it
on the old image.

### Repository secrets

| Secret | Purpose |
|---|---|
| `DOKPLOY_URL` | the base URL of the Dokploy instance, e.g. `https://dokploy.example.com` |
| `DOKPLOY_REFRESH_TOKEN` | the compose's `refreshToken`, from the `compose` table |
| `DOKPLOY_STATUS_URL` | the app's public status URL, used to verify the deploy (optional) |
| `HA_CONTROL_UI_USERNAME` | the console's operator name (optional) |
| `HA_CONTROL_UI_PASSWORD` | the console's passphrase (optional) |

The last two are optional. With them, the deploy check signs in and
verifies that `/api/status` reports the cluster. Without them it
verifies `/healthz` instead - which is open, and is what the
container healthcheck calls.

### The deploy webhook needs two things on the compose row

```sql
-- autoDeploy must be true, or the webhook answers
-- "Automatic deployments are disabled for this compose"
UPDATE compose SET "autoDeploy" = true WHERE "appName" = 'utilities-ha-control';

-- and refreshToken must be set (21 characters, as on every other compose)
```

`sql/set-refresh-token.sh` and `sql/enable-autodeploy.sh` do both.

### The compose row's JSON columns must be arrays, not objects

Dokploy expects `serviceNetworks` to be a JSON **array**. An empty
object `{}` makes the deploy fail with:

```
❌ Has occurred an error: serviceNetworks.flatMap is not a function
```

`sql/fix-compose-json-columns.sh` fixes it.

### Mount the files by absolute path

A relative mount source (`./cluster.yaml`) makes Docker create an
empty **directory** at that path when the file is not in the compose's
own directory. The app then reads a directory instead of a file:

```
IsADirectoryError: [Errno 21] Is a directory: '/etc/ha-control/cluster.yaml'
```

and the status API returns 500 while the container still reports
healthy. Mount the real paths:

```yaml
volumes:
  - /etc/ha-control/cluster.yaml:/etc/ha-control/cluster.yaml:ro
  - /etc/ha-control/pgpass:/etc/ha-control/pgpass:ro
  - /root/.ssh:/root/.ssh:ro
```

### The certificate resolver must exist on the host

Traefik logs `Router uses a nonexistent certificate resolver` when the
label names a resolver the host does not have. Check what the host
actually has:

```bash
docker exec dokploy-traefik sh -c 'grep -A14 certificatesResolvers /etc/traefik/dynamic/*.yaml'
```

Use that exact name in the router label.

### Note on `psql -c` and variables

`psql -c` does **not** expand `:variables` - only a heredoc or stdin
does. Use the `format()` + `\gexec` pattern:

```sql
SELECT format('UPDATE compose SET "refreshToken" = %L WHERE "appName" = %L',
              :'tk', 'utilities-ha-control')
\gexec
```

## Commands

```
ha-control status              # the cluster as it is right now
ha-control plan                 # what would change to match the config
ha-control plan --switch-to <n> # the plan for a switch, without doing it
ha-control apply                # reconcile the cluster to the config
ha-control switch --to <node>   # promote a replica
ha-control switch --to <node> --dry-run
ha-control add-replica --name <n> --host <h> [--port p] [--cluster-name c]
ha-control rejoin <node> [--method rewind|reclone]
ha-control failover [--to <node>] [--yes]   # the primary's server is dead
ha-control sync-check [--wait s] [--json]
ha-control copy list|add|counts|resync|remove   # read copies of chosen databases
ha-control credentials list     # every database credential, by fingerprint
ha-control credentials rotate <role> [--yes]    # new password, rolled out everywhere
ha-control mesh status|key|up   # a private Tailscale network between the servers
ha-control remove-replica --name <n>
ha-control add-database --name <db>   # check it reached every replica
ha-control validate             # check the configuration
ha-control init                 # guided first-run setup (see Setting up a cluster)
```

`switch`, `apply`, `add-replica`, `rejoin`, `remove-replica` and
`add-database` are dry runs until `--yes` is given. A switch additionally asks for
the target node's name to be typed out.

The same operations are available in the console, which is the
recommended way to run them - it shows the plan and the state of the
cluster at the same time.

## Configuration

`cluster.yaml` is the source of truth:

```yaml
primary: primary-1

nodes:
  - name: primary-1
    host: 10.0.0.1
    public_host: 192.0.2.1
    port: 5432
    ssh_user: root
    ssh_key: /root/.ssh/id_rsa
    superuser: postgres
    databases: [appdb, appdb, appdb]
    # the role the app is allowed to put this node in
    allowed_roles: [primary, replica]

  - name: standby-1
    host: 10.0.0.2
    port: 6544
    ssh_user: root
    ssh_key: /root/.ssh/id_rsa
    superuser: postgres
    databases: [appdb, appdb, appdb]
    allowed_roles: [replica]
    # this node is a swarm service, not a host install
    service: my-postgres-replica

pooler:
  name: pgdog
  host: dbpool.example.com
  port: 6545
  admin_db: pgdog_admin
```

## Safety rails

See [docs/ROADMAP.md](docs/ROADMAP.md) for what is being built next.

- **Validated input.** A node name, host, port, SSH user, role,
  database or service name is checked against an allow-list wherever
  it enters - `cluster.yaml`, the encrypted store, the console and the
  CLI - because these values end up in remote shell commands run as
  root, in libpq DSNs and in SQL. ssh is always given `--` before the
  destination, so no value can be read as an ssh option. A stored
  config that fails the check makes the app fail closed with the
  field named, rather than run with it.

- **Dry run by default** for anything destructive. `apply` and `switch`
  print the plan and require `--yes` to proceed.
- **Typed confirmation** for a switch: you must type the target node
  name.
- **Refuses to promote** a node that is not a known replica, or whose
  lag exceeds the configured threshold.
- **Refuses to promote** if the old primary is reachable and not
  fenced.
- **Backup before a switch**: a `pg_dump` of each database is taken to
  the backup directory before any promotion.
- **The old primary is left stopped and read-only.** A switch does not
  turn the old primary back into a replica: without `wal_log_hints` or
  data checksums it cannot be rewound, so it has to be rebuilt from a
  base backup first. Until that has happened it stays read-only, so a
  restart cannot turn it into a second primary.

## Environment

Most of the variables below are now **settings**: kept encrypted in the
store and edited on the console's Settings page. A variable that is set
still wins (and shows as locked there), so existing deployments keep
working. Only a small bootstrap set has to stay in the environment. See
[docs/SERVER-ACCESS.md](docs/SERVER-ACCESS.md) for which, and why, and
for adding servers with an uploaded key, the least-privilege service
account, and running commands from the console. A fresh install no
longer needs a `cluster.yaml`: it starts with no servers, and the first
one added becomes the primary.

### The console

| Variable | Purpose |
|---|---|
| `HA_CONTROL_UI_USERNAME` | the operator name (default `admin`) |
| `HA_CONTROL_UI_PASSWORD` | the passphrase for the console |
| `HA_CONTROL_UI_PASSWORD_HASH` | a `pbkdf2_sha256$...` hash instead of the plaintext |
| `HA_CONTROL_UI_PASSWORD_FILE` | a mounted file holding either of the two |
| `HA_CONTROL_UI_SESSION_SECRET` | the HMAC key that signs the session cookie |
| `HA_CONTROL_UI_SESSION_TTL` | session lifetime in seconds (default `3600`) |
| `HA_CONTROL_UI_SECURE_COOKIE` | force the `Secure` cookie flag on or off |
| `HA_CONTROL_UI_MAX_ATTEMPTS` | failed sign-ins before a lockout (default `5`) |
| `HA_CONTROL_UI_LOCKOUT_SECONDS` | how long a lockout lasts (default `900`) |
| `HA_CONTROL_UI_READ_ONLY` | `1` disables the mutating operations |
| `HA_CONTROL_TRUST_PROXY` | `1` trusts `X-Forwarded-For` and `X-Forwarded-Proto` |

`HA_CONTROL_TRUST_PROXY` should only be set when the app really is
behind a proxy. It makes the app believe the forwarding headers: the
client address for the sign-in lockout, and whether the session
cookie gets the `Secure` flag. With it unset, the app uses the
socket's peer address and never marks a cookie `Secure` on its own.

With none of `HA_CONTROL_UI_PASSWORD`, `HA_CONTROL_UI_PASSWORD_HASH`
or `HA_CONTROL_UI_PASSWORD_FILE` set, the console stays closed: the
management API answers `503` and only `/healthz` works.

### The cluster

| Variable | Purpose |
|---|---|
| `HA_CONTROL_CONFIG` | path to `cluster.yaml` (default `/etc/ha-control/cluster.yaml`) |
| `HA_CONTROL_PGPASSFILE` | path to the `.pgpass` file (default `/etc/ha-control/pgpass`; the compose uses `/etc/ha-control/secrets/pgpass` so it is writable) |
| `HA_CONTROL_PGPASSFILE_SEED` | a read-only `.pgpass` copied (0600) into `HA_CONTROL_PGPASSFILE` when that file does not exist yet; the compose uses the mounted `/etc/ha-control/pgpass` |
| `HA_CONTROL_SSH_KEY` | the SSH key to use for the nodes |
| `HA_CONTROL_BACKUP_DIR` | where the pre-switch dumps go (default `/var/backups/ha-control`) |
| `HA_CONTROL_MAX_LAG_BYTES` | refuse to switch above this lag (default 16 MiB) |
| `HA_CONTROL_API_PORT` | the port the API and the console listen on (default `8080`) |
| `HA_CONTROL_STATUS_TTL` | how long a status snapshot is cached (default `5` seconds) |
| `HA_CONTROL_SERVER_TTL` | how long the per-server status is cached (default `30` seconds) |
| `HA_CONTROL_SERVER_TIMEOUT` | the deadline for the whole per-server status (default `45` seconds) |
| `HA_CONTROL_MONITOR_INTERVAL` | seconds between background samples (default `30`; `0` turns monitoring off) |
| `HA_CONTROL_ALERT_WEBHOOK` | an `https://` URL that receives signed alert events |
| `HA_CONTROL_ALERT_WEBHOOK_SECRET` / `_SECRET_FILE` | the HMAC key for the webhook signature |
| `HA_CONTROL_METRICS_TOKEN` | the bearer token for `/metrics`; unset, the endpoint does not exist |
| `HA_CONTROL_ALERT_FOR`, `_LAG_BYTES`, `_LAG_SECONDS`, `_SLOT_BYTES`, `_DISK_WARN`, `_DISK_CRIT`, `_CONNECTIONS`, `_CERT_DAYS` | alert tuning (see Monitoring and alerts) |

The environment wins over `cluster.yaml` for the backup directory and
the lag limit.

### The SSH credentials

| Variable | Purpose |
|---|---|
| `HA_CONTROL_SSH_SECRET_DIR` | where the shared key and the onboarding markers live (default `/etc/ha-control/secrets`) |
| `HA_CONTROL_SSH_INITIAL_EPHEMERAL` | `1` (the default) refuses to keep an initial credential on disk |
| `HA_CONTROL_SSH_PROBE_TTL` | how long the fencing probe is cached (default `60` seconds) |
| `HA_CONTROL_KNOWN_HOSTS` | the file ssh records the host keys in (default `/etc/ha-control/secrets/known_hosts`) |
| `HA_CONTROL_INITIAL_CREDENTIAL` | an initial credential, from the environment, for a node's first connection |
| `HA_CONTROL_INITIAL_CREDENTIAL_<NODE>` | the same, for one node only — the node name upper-cased (`primary-1` → `PRIMARY_1`) |

The secret directory is outside the repository and is mounted as a
volume. It holds the shared private key, the onboarding markers, and
— only when `HA_CONTROL_SSH_INITIAL_EPHEMERAL=0` — a staged initial
credential, which the bootstrap deletes as soon as the node is
onboarded.

### The node store

| Variable | Purpose |
|---|---|
| `HA_CONTROL_STORE` | where the encrypted node store lives (default `/var/lib/ha-control/cluster.db.enc`) |
| `HA_CONTROL_STORE_KEY` | the passphrase the store is encrypted with |
| `HA_CONTROL_STORE_KEY_FILE` | a mounted file holding that passphrase |

Without `HA_CONTROL_STORE_KEY` (or the file) **and without a store
file yet**, the store is not used: `cluster.yaml` remains the source of
truth and the console reports that the topology cannot be edited.

Once the store file exists, the key is what opens it. Without the key
the store cannot be decrypted, and the app **fails closed**: the
management endpoints answer `500` rather than fall back to
`cluster.yaml`. The seed is the seed, and the store is the live
topology from then on.

With a key, the store is seeded from `cluster.yaml` on the next start
and becomes the live topology.

## Tests

```bash
pip install -e ".[dev]"
python -m pytest
```

The suite covers the console's authentication boundary (every
management endpoint refuses an unauthenticated request, `/healthz`
does not), the switch plan and its blocked states, the configuration
model, and the shape of the SSH commands that reach a host. It does
not need a PostgreSQL cluster: the transport layer is replaced with a
fake.

It also covers the three promises the credential work makes: the
initial credential is not persisted and not logged, the shared key is
required after a node has been onboarded (and a failed onboarding puts
the node back — and says so honestly when the restore of the node did
not work), and the server status is either complete or clearly
marked as unreachable.

The log redaction is checked against the shapes a private key can
have: a block that starts above the window the console shows, markers
in lower or mixed case, a block whose `END` is missing, two blocks in
one log, a block with other log lines inside it, and a block on a
single long line. None of them may reach `/api/servers`.

