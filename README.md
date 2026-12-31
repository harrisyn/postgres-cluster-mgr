# HA Control

A self-hosted control plane for PostgreSQL high availability. It runs as one
container with a web console (and a matching CLI), and from there it can:

- **install** a chosen PostgreSQL version on your servers, hardened (TLS
  everywhere, `scram-sha-256`, least-privilege roles), or **adopt** a database
  you already run and optionally upgrade it side by side;
- **build replicas**, on other servers or on the same server, and prove they
  are in sync;
- put **PgDog** in front as the pooler, with read/write routing that follows
  the primary;
- **monitor** the cluster, raise alerts (webhook and Prometheus), and show
  per-server health;
- **switch the primary** on purpose, **fail over** when the primary dies
  (manually or, if you opt in, automatically with witnesses), and **rejoin**
  the old primary with `pg_rewind`;
- join the servers into a private **Tailscale** network when they have no
  private network of their own;
- add servers with a one-time password or an uploaded key, onto a
  dedicated **least-privilege service account**, and run reviewed one-off
  commands on them;
- manage the **credentials** it holds, with rotation and no secret ever shown
  twice, and keep its own **settings** encrypted alongside the topology.

This README takes you from nothing to a running, monitored cluster. Deeper
reference lives in [`docs/`](docs/).

---

## Contents

1. [How it works](#how-it-works)
2. [Before you start](#1-before-you-start)
3. [Prepare the host](#2-prepare-the-host)
4. [Configure the environment](#3-configure-the-environment)
5. [Start the container](#4-start-the-container)
6. [Where state lives, and what to back up](#5-where-state-lives-and-what-to-back-up)
7. [First sign-in](#6-first-sign-in)
8. [Add your first server](#7-add-your-first-server-and-give-the-control-plane-access)
9. [Build the cluster with Setup](#8-build-the-cluster-with-setup)
10. [Add more servers](#9-add-more-servers)
11. [PgDog](#10-pgdog)
12. [A private network with Tailscale (optional)](#11-a-private-network-with-tailscale-optional)
13. [Monitoring and alerts](#12-monitoring-and-alerts)
14. [Switchover, failover and rejoin](#13-switchover-failover-and-rejoin)
15. [Upgrading PostgreSQL](#14-upgrading-postgresql)
16. [Security notes](#15-security-notes)
17. [Command line](#command-line)
18. [Further reading](#further-reading)

---

## How it works

```
                       you (browser / CLI)
                               │ HTTPS via your reverse proxy
                    ┌──────────▼───────────┐
                    │      HA Control       │  one container
                    │  console + API + CLI  │  state in 3 volumes
                    └───┬──────────────┬────┘
            SQL over TLS│              │SSH (one shared key)
          ┌─────────────┼──────────────┼─────────────────┐
          │             ▼              ▼                 │
     ┌────┴─────┐  streaming  ┌──────────┐        ┌──────┴───┐
     │ primary  │────────────►│ replica  │  ...   │  PgDog   │◄── apps
     │ db-1     │             │ db-2     │        │ (pooler) │
     └──────────┘             └──────────┘        └──────────┘
```

- **SQL** (libpq, `verify-full` TLS once Setup has run) for status, lag,
  `pg_promote()` and the security audit. It logs in as the least-privilege
  roles `ha_monitor` and `ha_admin`, never as a superuser after setup.
- **SSH** (as a dedicated `ha-control` account with sudo, or root) for
  anything that needs the server itself: installing packages, writing
  configuration, fencing (stopping) an old primary, `pg_basebackup` and
  `pg_rewind`. Every server ends up trusting one shared key that the
  control plane generates and keeps.
- **The topology** (which servers exist, which one is primary, the
  pooler), the settings and a vault of secrets are kept in one encrypted
  SQLite file that the console edits.
- **Nothing runs on your servers permanently.** There is no agent: the
  control plane connects, does the job, and checks the result.

Every change has a preview of each step, and the risky ones ask you to type
a name to confirm. Everything you do is recorded in the Activity page.

---

## 1. Before you start

You need:

| What | Requirement |
| --- | --- |
| **A control-plane host** | Any Linux host with Docker (Compose v2) that can reach every database server on SSH (22) and on the PostgreSQL port. It does not need to be a database server. |
| **Database servers** | A supported Debian or Ubuntu release, for servers HA Control installs PostgreSQL on (servers it only adopts can run anything). SSH as root, or as a login with sudo, for the first connection (a password or a key). Outbound HTTPS to `apt.postgresql.org` and `www.postgresql.org`. |
| **An existing database** (if you are adopting one) | A login the control plane can use from its host (a superuser to start with), allowed by `pg_hba.conf`, and the password for it. |
| **A PgDog host** (optional) | Docker and systemd. It can be one of the database servers. |
| **Tailscale** (optional) | A tailnet and a reusable, pre-approved auth key, if your servers have no private network between them. |

[PREREQUISITES.md](PREREQUISITES.md) lists the network ports, what each
feature needs and how to check it before you begin.

---

## 2. Prepare the host

On the control-plane host:

```bash
git clone https://github.com/harrisyn/postgres-cluster-mgr.git
cd postgres-cluster-mgr/deploy
cp .env.example .env && chmod 600 .env
```

That is all a new cluster needs. A fresh install starts with **no
servers**. You add the first one in the console, and it becomes the
primary.

### Optional seed files

The compose has two commented-out mounts for files that are read **once**,
on first start. They are useful mainly when you adopt a running database.

- **`/etc/ha-control/cluster.yaml`** describes servers you already have, so
  they don't need adding one by one. It is imported into the encrypted store
  on first start, and is never read again after that. The format is in
  [docs/configuration.md](docs/configuration.md#clusteryaml).

  ```yaml
  primary: pg-a
  nodes:
    - name: pg-a
      host: 10.0.0.21
      allowed_roles: [primary, replica]
    - name: pg-b
      host: 10.0.0.22
      allowed_roles: [replica, primary]
  ```

- **`/etc/ha-control/pgpass`** holds the password of an existing database
  login, in libpq's `.pgpass` format. Setup needs it to connect to a
  database you adopt. It is copied (0600) into the secrets volume when the
  live file doesn't exist yet, and the copy is the live file from then on.
  A new cluster doesn't need this file, because Setup generates every
  password itself.

  ```bash
  sudo install -d -m 700 /etc/ha-control
  sudo install -m 600 /dev/null /etc/ha-control/pgpass
  # host:port:database:user:password
  echo '10.0.0.21:5432:*:postgres:the-existing-password' | sudo tee -a /etc/ha-control/pgpass >/dev/null
  ```

  If the container is already running, add the line to the live file
  instead, then restart:
  `docker exec -i ha-control sh -c 'umask 077; cat >> /etc/ha-control/secrets/pgpass'`.

Uncomment a mount only once its file exists. Docker turns a missing source
path into an empty directory.

---

## 3. Configure the environment

Fill in `.env`. The compose already fixes every path inside the container,
so `.env` only holds what you choose.

The environment only **has** to hold what is needed before the encrypted
store can be opened, plus the levers that protect the console. Everything
else (alerts, thresholds, timeouts, the webhook, the metrics token, the
service account name, signing-key pins) can be set later on the console's
**Settings** page. There it is kept encrypted in the store. A variable you
do set still wins, and Settings shows it as locked.

### Must be in the environment

| Variable | Needed | What it does |
| --- | --- | --- |
| `HA_CONTROL_UI_PASSWORD` | **required** (or one of the two below) | The console password. With no password set the console stays **closed**: the API answers `503` and only `/healthz` works. Use 12 or more characters (`openssl rand -base64 24`). |
| `HA_CONTROL_UI_PASSWORD_HASH` | alternative | A `pbkdf2_sha256$…` hash instead, so the plain password never sits in the environment. Make one with `python -m ha_control.auth --hash`. |
| `HA_CONTROL_UI_PASSWORD_FILE` | alternative | A mounted file holding the password or the hash. |
| `HA_CONTROL_STORE_KEY` | **required** (or `_KEY_FILE`) | The passphrase that encrypts the store: topology, settings and secrets. Without it nothing can be saved. **Keep a copy**, because there is no recovery without it (`openssl rand -base64 32`). |
| `HA_CONTROL_STORE_KEY_FILE` | alternative | A mounted file holding the store key. |
| `HA_CONTROL_UI_USERNAME` | optional | The console user name. Default `admin`. |
| `HA_CONTROL_TRUST_PROXY` | when behind a proxy | `1` makes the app believe `X-Forwarded-For` (for the sign-in lockout) and `X-Forwarded-Proto` (for the Secure cookie). Leave it unset when clients connect directly. |
| `HA_CONTROL_UI_SECURE_COOKIE` | optional | `1`/`0` forces the cookie's Secure flag. |
| `HA_CONTROL_UI_READ_ONLY` | optional | `1` makes the console look-but-don't-touch. It lives in the environment on purpose, so a stolen session can't turn it off. |

`HA_CONTROL_UI_SESSION_SECRET` is no longer needed. A session key is
generated on first start and kept in the store, so a restart doesn't sign
anyone out. If you set the variable, it still wins.

### Paths (already set by the compose)

| Variable | Value in the compose | Holds |
| --- | --- | --- |
| `HA_CONTROL_STORE` | `/var/lib/ha-control/cluster.db.enc` | the encrypted store |
| `HA_CONTROL_SSH_SECRET_DIR` | `/etc/ha-control/secrets` | keys, CA, passwords (see below) |
| `HA_CONTROL_PGPASSFILE` | `/etc/ha-control/secrets/pgpass` | the live password file (must be writable) |
| `HA_CONTROL_PGPASSFILE_SEED` | `/etc/ha-control/pgpass` | the optional seed, copied once |
| `HA_CONTROL_CONFIG` | `/etc/ha-control/cluster.yaml` | the optional topology seed |
| `HA_CONTROL_KNOWN_HOSTS` | `/etc/ha-control/secrets/known_hosts` | recorded SSH host keys |
| `HA_CONTROL_BACKUP_DIR` | `/backups` | pre-switch dumps of a containerised primary |

Every variable and setting, with its default, is in
[docs/configuration.md](docs/configuration.md).

---

## 4. Start the container

```bash
docker compose up -d
docker compose logs -f ha-control
```

A healthy first start logs:

```
ha-control: created the node store /var/lib/ha-control/cluster.db.enc with no servers yet - add the first one in the console
ha-control: listening on 0.0.0.0:8080
```

If you mounted a `cluster.yaml`, the first line says "seeded the node store
… from /etc/ha-control/cluster.yaml" instead. `curl -s localhost:8080/healthz`
answers `{"status": "ok", ...}`, and `/readyz` answers `200` once the store
opens.

The compose publishes port 8080 on **localhost only**. Reach it through a
TLS reverse proxy (and set `HA_CONTROL_TRUST_PROXY=1`), or with an SSH tunnel
(`ssh -L 8080:localhost:8080 you@control-host`). A minimal Caddy example:

```
ha.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

[docs/deploy-examples.md](docs/deploy-examples.md) has `docker run`,
nginx, Traefik, and a Dokploy-plus-CI setup.

---

## 5. Where state lives, and what to back up

| Location (in the container) | Volume | What is in it | Back up? |
| --- | --- | --- | --- |
| `/var/lib/ha-control/cluster.db.enc` | `ha-control-state` | The **topology** (servers, primary, pooler, read copies), the **settings**, and a **vault** of secrets: uploaded SSH keys, the session key, the webhook secret and the metrics token. AES-256-GCM, with vault entries encrypted a second time. | **Yes** |
| `/etc/ha-control/secrets/id_rsa`, `id_rsa.pub` | `ha-control-secrets` | The shared SSH key every server trusts. | **Yes** |
| `/etc/ha-control/secrets/pgpass` | `ha-control-secrets` | The passwords of `ha_monitor`, `ha_admin`, `replicator`, `ha_logical` and PgDog's admin. | **Yes** |
| `/etc/ha-control/secrets/pki/` | `ha-control-secrets` | The cluster CA (key and certificate) and each server's certificate. | **Yes** |
| `/etc/ha-control/secrets/pgdog/` | `ha-control-secrets` | PgDog's application logins. | **Yes** |
| `/etc/ha-control/secrets/known_hosts`, `accounts.json`, `onboarded/` | `ha-control-secrets` | SSH host keys, which `user@host` is a service account, onboarding markers. | Yes |
| `/etc/ha-control/secrets/tailscale-authkey`, `rotations.json` | `ha-control-secrets` | The Tailscale auth key and credential rotation dates. | Yes |
| `/backups` | `ha-control-backups` | Pre-switch dumps, only when the primary runs in a container. | As you like |
| **The store key** | your secret manager | Without it the store can't be opened. | **Yes, separately** |

On the database servers, a planned switch first dumps every database on the
old primary into `/var/backups/ha-control/<time>-<node>/`. An upgrade keeps
the old cluster, stopped, until you finalize it.

Alert state and console sessions live **in memory**, so a restart clears
them. The Activity log, the query history and the monitoring graphs are kept,
encrypted, next to the store (`audit.db.enc`, `history.db.enc`, `trends.db.enc`; `backups.db.enc` remembers the restore tests). Commands run
from the console are also written to the container log.

A simple backup, run on the control-plane host:

```bash
docker run --rm -v ha-control-secrets:/s:ro -v ha-control-state:/d:ro -v "$PWD":/out \
  alpine tar czf /out/ha-control-$(date +%F).tgz -C / s d
```

Treat that archive as highly sensitive. Together with the store key, it is
root access to every server.

---

## 6. First sign-in

Open the console (`https://ha.example.com/` or `http://localhost:8080/`)
and sign in with `HA_CONTROL_UI_USERNAME` and the password.

A fresh install opens on **Get started**, the guided setup. It walks
through eight steps in order, with your architecture drawn beside it as it
grows: check the basics, add your servers, see what is on them, your
database, standby copies, the connection pooler, who may connect, and
review and build. A step opens when the one before it is done, and the
Architecture page shows where you left off until the setup is finished.

Step 1 (**Check the basics**) tells you what is still missing:

| Check | Fix |
| --- | --- |
| The control plane has its own SSH key | press **Create the control plane's key** |
| The topology can be saved | set `HA_CONTROL_STORE_KEY` and restart |
| Generated passwords can be saved | `HA_CONTROL_PGPASSFILE` must point into the secrets volume |
| The control plane has an SSH key for every node | finish step 7 for each server |
| A certificate authority exists | nothing to do: Setup creates one |

The sidebar pages are Get started (until the cluster is built; then you
reach Setup from the Overview), Overview, Architecture, Servers, Replication, Monitoring,
Performance, Network, Credentials, Activity and Settings.
Anything in **Settings** asks for your password again before it saves.

---

## 7. Add your first server and give the control plane access

Every server ends up trusting **one shared key pair** that the control
plane generates. Its private key never leaves the secrets volume and is
never shown.

1. **Create the key** in step 1 of Get started (or **Credentials → SSH key →
   Generate**), once. You get its fingerprint and public key.
2. **Get started → Add your servers** (or **Architecture → Add a node**).
   Start with the server that holds your database today; if you are
   starting from scratch, any server will do, including a brand-new one
   with nothing installed. Give the server's address and choose how
   the control plane gets in **the first time**:
   - *the shared key is already there* (you added the public key yourself);
   - *a password, once*: for root, or for a login with sudo. It is used for
     one connection and never written to disk. If sudo needs a password, the
     same password answers it;
   - *upload a private key* that already works (OpenSSH or PEM; ed25519,
     ECDSA or RSA of 2048 bits or more). It is kept encrypted in the store's
     vault, decrypted only into memory-backed `/dev/shm` for one connection,
     and only its fingerprint is ever shown.
3. **Test the connection.** It reports the account, the OS, and whether it
   can get root. Nothing changes on the server. When our key was already
   there, the account is remembered and the server is read straight away.
4. **Install the shared key.** The recommended choice is a **dedicated
   `ha-control` account**: password locked, key restricted (`restrict`, and
   `from=` the control plane's networks once Setup knows them), with
   passwordless sudo through a `visudo`-checked `/etc/sudoers.d/ha-control`.
   Root then never has to accept SSH logins, every command shows in the
   server's sudo log, and `rm /etc/sudoers.d/ha-control` revokes it. The
   alternative installs the key for the account you signed in with. Either
   way the app signs back in with the shared key to prove it worked, and
   rolls the server back if anything fails.
5. The console reads the server (interfaces, Tailscale, PostgreSQL
   clusters, containers) and suggests its name, port, how other servers
   should reach it, and whether it runs on the host, in Docker or in Swarm.
   While the cluster is being built, servers are only added here; the
   setup decides what each one becomes.

The first connection records the server's SSH host key. A later change of
that key is refused, which is how a swapped server is caught.

[docs/SERVER-ACCESS.md](docs/SERVER-ACCESS.md) explains why the service
account has full sudo, and covers the vault and the **Command** tab, which
runs a reviewed one-off command on a server (it asks for your password every
time, has a time limit, and scrubs the output).

---

## 8. Build the cluster with Setup

Once your servers are in, **Get started** carries on (or run `ha-control
init` in the container). It shows the whole plan before anything runs, and
only runs when you type the primary's name.

**See what is on them.** The console signs in to every server and only
looks: PostgreSQL clusters (and which one accepts writes; a standby shows as
in recovery), PostgreSQL in Docker or Swarm, a server started by hand,
PgDog, and the address the servers see the control plane coming from. Then
it says, in one sentence, what it found:

- **one database accepts writes**: that server is the primary (if it is not
  the one you added first, one click makes it so);
- **something it cannot see inside** (a container, a port) or **two that
  accept writes**: it asks which one your applications write to;
- **only standbys**: add the server their primary is on;
- **nothing**: that is fine, it installs PostgreSQL for you. You can also
  say the database is on a server you have not added, or on one of these
  servers on another port or in a container.

**Your database.**

- **Install a new one.** Pick the version (15 to 19; the newest is
  recommended). It is installed from the official PGDG apt repository, with a
  signing key checked against a pinned fingerprint and data checksums
  turned on.
- **Keep or upgrade the one found.** The console connects as the node's `superuser`
  (default `postgres`; set `superuser:` in `cluster.yaml` for another
  login) with the password from your pgpass seed, and shows the version, how far behind it is, its end-of-life date,
  databases, size and extensions. Then either:
  - **keep** the version. New servers get the same major; or
  - **upgrade side by side.** The new version is installed next to the old
    one, the data is copied (never linked), the new cluster takes the
    original port, and the old one is kept stopped for rollback. See
    [Upgrading](#14-upgrading-postgresql).

  An adopted primary that runs in Docker or Swarm is monitored and managed
  as it is, without host hardening, and replicas can't be cloned from it.

**Standby copies.** Each is installed with the same
version and cloned from the primary over `verify-full` TLS.

**Who may connect.** The control plane's address as the database servers
see it, filled in from what they reported (for example `10.0.0.5/32`), and optionally your application
networks. `pg_hba.conf` then accepts only `hostssl` with `scram-sha-256` from
those addresses and between the servers.

**A pooler (optional).** Use the PgDog that was found, install one (pick
the server, a pinned image tag, the first application login and database),
or skip it for now.

What the run does, in order:

| Step | What happens |
| --- | --- |
| CA | creates the cluster's own certificate authority, if there is none |
| pin / upgrade | records the version, or upgrades the existing primary first |
| primary | installs (new) or hardens (existing): TLS 1.2+, `scram-sha-256`, `wal_log_hints`, `hostssl`-only `pg_hba.conf` (old one backed up), roles `ha_monitor`, `ha_admin`, `replicator` |
| least privilege | the control plane switches to those roles and to `sslmode=verify-full` |
| replicas | clones each one and waits for it to stream |
| application login | creates the database and login; the password is shown once |
| PgDog | deploys it with TLS from clients and `verify-full` to the servers |

It stops at the first failure and says what completed. Every step checks
before it changes anything, so after fixing the cause you can just run it
again. Run it again later to add replicas or the pooler.
[docs/operations.md](docs/operations.md#setup-in-detail) covers each
operation step by step.

---

## 9. Add more servers

The **Architecture** page draws the whole cluster as a tree. **Add a node**
there (or on **Servers**) reads the server over SSH first, read-only: its
interfaces, Tailscale, PostgreSQL clusters, containers and listening ports.
It then suggests how the other servers should reach it (LAN, tailnet or
public address) and fills in the form.

| The server runs PostgreSQL… | What to do |
| --- | --- |
| **not yet** (a fresh Debian/Ubuntu server) | **Replication → Add a replica** (the same panel as **Add a node** on Architecture and Servers). It installs the cluster's version, issues a certificate, clones the primary with `pg_basebackup` over `verify-full` TLS on its own replication slot, and adds it to PgDog. |
| **on the same server as another node** | Add a replica and pick that server under *Use a server that is already here*; a free port and instance name are filled in. It becomes its own Debian cluster (`r_<name>`) with its own data directory, unit and certificate. It protects you from a broken cluster, not from a lost server, so it isn't offered as a failover target unless you say so. |
| **on bare metal already** | Register it as an existing node (runtime `host`). It is monitored and can be fenced, switched and rejoined. |
| **in a Docker container** | Register it with runtime `container` and the container's name. Fencing turns off its restart policy and stops it. |
| **as a Docker Swarm service** | Register it with runtime `swarm` and the service name. Fencing runs `docker service update --replicas 0` over SSH on the node's host, so that host must be a Swarm manager. |

New replicas are built on bare metal only. Container and Swarm nodes are
adopted as they are.

For a copy of **only some databases** (for reporting, for example), use
**Read copies** instead. It uses logical replication, can be read, and is
never promoted. See [docs/operations.md](docs/operations.md#read-copies).

**No server yet?** **Cloud servers** launches one for you at DigitalOcean or
Hetzner. You see the price first; it gets its own private network and a closed
firewall, and becomes a standby (or the first server of a new cluster). See
[docs/operations.md](docs/operations.md#cloud-servers).

Removing a node takes it out of the topology. PostgreSQL on that server keeps
running. The primary can't be removed: switch first.

---

## 10. PgDog

PgDog is the connection pooler your applications talk to. HA Control
generates its configuration from the topology, so every database server is a
backend with `role = "auto"`, and PgDog follows the primary by itself after
a switch. Writes go to the primary and reads are spread across healthy
servers.

- **Install** from Setup, or from the PgDog placeholder on the Architecture
  page. The image must be pinned to a release tag or digest (`latest` is
  refused). PgDog runs as a systemd unit around `docker run --read-only
  --cap-drop ALL` as an unprivileged user, listening on the pooler's own
  address only.
- **Connect an existing PgDog** instead, if you already run one, from
  Setup's pooler step or the Architecture page. The control plane looks
  for it first (a container called `pgdog` on its Docker network, the
  Docker host, the servers you added) and lists what answers; pick one and
  give the `[admin]` password from your `pgdog.toml`. It signs in before
  saving, with the strongest TLS your PgDog accepts (verify-full, then
  require, then prefer), and tells you plainly if the login, the database
  or the address is wrong. A connected PgDog's own config files are never
  rewritten.
- **App logins** (Credentials → App logins, or `ha-control pgdog user add`)
  get `CONNECT` on one database and nothing else. The password is shown
  once.
- TLS is required from applications, and PgDog checks every server's
  certificate against the cluster CA. Applications should connect with
  `sslmode=verify-full` and the cluster's CA certificate, which the
  Architecture page links to (`/api/tls/ca.crt`).

If PgDog runs on a host that is not one of the database servers, the control
plane reaches it as root with `HA_CONTROL_SSH_KEY`. Mount that key into the
container.

---

## 11. A private network with Tailscale (optional)

Use this when your servers are at different providers or regions and can
only reach each other over the internet.

1. In the Tailscale admin console, create a **reusable, pre-approved auth
   key** with a tag only these servers carry (default `tag:ha-control`). Let
   that tag reach itself on the PostgreSQL ports in your tailnet policy.
2. **Network → store the key.** It is kept 0600 in the secrets volume, and
   only its fingerprint is shown from then on.
3. Preview, tick "restart is OK", type `mesh`, and build.

Each server gets Tailscale from its signed apt repository (no `curl | sh`)
and joins with Tailscale SSH, DNS and routes turned off. Its certificate is
reissued to include the 100.x address. Then replication, `pg_rewind`, read
copies and PgDog move onto the tailnet. This takes one restart per server,
replicas first. The control plane itself doesn't join: it keeps using each
server's own address.

---

## 12. Monitoring and alerts

The app samples the cluster every `HA_CONTROL_MONITOR_INTERVAL` seconds and
keeps 30 days of graphs. **Monitoring** shows what is firing, how busy each
server is, and a large graph of traffic, connections, processor, memory, disk,
replication lag and more. **Servers** shows disk, memory, PostgreSQL state
and the last lines of each server's log, with credentials redacted.

Built-in alerts: `primary-down`, `split-brain`, `node-down`,
`not-streaming`, `lag`, `slot-wal`, `slot-lost`, `disk`, `connections`,
`cert` (expiry) and `eol` (end of life). An alert fires after two bad samples
in a row and resolves on the first good one. Read copies (`copy`), zero-loss
replication (`sync-off`) and backups (`backup-old`, `backup-archive`,
`backup-test`) have theirs too.

- **Webhook:** set the alert webhook (https) and its signing secret on
  **Settings → Monitoring** (or `HA_CONTROL_ALERT_WEBHOOK` and
  `_SECRET`). Each POST is signed with
  `X-HA-Control-Signature: sha256=HMAC(secret, "<timestamp>.<body>")`.
  **Send a test notification** checks the wiring.
- **Email:** set the recipients and your mail server on **Settings →
  Monitoring**. It is only sent over TLS.
- **Prometheus:** set a metrics token in Settings (or
  `HA_CONTROL_METRICS_TOKEN`) and scrape `/metrics` with
  `Authorization: Bearer <token>`.

Thresholds are on the Settings page. The payload format and the metric names are in
[docs/operations.md](docs/operations.md#monitoring-and-alerts).

### Backups that are proven to restore

**Backups** sets up pgBackRest: pick S3-compatible storage or a shared
folder, save the passphrase it makes somewhere safe, and press one button.
Backups then run every night, every change in between is kept, and once a week
the newest backup is restored on a standby and read from end to end. You are
told when any of that stops working. **Keep the passphrase outside this app:**
without it, nobody can open the backups. See
[docs/operations.md](docs/operations.md#backups).

### Slow queries and what to do about them

**Performance** shows, per database, which queries take the time, what would
make them faster, what is running right now, and the largest tables. Turn on
query tracking there first (it loads `pg_stat_statements`; one short restart
per server). Each recommendation says why, shows the evidence and the exact
command, and has a button that previews the steps before it does anything:
missing indexes, indexes nobody uses, clean-up, memory settings, and a guide
for splitting very large tables. Values inside queries are never shown. See
[docs/operations.md](docs/operations.md#performance).

---

## 13. Switchover, failover and rejoin

All of these are on the **Replication** page, each with a preview.

**Planned switchover** (the primary is healthy): pick the target and type
its name. The app dumps every database on the primary (on that server),
makes the primary read-only and **fences** it (stops it and sets it to manual
start), waits for the target to replay everything, promotes it, repoints the
other replicas, and updates the topology. PgDog follows by itself. In tests
writes paused for about half a second, with no data lost. A switch is refused
if the old primary can't be fenced over SSH, because a primary you can't stop
might still be taking writes.

**Emergency failover** (the primary's server is gone): the app checks that
the primary doesn't answer and no replica is still streaming from it. It
stops the old primary if SSH still reaches it, or asks you to type
`<name> is down`. Then it promotes the replica that received the most WAL.
The old primary is marked **fenced**: PgDog leaves it out, and if it comes
back writable the monitor stops it again.

**Automatic failover** is off by default. Turn it on under **Replication →
Automatic failover** (type `automatic`). It only acts when the primary has
failed for the whole grace period (30 seconds by default), **a majority of
the replica servers agree they can't reach it either**, the usual failover
checks pass, and there was no attempt in the last 10 minutes. Unless you
allow it, it also waits for you if the old server can't be stopped.

**Rejoin** turns an old primary (or a broken replica) back into a replica:
`pg_rewind` by default, or a fresh clone that keeps the old data directory
aside. **In sync** proves each replica holds the same system, timeline,
databases and WAL position as the primary.

---

## 14. Upgrading PostgreSQL

Minor versions come from apt on the servers, or a newer image, as usual. For
a **major** version use the **Upgrades** page. It works the same for
PostgreSQL on a server, in a Docker container and in a Swarm service, and it
never touches the old data:

1. **Check.** Disk space, memory, load, extensions, the image, and everything
   that could be in the way. Changes nothing.
2. **Copy.** The new version starts next to the old one with the same
   settings, gets a copy of every database, and follows every change while
   your applications keep working.
3. **Switch.** When you say so. Writes stop, the last changes arrive, the rows
   are counted on both sides, and the new version takes over the same address
   and port. In our tests with small databases writes waited 3 to 7 seconds.
   If anything is not right, the old one carries on by itself.
4. **Rebuild the standbys**, one button each.
5. **Remove the old copy** after a few good days. Until then you can go back.

On the command line:

```bash
ha-control upgrade check --to 18
ha-control upgrade prepare --to 18            # the plan; add --yes --confirm NAME
ha-control upgrade switch
ha-control upgrade standby db-2
ha-control upgrade finish                     # or: back, cancel
```

[docs/operations.md](docs/operations.md#adopting-and-upgrading) has the full
sequence, and what cannot be copied live.

---

## 15. Security notes

- **The console is closed until a password is set**, and it fails closed if
  the store key is missing or wrong. Sessions use signed `HttpOnly`,
  `SameSite=Strict` cookies, with a CSRF token on every change, a lockout
  after 5 failed sign-ins, and a strict Content-Security-Policy.
- **Put it behind TLS.** The app speaks plain HTTP. Use a reverse proxy, or
  keep it on localhost and use a tunnel. `HA_CONTROL_UI_READ_ONLY=1` gives a
  look-but-don't-touch deployment.
- **The secrets volume and the store key are root access to your
  servers.** Protect them, and their backups, like a root password. Secrets
  inside the store (uploaded keys, webhook secret, metrics token, session
  key) are encrypted a second time, bound to their names, and are never
  sent back to the browser.
- **Least privilege on the servers.** The recommended service account has a
  locked password and a `restrict`ed key limited to the control plane's
  networks. Settings changes and console commands ask for your password
  again, and commands can be turned off in Settings.
- **After Setup, every connection is checked.** `sslmode=verify-full`
  against the cluster CA, `hostssl` with `scram-sha-256` only, and roles
  with only the privileges they need. Passwords travel as SCRAM verifiers,
  live in 0600 files, and never appear on a command line or in a log.
- **Untrusted input never reaches a shell.** Names, hosts, ports and users
  are checked against allow-lists wherever they come in.
- **Split brain is worse than downtime.** Switches need fencing, failover
  needs evidence, and automatic failover needs witnesses.
- `ha-control security audit` (also shown on Overview) flags weak TLS,
  `trust`/`md5`/non-TLS `pg_hba` rules and non-SCRAM password hashing.

[docs/security.md](docs/security.md) describes the full model.

---

## See what flows through PgDog

The dots on the **Architecture** page are real: PgDog's own counters, read
every few seconds while the page is open. A wire without dots carries
nothing, and when the primary changes the wires follow within seconds. Click
**PgDog** for its **Traffic** (reads and writes per second to each server, as
they happen, and which applications are connected) and its **Logs**. Every
database card has a **Logs** tab too. Query text is never read.

## Terminal and logs

**Terminal** opens a real shell on any server, or inside the container
PostgreSQL runs in, in the browser (it asks for
your console password again, and closes after 15 minutes idle). **Logs**
follows PostgreSQL, PgDog, the system journal or the control plane's own
output live. See [docs/SERVER-ACCESS.md](docs/SERVER-ACCESS.md).

## Command line

The CLI is in the image and uses the same store and secrets as the console:

```bash
docker exec -it ha-control ha-control status
docker exec -it ha-control ha-control init            # Setup, as questions
docker exec -it ha-control ha-control switch --to db-2
```

| Command | What it does |
| --- | --- |
| `status`, `validate`, `sync-check` | current state, config check, in-sync proof |
| `init` | guided setup (`--answers file.json` for scripted runs) |
| `provision`, `adopt`, `upgrade`, `upgrade-rollback`, `upgrade-finalize` | install, adopt and upgrade PostgreSQL |
| `add-replica`, `remove-replica`, `rejoin`, `add-database` | replicas |
| `backup list\|run\|test` | the backups, and proof that they restore |
| `perf report\|enable\|apply` | slow queries and recommendations |
| `switch`, `failover` | change the primary |
| `copy list\|add\|counts\|resync\|remove` | read copies (logical) |
| `pgdog deploy\|apply\|user …` | the pooler |
| `credentials list\|rotate` | database credentials |
| `mesh status\|key\|up` | Tailscale |
| `tls init-ca\|issue\|status`, `security audit\|roles-sql\|hba` | TLS and hardening |

Anything that changes the cluster is a dry run until you add `--yes`.

---

## Further reading

| Document | For |
| --- | --- |
| [PREREQUISITES.md](PREREQUISITES.md) | what your servers and network need, with checks |
| [docs/configuration.md](docs/configuration.md) | every environment variable and setting, and every `cluster.yaml` field |
| [docs/SERVER-ACCESS.md](docs/SERVER-ACCESS.md) | adding servers (key upload, service account), the terminal and logs, the Command tab, settings vs environment, the vault |
| [docs/operations.md](docs/operations.md) | each operation in depth: Setup, provisioning, replicas, failover, read copies, Tailscale, PgDog, credentials, monitoring |
| [docs/security.md](docs/security.md) | the security model, TLS and the CA, the SSH bootstrap, design rules |
| [docs/deploy-examples.md](docs/deploy-examples.md) | `docker run`, reverse proxies, an example Traefik/Dokploy deployment with CI |
| [docs/development.md](docs/development.md) | repository layout, running the tests, the mock cluster |
| [docs/ROADMAP.md](docs/ROADMAP.md) | what is planned |
