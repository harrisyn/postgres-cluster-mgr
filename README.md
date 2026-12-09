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
- manage the **credentials** it holds, with rotation and no secret ever shown
  twice.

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
8. [Give the control plane SSH access](#7-give-the-control-plane-ssh-access)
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
- **SSH** as root for anything that needs the server itself: installing
  packages, writing configuration, fencing (stopping) an old primary,
  `pg_basebackup` and `pg_rewind`. Every server ends up trusting one shared
  key that the control plane generates and keeps.
- **The topology** (which servers exist, which one is primary, the pooler)
  is kept in an encrypted SQLite file that the console edits.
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
| **Database servers** | A supported Debian or Ubuntu release, for servers HA Control installs PostgreSQL on (servers it only adopts can run anything). Root SSH (directly, or a root password for the first connection). Outbound HTTPS to `apt.postgresql.org` and `www.postgresql.org`. |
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

sudo mkdir -p /etc/ha-control
```

### The topology seed: `/etc/ha-control/cluster.yaml`

On first start the encrypted store is created from this file. After that the
console owns the topology and the file is never read again. It only has to
name your first server: the one that is (or will become) the primary.

```bash
sudo tee /etc/ha-control/cluster.yaml >/dev/null <<'EOF'
primary: db-1
nodes:
  - name: db-1
    host: 10.0.0.11          # the address the control plane uses
    port: 5432
    allowed_roles: [primary, replica]
EOF
```

That is enough for a brand-new cluster. Add the other servers later from the
console. If you are adopting a running cluster, you can list its replicas
here too. [docs/configuration.md](docs/configuration.md#clusteryaml) has
every field. (You need this file even for a fresh start: without it the store
is not created. Creating the first server from the console is on the
roadmap.)

### The password seed: `/etc/ha-control/pgpass`

This is libpq's `.pgpass` format. On first start it is copied into the
secrets volume, and the copy is the live file from then on. Later edits to
the host file are ignored.

- **New cluster:** leave it empty. Setup generates every password itself.
- **Adopting a database:** put in the login the control plane should use
  until Setup has made its own roles:

```bash
sudo install -m 600 /dev/null /etc/ha-control/pgpass
# host:port:database:user:password
echo '10.0.0.11:5432:*:postgres:the-existing-password' | sudo tee -a /etc/ha-control/pgpass >/dev/null
```

Create the file even when it is empty. If it is missing, Docker creates a
directory in its place.

---

## 3. Configure the environment

```bash
cp .env.example .env && chmod 600 .env
```

Then fill in the required values. The compose file already fixes every
path inside the container, so `.env` only holds secrets and choices.

### The essentials

| Variable | Needed | What it does |
| --- | --- | --- |
| `HA_CONTROL_UI_PASSWORD` | **required** (or one of the two below) | The console password. With no password set the console stays **closed**: the API answers `503` and only `/healthz` works. Use 12 or more characters (`openssl rand -base64 24`). |
| `HA_CONTROL_UI_PASSWORD_HASH` | alternative | A `pbkdf2_sha256$…` hash instead, so the plain password never sits in the environment. Make one with `python -m ha_control.auth --hash`. |
| `HA_CONTROL_UI_PASSWORD_FILE` | alternative | A mounted file holding the password or the hash. |
| `HA_CONTROL_STORE_KEY` | **required** (or `_KEY_FILE`) | The passphrase that encrypts the topology store. Without it the topology can't be edited and Setup can't run. **Keep a copy**, because there is no recovery without it (`openssl rand -base64 32`). |
| `HA_CONTROL_STORE_KEY_FILE` | alternative | A mounted file holding the store key. |
| `HA_CONTROL_UI_USERNAME` | optional | The console user name. Default `admin`. |
| `HA_CONTROL_UI_SESSION_SECRET` | recommended | Signs the session cookie. Unset, a random key is used and a warning is logged. Sessions are kept in memory, so a restart signs everyone out either way. |
| `HA_CONTROL_TRUST_PROXY` | when behind a proxy | `1` makes the app believe `X-Forwarded-For` (for the sign-in lockout) and `X-Forwarded-Proto` (for the Secure cookie). Leave it unset when clients connect directly. |
| `HA_CONTROL_MONITOR_INTERVAL` | optional | Seconds between health samples. Default `30`. `0` turns monitoring and automatic failover off. |
| `HA_CONTROL_ALERT_WEBHOOK` / `_SECRET` | optional | Where signed alert events are POSTed, and the HMAC key. |
| `HA_CONTROL_METRICS_TOKEN` | optional | Turns on `/metrics` for Prometheus, behind this bearer token. |

The compose file sets these paths for you, and they match its volumes:

| Variable | Value in the compose | Holds |
| --- | --- | --- |
| `HA_CONTROL_CONFIG` | `/etc/ha-control/cluster.yaml` | the topology seed (read-only) |
| `HA_CONTROL_STORE` | `/var/lib/ha-control/cluster.db.enc` | the encrypted topology |
| `HA_CONTROL_SSH_SECRET_DIR` | `/etc/ha-control/secrets` | keys, CA, passwords (see below) |
| `HA_CONTROL_PGPASSFILE` | `/etc/ha-control/secrets/pgpass` | the live password file (must be writable) |
| `HA_CONTROL_PGPASSFILE_SEED` | `/etc/ha-control/pgpass` | copied to the live file on first start |
| `HA_CONTROL_KNOWN_HOSTS` | `/etc/ha-control/secrets/known_hosts` | recorded SSH host keys |
| `HA_CONTROL_BACKUP_DIR` | `/backups` | pre-switch dumps of a containerised primary |

Every other variable (alert thresholds, timeouts, TLS overrides, pinned
signing-key fingerprints) is in
[docs/configuration.md](docs/configuration.md).

---

## 4. Start the container

```bash
docker compose up -d
docker compose logs -f ha-control
```

A healthy start logs something like:

```
ha-control: seeded the node store /var/lib/ha-control/cluster.db.enc from /etc/ha-control/cluster.yaml
ha-control: monitoring every 30s
ha-control: listening on 0.0.0.0:8080
```

`curl -s localhost:8080/healthz` answers `{"status": "ok", ...}`, and
`/readyz` answers `200` once the topology loads.

The compose publishes port 8080 on **localhost only**. Reach it through a
TLS reverse proxy (and set `HA_CONTROL_TRUST_PROXY=1`), or with an SSH tunnel
(`ssh -L 8080:localhost:8080 you@control-host`). A minimal Caddy example:

```
ha.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

[docs/deploy-examples.md](docs/deploy-examples.md) has `docker run`,
Traefik, and a Dokploy-plus-CI setup.

---

## 5. Where state lives, and what to back up

| Location (in the container) | Volume | What is in it | Back up? |
| --- | --- | --- | --- |
| `/var/lib/ha-control/cluster.db.enc` | `ha-control-state` | The topology: servers, primary, pooler, read copies, settings. AES-256-GCM encrypted. | **Yes** |
| `/etc/ha-control/secrets/id_rsa`, `id_rsa.pub` | `ha-control-secrets` | The shared SSH key every server trusts. | **Yes** |
| `/etc/ha-control/secrets/pgpass` | `ha-control-secrets` | The passwords of `ha_monitor`, `ha_admin`, `replicator`, `ha_logical` and PgDog's admin. | **Yes** |
| `/etc/ha-control/secrets/pki/` | `ha-control-secrets` | The cluster CA (key and certificate) and each server's certificate. | **Yes** |
| `/etc/ha-control/secrets/pgdog/` | `ha-control-secrets` | PgDog's application logins. | **Yes** |
| `/etc/ha-control/secrets/known_hosts` | `ha-control-secrets` | SSH host keys, recorded on first contact. | Yes |
| `/etc/ha-control/secrets/tailscale-authkey`, `rotations.json`, `onboarded/` | `ha-control-secrets` | The Tailscale auth key, rotation dates, onboarding markers. | Yes |
| `/backups` | `ha-control-backups` | Pre-switch dumps, only when the primary runs in a container. | As you like |
| `/etc/ha-control/cluster.yaml`, `/etc/ha-control/pgpass` | host files | Seeds, read only on first start. | Not needed later |
| **The store key** | your secret manager | Without it the store can't be opened. | **Yes, separately** |

On the database servers, a planned switch first dumps every database on the
old primary into `/var/backups/ha-control/<time>-<node>/`. An upgrade keeps
the old cluster, stopped, until you finalize it.

Monitoring history (24 hours), alert state, console sessions and the
Activity log live **in memory**. A restart clears them.

A simple backup, run on the control-plane host:

```bash
docker run --rm -v ha-control-secrets:/s:ro -v ha-control-state:/d:ro -v "$PWD":/out \
  alpine tar czf /out/ha-control-$(date +%F).tgz -C / s d
```

Treat that archive as highly sensitive. It holds root SSH access to every
server.

---

## 6. First sign-in

Open the console (`https://ha.example.com/` or `http://localhost:8080/`)
and sign in with `HA_CONTROL_UI_USERNAME` and the password.

A fresh install opens on **Setup**. Its readiness checks tell you what is
still missing:

| Check | Fix |
| --- | --- |
| Nodes are defined | `cluster.yaml` was missing or invalid when the store was first created |
| The topology can be saved | set `HA_CONTROL_STORE_KEY` and restart |
| Generated passwords can be saved | `HA_CONTROL_PGPASSFILE` must point into the secrets volume |
| The control plane has an SSH key for every node | next step |
| A certificate authority exists | nothing to do: Setup creates one |

The sidebar pages are Overview, Architecture, Servers, Replication, Read
copies, Monitoring, Network, Setup, Credentials and Activity.

---

## 7. Give the control plane SSH access

Every server ends up on **one shared key pair** that the control plane
generates. Its private key never leaves the secrets volume and is never
shown.

1. **Credentials → SSH key → Generate.** You get a fingerprint and the
   public key.
2. **For each server, choose Bootstrap.** Give a one-time *initial
   credential*: the root password, or a private key that already works. The
   app connects once, installs the shared public key in
   `/root/.ssh/authorized_keys`, reconnects with the shared key to prove it
   works, and forgets the initial credential. The password is never written
   to disk.
3. The first connection records the server's host key in `known_hosts`. A
   later change of that key is refused, which is how a swapped server is
   caught.

Alternatives: put the initial password in `HA_CONTROL_INITIAL_CREDENTIAL`
(or `HA_CONTROL_INITIAL_CREDENTIAL_DB_1` for one node), or skip the
bootstrap and mount a key you already use, then set the node's `ssh_key` to
it. [docs/security.md](docs/security.md#the-ssh-credential-bootstrap) has
the details.

---

## 8. Build the cluster with Setup

Open **Setup → Build the cluster** (or run `ha-control init` in the
container). It asks a few questions, shows the whole plan, and only runs
when you type the primary's name.

**1. Is there already a database on the primary?**

- **No: a new cluster.** Pick the version (15 to 19; the newest is
  recommended). It is installed from the official PGDG apt repository, with a
  signing key checked against a pinned fingerprint and data checksums
  turned on.
- **Yes: adopt it.** The console connects as the node's `superuser`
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

**2. Which servers become replicas.** Each is installed with the same
version and cloned from the primary over `verify-full` TLS.

**3. Who may connect.** The control plane's address as the database servers
see it (for example `10.0.0.5/32`), and optionally your application
networks. `pg_hba.conf` then accepts only `hostssl` with `scram-sha-256` from
those addresses and between the servers.

**4. A pooler (optional).** The PgDog host, a pinned image tag, and the
first application login and database.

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
| **not yet** (a fresh Debian/Ubuntu server) | **Replication → Add replica** (or build it from the Architecture tree). It installs the cluster's version, issues a certificate, clones the primary with `pg_basebackup` over `verify-full` TLS on its own replication slot, and adds it to PgDog. |
| **on the same server as another node** | Add replica with a different port. It becomes its own Debian cluster (`r_<name>`) with its own data directory, unit and certificate. It protects you from a broken cluster, not from a lost server, so it isn't offered as a failover target unless you say so. |
| **on bare metal already** | Register it as an existing node (runtime `host`). It is monitored and can be fenced, switched and rejoined. |
| **in a Docker container** | Register it with runtime `container` and the container's name. Fencing turns off its restart policy and stops it. |
| **as a Docker Swarm service** | Register it with runtime `swarm` and the service name. Fencing runs `docker service update --replicas 0` over SSH on the node's host, so that host must be a Swarm manager. |

New replicas are built on bare metal only. Container and Swarm nodes are
adopted as they are.

For a copy of **only some databases** (for reporting, for example), use
**Read copies** instead. It uses logical replication, can be read, and is
never promoted. See [docs/operations.md](docs/operations.md#read-copies).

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
- **Connect an existing PgDog** instead, if you already run one.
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
keeps 24 hours of history in memory. **Monitoring** shows what is firing and
each replica's lag over time. **Servers** shows disk, memory, PostgreSQL state
and the last lines of each server's log, with credentials redacted.

Built-in alerts: `primary-down`, `split-brain`, `node-down`,
`not-streaming`, `lag`, `slot-wal`, `slot-lost`, `disk`, `connections`,
`cert` (expiry) and `eol` (end of life). An alert fires after two bad samples
in a row and resolves on the first good one.

- **Webhook:** set `HA_CONTROL_ALERT_WEBHOOK` (https) and
  `HA_CONTROL_ALERT_WEBHOOK_SECRET`. Each POST is signed with
  `X-HA-Control-Signature: sha256=HMAC(secret, "<timestamp>.<body>")`.
  **Send a test notification** checks the wiring.
- **Prometheus:** set `HA_CONTROL_METRICS_TOKEN` and scrape `/metrics` with
  `Authorization: Bearer <token>`.

Thresholds, the payload format and the metric names are in
[docs/operations.md](docs/operations.md#monitoring-and-alerts).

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

Minor versions come from apt on the servers as usual. For a **major**
upgrade of an adopted or existing primary, use Setup (upgrade side by side)
or the CLI:

```bash
ha-control adopt --node db-1                       # where it stands
ha-control upgrade --node db-1 --to 18             # the plan
ha-control upgrade --node db-1 --to 18 --yes
ha-control upgrade-rollback --node db-1 --from 16 --yes      # changed your mind
ha-control upgrade-finalize --node db-1 --from 16 --confirm db-1   # drop the old one
```

It uses `pg_upgradecluster` in copy mode (or `clone` on XFS/Btrfs, or
`dump`). Link mode is refused, because it would leave no way back. The new
cluster takes the original port, so clients don't change. Replicas can't
follow a newer primary, so they are detached and rebuilt afterwards.
[docs/operations.md](docs/operations.md#adopting-and-upgrading) has the full
sequence.

---

## 15. Security notes

- **The console is closed until a password is set**, and it fails closed if
  the store key is missing or wrong. Sessions use signed `HttpOnly`,
  `SameSite=Strict` cookies, with a CSRF token on every change, a lockout
  after 5 failed sign-ins, and a strict Content-Security-Policy.
- **Put it behind TLS.** The app speaks plain HTTP. Use a reverse proxy, or
  keep it on localhost and use a tunnel. `HA_CONTROL_UI_READ_ONLY=1` gives a
  look-but-don't-touch deployment.
- **The secrets volume is root access to your servers.** Protect it and its
  backups like you would a root password.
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
| [docs/configuration.md](docs/configuration.md) | every environment variable and every `cluster.yaml` field |
| [docs/operations.md](docs/operations.md) | each operation in depth: Setup, provisioning, replicas, failover, read copies, Tailscale, PgDog, credentials, monitoring |
| [docs/security.md](docs/security.md) | the security model, TLS and the CA, the SSH bootstrap, design rules |
| [docs/deploy-examples.md](docs/deploy-examples.md) | `docker run`, reverse proxies, an example Traefik/Dokploy deployment with CI |
| [docs/development.md](docs/development.md) | repository layout, running the tests, the mock cluster |
| [docs/ROADMAP.md](docs/ROADMAP.md) | what is planned |
