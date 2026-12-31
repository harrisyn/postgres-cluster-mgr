# Operations guide

Each operation in depth. The [README](../README.md) gives the short path,
and this guide explains what each step does and why.

- [The console](#the-console)
- [Setup in detail](#setup-in-detail)
- [Installing PostgreSQL on a node](#installing-postgresql-on-a-node)
- [Adopting and upgrading](#adopting-and-upgrading)
- [Replication: adding, switching, rejoining, in sync](#replication-adding-switching-rejoining-in-sync)
- [Emergency and automatic failover](#emergency-and-automatic-failover)
- [Cloud servers](#cloud-servers)
- [Read copies](#read-copies)
- [Tailscale network](#tailscale-network)
- [Credentials](#credentials)
- [PgDog](#pgdog)
- [Monitoring and alerts](#monitoring-and-alerts)
- [Performance](#performance)
- [Per-server status](#per-server-status)
- [Trying it against a simulated cluster](#trying-it-against-a-simulated-cluster)

## The console

The console is served on the same port as the API, at `/ui/`. Its fonts
are bundled, so it makes no third-party requests. The address keeps your
place (`/ui/#/servers`), and a badge in the sidebar counts what needs you.

| Page | What is on it |
| --- | --- |
| Overview | headline numbers, Attention (ranked problems and security findings, each with a button or a link), the way back to Setup, a compact architecture tree |
| Architecture | the whole system as a tree: control plane, PgDog, database servers and read copies, with the traffic PgDog measures moving on the wires. Click PgDog for its live traffic and logs, a database for its logs, any part for its connection details (never a password), edit it, or add a node with discovery. Connect or install PgDog here. |
| Servers | the node list and per-server health: disk, memory, PostgreSQL state, the log tail |
| Cloud servers | launch a server at DigitalOcean or Hetzner, what each one costs, delete one |
| Replication | three tabs. **Replicas**: every whole-server copy and whether it is in sync, Add a replica, Rejoin, zero-loss. **Read copies**: copies of chosen databases (state, lag, row counts, resync, remove) and Add a read copy. **Switch and failover**: Switch primary, Emergency failover, Automatic failover |
| Monitoring | firing alerts, each server's load now, a large graph of 11 measurements over up to 30 days, what is being watched, recent alerts, a test notification |
| Network | the optional Tailscale network |
| Setup | readiness checks and the guided build (also `ha-control init`). In the sidebar until it is complete; after that, **Open the setup** on the Overview |
| Credentials | database roles (fingerprints, rotation), app logins, the shared SSH key, uploaded server keys |
| Performance | four tabs, each with a count: What to improve (by kind, ten at a time, several at once), Where the time goes, Running now, Largest tables |
| Settings | a tab per group, sections that fold, a search over all of them: everything that isn't bootstrap configuration: caches, sessions, monitoring and alert thresholds, the webhook, the metrics token, the service account, console commands, signing-key pins. Values set in the environment show as locked. |
| Activity | who signed in and what was attempted, with the outcome; the last 10,000 entries are kept encrypted (`audit.db.enc`). Filter by kind, result, person and time, search, download as CSV |

**Attention** puts the conditions the control plane can't work around on
the front page rather than in a log. The two that matter most:

- *Can't fence the primary over SSH*: a planned switch is **refused**,
  because a primary you can't stop may still be taking writes.
- *`wal_log_hints` is off*: rejoining the old primary after a switch needs
  a full copy rather than a rewind.

**Fixing a warning from the Overview.** Where the saved access is enough,
the warning has a button. It shows the steps first and runs nothing until
you confirm:

| Button | What it does |
| --- | --- |
| Correct it | records that a server's PostgreSQL runs in a container. Proven by comparing the running instance, not guessed; nothing on the server changes |
| Allow the check | lets the console's logins read `pg_hba_file_rules`, read only. The check may then list rules worth tightening |
| Turn it on | sets `wal_log_hints` and restarts PostgreSQL, standbys first; the primary's name is typed to confirm |
| Set up certificates | puts a certificate from the console's own CA on each server, reloads, and keeps it only if a verified connection works; else the old one goes back |
| Require TLS 1.2, Use SCRAM from now on | one setting and a reload |

None of them touches `pg_hba.conf`, a login or the replication: on a
cluster you kept as it was, those stay yours, and the warning links to
where you can change them.

Every change follows the same shape: a plan that lists every step (the
destructive ones marked), then a typed confirmation (usually a node name),
then a background job with a live log.

A node's drawer also has a **Command** tab for a reviewed one-off command
(see [SERVER-ACCESS.md](SERVER-ACCESS.md)).

`HA_CONTROL_UI_READ_ONLY=1` keeps everything visible and refuses every
change: no switch, no replica, no topology edit, no key replacement, no
bootstrap.

## Setup in detail

The fastest path from a few hosts to a hardened, replicated cluster is
the **Get started** page, or `ha-control init` in a terminal. Once the
cluster is built it leaves the sidebar, and **Open the setup** on the
Overview goes back to it. It is one guided path with
the architecture drawn beside it; each step opens when the one before
it is done:

1. **Check the basics** - the topology can be saved (`HA_CONTROL_STORE`
   *and* `HA_CONTROL_STORE_KEY`: the store is ignored without a key),
   the pgpass file is writable, the control plane has its own SSH key
   (one click creates it), and whether a CA exists yet (the setup
   creates one if not).
2. **Add your servers** - the add-a-server drawer (README step 7):
   address, how to get in the first time, test the connection. A blank
   server is fine. While the cluster is being built, servers are only
   added; nothing is installed yet.
3. **See what is on them** - `POST /api/setup/scan` reads every server
   with the read-only discovery script (`ha_control/discover.py`):
   Debian clusters from `pg_lsclusters` (a standby shows
   `online,recovery`), PostgreSQL containers and Swarm services, a
   server started by hand (`postgres -D`), something listening on 5432,
   PgDog (process, unit file, container), and the control plane's
   address as the server sees it (`SSH_CONNECTION`).
   `ha_control/journey.py` turns that into one state: *found_primary*,
   *ask_which* (a container or a port it cannot see inside, or two
   writable servers), *only_replicas*, *unreachable*, or *none*.
4. **Your database** -
   - *found*: if the writable database is not on the node marked
     primary, `POST /api/setup/primary` moves the mark (refused once the
     cluster is built: after that only a switchover changes it). Then
     the console connects to it and shows its version, how many minor
     and major releases it is behind, its end-of-life date, its
     databases, size and extensions. Then either **keep** it (new nodes
     are installed with the same major) or **upgrade side by side**:
     the new version is installed next to it, `pg_upgradecluster`
     copies everything onto the original port, and the old cluster is
     kept, stopped, on a spare port for rollback (see below).
   - *ask_which*: pick the one the applications write to (a container
     also sets the node's runtime and service), or install a new one.
   - *none*: install (choose the version; the newest supported one is
     recommended), add the server it is on, or say which server, port
     and runtime it uses.
5. **Standby copies** - each is installed with the same version and
   cloned from the primary.
6. **Connection pooler** - connect the PgDog that was found, install
   one (host, pinned image, application login and database; the
   database is created and owned by that login if it does not exist),
   or skip.
7. **Who may connect** - prefilled with the control plane's address as
   the servers reported it, plus optional application networks.
   `pg_hba.conf` accepts only `hostssl` + `scram-sha-256` from these and
   between the nodes.
8. **Review and build**.

Testing a connection with the shared key records that account as
holding it (`accounts.json`), so every later connection to that server
uses the shared key without asking again.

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

### Keeping an existing cluster as it is

When a primary already runs, setup offers **Keep everything as it is**. It
records the PostgreSQL version in the control plane and changes nothing on
any server: no restart, no new logins, no edit to `pg_hba.conf`,
replication or PgDog. Monitoring, logs and the terminal work from there.

- As soon as the primary is known and its login works, setup asks it what
  replication already exists: streaming standbys (synchronous or not, and
  how far behind), logical readers and the database each one reads, and
  slots nobody is connected to. The standby step lists them.
- New copies are only offered where there is none. If the login may not see
  replication (it needs a superuser or `pg_monitor`), setup says so and
  sets nothing up; not knowing is never taken as "none".
- **Keep PostgreSQL N and secure it** and **Upgrade** restart the primary
  and replace its access rules and replication login. They are refused
  while the primary has replication this tool did not build, because it
  would be cut off.
- When several databases are found, the one you pick is remembered (looking
  again does not ask again); **Choose a different database** changes it.
- **Open the setup again** on the last step lets you secure or upgrade
  later. Operations that rewrite `pg_hba.conf` refuse until then.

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
file (`HA_CONTROL_PGPASSFILE`) has to be writable, which is why the
compose keeps the live copy in the secrets volume and mounts the host
file only as a read-only seed.

## Adopting and upgrading

```bash
ha-control adopt --node db-1                    # version, how far behind, databases, extensions
ha-control adopt --node db-1 --maintain --yes   # keep it: new nodes get the same major
ha-control upgrade check --to 19                # or upgrade: is there room, what is in the way
```

`adopt` compares the running version with PostgreSQL's release data
(fetched from postgresql.org, with a built-in snapshot when the control
plane cannot reach it): minor releases behind, major versions behind,
and whether it is still supported. *Maintaining* pins the cluster to
that major, and provisioning then refuses any other major for a new
node - streaming replicas have to match their primary.

### Upgrading (the Upgrades page, `ha-control upgrade`)

| Action | What it does |
|---|---|
| `check --to N` | reads only: versions, disk, memory, load, the image, extensions, large objects, tables without a key |
| `prepare --to N` | saves settings, access rules and the container's description to `backup_dir`; starts the new version next to the old one; copies everything and keeps following |
| `switch` | the new version takes over; seconds of waiting writes |
| `back` | the old version again, as it was at the switch |
| `standby NAME` | rebuilds one standby from the upgraded primary |
| `finish` | removes the old copy, and with it the way back |
| `cancel` | removes the new copy, before a switch or after going back |
| `resume` | picks up after the console was restarted half way |

Every action prints its plan first and needs `--yes`; the ones that
applications notice, or that delete something, also need
`--confirm <primary>`.

**Two ways to move the data.** `--method live`, the default where it is
possible, uses logical replication, the way managed services do blue/green
upgrades. The databases stay in use while they are copied. If
`wal_level` is not `logical` yet, it starts with one restart. `--method pause`
copies at the switch while writes wait: `pg_upgrade` in copy or clone mode on
a server (never link mode, which leaves no way back), a parallel dump and
restore for a container. It is there for what logical replication does not
carry: large objects, TimescaleDB, Citus, pg_cron, pglogical, pgmq, a database
that is itself a subscriber, and tables without a key that hold types that can
not be compared.

**The switch** is one script on the server, so it finishes, or puts everything
back, even when the console or the connection goes away in the middle:

1. refuses when a change has been running for more than a minute, or a
   prepared transaction is open; fills the materialized views;
2. makes the old one read-only, refuses new connections and ends the others;
3. refuses when a table or function changed since the copy was made;
4. waits for the last change, then copies sequences and unlogged tables;
5. counts the rows on both sides, small tables first, for at most 10 seconds
   (the result says how many tables were counted);
6. stops both, and starts the new one on the old port, with the old settings
   and access rules. When it does not answer, the old one is started again.

**Containers.** The new container is made from `docker inspect` of the old
one: ports, networks and aliases, limits, variables, extra mounts, command and
restart policy stay. Its data goes to a new volume (`<volume>-pg18`), or a
sibling of your folder. The old container is kept as `<name>-pg16-retired`,
stopped, until `finish`. A Swarm service is updated in place. Folders of yours
are never deleted; `finish` says which one is left. Refused: containers
started with `--rm`, with a start script of their own, or with part of the
data on a separate mount, and Swarm services that may start on another server.

A Compose file, a stack or Dokploy still describes the old version. The page
shows the lines to change. If it is deployed again without them, the old copy
starts, but refuses writes.

**What follows.** Standbys are stopped at the switch (they can not follow a
newer version) and rebuilt with one action each. Read copies need a resync,
and the backup settings have to be saved again. An automatic failover does not
start during the switch, and the primary can not be moved while a copy of it
is being made.

An upgrade chosen in the Setup wizard still uses `pg_upgradecluster` with a
pause (`ha-control upgrade-rollback`, `ha-control upgrade-finalize` go with
that one).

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

### Adding a node

Every way in opens the same **Add a node** panel: from Architecture and
Servers, and from *Add a replica* and *Add a read copy* on Replication, which
only pick the answer for you. It says at the top which cluster the node joins.
Pick a server that is already here, or give a new address, then say what it
should be: a new replica, a new read copy, or a PostgreSQL that already runs.

The cluster's name is worked out from what the server names share
(`Serenity-DB` and `Serenity-Dedi-2` give *Serenity*). **Rename** in that
panel, or in the control plane's panel on Architecture, sets your own. It is
only a label; nothing on the servers changes.

For a new replica or read copy, the port and the PostgreSQL instance name are
filled in with ones that are free on that server. For one that already runs,
every PostgreSQL found there is listed, and each says whether it is a copy of
your primary, by comparing system identifiers. A separate database can't be
picked: the console looks after one cluster.

### Registering servers that already run PostgreSQL

Not every node has to be built by HA Control. **Add a node** first reads the server over SSH, read-only:
its network interfaces and default route, whether Tailscale is up,
`pg_lsclusters`, every PostgreSQL container (running **and stopped**,
with its state and published ports, and its Compose project), the Swarm
services when the server is a Swarm manager (replicas running, published
ports), PgDog containers or services, and listening ports. The containers
and services it found are shown as cards to pick from ("Show all" lists
the non-PostgreSQL ones too); picking one fills in the runtime, name and
port. If the account may not use Docker, it says so instead of showing an
empty list. It then suggests:

- **runtime**: `host` (bare metal or VM), `container` (plain Docker, by
  container name) or `swarm` (a Docker Swarm service, by service name);
- **network**: whether the other servers should reach this one over the
  LAN, the tailnet or its public address, and why;
- the name, port and addresses.

How each runtime is fenced (stopped so it can't come back as a second
primary):

| Runtime | Fence |
| --- | --- |
| `host` | only the cluster on the node's port is stopped and set to manual start in `start.conf`, so a reboot can't bring it back. A same-server replica keeps running. |
| `container` | its restart policy is set to `no`, then it is stopped and checked |
| `swarm` | `docker service update --replicas 0 <service>` on the node's host (a Swarm manager) |

Containers and Swarm services are monitored, switched, fenced and failed
over like any other node, but new replicas are only built on hosts.

## Emergency and automatic failover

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

## Cloud servers

**Cloud servers** launches a database server at DigitalOcean or Hetzner. The
provider bills you directly, from the launch until the server is deleted.

**1. Connect the account.** Create a key at the provider and paste it once.

| Provider | How to make the key |
| --- | --- |
| DigitalOcean | API → Generate New Token → Custom Scopes, with the rights the page lists: create, read and delete droplets; create, read and update firewalls; create and read VPCs, SSH keys and tags; and read regions, sizes, images, snapshots and actions. |
| Hetzner | Make a project only for this cluster, because a key can reach everything in its project. In it: Security → API tokens → Generate, with *Read & Write*. |

**2. Choose.** The page lists what the provider offers now and its price a
month. It recommends the cheapest size with room for your data: a disk of 2.5
times its size plus 15 GB (at least 40), and memory of a quarter of it (at
least 4 GB). Prices are before tax; Hetzner's include the public address.

**3. Launch.** After the plan and the typed name, the console makes a private
network and a firewall, creates an Ubuntu 24.04 server inside them, checks
that it is really that server, and adds its own account. Then:

- **You have a cluster:** PostgreSQL is installed in the same version, the
  data is copied and the server follows the primary. Servers on the same
  private network use it. Otherwise it is your Tailscale network, or the
  public address with `verify-full` TLS.
- **You have none:** the server is added as the first one. Go on in **Setup**.

A primary with only a private address, such as `10.1.0.3` at the office,
can't be reached from a cloud. Set up **Network** (Tailscale) first and save
an auth key there; new servers then join it by themselves.

The firewall follows the cluster: when you add a server, an application
network or a pooler, the monitor updates it within a minute. If the console
itself gets another address, press **The console has moved**. The firewall
lets any address try our key for a moment, sees where the console comes from,
and closes again.

**If a launch stops half way**, the server is listed as *not in the cluster*,
because you pay for it. Delete it there and launch again.

**Delete** first removes the server from the cluster as described in
[Removing a server](#removing-a-server), then deletes it and its disk. The
primary can't be deleted; switch first. The empty private network and the
firewall stay at the provider; they are free, and the next launch uses them.

## Read copies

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

The Replicas and Read copies tabs also list what already follows the primary, apart
from the read copies: whole-server replicas (managed on Replication) and
logical readers something else set up. The databases to choose from are
read from the primary itself.

### On a cluster you adopted as it is

A read copy needs three things such a cluster may not have. The Read copies
page checks for them under **Finish adopting this cluster**, and each one that
is missing has a button. **Do all of it** runs them in one go, restart last.

| Part | What it does | Restart |
| --- | --- | --- |
| Certificates | gives every server a certificate from the cluster CA; taken back if a checked connection does not work | no, reload |
| Rules of our own | adds one marked block at the top of `pg_hba.conf`. It only ever holds rules for `ha_logical`; every rule you have stays, and the file as it was is kept beside it | no, reload |
| Settings | `wal_level = logical`, `wal_log_hints = on` when a rewind needs it, and more slots or senders when they run out | yes, replicas first, the primary last |

Your replica, its login and its connection are not touched. Adding a
whole-server replica, rejoining a server and moving onto the private network
still need a cluster that the setup secured, because they write
`pg_hba.conf` whole.

When you make a copy, name **who may read it**: an adopted cluster has no saved
list of application networks. The copy has only the console's own logins to
begin with, so create a login on it for your readers.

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

## Tailscale network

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

Besides the CLI, PgDog can be installed from Setup or from the
Architecture page, which can also **connect an existing PgDog** (its admin
password goes only into the 0600 pgpass file) or disconnect it. When
connecting, the control plane lists the PgDogs it can reach (by name on
its Docker network, the Docker host, the servers) and negotiates the
strongest TLS mode the admin port accepts, which is kept per pooler
(`pooler.tls`). A PgDog that only answers without TLS is connected with a
warning on the Overview. A connected PgDog is not managed: its
`pgdog.toml` and `users.toml` are never overwritten. The
pooler host needs Docker and systemd. If it isn't one of the database
servers, the control plane reaches it as root with `HA_CONTROL_SSH_KEY`.

| Property | How it is handled |
|---|---|
| Image | pinned to a release tag or a digest; `main` and `latest` are refused |
| Service | `pgdog.service`: Docker with `--read-only`, `--cap-drop ALL`, `no-new-privileges`, as an unprivileged `pgdog` user |
| Application logins | created on the primary with only `CONNECT` on their database; PostgreSQL stores a SCRAM verifier, PgDog gets the password in `users.toml` (0600) |
| Passwords | generated, never on a command line, kept in the credential store (`pgdog/`, 0600); `--show-password` prints one only to a terminal |
| Admin database | password generated and written to the pgpass file, so the console can read PgDog's view |

## Backups

The **Backups** page, or `ha-control backup list|run|test`. It uses
[pgBackRest](https://pgbackrest.org) and works for servers whose PostgreSQL
runs on the host. PostgreSQL in a container is not supported yet, and the
page says so.

**Turning it on** installs pgBackRest where it is missing, writes its
configuration on every server (readable by root and `postgres` only), and
turns on `archive_mode`, which needs one restart of each server, standbys
first. If another tool already ships the changes (`archive_command` is set),
it stops and leaves that alone.

- **Where:** S3-compatible storage, or a folder all the servers share. A
  folder on the database server's own disk is not a backup, and you are warned.
- **When:** a full backup every 7 days and the changes on the days between,
  at 02:00 UTC, kept for 14 days. All of it can be changed. A failed backup is
  tried again after an hour.
- **In between:** every change is sent as it happens, so you can go back to
  any second since the oldest full backup. If the storage is unreachable for
  long enough to fill 20 GiB, PostgreSQL gives up those changes to keep
  the disk from filling, and only a new backup closes the gap.
  A server that has to stop, for a switch or a restart, waits at most about
  15 seconds for the storage. What was not sent goes out when it starts
  again. If you switch away from a server while the storage is unreachable,
  press **Back up now** once it is back.
- **The restore test:** once a week the newest backup is restored into a
  scratch directory on a standby, started without network access, and every
  table of every database is read. The scratch copy is then deleted. It
  needs free disk space for one more copy of the data.

**The passphrase** encrypts everything before it leaves the server. It is
made in your browser and shown once. Keep it somewhere other than this app
and these servers. It can't be changed while backups made with it exist.

### Restoring for real

There is no button for this on purpose: it replaces a server's data. These
steps bring a server back to a moment you choose. Do them on a **spare
server or a standby**, look at the result, and only then decide.

1. The server needs the same PostgreSQL major version, pgBackRest and
   `/etc/pgbackrest/ha-control-<port>.conf`. Any server that had backups on
   has that file already; for a new one, copy it from another server and set
   `pg1-path` and `pg1-port`. If every server is gone, write it by hand:

   ```ini
   [global]
   repo1-type=s3
   repo1-path=/the-path-on-the-backups-page
   repo1-s3-bucket=...
   repo1-s3-region=...
   repo1-s3-endpoint=...
   repo1-s3-key=...
   repo1-s3-key-secret=...
   repo1-cipher-type=aes-256-cbc
   repo1-cipher-pass=YOUR PASSPHRASE

   [ha-control]
   pg1-path=/var/lib/postgresql/17/main
   pg1-port=5432
   ```

   Storage other than AWS also needs `repo1-s3-uri-style=path`. Give the file
   to `root:postgres` with mode `0640`.

2. Stop PostgreSQL, move the old data aside (do not delete it), and restore.
   Leave out `--type` and `--target` to get everything up to the last change:

   ```bash
   pg_ctlcluster 17 main stop
   mv /var/lib/postgresql/17/main /var/lib/postgresql/17/main.before
   install -d -o postgres -g postgres -m 0700 /var/lib/postgresql/17/main
   runuser -u postgres -- pgbackrest \
     --config=/etc/pgbackrest/ha-control-5432.conf --stanza=ha-control \
     --type=time --target="2026-12-22 11:16:43+00" --target-action=promote \
     --archive-mode=off restore
   pg_ctlcluster 17 main start
   ```

3. Look at the data. To get back one table, copy it out with `pg_dump -t`
   and load it into the live primary. To make this server the new primary,
   point the console at it, turn backups on again (`--archive-mode=off`
   above kept this copy from writing into the backups), and add new standbys.

## Zero-loss replication

Normally a write is confirmed as soon as the primary has it, so a primary
that dies can take the last moments with it. **Replication → Zero-loss**
makes every write wait until one standby has it too
(`synchronous_standby_names = 'ANY 1 (…)'`). Each write then takes one
network round trip longer.

The monitor keeps the list right: when no standby is streaming, writes stop
waiting, `sync-off` fires, and they wait again once a standby is back. Until
the monitor notices (one `HA_CONTROL_MONITOR_INTERVAL`, 30 seconds unless
you changed it), writes do wait, so expect a pause of up to that long if the
only standby dies. With two standbys, losing one causes no pause. It needs
the monitor: keep `HA_CONTROL_MONITOR_INTERVAL` above 0.

## Removing a server

**Servers → Remove**, or `ha-control remove-replica --name <server>`. It shows
the steps first, then: takes the server out of the cluster and out of PgDog,
stops PostgreSQL on it and sets it to manual start, and drops its
replication slot on the primary, which would otherwise hold back disk
space for ever. The data stays on the server. The primary can't be removed;
switch first. A PgDog that the console only connects to is not changed, and
the plan reminds you to take the server out of its configuration.

## Performance

`ha-control perf report --db app`, or the Performance page.

**Turning on query tracking** (`ha-control perf enable`) adds
`pg_stat_statements` to `shared_preload_libraries` on every server,
replicas first, and restarts each one; the primary's name is typed to
confirm. The old configuration is backed up, and put back if PostgreSQL
does not start with the new one. It then creates the extension in the
`postgres` database and, in each application database, a small schema
`ha_control` with functions that return column *statistics* (how many
distinct values, how wide), never the sampled values. Only the monitoring
and administration logins may call them. Statements that can hold a password
(`ALTER ROLE` and the like) are left out of the tracking. If that last
setting cannot be saved on a server, the result says so, and the page shows
"One setting is left" until it is finished; that needs no restart.

**Several at once.** Tick recommendations of the kinds that change one
table and review them together (25 at most). They run one after the other,
each checked again right before its turn. Dropping indexes is confirmed by
typing, for example, `drop 3`.

**Where the numbers come from.** PgDog sends reads to the replicas, so
queries and index use are added up over every server. If one does not
answer, no index is called unused. Every five minutes
(`HA_CONTROL_PERF_INTERVAL`) the app notes what changed, which is what fills
"last hour" to "last 30 days"; it is kept encrypted for 30 days
(`history.db.enc`).

**One row per problem.** PostgreSQL counts a statement again for every way
it is written. The list brings together those that do the same work: the
same rows read by another list of columns, sort order or number of values,
and the parts of a report built on the same first `WITH` block. Open a row
for its versions, shown from where they differ, and its own graph.
Statements that filter on other columns stay apart, because each may need
an index of its own.

**Over time.** The graph shows the average query, or how many run a minute,
for the last hour up to 30 days, or between two moments you choose. Drag
over it to look closer (tap a moment on a phone); the list then shows what
ran in those hours. Each query is compared with the same length of time
before, once the history reaches back that far. The graph of the whole
database is as fine as the interval above; a single query is kept per hour.

**Is the advice still true?** PostgreSQL's counters are totals since the last
reset, so a query dropped from the application long ago still looks slow.
Once the history covers three days, a missing index is only advised for
queries that ran in the last seven, with the numbers of those days. It is
also left out when the table's statistics are out of date, when its queries
read only a few pages, or when an existing index (one with a condition, with
extra columns, or still being built) can serve them. "Left out" under the
list names each one and why. An index first noticed less than 14 days ago is
never called unused. `ha-control perf` on the command line does not read the
history, so it judges by the totals.

| Recommendation | When | Button |
|---|---|---|
| Add an index | a query reads a large table to find a few rows, judged from its filters and the column statistics | `CREATE INDEX CONCURRENTLY`, after a check of the free disk space |
| Index a link between tables | rows are deleted from the parent and the child has no index on the link | the same |
| Drop an index | an exact or leading duplicate, a failed build, or unused on every server for 14 days or more | `DROP INDEX CONCURRENTLY` |
| Clean up, refresh statistics | dead rows pile up, or the statistics are stale | `VACUUM`, `ANALYZE` |
| Clean up before writes stop | transaction id wraparound is getting near | `VACUUM` |
| More memory | the memory settings are still the ones PostgreSQL ships with | `ALTER SYSTEM`, a restart each, rolled back on failure |
| Widen a number column | a counter nears the end of its type | a guide |
| Split into monthly parts | over 50 GB or 100 million rows, with a time column | a guide with the SQL |

The index advice is an estimate. Compare the query's average time a day
later; the command that undoes it is in the Activity log. The text of an
application's query is never run or `EXPLAIN`ed by the app: planning a
query can run functions the application's login defined, with our rights.

## Monitoring and alerts

The app samples the cluster in the background every
`HA_CONTROL_MONITOR_INTERVAL` seconds (30 by default; `0` turns it
off). Each sample records:

* every node: whether it answers, and whether it is a writable primary;
* every replica's state and lag in bytes and seconds, read from the primary;
* every physical slot and the WAL it holds back;
* each node's disk usage (over SSH, every tenth sample);
* certificate and CA expiry.

The **Monitoring** page shows what is firing (with a way to the page that
fixes it), how busy each server is now, a graph over time, every condition
that is being watched and how far each is from its limit, and the last alerts.

**The graph** covers the last hour up to 30 days. Choose a measurement below
it, and drag over it to look closer: transactions per second, connections,
processor, memory and disk use, replication lag, the longest running query,
sessions waiting for a lock, reads answered from memory, rows changed and the
size of the databases. The numbers are collected once a minute by a thread of
their own (`trends.py`), so a server that is slow to answer over SSH never
delays the checks that automatic failover depends on. Over SSH it reads
`/proc/stat`, `/proc/meminfo`, `/proc/cpuinfo` and `df`, in one connection a
minute per server; a server that refuses is tried again every five minutes.
One point a minute is kept for a day and one per ten minutes for 30 days, each
with its average and its highest value, encrypted next to the store
(`trends.db.enc`, about 3 MB per server, written every five minutes). Only
numbers are read, never query text. A login without `pg_read_all_stats` can
not see other sessions; the graphs that need it are then left out.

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
| `copy:<c>` | a read copy stopped, or is over the lag limit | warning |
| `sync-off` | zero-loss replication is on, but no standby can confirm | critical |
| `backup-old` | no backup for 36 / 72 hours | warning / critical |
| `backup-archive` | the changes between backups are not reaching the storage | critical |
| `backup-test` | the last restore test failed | critical |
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

**Email** needs `HA_CONTROL_ALERT_EMAIL` (up to several addresses, with
commas) and a mail server, all on the Settings page. Port 465 is encrypted
from the start; on any other port the server has to offer STARTTLS. The
certificate is checked either way, and nothing is sent without it. Email and
the webhook can be used together, and the test button tries both.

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

## Per-server status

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

**How PostgreSQL runs is looked up each time**, not only read from the
node's `runtime` and `service`: a container gets a new name with every
deploy. The container is found by the recorded service or container
name, then by the port it publishes, then by asking the database and each
container which instance it is. The card says whether it is a Docker
container, a Swarm service or on the server itself. `docker` is used as
the SSH account, or through `sudo -n` when the account may not use it
directly; when Docker refuses, the card says so rather than calling
PostgreSQL stopped, and a database that answers is never shown as
stopped. When what is recorded is out of date, the Overview offers to
correct it: a switch stops the old primary by that name.

**Where the log comes from**, in this order:

1. PostgreSQL in a container → the log file it keeps inside the container
   if it has one, `docker logs --tail N <container>` otherwise. If that
   cannot be read the reason is shown, never the server's own journal;
2. otherwise the file PostgreSQL itself reports, `pg_current_logfile()`,
   or the one `pg_lsclusters` names, read with `tail -n N`;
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



## Trying it against a simulated cluster

To work on the console without touching a real cluster:

```bash
HA_CONTROL_CONFIG=tools/mock-cluster.yaml \
HA_CONTROL_UI_PASSWORD=demo-password-for-the-mock \
python tools/mock_cluster.py
```

`MOCK_SSH_OK=1` makes the mock pretend the primary can be reached over SSH,
which exercises the preview and the typed confirmation. `MOCK_BOOTSTRAP=1`
makes it accept only an initial credential on the primary, and then only the
shared key once that has been installed, which exercises the SSH bootstrap.
