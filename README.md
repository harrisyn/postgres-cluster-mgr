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
                    │  (FastAPI + CLI)         │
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
PostgreSQL) rather than just "check if it's down".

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

### 5. Every mutation is logged and reversible

Switch history is written to the database with the exact commands run,
so there is always an audit trail of who promoted what and when.

## Repository layout

```
ha_control/            the application
  config.py            the cluster topology model (cluster.yaml)
  transport.py         SQL and SSH transports
  ops.py               inspection and the switch
  replicas.py          adding and removing replicas
  secrets.py           .pgpass handling
  api.py               the read-only status endpoint
  cli.py               the command line
cluster.yaml           the topology - the source of truth
deploy/
  docker-compose.yml   the compose Dokploy deploys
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
ha-control apply                # reconcile the cluster to the config
ha-control switch --to <node>   # promote a replica
ha-control switch --to <node> --dry-run
ha-control add-replica --name <n> --host <h> [--port p]
ha-control remove-replica --name <n>
ha-control add-database --name <db>
ha-control history              # the switch/apply audit log
```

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

## Environment

| Variable | Purpose |
|---|---|
| `HA_CONTROL_CONFIG` | path to `cluster.yaml` (default `/etc/ha-control/cluster.yaml`) |
| `HA_CONTROL_STATE_DB` | Postgres URL for the control-plane's own state DB |
| `HA_CONTROL_SSH_KEY` | override the SSH key per node |
| `HA_CONTROL_BACKUP_DIR` | where dumps go (default `/var/backups/ha-control`) |
| `HA_CONTROL_MAX_LAG_BYTES` | refuse to switch above this lag (default 16 MiB) |
