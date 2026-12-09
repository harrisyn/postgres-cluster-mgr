# Configuration reference

HA Control is configured with environment variables (read when the
container starts) and a topology. The topology is seeded once from
`cluster.yaml` and then lives in the encrypted store, where the console
edits it.

- [Environment variables](#environment-variables)
- [`cluster.yaml`](#clusteryaml)
- [How the pieces fit](#how-the-pieces-fit)

## Environment variables

"Compose" is the value `deploy/docker-compose.yml` sets. "Default" is what
the app uses when the variable is unset.

### Console and sign-in

| Variable | Default | Description |
| --- | --- | --- |
| `HA_CONTROL_UI_USERNAME` | `admin` | The console user name. |
| `HA_CONTROL_UI_PASSWORD` | none | The console password. **One of the three password variables is required**, or the management API stays closed (`503`). Fewer than 12 characters logs a warning. |
| `HA_CONTROL_UI_PASSWORD_HASH` | none | A `pbkdf2_sha256$<rounds>$<salt>$<hash>` value instead of the password. Generate with `python -m ha_control.auth --hash`. |
| `HA_CONTROL_UI_PASSWORD_FILE` | none | Path to a file holding the password or the hash (for Docker/Kubernetes secrets). |
| `HA_CONTROL_UI_SESSION_SECRET` | random per start | HMAC key for the session cookie. Sessions themselves are in memory, so a restart signs everyone out either way. |
| `HA_CONTROL_UI_SESSION_TTL` | `3600` | Session lifetime, in seconds. |
| `HA_CONTROL_UI_MAX_ATTEMPTS` | `5` | Failed sign-ins before a lockout. |
| `HA_CONTROL_UI_LOCKOUT_SECONDS` | `900` | Lockout duration. |
| `HA_CONTROL_UI_SECURE_COOKIE` | auto | `1`/`0` forces the cookie's `Secure` flag. Auto means: set when `HA_CONTROL_TRUST_PROXY` is on and `X-Forwarded-Proto` is `https`. |
| `HA_CONTROL_UI_READ_ONLY` | off | `1`: the cluster can be viewed but nothing can be changed. |
| `HA_CONTROL_TRUST_PROXY` | off | `1`: believe `X-Forwarded-For` (the nearest proxy's entry) and `X-Forwarded-Proto`. Turn it on only behind a reverse proxy. |
| `HA_CONTROL_API_PORT` | `8080` | The port the app listens on, inside the container. |

### Topology and state

| Variable | Default | Compose | Description |
| --- | --- | --- | --- |
| `HA_CONTROL_CONFIG` | `/etc/ha-control/cluster.yaml` | same | The seed topology file. Read when the store is created, or always when there is no store. |
| `HA_CONTROL_STORE` | unset (YAML only) | `/var/lib/ha-control/cluster.db.enc` | The encrypted topology store. |
| `HA_CONTROL_STORE_KEY` | none | from `.env` | The store's passphrase (PBKDF2-HMAC-SHA256, 600,000 rounds, AES-256-GCM). **Required for a usable console.** |
| `HA_CONTROL_STORE_KEY_FILE` | none | | The passphrase from a file instead. |
| `HA_CONTROL_PGPASSFILE` | `/etc/ha-control/pgpass` | `/etc/ha-control/secrets/pgpass` | The live libpq password file. **Must be writable**, because Setup, rotation and new replicas write to it. |
| `HA_CONTROL_PGPASSFILE_SEED` | none | `/etc/ha-control/pgpass` | Copied to the live file (0600) on start when the live file doesn't exist yet. Never overwrites. |
| `HA_CONTROL_SSH_SECRET_DIR` | `/etc/ha-control/secrets` | same | The credential store: shared SSH key, onboarding markers, PgDog logins, Tailscale key, rotation dates. |
| `HA_CONTROL_PKI_DIR` | `<secret dir>/pki` | | The cluster CA and server certificates. |
| `HA_CONTROL_KNOWN_HOSTS` | `/etc/ha-control/secrets/known_hosts` | same | Where SSH host keys are recorded. Must be writable. |
| `HA_CONTROL_BACKUP_DIR` | `/var/backups/ha-control` | `/backups` | Where the control plane writes pre-switch dumps of a primary that runs in a container. A host-installed primary is dumped on its own server instead. Overrides `backup_dir` in the topology. |

**How the store behaves:**

- `HA_CONTROL_STORE` set, a key set, and no store file yet: the store is
  created from `cluster.yaml` on start. If `cluster.yaml` is missing, no
  store is created and Setup reports "the topology could not be loaded".
- Store path set but no key and no file: `cluster.yaml` stays the source of
  truth (read-only from the console).
- Store file exists but the key is missing or wrong: the app fails closed.
  It never falls back to the seed.

### SSH

| Variable | Default | Description |
| --- | --- | --- |
| `HA_CONTROL_SSH_KEY` | none | A private key path (inside the container) used to reach a PgDog host that isn't one of the database servers, as root. |
| `HA_CONTROL_INITIAL_CREDENTIAL` | none | A password or private key for a server's **first** connection (the bootstrap). Read from the environment, never written to disk. |
| `HA_CONTROL_INITIAL_CREDENTIAL_<NODE>` | none | The same, for one node. The name is upper-cased and anything that isn't a letter or digit becomes `_` (`db-1` gives `DB_1`). Wins over the general one. |
| `HA_CONTROL_SSH_INITIAL_EPHEMERAL` | `1` | `1`: an initial password typed in the console is never stored. `0`: the console may keep it in the secrets volume until that server is onboarded. |
| `HA_CONTROL_SSH_PROBE_TTL` | `60` | Seconds the "can the primary be fenced over SSH" probe is cached. |

### PostgreSQL connections

| Variable | Default | Description |
| --- | --- | --- |
| `HA_CONTROL_PG_SSLMODE` | from the topology (`prefer` before Setup, `verify-full` after) | Overrides the TLS mode: `prefer`, `require`, `verify-ca` or `verify-full`. `disable` and `allow` are refused. |
| `HA_CONTROL_PG_SSLROOTCERT` | from the topology | The CA certificate for `verify-ca` / `verify-full`, e.g. `/etc/ha-control/secrets/pki/ca.crt`. |
| `HA_CONTROL_MAX_LAG_BYTES` | `16777216` (16 MiB) | A planned switch is refused if the target is further behind than this. Overrides `max_lag_bytes`. |

### Status and timeouts

| Variable | Default | Description |
| --- | --- | --- |
| `HA_CONTROL_STATUS_TTL` | `5` | Seconds the cluster snapshot is cached. |
| `HA_CONTROL_SERVER_TTL` | `30` | Seconds the per-server status (disk, memory, log) is cached. |
| `HA_CONTROL_SERVER_TIMEOUT` | `45` | Deadline for the whole per-server status. Slow servers are reported as timed out. |

### Monitoring and alerts

| Variable | Default | Description |
| --- | --- | --- |
| `HA_CONTROL_MONITOR_INTERVAL` | `30` | Seconds between samples. `0` turns off monitoring, the stray-primary guard and automatic failover. |
| `HA_CONTROL_ALERT_WEBHOOK` | none | `https://` URL that receives signed alert events (`http` only for localhost). No credentials in the URL. |
| `HA_CONTROL_ALERT_WEBHOOK_SECRET` | none | HMAC-SHA256 key for the `X-HA-Control-Signature` header. |
| `HA_CONTROL_ALERT_WEBHOOK_SECRET_FILE` | none | The secret from a file instead. |
| `HA_CONTROL_METRICS_TOKEN` | none | Enables `GET /metrics` behind `Authorization: Bearer <token>`. Unset, the endpoint answers 404. |
| `HA_CONTROL_ALERT_FOR` | `2` | Consecutive bad samples before an alert fires. |
| `HA_CONTROL_ALERT_LAG_BYTES` | `max_lag_bytes` | Replica lag alert, in bytes. |
| `HA_CONTROL_ALERT_LAG_SECONDS` | `60` | Replica lag alert, in seconds. |
| `HA_CONTROL_ALERT_SLOT_BYTES` | `8589934592` (8 GiB) | WAL an inactive slot may retain. |
| `HA_CONTROL_ALERT_DISK_WARN` / `_DISK_CRIT` | `85` / `95` | Disk usage percentages. |
| `HA_CONTROL_ALERT_CONNECTIONS` | `0.9` | Fraction of `max_connections` in use. |
| `HA_CONTROL_ALERT_CERT_DAYS` | `21` | Days before certificate expiry to warn (critical at 7). |

### Supply-chain pins

| Variable | Default | Description |
| --- | --- | --- |
| `HA_CONTROL_PGDG_FINGERPRINT` | `B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8` | The PGDG apt signing key fingerprint. Change it only if PGDG publishes a new key. |
| `HA_CONTROL_TAILSCALE_FINGERPRINT` | built in | The Tailscale apt signing key fingerprint. |

### Set by the image

| Variable | Description |
| --- | --- |
| `HA_CONTROL_REVISION` | The git commit the image was built from (build arg `GIT_SHA`). `/healthz` reports it. |

## `cluster.yaml`

The seed topology. Only `primary` and one node are required. Everything
else has a default or is filled in by the console and Setup.

### Minimal: one server, new cluster

```yaml
primary: db-1
nodes:
  - name: db-1
    host: 10.0.0.11
    allowed_roles: [primary, replica]
```

### Adopting an existing primary and replica

```yaml
primary: pg-a
nodes:
  - name: pg-a
    host: 10.0.0.21
    port: 5432
    superuser: postgres          # the login in your pgpass seed
    databases: [appdb]
    allowed_roles: [primary, replica]
  - name: pg-b
    host: 10.0.0.22
    port: 5432
    databases: [appdb]
    allowed_roles: [replica, primary]
pooler:                          # an existing PgDog, if you have one
  name: pgdog
  host: 10.0.0.30
  port: 6432
```

### Node fields

| Field | Default | Description |
| --- | --- | --- |
| `name` | required | Letters, digits, `.`, `-`, `_`; starts with a letter or digit. |
| `host` | required | The address the control plane uses (IP or DNS name). |
| `port` | `5432` | The PostgreSQL port. |
| `public_host` | none | A public address. It is added to the server certificate, and used by peers when `network: public`. |
| `network` | auto | How **other servers** reach this one: `lan` (`host`), `tailnet` (`mesh_ip`) or `public` (`public_host`). Auto uses the tailnet once both ends have joined it, `host` otherwise. |
| `mesh_ip` | none | The Tailscale address. Filled in by the Network page. |
| `ssh_user` | `root` | The SSH user. Installing and fencing need root. |
| `ssh_key` | none | A private key path inside the container, used until the node is bootstrapped onto the shared key. |
| `superuser` | `postgres` | The login used before Setup. Setup changes it to `ha_monitor`. |
| `admin_user` | none | The administration login (`ha_admin` after Setup). |
| `databases` | `[]` | Databases on this node that the app should know about (PgDog entries, checks). |
| `allowed_roles` | `[replica]` | The most the app may do with the node. A node without `primary` here is never promoted. The configured primary must include `primary`. |
| `runtime` | auto | `host`, `container` or `swarm`. Auto means `swarm` when `service` is set, `host` otherwise. |
| `service` | none | The container name (`runtime: container`) or Swarm service name (`runtime: swarm`). |
| `pg_cluster` | `main` | The Debian cluster name. A same-server replica gets its own (e.g. `r_db-3`). |
| `process_name` | `postgres` | The process name for status checks. |

### Cluster fields

| Field | Default | Description |
| --- | --- | --- |
| `primary` | required | The name of the primary node. |
| `max_lag_bytes` | `16777216` | Switch refusal threshold. |
| `backup_dir` | `/var/backups/ha-control` | See `HA_CONTROL_BACKUP_DIR`. |
| `postgres_version` | none | The pinned major. Setup sets it, and new nodes must match. |
| `tls.sslmode` | `prefer` | Setup sets `verify-full`. |
| `tls.root_cert` | none | The CA certificate path. Setup sets it. |
| `network.control_cidrs` | `[]` | Addresses `pg_hba.conf` admits for the control plane. Setup sets it. |
| `network.app_cidrs` | `[]` | Addresses `pg_hba.conf` admits for applications and PgDog. |
| `pooler.name` / `host` / `port` | none / required / `6432` | PgDog. |
| `pooler.admin_db` / `admin_user` | `pgdog_admin` | PgDog's admin database and user. |
| `pooler.enabled` | `true` | Whether the app manages and checks it. |

`logical`, `mesh`, `fenced` and `auto_failover` are written by the console.
Don't set them by hand.

## How the pieces fit

```
first start:  cluster.yaml ──seed──► cluster.db.enc   (needs HA_CONTROL_STORE_KEY)
              pgpass       ──seed──► secrets/pgpass   (copied once, 0600)

afterwards:   console / CLI ──edit──► cluster.db.enc
              Setup, rotation ─────► secrets/pgpass, secrets/pki, secrets/pgdog
              Credentials ─────────► secrets/id_rsa, secrets/onboarded/
```

The environment always wins over what is stored for `max_lag_bytes`,
`backup_dir`, `sslmode` and `root_cert`.
