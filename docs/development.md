# Development

## Repository layout

```
ha_control/              the application (Python 3.12, standard library + psql/ssh)
  api.py                 HTTP server: health, status API, console, jobs
  cli.py                 the ha-control command line
  auth.py                console sign-in, sessions, CSRF, lockout
  config.py              the topology model and validation
  store.py               the encrypted topology store (AES-256-GCM SQLite)
  secrets.py             the pgpass file, seeding
  sshkeys.py             the SSH credential store and shared key
  bootstrap.py           onboarding a server onto the shared key
  transport.py           SQL (psql) and SSH transports
  validate.py            allow-lists for anything that reaches a shell, a DSN or SQL
  onboarding.py          the Setup wizard (and `ha-control init`)
  provision.py           installing a PostgreSQL major on a server, hardened
  upgrade.py             adopting an existing server; the upgrade inside the setup
  liveup.py              major upgrades: checks, plans and state (the Upgrades page)
  liveup_sh.py           the shell those plans run on the server
  recreate.py            describing a container so that a newer one can replace it
  api_upgrade.py         the HTTP endpoints for upgrades
  versions.py            PostgreSQL release data, end-of-life dates
  pki.py                 the cluster CA and server certificates
  security.py            the audit; hardened roles and pg_hba
  ops.py                 inspection and the planned switch
  replication.py         fencing, repointing, rejoin (pg_rewind / reclone), in-sync checks
  replicas.py            removing replicas; checking a database reached them
  failover.py            emergency failover; the stray-primary guard
  autofail.py            opt-in automatic failover with witnesses
  logical.py             read copies (logical replication)
  pgdog.py               PgDog config, service and app logins
  mesh.py                the Tailscale network
  credentials.py         database credential inventory and rotation
  monitor.py             sampler, alert rules, webhook, Prometheus metrics
  serverstatus.py        per-server disk, memory, state and log tail
  settings.py            settings kept in the store (env wins), the bootstrap env list
  vault.py               secrets encrypted a second time inside the store
  serveraccess.py        first connection, key upload, service account, console commands
  api_access.py          the HTTP endpoints for server access and settings
  topology.py            the architecture tree the console draws
  discover.py            read-only discovery of a server's network and PostgreSQL
  static/                the console (plain JS/CSS, bundled fonts, no build step)
cluster.yaml             an example topology seed (CI checks that it is valid)
deploy/
  docker-compose.yml     the generic compose
  .env.example           the variables an operator sets
  examples/              other deployments (Traefik on Dokploy)
docs/                    configuration, operations, security, deployment, roadmap
tests/                   pytest suite
tools/                   a mock cluster for working on the console
sql/                     one-off scripts from the maintainers' own deployment
Dockerfile               python:3.12-slim + postgresql-client, openssh-client, sshpass
```

## Running it locally

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

export HA_CONTROL_CONFIG=$PWD/cluster.yaml
export HA_CONTROL_UI_PASSWORD=local-dev-password
python -m ha_control.api          # http://localhost:8080/
```

Without `HA_CONTROL_STORE` the topology is read from `cluster.yaml` and is
read-only in the console. Set `HA_CONTROL_STORE`, `HA_CONTROL_STORE_KEY`,
`HA_CONTROL_SSH_SECRET_DIR` and `HA_CONTROL_PGPASSFILE` to temporary paths
(and point `HA_CONTROL_CONFIG` at a path that doesn't exist) to try a fresh
install with an empty, editable store.

For the console against a simulated cluster, see
[operations.md](operations.md#trying-it-against-a-simulated-cluster).

## Tests

```bash
pip install -e ".[dev]"
python -m pytest
```

The suite covers the console's authentication boundary (every
management endpoint refuses an unauthenticated request, `/healthz`
does not), the switch plan and its blocked states, the configuration
model, and the shape of the SSH commands that reach a host. Most of it
does not need a PostgreSQL cluster: the transport layer is replaced with a
fake. `tests/test_integration_pg.py` runs against real local PostgreSQL
binaries when they are installed, and is skipped otherwise.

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

Major upgrades depend on what real servers and Docker do, which the suite does
not cover. After changing `liveup*.py` or `recreate.py`, run one of each by
hand: replace `transport.ssh_exec` with a function that runs the script in a
local shell (or in a Debian container with two versions from PGDG), keep a
client inserting rows all the time, and compare what it got confirmed with
what is there after the switch.

## Continuous integration

`.github/workflows/build-and-deploy.yml` builds the image on pull requests
(tagged `:pr`) and on pushes to `main` (`:latest` and `:<sha>`). On `main` it
also runs the deploy job described in
[deploy-examples.md](deploy-examples.md#example-traefik-on-dokploy-with-continuous-deployment).
