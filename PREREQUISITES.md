# Prerequisites

What has to be true before HA Control can manage your servers, and how to
check each item. The [README](README.md) walks through the setup itself.

## The control-plane host

- Linux with Docker Engine and the Compose v2 plugin (`docker compose version`).
- About 256 MB of RAM and a little disk for the three volumes.
- Network reach to **every** database server on SSH (22) and on each
  PostgreSQL port, and to the PgDog host on SSH.
- Optional: outbound HTTPS to `www.postgresql.org`, for current release and
  end-of-life data. Without it a built-in snapshot is used.
- A TLS reverse proxy (Caddy, nginx, Traefik) if the console is reached over
  any network you don't fully trust.

It doesn't have to be a database server, and it shouldn't be the primary.
If it were, losing that server would take out both the database and the
tool you'd use to fail over.

Check from the control-plane host:

```bash
nc -zv 10.0.0.11 22
nc -zv 10.0.0.11 5432
```

## Database servers

### Servers HA Control installs PostgreSQL on

These are new clusters, new replicas and read copies.

| Requirement | Why | Check |
| --- | --- | --- |
| A current Debian or Ubuntu release | it uses the PGDG apt packages and the Debian cluster layout (`pg_createcluster`, `pg_upgradecluster`) | `. /etc/os-release; echo $ID $VERSION_CODENAME` |
| SSH as root, or as a login with sudo, by password or key, for the first connection | it installs the shared key (recommended: for a dedicated `ha-control` account with passwordless sudo), then uses only that | `ssh you@10.0.0.11 sudo -v` |
| systemd | units are enabled, stopped and started | `systemctl --version` |
| Outbound HTTPS to `apt.postgresql.org` and `www.postgresql.org` | packages, and the signing key (checked against a pinned fingerprint) | `curl -sI https://apt.postgresql.org` |
| Free port(s) for PostgreSQL | 5432, or what you choose; a same-server replica needs another one | `ss -ltn` |
| Disk for a full copy of the primary | replicas are full physical copies | `df -h /var/lib/postgresql` |

Supported PostgreSQL majors to install: **15, 16, 17, 18 and 19**.

### An existing database you adopt

| Requirement | Why |
| --- | --- |
| A login the control plane can use from its host, with its password in the pgpass seed | to detect the version and harden it. A superuser is simplest. After Setup the control plane uses its own `ha_monitor` / `ha_admin` roles. |
| `pg_hba.conf` lets that login in from the control-plane host | so it can connect at all. Setup then replaces `pg_hba.conf` with a `hostssl`-only one (the old one is backed up). |
| SSH as root, or a login with sudo, to its server | to harden, fence and rejoin |
| A host install on Debian/Ubuntu, if you want it hardened, upgraded or cloned | the provisioning steps use the Debian layout |

A primary running in **Docker** or **Docker Swarm** can be adopted too. It
is monitored, switched and fenced (a container is stopped with its restart
policy turned off, a Swarm service is scaled to 0) but not hardened, and
replicas can't be cloned from it. For Swarm, the node's host must be a Swarm
manager.

### A clean role reversal: `wal_log_hints` or data checksums

`pg_rewind`, which turns an old primary back into a replica cheaply, needs
`wal_log_hints = on` or data checksums. Clusters HA Control installs have
both. On an adopted cluster, Setup turns `wal_log_hints` on, which needs a
restart. Without either, rejoining an old primary means a full fresh copy.

```sql
SHOW wal_log_hints;  SHOW data_checksums;
```

### Recommended: WAL archiving and backups

A switchover or failover doesn't replace backups. Point-in-time recovery
after a mistake needs WAL archiving (pgBackRest, WAL-G or similar). HA
Control doesn't configure that yet (see the [roadmap](docs/ROADMAP.md)).

## Network between the servers

| From | To | Port | For |
| --- | --- | --- | --- |
| control plane | every database server | 22 | SSH |
| control plane | every database server | PostgreSQL port | monitoring, promote, audit |
| control plane | PgDog host | 22, PgDog port | deploy, status |
| each replica / read copy | primary | PostgreSQL port | streaming and logical replication, `pg_rewind` |
| PgDog | every database server | PostgreSQL port | pooled connections |
| applications | PgDog | PgDog port (e.g. 6432) | your app traffic |

If the servers can only reach each other over the internet, use the
optional Tailscale network (below) rather than opening PostgreSQL to the
world. `pg_hba.conf` only admits the addresses you list in Setup, over TLS,
with `scram-sha-256`.

## PgDog host (optional)

- Docker and systemd (`docker version`, `systemctl --version`).
- Able to pull the PgDog image you pin (from `ghcr.io` by default).
- If it isn't one of the database servers: root SSH with a key you mount
  into the control-plane container and name in `HA_CONTROL_SSH_KEY`.

## Tailscale (optional)

- A Tailscale account and tailnet.
- A **reusable, pre-approved** auth key, tagged (default `tag:ha-control`).
- A tailnet policy that lets that tag reach itself on the PostgreSQL ports.
- Outbound HTTPS from each server to `pkgs.tailscale.com`.

## Secrets you will generate

| Secret | How | Where it goes |
| --- | --- | --- |
| Console password | `openssl rand -base64 24` | `HA_CONTROL_UI_PASSWORD` (or a hash or file) |
| Store key | `openssl rand -base64 32` | `HA_CONTROL_STORE_KEY`, **plus a copy in your password manager** |
| Webhook secret (optional) | `openssl rand -hex 32` | Settings → Monitoring, and your receiver |
| Metrics token (optional) | `openssl rand -hex 32` | Settings → Monitoring, and your Prometheus |

Everything else (the SSH key, the session key, the CA, role and PgDog
passwords) is generated by HA Control and kept in the secrets volume or the
encrypted store.

## Setting up roles by hand (optional)

Setup creates the control plane's roles for you. If you would rather manage
roles yourself on an existing cluster, `ha-control security roles-sql`
prints idempotent SQL for `ha_monitor`, `ha_admin` and `replicator`, with no
passwords in it. `sql/create-admin-role.sql` is a commented reference for
the `ha_admin` grants. Note that `pg_promote()` needs an explicit `GRANT
EXECUTE`, and `ALTER SYSTEM` is superuser-only, which is why configuration
is written over SSH.
