# Prerequisites for the HA control plane

The app is built and tested. Two things must be in place before a
switch can be performed, and one is outstanding.

## 0. The console's credential

The management console is closed until a credential is configured in
the container's environment:

```
HA_CONTROL_UI_USERNAME=admin
HA_CONTROL_UI_PASSWORD=...        # or HA_CONTROL_UI_PASSWORD_HASH / _FILE
HA_CONTROL_UI_SESSION_SECRET=...  # so a restart does not sign everybody out
```

Without one, the management API answers `503` and refuses everything;
`/healthz` keeps working, so the container healthcheck still passes.
See `deploy/.env.example` for the full list.

## 1. The `ha_admin` role (done on the primary)

Applied to the primary. The standby needs the same role, but a standby
is read-only and cannot create roles - so the role must be applied to
the standby **while it is a primary**, i.e. right after it is promoted
and before it is ever demoted again.

The SQL is in `sql/create-admin-role.sql`.

Two things about this PostgreSQL 17.7 build that the SQL accounts for:

- **There is no `pg_promote` predefined role.** `pg_promote()` is
  executable only by the bootstrap superuser by default, so the role
  needs `GRANT EXECUTE ON FUNCTION pg_promote(boolean, integer)`.
- **There is no `pg_write_all_settings` predefined role.** It was
  proposed for PostgreSQL 17 but never implemented, so `ALTER SYSTEM`
  is a **superuser-only** operation and no role grants it. The app
  therefore writes `postgresql.auto.conf` over SSH and then calls
  `pg_reload_conf()`.

Verified on the primary:

```
ha_admin super=false createdb=true repl=true
  alter_system=true signal=true promote=true
```

The role is not a superuser.

## 2. The secrets file

`/etc/ha-control/pgpass`, in libpq's `.pgpass` format, mode 0600:

```
10.0.0.1:5432:*:ha_monitor:<password>
10.0.0.2:6544:*:ha_monitor:<password>
10.0.0.1:5432:*:ha_admin:<password>
10.0.0.2:6544:*:ha_admin:<password>
dbpool.example.com:6545:*:pgdog_admin:<password>
```

The app points libpq at it with `PGPASSFILE`, so no password is ever
passed on a command line (where it would show up in `ps`).

## 3. SSH to the primary - OUTSTANDING

**The switch is blocked until this is fixed.** The app refuses to
promote a new primary without being able to fence the old one, because
an unreachable primary might still be running and accepting writes.

The current state:

- The primary's SSH port (22) **is** open on the private VLAN from
  the standby host and from the app host.
- **No key we hold authenticates to it.** The keys on the standby host
  (`/root/.ssh/`) and the keys in the operator's key directory were all
  tried against `10.0.0.1` and against the public address
  `192.0.2.1`, as `root` and as `ubuntu`. None were accepted.

What is needed: install a public key in the primary's
`/root/.ssh/authorized_keys`, then copy the matching private key to
the app host and point the node's `ssh_key` at it.

### Where the app must run

The app needs to reach **both** nodes over SSH:

- the primary, to fence it (`systemctl stop postgresql`) and to write
  its `postgresql.auto.conf`;
- the standby, to write its `primary_conninfo` when the roles are
  reversed.

The standby is a Docker Swarm service
(`my-postgres-replica`), so fencing it means
`docker service update --replicas 0 <service>`, and the app must run
on a node in the swarm - **the app host**, where the Dokploy UI now lives.

SSH to the primary must therefore work **from the app host**, and the
private key must be present on the app host at the path in `cluster.yaml`
(`/root/.ssh/id_rsa`).

### Why the app runs on the app host and not the standby host

- the app host is where the Dokploy UI and the `dokploy` swarm service run,
  so the app can be deployed as a Dokploy compose alongside everything
  else.
- the app host can already reach both PostgreSQL nodes on the private VLAN:
  `10.0.0.1:5432` and `10.0.0.2:6544` are both open from there.
- the app host's SSH **to the standby** works via the `kick_deploy_key`
  that is already installed there for cross-node administration.

## 4. The other prerequisite for a clean role reversal

`wal_log_hints` is `off` and data checksums are `off` on both nodes.
Without either, `pg_rewind` cannot find the common divergence point,
so demoting the old primary means a **full 48 GB base backup** rather
than a rewind.

The app reports this on every `status` run, as a warning on every
switch plan, and in the console's Attention panel. A switch does not
turn the old primary back into a replica - it is left stopped and
read-only, and it has to be rebuilt from a base backup before it is
allowed to serve writes again.

Enabling `wal_log_hints` on the primary requires a restart of the
primary, which is a separate, deliberate operation - it is not
something the app does on its own.

## 5. Archiving

`archive_mode` is `off` on the primary and `archive_command` is
`(disabled)`. A switch is still safe without it (the standby streams
in real time), but WAL archiving is what makes a point-in-time
recovery possible after a mistake. Enabling it on both nodes is
recommended before relying on the switch procedure.
