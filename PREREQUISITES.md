# Prerequisites for the HA control plane

The app is built and tested. Two things must be in place before a
switch can be performed, and one is outstanding.

## 1. The `serenity_ha_admin` role (done on the primary)

Applied to the primary. The standby needs the same role, but a standby
is read-only and cannot create roles - so the role must be applied to
the standby **while it is a primary**, i.e. right after it is promoted
and before it is ever demoted again.

The SQL is in `sql/02-ha-admin-role-final.sql`.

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
serenity_ha_admin super=false createdb=true repl=true
  alter_system=true signal=true promote=true
```

The role is not a superuser.

## 2. The secrets file

`/etc/ha-control/pgpass`, in libpq's `.pgpass` format, mode 0600:

```
10.1.0.3:5432:*:serenity_replica_ro:<password>
10.1.1.12:6544:*:serenity_replica_ro:<password>
10.1.0.3:5432:*:serenity_ha_admin:<password>
10.1.1.12:6544:*:serenity_ha_admin:<password>
dbpool.prod.serenity.health:6545:*:pgdog_admin:<password>
```

The app points libpq at it with `PGPASSFILE`, so no password is ever
passed on a command line (where it would show up in `ps`).

## 3. SSH to the primary - OUTSTANDING

**The switch is blocked until this is fixed.** The app refuses to
promote a new primary without being able to fence the old one, because
an unreachable primary might still be running and accepting writes.

The current state:

- The primary's SSH port (22) **is** open on the private VLAN from
  Dedi-2 and from Dedi-3.
- **No key we hold authenticates to it.** The keys on Dedi-2
  (`/root/.ssh/`) and the keys in the operator's key directory were all
  tried against `10.1.0.3` and against the public address
  `37.27.44.162`, as `root` and as `ubuntu`. None were accepted.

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
(`serenity-pg-replica-espvxv`), so fencing it means
`docker service update --replicas 0 <service>`, and the app must run
on a node in the swarm - **Dedi-3**, where the Dokploy UI now lives.

SSH to the primary must therefore work **from Dedi-3**, and the
private key must be present on Dedi-3 at the path in `cluster.yaml`
(`/root/.ssh/serenity_id_rsa`).

### Why the app runs on Dedi-3 and not Dedi-2

- Dedi-3 is where the Dokploy UI and the `dokploy` swarm service run,
  so the app can be deployed as a Dokploy compose alongside everything
  else.
- Dedi-3 can already reach both PostgreSQL nodes on the private VLAN:
  `10.1.0.3:5432` and `10.1.1.12:6544` are both open from there.
- Dedi-3's SSH **to the standby** works via the `kick_deploy_key`
  that is already installed there for cross-node administration.

## 4. The other prerequisite for a clean role reversal

`wal_log_hints` is `off` and data checksums are `off` on both nodes.
Without either, `pg_rewind` cannot find the common divergence point,
so demoting the old primary means a **full 48 GB base backup** rather
than a rewind.

The app reports this on every `status` run and as a warning on every
switch plan. Enabling `wal_log_hints` on the primary requires a
restart of the primary, which is a separate, deliberate operation - it
is not something the app does on its own.

## 5. Archiving

`archive_mode` is `off` on the primary and `archive_command` is
`(disabled)`. A switch is still safe without it (the standby streams
in real time), but WAL archiving is what makes a point-in-time
recovery possible after a mistake. Enabling it on both nodes is
recommended before relying on the switch procedure.
