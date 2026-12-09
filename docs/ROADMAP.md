# Roadmap

Where ha-control is going, as a series of reviewable pull requests.
Each one is a single coherent slice that can be merged on its own and
leaves `main` deployable. A merge to `main` redeploys the live console,
so nothing here changes default behaviour on a running cluster without
saying so in its PR.

## The goal

One tool that takes an operator from a set of bare Linux hosts to a
secure, replicated PostgreSQL cluster behind PgDog, and then keeps it
healthy: it shows what is happening, grows the cluster, and moves the
primary without ever producing two of them.

## What we borrow, and from whom

| Idea | Taken from | Where it lands |
|---|---|---|
| PGDG packages, pinned major version, hardened defaults | autobase (postgresql_cluster) | PR 3 |
| Dedicated `replicator` role, `hostssl ... scram-sha-256` only | PostgreSQL docs, autobase | PR 2 |
| Internal CA, `sslmode=verify-full` from every client | Patroni / autobase TLS guides | PR 2 |
| `pg_basebackup -R -S` with a slot per replica | repmgr `standby clone` | PR 1, PR 5 |
| `pg_rewind` to turn the old primary into a replica | Patroni, repmgr `node rejoin` | PR 7 |
| A monitor that holds the state machine, never two primaries | pg_auto_failover | PR 8 |
| Leader lease + fencing before promotion, watchdog | Patroni (DCS lock, watchdog) | PR 8 |
| Witness so a two-node cluster can still decide | repmgr witness, pg_auto_failover monitor | PR 8 |
| `role = "auto"` backends, `tls_verify = "verify_full"` | PgDog docs | PR 4 |
| Prometheus metrics, alert rules | postgres_exporter, PgDog OpenMetrics | PR 6 |

## The pull requests

1. ✅ **Close the injection paths and fix the add-replica clone.** (#2)
   Every value that reaches a shell, a DSN or SQL is validated where
   it enters (YAML, store, API, CLI); ssh gets `--` before the
   destination; the add-replica clone runs as `postgres` and lets
   `pg_basebackup -R -S` write the standby config instead of a
   hand-written (and malformed) `postgresql.auto.conf`; `add-database`
   stops trying to `CREATE DATABASE` on a read-only replica.
2. ✅ **TLS and roles everywhere.** (#3: TLS policy, CA, audit, generated roles and pg_hba) A per-cluster internal CA (or a
   supplied one), certificates per node, `sslmode` configurable with
   `verify-full` as the default for new clusters and a loud attention
   item on clusters still on `prefer`; a dedicated `replicator` role
   with `REPLICATION` only; a generated, hardened `pg_hba.conf`
   (`hostssl` + `scram-sha-256`, explicit CIDRs, no `trust`).
3. ✅ **Install PostgreSQL.** (#4) (`ha-control provision`) `ha-control provision --version 17` over
   SSH: PGDG repo with a pinned signing key, the chosen major version,
   `initdb --data-checksums`, `wal_log_hints = on`,
   `password_encryption = scram-sha-256`, TLS from PR 2, idempotent so
   it can be re-run. Debian/Ubuntu first, RHEL-family next.
4. ✅ **Install and configure PgDog.** (#4) (`ha-control pgdog`) Generate `pgdog.toml` and
   `users.toml` from the topology (`role = "auto"`, `tls_verify =
   "verify_full"`, `tls_client_required = true`), install as a systemd
   unit running as its own user, secrets in 0600 files, reload on
   topology change, verify routing through the admin database.
5. ✅ **Adopt an existing database, or upgrade it.** (#4) (`ha-control adopt`, `ha-control upgrade`) (Requested
   2026-12-08.) Connect to an existing primary, detect its version and
   how far it is behind the latest release, then either:
   - **maintain** it: every new node is provisioned with that same
     major version; or
   - **upgrade side by side**: install the newer major on a spare port
     on the same host, run `pg_upgrade --check`, then move the data
     with `pg_upgrade` in copy/clone mode (not link mode, so the old
     data directory stays intact and is the rollback), carry over
     roles, `pg_hba`, TLS and settings, verify, and only then stop the
     old instance and swap the ports. Rollback until the old cluster is
     dropped is: stop the new one, swap the ports back, start the old
     one. Logical replication as the low-downtime alternative for large
     databases.
6. ✅ **Guided onboarding.** (#4) (Setup view, `ha-control init`; replicas are now cloned by `provision` itself) A first-run wizard in the console (and
   `ha-control init` in the terminal): hosts, SSH bootstrap, version,
   pooler, then a plan with every step, a typed confirmation, and a
   live job log. Its first question is whether a primary already
   exists (item 5). Ends on a green cluster or a precise "stopped at step
   N, here is the state".
7. ✅ **Monitoring and alerting.** (sampler, rules, signed webhook, `/metrics`; email and a persisted history are follow-ups) `/metrics` (Prometheus), a status
   history so lag and health have a trend, alert rules (primary down,
   lag over threshold, slot retaining too much WAL, disk, certificate
   expiry, no backup), and notifications to a webhook / email.
8. ✅ **Expand and rejoin.** (add a replica on another server or the
   same one, re-applied to PgDog; fencing that stops one cluster and
   sets manual start; the switch repoints over verify-full on slots and
   saves the new primary; `rejoin` with `pg_rewind` or a kept-aside
   reclone; `sync-check`. Removing a node cleanly is still to do.) Add a
   node end to end (provision, clone, register in the store and in
   PgDog); remove a node cleanly (slot, pooler, store); `rejoin` the old
   primary with `pg_rewind` after a switchover instead of leaving it
   stopped.
9. **Automatic failover, opt-in.** A monitor with a witness and a
   lease: only promotes when a quorum agrees the primary is gone *and*
   it has been fenced (or its lease has expired), picks the most
   advanced eligible replica, and records every decision. Off by
   default; the manual switch stays the primary path.
10. **Durable audit and backups.** Audit log in the encrypted store so
   it survives restarts; pgBackRest integration with a restore test.

## Since the December 2026 audit

- Credentials page: every login by fingerprint, one-step rotation of
  the control-plane roles, app logins for PgDog. Done.
- Private network: Tailscale between the servers, with server-to-server
  traffic moved onto it and pg_hba/certificates following. Done.
- Still open: remove a node cleanly, synchronous replication as an
  option, monitoring rules for read copies.

## Security rules that every PR keeps

- No plaintext secret in a file in the repo, a log line, a URL, an
  argv, or a response to the browser. The one exception is a newly
  generated app-login password, which goes once, in the response to the
  request that made it, to the operator who asked for it (no-store).
- TLS on every connection the tool makes or configures; certificate
  verification on by default for anything new.
- `scram-sha-256` only; no `trust`, no `md5`.
- Least privilege: monitoring, administration and replication are
  three roles, and only the one an operation needs is used.
- Every input that reaches a shell, a DSN or SQL is validated against
  an allow-list and quoted (`ha_control/validate.py`).
- Destructive operations are a plan first, then a typed confirmation.
