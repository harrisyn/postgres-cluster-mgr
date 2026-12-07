-- The HA control plane's administration role.
--
-- Written for the exact PostgreSQL 17.7 build in production (vanilla
-- Ubuntu PGDG 17.7), which has two characteristics that shape this:
--
--   1. There is NO `pg_promote` predefined role. `pg_promote()` is
--      executable only by the bootstrap superuser by default, so an
--      explicit GRANT EXECUTE on the function is required.
--
--   2. There is NO `pg_write_all_settings` predefined role. It was
--      proposed for PostgreSQL 17 but never implemented, so ALTER
--      SYSTEM is a **superuser-only** operation on this build. There
--      is no role that grants it.
--
-- Consequence: the control plane writes postgresql.auto.conf over SSH
-- (it already needs SSH to fence a node) rather than through ALTER
-- SYSTEM. `pg_reload_conf()` then applies the change. The role still
-- needs to be able to reload the config, which any user can do.
--
-- The role is deliberately NOT a superuser. Everything a switch needs
-- is covered below, without the ability to read every password hash on
-- the server or write arbitrary files outside the data directory.
--
-- Run this on BOTH the primary and the standby. On the standby it must
-- be run while the node is a primary (a standby is read-only and
-- cannot create roles), so in practice it is applied to a node either
-- before it is demoted or right after it is promoted.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'serenity_ha_admin') THEN
        CREATE ROLE serenity_ha_admin LOGIN;
    END IF;
END
$$;

-- Promote a standby.
GRANT EXECUTE ON FUNCTION pg_promote(boolean, integer) TO serenity_ha_admin;

-- Quiesce the old primary: signal or terminate other backends.
GRANT pg_signal_backend TO serenity_ha_admin;

-- Read the cluster state (replication slots, pg_stat_replication, ...).
GRANT pg_monitor TO serenity_ha_admin;
GRANT pg_read_all_stats TO serenity_ha_admin;

-- Add a database to the replication set, and create a replication slot
-- for a new replica.
ALTER ROLE serenity_ha_admin CREATEDB REPLICATION;

-- Reload the configuration after the app has edited
-- postgresql.auto.conf over SSH.
GRANT EXECUTE ON FUNCTION pg_reload_conf() TO serenity_ha_admin;

-- Verify. Note: this build has no has_privs_of_role(), so use
-- pg_has_role() and has_function_privilege().
SELECT rolname,
       rolsuper,
       rolcreatedb,
       rolreplication,
       pg_has_role(rolname, 'pg_signal_backend', 'MEMBER')  AS can_signal,
       pg_has_role(rolname, 'pg_monitor', 'MEMBER')         AS can_monitor,
       has_function_privilege(rolname, 'pg_promote(boolean,integer)', 'EXECUTE')
                                                             AS can_promote
FROM pg_roles
WHERE rolname = 'serenity_ha_admin';

-- The pg_hba rule that lets the app's hosts in. The private VLAN
-- already has a rule for 10.1.0.0/16 and 10.1.1.0/24 with
-- scram-sha-256, so no change is needed there.
