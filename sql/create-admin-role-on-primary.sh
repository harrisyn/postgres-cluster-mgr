#!/bin/bash
# Create the HA control plane's admin role on the PRIMARY, using a
# superuser session that is already available.
#
# The role is NOT a superuser. It gets exactly what a switch needs:
#   pg_promote()          -> explicit GRANT EXECUTE (no pg_promote role
#                            exists on this PostgreSQL 17.7 build)
#   ALTER SYSTEM          -> pg_write_server_files (no
#                            pg_write_all_settings role exists here)
#   signal backends       -> pg_signal_backend
#   read cluster state    -> pg_monitor, pg_read_all_stats
#   CREATEDB, REPLICATION -> add a database / create a slot
set -uo pipefail
S=serenity-pg-replica-espvxv.1.klcj670n4cdzyu3bknyh2lr4x
CFG=/mountspaces/infra/pgdog/config/pgdog.toml
PRIMARY_HOST="${1:-10.1.0.3}"
PRIMARY_PORT="${2:-5432}"
NEW_PW="${3:-}"

if [ -z "$NEW_PW" ]; then
    echo "usage: $0 <primary_host> <primary_port> <new_password>"
    exit 1
fi

CPW=$(sudo awk '
    /^ *user *=/ { gsub(/.*= *"/, ""); gsub(/".*/, ""); cur = $0 }
    /^ *password *=/ && cur == "csl_dev" { gsub(/.*= *"/, ""); gsub(/".*/, ""); print; exit }
' "$CFG")
[ -n "$CPW" ] || { echo "could not read the csl_dev password"; exit 1; }

psql_primary() {
    sudo docker exec -e PGPASSWORD="$CPW" -i "$S" psql \
        -h "$PRIMARY_HOST" -p "$PRIMARY_PORT" -U csl_dev -d postgres "$@"
}

echo "=== 1. creating the role and granting the privileges ==="
psql_primary -v ON_ERROR_STOP=1 <<'EOSQL' 2>&1 \
  | grep -viE "^warning|detail|hint|collation|^NOTICE|^psql:" | sed 's/^/  /'
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'serenity_ha_admin') THEN
        CREATE ROLE serenity_ha_admin LOGIN;
    END IF;
END
$$;
GRANT EXECUTE ON FUNCTION pg_promote(boolean, integer) TO serenity_ha_admin;
GRANT pg_write_server_files TO serenity_ha_admin;
GRANT pg_signal_backend TO serenity_ha_admin;
GRANT pg_monitor TO serenity_ha_admin;
GRANT pg_read_all_stats TO serenity_ha_admin;
ALTER ROLE serenity_ha_admin CREATEDB REPLICATION;
EOSQL

echo
echo "=== 2. setting the password ==="
# The password is passed as a psql variable so it is not in the SQL text.
psql_primary -v ON_ERROR_STOP=1 --set=ha_pw="$NEW_PW" \
  -c "SELECT format('ALTER ROLE serenity_ha_admin PASSWORD %L', :'ha_pw') \gexec" 2>&1 \
  | grep -viE "^warning|detail|hint|collation|^NOTICE|^psql:" | sed 's/^/  /'

echo
echo "=== 3. verifying the privileges ==="
psql_primary -tA -c \
  "select rolname||' super='||rolsuper::text||' createdb='||rolcreatedb::text||' repl='||rolreplication::text||' alter_system='||pg_has_role(rolname,'pg_write_server_files','MEMBER')::text||' signal='||pg_has_role(rolname,'pg_signal_backend','MEMBER')::text||' promote='||has_function_privilege(rolname,'pg_promote(boolean,integer)','EXECUTE')::text from pg_roles where rolname='serenity_ha_admin';" 2>&1 \
  | grep -viE "^warning|detail|hint|collation" | tr -d '\r' | sed 's/^/  /'

echo
echo "=== 4. testing the new role against the PRIMARY ==="
sudo docker exec -e PGPASSWORD="$NEW_PW" -i "$S" psql \
  -h "$PRIMARY_HOST" -p "$PRIMARY_PORT" -U serenity_ha_admin -d postgres -tAc \
  "select current_user||' connected, in_recovery='||pg_is_in_recovery();" 2>&1 \
  | grep -viE "^warning|detail|hint|collation" | tr -d '\r' | sed 's/^/  /'

echo
echo "=== 5. testing ALTER SYSTEM with the new role (then reverting) ==="
sudo docker exec -e PGPASSWORD="$NEW_PW" -i "$S" psql \
  -h "$PRIMARY_HOST" -p "$PRIMARY_PORT" -U serenity_ha_admin -d postgres -tAc \
  "ALTER SYSTEM SET application_name = 'ha-control-selftest'; SELECT pg_reload_conf();" 2>&1 \
  | grep -viE "^warning|detail|hint|collation" | tr -d '\r' | sed 's/^/  alter system: /'
psql_primary -tA -c "ALTER SYSTEM RESET application_name; SELECT pg_reload_conf();" 2>&1 \
  | grep -viE "^warning|detail|hint|collation" | tr -d '\r' | sed 's/^/  reverted: /'
