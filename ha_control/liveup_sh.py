"""The shell that `liveup` runs on the database server.

Two PostgreSQL instances are involved: the one in use ("old") and the
one being made next to it ("new"). Where they run differs (Debian
clusters on the host, or containers), so the first lines of every script
define the same handful of functions for either, and everything after
them is written once:

    oldsh / newsh  run a shell line as postgres where that instance lives
    oldp  / newp   psql on it (stdin or arguments); oldq / newq one query
    dumpold        a tool of the NEW version, connected to the old one
    toolnew        a tool of the new version, connected to the new one

Values only ever arrive as quoted assignments at the top or on stdin.
Nothing here deletes a folder by path: PostgreSQL's and Docker's own
commands remove what they made, and a folder of yours is left to you.
"""
from __future__ import annotations

import shlex

COMMON = r"""
case "$D" in /*/*) ;; *) echo 'no folder to work in' >&2; exit 5 ;; esac
say() { printf '%s\n' "$*" > "$D/progress"; printf '%s\n' "$*"; }
die() { printf '%s\n' "$*" >&2; exit 5; }
oldq() { oldp "$1" -c "$2" </dev/null; }
newq() { newp "$1" -c "$2" </dev/null; }
forget() { for f in pw inspect.json service.json stage.json final.json globals.sql conninfo tls.ssl_key_file; do [ ! -f "$D/$f" ] || : > "$D/$f"; done; }
MDB=template1
"""

HOST = r"""
OB=/usr/lib/postgresql/$OLD/bin; NB=/usr/lib/postgresql/$NEW/bin
OETC=/etc/postgresql/$OLD/$NAME; NETC=/etc/postgresql/$NEW/$NAME
oldsh() { s=$1; shift; runuser -u postgres -- sh -c "$s" sh "$@"; }
newsh() { s=$1; shift; runuser -u postgres -- sh -c "$s" sh "$@"; }
oldp() { d=$1; shift; runuser -u postgres -- "$OB/psql" -X -q -At -v ON_ERROR_STOP=1 -U "$SU" -p "$OLDP" -d "$d" "$@"; }
newp() { d=$1; shift; runuser -u postgres -- "$NB/psql" -X -q -At -v ON_ERROR_STOP=1 -U "$SU" -p "$NEWP" -d "$d" "$@"; }
dumpold() { tool=$1; shift; runuser -u postgres -- "$NB/$tool" -U "$SU" -p "$OLDP" "$@"; }
toolnew() { tool=$1; shift; runuser -u postgres -- "$NB/$tool" -U "$SU" -p "$NEWP" "$@"; }
unit() {  # start|stop|restart major
  if [ -d /run/systemd/system ]; then systemctl "$1" "postgresql@$2-$NAME"
  elif [ "$1" = stop ]; then pg_ctlcluster "$2" "$NAME" stop -m fast
  elif [ "$1" = restart ]; then pg_ctlcluster "$2" "$NAME" restart -m fast
  else pg_ctlcluster "$2" "$NAME" start; fi
}
up() { pg_ctlcluster "$1" "$NAME" status >/dev/null 2>&1; }
set_port() {  # major port: a drop-in read later must not win over it
  for f in /etc/postgresql/"$1"/"$NAME"/conf.d/*.conf; do
    if [ -f "$f" ]; then sed -i -E "s/^[[:space:]]*port[[:space:]]*=.*/port = $2/" "$f"; fi
  done
  pg_conftool "$1" "$NAME" set port "$2"
}
start_mode() {  # major auto|manual
  echo "$2" > "/etc/postgresql/$1/$NAME/start.conf"
  if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    if [ "$2" = auto ]; then systemctl enable --quiet "postgresql@$1-$NAME" 2>/dev/null || true; fi
  fi
}
why() { tail -n 40 "/var/log/postgresql/postgresql-$1-$NAME.log" 2>/dev/null | grep -E 'FATAL|ERROR|PANIC' | tail -n 2 || true; }
"""

DOCKER = r"""
OC=$(old_container)
inpsql='PGPASSWORD="${POSTGRES_PASSWORD:-}" exec psql -X -q -At -v ON_ERROR_STOP=1 "$@"'
oldsh() { s=$1; shift; docker exec -i -u postgres "$OC" sh -c "$s" sh "$@"; }
newsh() { s=$1; shift; docker exec -i -u postgres "$STAGE" sh -c "$s" sh "$@"; }
oldp() { d=$1; shift; docker exec -i -u postgres "$OC" sh -c "$inpsql" sh -U "$SU" -p "$OLDP" -d "$d" "$@"; }
newp() { d=$1; shift; docker exec -i -u postgres "$STAGE" sh -c "$inpsql" sh -U "$SU" -p "$NEWP" -d "$d" "$@"; }
dumpold() { tool=$1; shift; docker exec -i -u postgres "$STAGE" sh -c 'PGPASSFILE=/tmp/.ha-upgrade exec "$@"' sh "$tool" -h 127.0.0.1 -U ha_upgrade -p "$OLDP" "$@"; }
toolnew() { tool=$1; shift; docker exec -i -u postgres "$STAGE" "$tool" -U "$SU" -p "$NEWP" "$@"; }
api() {  # method path body-file
  curl -sS --fail-with-body --unix-socket /var/run/docker.sock -X "$1" \
    -H 'Content-Type: application/json' --data-binary @"$3" "http://docker$2"; }
ready() {  # container port seconds
  for i in $(seq 1 $(($3 * 4))); do
    # The first start of the image runs a private server on the socket
    # only, so ask over TCP.
    if docker exec "$1" pg_isready -q -h 127.0.0.1 -p "$2" 2>/dev/null; then return 0; fi
    [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = true ] || return 1
    sleep 0.25
  done; return 1; }
why() { docker logs --tail 40 "$1" 2>&1 | grep -E 'FATAL|ERROR|PANIC|Error' | tail -n 2 || true; }
"""

# Our own lines go first in the old pg_hba.conf, between markers, and are
# taken out again when the upgrade is over or called off.
HBA = r"""
hba_block() {  # stdin: the lines to put first (none removes the block)
  H=$(cat "$D/hba.path")
  oldsh 'cat "$1"' "$H" </dev/null | sed '/^# ha-control upgrade begin$/,/^# ha-control upgrade end$/d' > "$D/hba.rest"
  [ -s "$D/hba.rest" ] || die "could not read $H"
  b=$(cat)
  { [ -z "$b" ] || printf '# ha-control upgrade begin\n%s\n# ha-control upgrade end\n' "$b"
    cat "$D/hba.rest"; } | oldsh 'cat > "$1"' "$H"
}
OURS="local all ha_upgrade scram-sha-256
host all ha_upgrade 127.0.0.1/32 scram-sha-256"
freeze() {
  oldq "$MDB" 'ALTER SYSTEM SET default_transaction_read_only = on'
  if [ "$HBA_RW" = 1 ]; then printf '%s\nhost all all all reject\n' "$OURS" | hba_block; fi
  oldq "$MDB" 'SELECT pg_reload_conf()' >/dev/null
  quiet=0
  for i in $(seq 1 100); do
    left=$(oldq "$MDB" "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE backend_type = 'client backend' AND pid <> pg_backend_pid() AND usename IS DISTINCT FROM 'ha_upgrade'")
    if [ "$left" = 0 ]; then quiet=$((quiet + 1)); else quiet=0; fi
    [ "$quiet" -lt 2 ] || break
    sleep 0.1
  done
  [ "$(oldq "$MDB" 'SHOW default_transaction_read_only')" = on ] || die "the old database did not turn read-only"
}
thaw() {
  oldq "$MDB" 'ALTER SYSTEM RESET default_transaction_read_only'
  if [ "$HBA_RW" = 1 ]; then printf '%s' "${1-$OURS}" | hba_block; fi
  oldq "$MDB" 'SELECT pg_reload_conf()' >/dev/null
}
"""

# Tables whose rows are copied: ordinary, permanent ones, without what an
# extension fills in for itself.
TABLES = r"""
  c.relkind = 'r' AND c.relpersistence = 'p'
  AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_(toast|temp)'
  AND (NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')
       OR c.oid IN (SELECT unnest(extconfig) FROM pg_extension))"""
NO_KEY = r"""
  (c.relreplident = 'n' OR (c.relreplident = 'd' AND NOT EXISTS (
     SELECT 1 FROM pg_index i WHERE i.indrelid = c.oid AND i.indisprimary AND i.indisvalid)))"""

# What the structure is made of, by name, and (for old against old) a
# fingerprint of each definition.
NAMES_SQL = r"""
SET search_path = pg_catalog;
WITH ext AS (SELECT classid, objid FROM pg_depend WHERE deptype = 'e'),
 ns AS (SELECT oid, nspname FROM pg_namespace WHERE nspname !~ '^pg_' AND nspname <> 'information_schema'),
 rel AS (SELECT c.* FROM pg_class c JOIN ns ON ns.oid = c.relnamespace
         WHERE NOT EXISTS (SELECT 1 FROM ext WHERE classid = 'pg_class'::regclass AND objid = c.oid)),
 fn AS (SELECT p.oid, p.prosrc FROM pg_proc p JOIN ns ON ns.oid = p.pronamespace
        WHERE NOT EXISTS (SELECT 1 FROM ext WHERE classid = 'pg_proc'::regclass AND objid = p.oid))
SELECT 'schema ' || nspname FROM ns
UNION ALL SELECT 'relation ' || relkind::text || ' ' || oid::regclass FROM rel WHERE relkind IN ('r','p','v','m','S','f')
UNION ALL SELECT 'column ' || a.attrelid::regclass || '.' || a.attname || ' ' || format_type(a.atttypid, a.atttypmod)
  FROM pg_attribute a JOIN rel ON rel.oid = a.attrelid WHERE a.attnum > 0 AND NOT a.attisdropped AND rel.relkind IN ('r','p')
UNION ALL SELECT 'index ' || i.indexrelid::regclass FROM pg_index i JOIN rel ON rel.oid = i.indrelid WHERE i.indisvalid
UNION ALL SELECT 'constraint ' || k.contype::text || ' ' || k.conname || ' on ' || k.conrelid::regclass
  FROM pg_constraint k JOIN rel ON rel.oid = k.conrelid WHERE k.contype IN ('p','u','f','c','x')
UNION ALL SELECT 'trigger ' || g.tgname || ' on ' || g.tgrelid::regclass FROM pg_trigger g JOIN rel ON rel.oid = g.tgrelid WHERE NOT g.tgisinternal
UNION ALL SELECT 'function ' || oid::regprocedure FROM fn
UNION ALL SELECT 'extension ' || extname FROM pg_extension
"""
BODIES_SQL = NAMES_SQL + r"""
UNION ALL SELECT 'body ' || oid::regprocedure || ' ' || md5(coalesce(prosrc, '')) FROM fn
UNION ALL SELECT 'view ' || oid::regclass || ' ' || md5(pg_get_viewdef(oid)) FROM rel WHERE relkind IN ('v','m')
UNION ALL SELECT 'default ' || d.adrelid::regclass || '.' || d.adnum || ' ' || md5(pg_get_expr(d.adbin, d.adrelid)) FROM pg_attrdef d JOIN rel ON rel.oid = d.adrelid
"""

SHAPE = ("NAMES=" + shlex.quote(NAMES_SQL) + "\nBODIES=" + shlex.quote(BODIES_SQL) + r"""
shape() {  # old|new sql
  for db in $DBS; do printf '%s\n' "$2" | "$1"p "$db" -f - | sed "s/^/$db: /"; done | LC_ALL=C sort; }
same_shape() {  # the names on both sides
  shape old "$NAMES" > "$D/names.old"; shape new "$NAMES" > "$D/names.new"
  [ -s "$D/names.old" ] || die "the structure of the old database could not be read"
  compare_names; }
compare_names() {
  diff "$D/names.old" "$D/names.new" > "$D/names.diff" || die "the structure did not come across completely: $(grep '^[<>]' "$D/names.diff" | head -n 3 | paste -sd';')"; }
""")

# Not carried over: where things are, who follows whom, and what belongs
# to the old copy only.
SKIP = ("data_directory", "config_file", "hba_file", "ident_file", "external_pid_file",
        "port", "cluster_name", "unix_socket_directories", "stats_temp_directory",
        "primary_conninfo", "primary_slot_name", "restore_command", "promote_trigger_file",
        "synchronous_standby_names", "archive_mode", "archive_command", "archive_library",
        "archive_cleanup_command", "recovery_end_command", "default_transaction_read_only",
        "ssl_cert_file", "ssl_key_file", "ssl_ca_file", "ssl_crl_file")
PORT_SQL = ("SELECT name || ' = ''' || replace(replace(setting, '\\', '\\\\'), '''', '''''') || '''' "
            "FROM pg_settings WHERE source = 'configuration file' AND name !~ '^recovery_target' "
            "AND name NOT IN (" + ", ".join(f"'{x}'" for x in SKIP) + ") ORDER BY name")

BACKUP = r"""
oldq "$MDB" 'SHOW hba_file' > "$D/hba.path"
for k in hba_file ident_file config_file; do
  oldsh 'cat "$1"' "$(oldq "$MDB" "SHOW $k")" </dev/null > "$D/$k" 2>/dev/null || true
done
sed -i '/^# ha-control upgrade begin$/,/^# ha-control upgrade end$/d' "$D/hba_file"
[ -s "$D/hba_file" ] || die "could not read the access rules (pg_hba.conf) of the old database"
data=$(oldq "$MDB" 'SHOW data_directory')
oldsh 'cat "$1/postgresql.auto.conf"' "$data" </dev/null > "$D/postgresql.auto.conf" 2>/dev/null || true
oldp "$MDB" --csv -c 'SELECT name, setting, unit, source, sourcefile FROM pg_settings ORDER BY 1' </dev/null > "$D/settings.csv"
if [ "$RT" = host ]; then
  cp -a "$OETC" "$D/etc"
else
  docker inspect "$OC" > "$D/inspect.json"
  if [ "$RT" = swarm ]; then docker service inspect "$SVC" > "$D/service.json"; fi
fi
echo "saved in $D"
"""
MAKE_DIR = 'mkdir -p "$D"; chmod 700 "$D"\n'

ACCESS = r"""
IFS= read -r pw; IFS= read -r verifier
printf %s "$pw" > "$D/pw"
printf '%s\n' "SET log_statement = 'none'; SET password_encryption = 'scram-sha-256';
DO \$\$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ha_upgrade') THEN CREATE ROLE ha_upgrade; END IF; END \$\$;
ALTER ROLE ha_upgrade LOGIN SUPERUSER REPLICATION PASSWORD '$verifier';" | oldp "$MDB" -f -
if [ "$HBA_RW" = 1 ]; then printf '%s' "$OURS" | hba_block; fi
oldq "$MDB" 'SELECT pg_reload_conf()' >/dev/null
echo "made, and only usable from this server itself"
"""

NEW_HOST = r"""
if pg_lsclusters -h "$NEW" "$NAME" 2>/dev/null | grep -q .; then
  die "there is already a PostgreSQL $NEW called $NAME on this server. Remove it first (pg_dropcluster), or finish the upgrade it belongs to"; fi
data=$(oldq "$MDB" 'SHOW data_directory')
case "$data" in
  /var/lib/postgresql/$OLD/$NAME) nd=/var/lib/postgresql/$NEW/$NAME ;;
  */$OLD/*) nd=${data%%/$OLD/*}/$NEW/${data#*/$OLD/} ;;
  *) nd=$data-pg$NEW ;;
esac
[ ! -e "$nd" ] || [ -z "$(ls -A "$nd")" ] || die "the folder $nd is not empty"
NEWP=
for p in $(seq 5433 5480); do
  if pg_lsclusters -h | awk '{print $3}' | grep -qx "$p"; then continue; fi
  if (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then continue; fi
  NEWP=$p; break
done
[ -n "$NEWP" ] || die "no free port between 5433 and 5480"
opt=--data-checksums
if [ "$METHOD" = pause ] && [ "$(oldq "$MDB" 'SHOW data_checksums')" = off ]; then
  opt=; [ "$NEW" -lt 18 ] || opt=--no-data-checksums; fi
of() { oldq "$MDB" "SELECT $1 FROM pg_database WHERE datname = 'template1'"; }
wal=$(oldq "$MDB" "SELECT setting::bigint / 1048576 FROM pg_settings WHERE name = 'wal_segment_size'")
: > "$D/created"
pg_createcluster -d "$nd" -p "$NEWP" "$NEW" "$NAME" -- --encoding "$(of 'pg_encoding_to_char(encoding)')" \
  --lc-collate "$(of datcollate)" --lc-ctype "$(of datctype)" --wal-segsize "$wal" \
  --auth-local=peer --auth-host=scram-sha-256 $opt >/dev/null
unit start "$NEW"
echo "newport=$NEWP"
echo "newdata=$nd"
"""

NEW_DOCKER = r"""
cat > "$D/stage.json"
if docker inspect "$STAGE" >/dev/null 2>&1; then die "there is already a container called $STAGE; remove it first"; fi
if [ -n "$BIND" ]; then
  [ ! -e "$BIND" ] || [ -z "$(ls -A "$BIND")" ] || die "the folder $BIND is not empty. If it is left from an earlier try, delete it first"
  mkdir -p "$BIND"
else
  if docker volume inspect "$VOL" >/dev/null 2>&1; then
    die "there is already a volume called $VOL. If it is left from an earlier try, remove it first: docker volume rm $VOL"; fi
  docker volume create "$VOL" >/dev/null
fi
: > "$D/created"
api POST "/containers/create?name=$STAGE" "$D/stage.json" >/dev/null || die "Docker did not accept the new container"
docker start "$STAGE" >/dev/null
ready "$STAGE" "$NEWP" 180 || die "the new container did not start: $(why "$STAGE")"
{ printf '127.0.0.1:*:*:ha_upgrade:'; cat "$D/pw"; echo; } | newsh 'umask 077; cat > /tmp/.ha-upgrade'
dumpold psql -X -At -d "$MDB" -c 'SELECT 1' </dev/null >/dev/null || die "the new container can not log in to the old one"
echo "newport=$NEWP"
echo "newdata=$(newq "$MDB" 'SHOW data_directory')"
"""

SETTINGS = r"""
newq "$MDB" "SELECT name FROM pg_settings WHERE context <> 'internal'" > "$D/known"
oldq "$MDB" "$PORT_SQL" > "$D/ported.all"
awk -F' = ' 'NR==FNR {k[$1]=1; next} ($1 in k) || index($1, ".")' "$D/known" "$D/ported.all" > "$D/ported.conf"
awk -F' = ' 'NR==FNR {k[$1]=1; next} !($1 in k) && !index($1, ".") {print $1}' "$D/known" "$D/ported.all" > "$D/dropped"
od=$(oldq "$MDB" 'SHOW data_directory'); nd=$(newq "$MDB" 'SHOW data_directory')
if [ "$(oldq "$MDB" 'SHOW ssl')" = on ]; then
  for k in ssl_cert_file ssl_key_file ssl_ca_file ssl_crl_file; do
    f=$(oldq "$MDB" "SELECT setting FROM pg_settings WHERE name = '$k' AND source <> 'command line'")
    [ -n "$f" ] || continue
    case "$f" in /*) abs=$f ;; *) abs=$od/$f ;; esac
    case "$abs" in "$od"/*)
      f=${abs##*/}
      oldsh 'cat "$1"' "$abs" </dev/null | newsh 'umask 077; cat > "$1"' "$nd/$f" ;; esac
    printf "%s = '%s'\n" "$k" "$f" >> "$D/ported.conf"
  done
fi
if [ "$RT" = host ]; then
  install -d -m 0755 -o postgres -g postgres "$NETC/conf.d"
  grep -Eq "^[[:space:]]*include_dir[[:space:]]*=[[:space:]]*'conf.d'" "$NETC/postgresql.conf" || echo "include_dir = 'conf.d'" >> "$NETC/postgresql.conf"
  { echo "# Carried over from PostgreSQL $OLD by ha-control."; cat "$D/ported.conf"; } > "$NETC/conf.d/05-ha-upgraded.conf"
  { echo "# Only while the copy is being made; emptied at the switch."; printf '%s\n' "$STAGING"; } > "$NETC/conf.d/99-ha-staging.conf"
  chown postgres:postgres "$NETC"/conf.d/*-ha-*.conf; chmod 0640 "$NETC"/conf.d/*-ha-*.conf
  unit restart "$NEW" || die "PostgreSQL $NEW does not start with the settings of the old one: $(why "$NEW")"
else
  newsh 'cat >> "$1/postgresql.auto.conf"' "$nd" < "$D/ported.conf"
  docker restart -t 60 "$STAGE" >/dev/null
  ready "$STAGE" "$NEWP" 90 || die "PostgreSQL $NEW does not start with the settings of the old one: $(why "$STAGE")"
fi
newq "$MDB" 'SELECT name FROM pg_available_extensions' | LC_ALL=C sort -u > "$D/ext.new"
for db in $DBS; do oldq "$db" 'SELECT extname FROM pg_extension'; done | LC_ALL=C sort -u > "$D/ext.old"
miss=$(LC_ALL=C comm -23 "$D/ext.old" "$D/ext.new" | paste -sd, | sed 's/,/, /g')
[ -z "$miss" ] || die "the new version does not have the extension $miss. Install its package for PostgreSQL $NEW, or pick an image that includes it"
echo "$(wc -l < "$D/ported.conf") settings carried over$( [ ! -s "$D/dropped" ] || echo "; $NEW no longer has $(paste -sd, "$D/dropped" | sed 's/,/, /g')")"
"""

STRUCTURE = r"""
globals() {
  dumpold pg_dumpall --globals-only </dev/null | grep -vE '^(CREATE|ALTER|GRANT|COMMENT ON) .*ha_upgrade' \
    | sed -e "/^CREATE ROLE \"\{0,1\}$SU\"\{0,1\};\$/d" > "$D/globals.sql"
  newp "$MDB" -f - < "$D/globals.sql" >/dev/null
}
"""

COPY_STRUCTURE = r"""
globals
shape old "$BODIES" > "$D/shape.start"
for db in $DBS; do
  say "copying the structure of $db"
  dumpold pg_dump --schema-only --no-subscriptions -C --clean --if-exists -d "$db" </dev/null > "$D/schema.sql"
  newp "$MDB" -f - < "$D/schema.sql" >/dev/null
done
same_shape
say "$(grep -c ': relation [rp] ' "$D/names.old" || true) tables, with their indexes, functions and logins"
"""

SUBSCRIBE = r"""
pw=$(cat "$D/pw")
newq "$MDB" 'SELECT system_identifier FROM pg_control_system()' > "$D/newid"
for db in $DBS; do
  oid=$(oldq "$db" "SELECT oid FROM pg_database WHERE datname = current_database()")
  say "starting the copy of $db"
  # An extension fills some of its tables itself; the real rows follow.
  printf '%s\n' "SET search_path = pg_catalog;" \
    "SELECT format('TRUNCATE %s', oid::regclass) FROM pg_class WHERE relkind = 'r' AND oid IN (SELECT unnest(extconfig) FROM pg_extension) \gexec" | newp "$db" -f -
  # Tables without a key first: published without an identity, their
  # updates would be refused.
  printf '%s\n' "SET search_path = pg_catalog;" \
    "SELECT c.oid::regclass || ' ' || CASE c.relreplident WHEN 'n' THEN 'NOTHING' ELSE 'DEFAULT' END FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE $TABLES AND $NO_KEY;" | oldp "$db" -f - > "$D/identity.$oid"
  printf '%s\n' "SET search_path = pg_catalog; SET lock_timeout = '10s';" \
    "SELECT format('ALTER TABLE ONLY %s REPLICA IDENTITY FULL', c.oid::regclass) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE $TABLES AND $NO_KEY \gexec" \
    "SELECT 'CREATE PUBLICATION ha_upgrade FOR TABLE ' || string_agg('ONLY ' || c.oid::regclass, ', ') FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE $TABLES HAVING count(*) > 0 \gexec" | oldp "$db" -f -
  [ "$(oldq "$db" "SELECT count(*) FROM pg_publication WHERE pubname = 'ha_upgrade'")" = 1 ] || continue
  printf '%s\n' "SET log_statement = 'none'; SET log_min_duration_statement = -1; SET log_min_error_statement = 'panic';" \
    "CREATE SUBSCRIPTION ha_up_$oid CONNECTION 'host=$SOCK port=$OLDP user=ha_upgrade password=$pw dbname=$db application_name=ha_up_$oid' PUBLICATION ha_upgrade;" | newp "$db" -f - 2> "$D/err" \
    || die "the new version could not follow $db: $(grep -o 'ERROR:.*' "$D/err" | sed 's/password=[^ ]*//' | head -n 1)"
done
say "from now on every change is copied as it happens"
"""

STATUS = r"""
t=0; r=0; e=0
for db in $DBS; do
  set -- $(newq "$db" "SELECT count(*) || ' ' || count(*) FILTER (WHERE srsubstate = 'r') FROM pg_subscription_rel JOIN pg_subscription s ON s.oid = srsubid WHERE subname ~ '^ha_up_'")
  t=$((t + $1)); r=$((r + $2))
done
if [ "$NEW" -ge 15 ]; then
  e=$(newq "$MDB" "SELECT coalesce(sum(apply_error_count + coalesce((to_jsonb(s)->>'sync_table_error_count')::bigint, (to_jsonb(s)->>'sync_error_count')::bigint, 0)), 0) FROM pg_stat_subscription_stats s"); fi
echo "tables=$t"; echo "ready=$r"; echo "errors=$e"
oldq "$MDB" "SELECT 'slots=' || count(*) || E'\nactive=' || count(*) FILTER (WHERE active) || E'\nlag=' || coalesce(max(pg_wal_lsn_diff(pg_current_wal_lsn(), confirmed_flush_lsn)), 0)::bigint || E'\nheld=' || coalesce(max(pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn)), 0)::bigint FROM pg_replication_slots WHERE slot_name ~ '^ha_up_[0-9]+$'"
echo "oldsize=$(oldq "$MDB" 'SELECT sum(pg_database_size(oid))::bigint FROM pg_database')"
echo "newsize=$(newq "$MDB" 'SELECT sum(pg_database_size(oid))::bigint FROM pg_database')"
if [ "$e" != 0 ]; then echo "why=$(if [ "$RT" = host ]; then why "$NEW"; else why "$STAGE"; fi | tail -n 1)"; fi
"""

STATISTICS = r"""
toolnew vacuumdb --analyze-only --all --quiet -j 2 </dev/null
echo "the new version knows its tables, so queries are fast from the first second"
"""

PG_UPGRADE = r"""
pgup() {
  run=$(mktemp -d /var/lib/postgresql/ha-upgrade.XXXXXX); chown postgres:postgres "$run"
  od=$(cat "$D/olddata"); nd=$(cat "$D/newdata"); clone=
  if cp --reflink=always "$od/PG_VERSION" "$run/try" 2>/dev/null; then clone=--clone; fi
  rc=0
  (cd "$run" && runuser -u postgres -- "$NB/pg_upgrade" -b "$OB" -B "$NB" -d "$od" -D "$nd" -p "$OLDP" -P "$NEWP" \
    -o "-c config_file=$OETC/postgresql.conf" -O "-c config_file=$NETC/postgresql.conf" -j "$JOBS" $clone "$@" > "$D/pg_upgrade.log" 2>&1) || rc=$?
  [ "$rc" = 0 ] || { find "$run" "$nd/pg_upgrade_output.d" -name '*.txt' 2>/dev/null | head -n 3 | xargs -r head -n 5 >&2
    grep -vE '\.\.\. *ok|^ *$|^-+$' "$D/pg_upgrade.log" | tail -n 6 >&2; return 5; }
}
"""

REHEARSE = r"""
oldq "$MDB" 'SHOW data_directory' > "$D/olddata"; newq "$MDB" 'SHOW data_directory' > "$D/newdata"
unit stop "$NEW"; start_mode "$NEW" manual
pgup --check || die "PostgreSQL's own upgrade check found a problem"
echo "PostgreSQL's own check found nothing in the way"
"""

LAST_PIECES = r"""
last_pieces() {
  for db in $DBS; do
    printf '%s\n' "SET search_path = pg_catalog;" \
      "SELECT format('SELECT setval(%L::regclass, %s, true);', format('%I.%I', schemaname, sequencename), last_value) FROM pg_sequences WHERE last_value IS NOT NULL;" \
      | oldp "$db" -f - > "$D/seq.sql"
    if [ -s "$D/seq.sql" ]; then { echo "SET search_path = pg_catalog;"; cat "$D/seq.sql"; } | newp "$db" -f - >/dev/null; fi
    printf '%s\n' "SET search_path = pg_catalog;" \
      "SELECT c.oid::regclass FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind = 'r' AND c.relpersistence = 'u' AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e');" | oldp "$db" -f - > "$D/unlogged"
    if [ -s "$D/unlogged" ]; then
      set --; while IFS= read -r x; do set -- "$@" -t "$x"; done < "$D/unlogged"
      dumpold pg_dump --data-only --disable-triggers -d "$db" "$@" </dev/null | newp "$db" -f - >/dev/null
    fi
  done
}
"""

COUNTS = r"""
count_rows() {  # seconds: count the same tables on both sides, small ones first
  : > "$D/rows.old"; : > "$D/rows.new"; total=0
  end=$(($(date +%s) + $1))
  for db in $DBS; do
    printf '%s\n' "SET search_path = pg_catalog;" \
      "SELECT format('SELECT %L || '' '' || count(*) FROM ONLY %s;', c.oid::regclass, c.oid::regclass) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE $TABLES ORDER BY c.relpages;" | oldp "$db" -f - > "$D/count.sql"
    total=$((total + $(wc -l < "$D/count.sql")))
    left=$((end - $(date +%s))); [ "$left" -gt 0 ] || continue
    { echo "SET search_path = pg_catalog; SET statement_timeout = '${left}s';"; cat "$D/count.sql"; } > "$D/count.run"
    # Stops at the first table that takes too long; what was counted counts.
    { oldp "$db" -f - < "$D/count.run" 2>/dev/null || true; } | sed "s/^/$db: /" >> "$D/rows.old" & a=$!
    { newp "$db" -f - < "$D/count.run" 2>/dev/null || true; } | sed "s/^/$db: /" >> "$D/rows.new" & b=$!
    wait "$a"; wait "$b"
  done
  bad=$(awk '{n=$NF; k=$0; sub(/ [0-9]+$/, "", k)} NR==FNR {o[k]=n; next} (k in o) && o[k] != n {print k " has " o[k] " rows, the copy " n}' "$D/rows.old" "$D/rows.new" | head -n 3 | paste -sd';') || true
  [ -z "$bad" ] || die "the copy is not the same: $bad"
  echo "counted=$(awk '{k=$0; sub(/ [0-9]+$/, "", k)} NR==FNR {o[k]=1; next} k in o' "$D/rows.old" "$D/rows.new" | wc -l)"
  echo "of=$total"
  echo "rows=$(awk '{s += $NF} END {print s + 0}' "$D/rows.new")"
}
"""

# The switch itself. One script, from the first refused write to the new
# version answering: if the control plane goes away half way, the server
# still finishes or puts everything back by itself.
SWITCH = r"""
trap '' HUP PIPE
STATE=start
give_up() {
  rc=$?
  trap - EXIT
  [ "$STATE" != done ] || exit 0
  set +e
  [ "$rc" != 0 ] || rc=5
  say "putting everything back"
  [ "$STATE" != swapping ] || swap_back
  [ "$STATE" = start ] || thaw
  echo "stopped=$STATE"
  exit "$rc"
}
trap give_up EXIT
[ -z "$(oldq "$MDB" 'SELECT gid FROM pg_prepared_xacts LIMIT 1')" ] || die "there is a prepared transaction open on the old database; commit or roll it back first"
long=$(oldq "$MDB" "SELECT count(*) FROM pg_stat_activity WHERE backend_type = 'client backend' AND xact_start < now() - interval '60 seconds' AND backend_xid IS NOT NULL AND pid <> pg_backend_pid()")
[ "$long" = 0 ] || die "$long change(s) have been running for more than a minute and would be cut off. Wait for them, or stop them on the Performance page"
if [ "$METHOD" = live ]; then
  for db in $DBS; do
    printf '%s\n' "SET search_path = pg_catalog;" "SELECT format('REFRESH MATERIALIZED VIEW %s', oid::regclass) FROM pg_class WHERE relkind = 'm' ORDER BY oid \gexec" > "$D/mv.sql"
    say "filling the materialized views of $db"
    # A view on a view needs the one below it first: go round until all fill.
    ok=
    for i in 1 2 3 4 5; do
      newp "$db" -v ON_ERROR_STOP=0 -f - < "$D/mv.sql" >/dev/null 2>"$D/err" || true
      if ! grep -q ERROR "$D/err"; then ok=1; break; fi
    done
    [ -n "$ok" ] || die "a materialized view of $db can not be filled: $(grep -m1 ERROR "$D/err")"
  done
fi
# What is written to disk now does not have to be while writes wait.
oldq "$MDB" CHECKPOINT; [ "$METHOD" != live ] || newq "$MDB" CHECKPOINT
say "stopping writes"
T0=$(date +%s.%N); STATE=frozen
freeze
if [ "$METHOD" = live ]; then
  shape old "$BODIES" > "$D/shape.now"
  if ! diff "$D/shape.start" "$D/shape.now" > "$D/shape.diff"; then
    die "tables or functions were changed since the copy was started, and those changes are not in it: $(grep '^[<>]' "$D/shape.diff" | cut -c3- | head -n 3 | paste -sd';'). Clean up, then start the copy again"; fi
  say "waiting for the last changes"
  lsn=$(oldq "$MDB" 'SELECT pg_current_wal_insert_lsn()')
  end=$(($(date +%s) + CATCHUP))
  while :; do
    behind=$(oldq "$MDB" "SELECT count(*) FROM pg_replication_slots WHERE slot_name ~ '^ha_up_[0-9]+\$' AND (NOT active OR confirmed_flush_lsn < '$lsn')")
    [ "$behind" != 0 ] || break
    [ "$(date +%s)" -lt "$end" ] || die "the copy did not catch up within $CATCHUP seconds, so nothing was switched"
    sleep 0.1
  done
  say "copying counters"
  last_pieces
  say "comparing the rows"
  count_rows "$BUDGET" > "$D/counted"
elif [ "$RT" != host ]; then
  globals
  n=0
  for db in $DBS; do
    n=$((n + 1)); say "copying $db ($n of $(echo $DBS | wc -w))"
    docker exec "$STAGE" sh -c 'rm -rf /var/lib/postgresql/ha-dump; mkdir -m 700 /var/lib/postgresql/ha-dump; chown postgres:postgres /var/lib/postgresql/ha-dump'
    dumpold pg_dump -Fd -Z 1 -j "$JOBS" -f /var/lib/postgresql/ha-dump -d "$db" </dev/null
    toolnew pg_restore -C --clean --if-exists --exit-on-error -j "$JOBS" -d "$MDB" /var/lib/postgresql/ha-dump </dev/null
  done
  docker exec "$STAGE" rm -rf /var/lib/postgresql/ha-dump
  same_shape
  say "comparing the rows"
  count_rows "$BUDGET" > "$D/counted"
else
  shape old "$NAMES" > "$D/names.old"
fi
say "the new version takes over"
STATE=swapping
if [ "$METHOD" = live ]; then
  for db in $DBS; do
    for s in $(newq "$db" "SELECT subname FROM pg_subscription WHERE subname ~ '^ha_up_' AND subdbid = (SELECT oid FROM pg_database WHERE datname = current_database())"); do newq "$db" "DROP SUBSCRIPTION $s" 2>/dev/null; done
  done
fi
if [ "$METHOD" = live ] || [ "$RT" != host ]; then newq "$MDB" 'DROP ROLE IF EXISTS ha_upgrade' 2>/dev/null; fi
swap
if [ "$METHOD" = pause ] && [ "$RT" = host ]; then
  NEWP=$PORT
  shape new "$NAMES" > "$D/names.new"; compare_names
fi
T1=$(date +%s.%N)
STATE=done
: > "$D/pw"
echo "seconds=$(awk "BEGIN {printf \"%.1f\", $T1 - $T0}")"
[ ! -f "$D/counted" ] || cat "$D/counted"
say "done"
"""

SWAP_HOST = r"""
swap() {
  : > "$NETC/conf.d/99-ha-staging.conf"
  if [ "$METHOD" = pause ]; then
    say "stopping PostgreSQL $OLD and moving the data to $NEW"
    if up "$NEW"; then unit stop "$NEW"; fi
    unit stop "$OLD"
    pgup || die "pg_upgrade did not finish"
  else
    unit stop "$OLD" & a=$!
    unit stop "$NEW" & b=$!
    wait "$a"; wait "$b"
  fi
  install -m 0640 -o postgres -g postgres "$D/hba_file" "$NETC/pg_hba.conf"
  [ ! -s "$D/ident_file" ] || install -m 0640 -o postgres -g postgres "$D/ident_file" "$NETC/pg_ident.conf"
  set_port "$OLD" "$SPARE"; start_mode "$OLD" manual
  set_port "$NEW" "$PORT"; start_mode "$NEW" auto
  unit start "$NEW" || die "PostgreSQL $NEW did not start: $(why "$NEW")"
  runuser -u postgres -- "$NB/pg_isready" -q -t 60 -p "$PORT" || die "PostgreSQL $NEW does not answer: $(why "$NEW")"
}
swap_back() {
  if up "$NEW"; then unit stop "$NEW"; fi
  start_mode "$NEW" manual; set_port "$NEW" "$SPARE"
  if [ "$(pg_conftool -s "$OLD" "$NAME" show port)" != "$PORT" ] && up "$OLD"; then unit stop "$OLD"; fi
  set_port "$OLD" "$PORT"; start_mode "$OLD" auto
  if ! up "$OLD"; then unit start "$OLD"; fi
  runuser -u postgres -- "$OB/pg_isready" -q -t 60 -p "$PORT"
}
"""

SWAP_DOCKER = r"""
final_ok() {
  ready "$1" "$OLDP" 120 || return 1
  got=$(docker exec -i -u postgres "$1" sh -c "$inpsql" sh -U "$SU" -p "$OLDP" -d "$MDB" -c 'SHOW server_version_num' </dev/null) || return 1
  [ "$((got / 10000))" = "$NEW" ]
}
to_new() {
  nd=$(newq "$MDB" 'SHOW data_directory')
  # Its own rules were for the copy only.
  newsh 'cat > "$1/pg_hba.conf"' "$nd" < "$D/hba_file"
  [ ! -s "$D/ident_file" ] || newsh 'cat > "$1/pg_ident.conf"' "$nd" < "$D/ident_file"
}
drop_stage() { docker stop -t 120 "$STAGE" >/dev/null; docker rm "$STAGE" >/dev/null; }
"""

SWAP_CONTAINER = r"""
make_final() {
  api POST "/containers/create?name=$SVC" "$D/final.json" >/dev/null || return 1
  while IFS= read -r line; do
    [ -z "$line" ] || eval "docker network connect $line \"\$SVC\"" || return 1
  done < "$D/networks"
  docker start "$SVC" >/dev/null; }
swap() {
  to_new
  docker update --restart=no "$OC" >/dev/null
  drop_stage & stage=$!
  docker stop -t 120 "$OC" >/dev/null
  wait "$stage"
  docker rename "$SVC" "$RETIRED"
  make_final || die "the new container could not be started: $(docker logs --tail 3 "$SVC" 2>&1 | tail -n 2)"
  final_ok "$SVC" || die "the new container does not answer: $(why "$SVC")"
}
swap_back() {
  if docker inspect "$RETIRED" >/dev/null 2>&1; then
    docker stop -t 60 "$SVC" >/dev/null 2>&1; docker rm "$SVC" >/dev/null 2>&1
    docker rename "$RETIRED" "$SVC"
  fi
  OC=$SVC
  docker update --restart="$POLICY" "$SVC" >/dev/null
  docker start "$SVC" >/dev/null
  ready "$SVC" "$OLDP" 120
}
"""

SWAP_SWARM = r"""
task_of() {  # major: the running container of the service made from it
  for c in $(docker ps -q --filter "label=com.docker.swarm.service.name=$SVC"); do
    m=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$c" | sed -n 's/^PG_MAJOR=//p')
    if [ "$m" = "$1" ]; then docker inspect -f '{{.Name}}' "$c" | sed 's#^/##'; return 0; fi
  done; return 1; }
trouble() { docker service ps --no-trunc --format '{{.Error}}' "$SVC" 2>/dev/null | grep -c . || true; }
wait_task() {  # major: gives up early when it failed to start twice
  was=$(trouble)
  for i in $(seq 1 360); do
    if task_of "$1"; then return 0; fi
    [ $((i % 8)) != 0 ] || [ "$(trouble)" -lt $((was + 2)) ] || return 1
    sleep 0.25
  done; return 1; }
swap() {
  to_new
  drop_stage
  eval "docker service update --detach=true --update-order stop-first $FORWARD \"\$SVC\"" >/dev/null || die "Docker did not accept the change to the service"
  c=$(wait_task "$NEW") || die "the service did not start with PostgreSQL $NEW: $(docker service ps --no-trunc --format '{{.Error}}' "$SVC" | grep -m1 .)"
  final_ok "$c" || die "PostgreSQL $NEW does not answer: $(why "$c")"
}
swap_back() {
  if ! task_of "$OLD" >/dev/null; then
    eval "docker service update --detach=true --update-order stop-first $BACKWARD \"\$SVC\"" >/dev/null
  fi
  OC=$(wait_task "$OLD") && ready "$OC" "$OLDP" 120
}
"""

# The old copy gets back what the preparation changed on it.
CLEAN_OLD = r"""
clean_old() {
  for db in $DBS; do
    oid=$(oldq "$db" "SELECT oid FROM pg_database WHERE datname = current_database()")
    {
      echo "SET default_transaction_read_only = off; SET search_path = pg_catalog; SET lock_timeout = '10s';"
      echo "DROP PUBLICATION IF EXISTS ha_upgrade;"
      if [ -f "$D/identity.$oid" ]; then
        while IFS= read -r l; do [ -z "$l" ] || echo "ALTER TABLE ONLY ${l% *} REPLICA IDENTITY ${l##* };"; done < "$D/identity.$oid"; fi
    } | oldp "$db" -v ON_ERROR_STOP=0 -f - 2>/dev/null || true
  done
  id=$(cat "$D/newid" 2>/dev/null || true)
  mine="(slot_name ~ '^ha_up_[0-9]+\$' OR slot_name ~ '^pg_[0-9]+_sync_[0-9]+_${id:-none}\$')"
  printf '%s\n' "SET default_transaction_read_only = off;" \
    "SELECT pg_terminate_backend(active_pid) FROM pg_replication_slots WHERE $mine AND active;" "SELECT pg_sleep(0.5);" \
    "SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE $mine AND NOT active;" \
    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'ha_upgrade';" \
    "DROP ROLE IF EXISTS ha_upgrade;" | oldp "$MDB" -v ON_ERROR_STOP=0 -f - >/dev/null 2>&1 || true
  thaw ''
}
"""

CANCEL = r"""
left=
if [ -f "$D/created" ]; then
  if [ "$RT" = host ]; then
    if pg_lsclusters -h "$NEW" "$NAME" 2>/dev/null | grep -q .; then
      [ "$(pg_conftool -s "$NEW" "$NAME" show port)" != "$PORT" ] || die "PostgreSQL $NEW is the one in use; refusing to remove it"
      pg_dropcluster --stop "$NEW" "$NAME"
    fi
  else
    docker rm -f "$STAGE" >/dev/null 2>&1 || true
    if [ -n "$BIND" ]; then left="; its files are in $BIND, delete that folder yourself"
    elif docker volume inspect "$VOL" >/dev/null 2>&1; then docker volume rm "$VOL" >/dev/null; fi
  fi
fi
clean_old
forget
echo "the new copy is gone$left. The old one runs as before"
"""

ROLLBACK = r"""
swap_back || die "PostgreSQL $OLD did not come back"
clean_old
echo "PostgreSQL $OLD is in use again"
"""

FINISH_HOST = r"""
state_of() { pg_lsclusters -h "$1" "$NAME" 2>/dev/null | awk '{print $4}' | cut -d, -f1; }
[ "$(state_of "$NEW")" = online ] || die "PostgreSQL $NEW is not running, so the old copy is kept"
if [ -n "$(state_of "$OLD")" ]; then
  [ "$(state_of "$OLD")" = down ] || die "PostgreSQL $OLD is running; stop it first"
  pg_dropcluster "$OLD" "$NAME"
fi
forget
echo "removed PostgreSQL $OLD"
"""

FINISH_DOCKER = r"""
c=$(old_container)      # by now this finds the new one
[ -n "$c" ] || die "the database is not running, so the old copy is kept"
[ "$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$c" | sed -n 's/^PG_MAJOR=//p')" = "$NEW" ] || die "the database in use is not PostgreSQL $NEW, so the old copy is kept"
if [ "$RT" = container ]; then
  if docker inspect "$RETIRED" >/dev/null 2>&1; then docker rm "$RETIRED" >/dev/null; fi
elif [ -n "$OLDVOL" ]; then
  # Swarm keeps the stopped containers of a service for a while.
  docker ps -aq --filter "volume=$OLDVOL" --filter "label=com.docker.swarm.service.name=$SVC" --filter status=exited | xargs -r docker rm >/dev/null
fi
forget
if [ -n "$OLDVOL" ]; then
  if docker volume rm "$OLDVOL" >/dev/null 2>&1; then echo "removed the old container and its volume $OLDVOL"
  else echo "removed the old container; something else still uses the volume $OLDVOL, so it stays"; fi
elif [ -n "$OLDBIND" ]; then echo "removed the old container; its files are still in $OLDBIND, delete that folder when you no longer want them"
else echo "removed the old container"; fi
"""

# -- standbys ---------------------------------------------------------------

STANDBY_STOP = r"""
oldq "$MDB" 'SHOW primary_conninfo' > "$D/conninfo"; oldq "$MDB" 'SHOW primary_slot_name' > "$D/slot"
[ -s "$D/conninfo" ] || die "it does not say which server it follows"
oldq "$MDB" "$PORT_SQL" > "$D/ported.all"
oldq "$MDB" 'SHOW data_directory' > "$D/olddata"
oldsh 'cat "$1"' "$(oldq "$MDB" 'SHOW hba_file')" </dev/null > "$D/hba_file"
oldsh 'cat "$1"' "$(oldq "$MDB" 'SHOW ident_file')" </dev/null > "$D/ident_file" || true
: > "$D/tls.conf"
[ "$RT" = host ] || docker inspect "$OC" > "$D/inspect.json"
if [ "$RT" != host ] && [ "$(oldq "$MDB" 'SHOW ssl')" = on ]; then
  od=$(cat "$D/olddata")
  for k in ssl_cert_file ssl_key_file ssl_ca_file ssl_crl_file; do
    f=$(oldq "$MDB" "SELECT setting FROM pg_settings WHERE name = '$k' AND source <> 'command line'")
    [ -n "$f" ] || continue
    case "$f" in /*) abs=$f ;; *) abs=$od/$f ;; esac
    case "$abs" in "$od"/*) oldsh 'cat "$1"' "$abs" </dev/null > "$D/tls.$k"; f=ha-$k ;; esac
    printf "%s = '%s'\n" "$k" "$f" >> "$D/tls.conf"
  done
fi
if [ "$RT" = host ]; then
  start_mode "$OLD" manual; unit stop "$OLD"
elif [ "$RT" = swarm ]; then
  docker service update --detach=true --replicas 0 "$SVC" >/dev/null
else
  docker update --restart=no "$OC" >/dev/null; docker stop -t 60 "$OC" >/dev/null
fi
echo "stopped"
"""

STANDBY_START = r"""
if [ "$RT" = host ]; then
  start_mode "$OLD" auto; if ! up "$OLD"; then unit start "$OLD"; fi
elif [ "$RT" = swarm ]; then docker service update --detach=true --replicas 1 "$SVC" >/dev/null
else docker update --restart="$POLICY" "$SVC" >/dev/null; docker start "$SVC" >/dev/null; fi
echo "started"
"""

SLOT = r"""
slot=$(cat "$D/slot"); with=
if [ -n "$slot" ]; then with="-S $slot"; fi
"""

# A standby keeps settings of its own, as far as the new version knows them,
# but not lower ones than the primary in what replaying needs.
PORTED = r"""
ported() {  # known settings on stdin
  sort > "$D/known"
  awk -F' = ' 'NR==FNR {k[$1]=1; next} ($1 in k) || index($1, ".")' "$D/known" "$D/ported.all" > "$D/ported.conf"
  printf '%s\n' "$FLOOR" | while read -r k min; do
    [ -n "$k" ] || continue
    have=$(sed -n "s/^$k = '\([0-9]*\)'\$/\1/p" "$D/ported.conf" | tail -n 1)
    [ "${have:-0}" -ge "$min" ] || echo "$k = '$min'" >> "$D/ported.conf"
  done
}
"""

STANDBY_HOST = r"""
od=$(cat "$D/olddata")
case "$od" in /var/lib/postgresql/$OLD/$NAME) nd=/var/lib/postgresql/$NEW/$NAME ;; */$OLD/*) nd=${od%%/$OLD/*}/$NEW/${od#*/$OLD/} ;; *) nd=$od-pg$NEW ;; esac
if up "$OLD"; then die "PostgreSQL $OLD is still running here"; fi
if pg_lsclusters -h "$NEW" "$NAME" 2>/dev/null | grep -q .; then
  [ -f "$D/created" ] || die "there is already a PostgreSQL $NEW called $NAME on this server"
  pg_dropcluster --stop "$NEW" "$NAME"
fi
[ ! -e "$nd" ] || [ -z "$(ls -A "$nd")" ] || die "the folder $nd is not empty. If it is left from an earlier try, delete it first"
: > "$D/created"
set_port "$OLD" "$SPARE"
say "copying everything from the upgraded server"
install -d -m 0755 -o postgres -g postgres "$(dirname "$nd")"
runuser -u postgres -- "$NB/pg_basebackup" -d "$(cat "$D/conninfo")" -D "$nd" -X stream -R $with --checkpoint=fast
# Debian moves these to /etc, and wants them to be there.
install -m 0640 -o postgres -g postgres "/usr/share/postgresql/$NEW/postgresql.conf.sample" "$nd/postgresql.conf"
install -m 0640 -o postgres -g postgres "$D/hba_file" "$nd/pg_hba.conf"
install -m 0640 -o postgres -g postgres "$D/ident_file" "$nd/pg_ident.conf"
pg_createcluster -d "$nd" -p "$PORT" "$NEW" "$NAME" >/dev/null
install -d -m 0755 -o postgres -g postgres "$NETC/conf.d"
grep -Eq "^[[:space:]]*include_dir[[:space:]]*=[[:space:]]*'conf.d'" "$NETC/postgresql.conf" || echo "include_dir = 'conf.d'" >> "$NETC/postgresql.conf"
runuser -u postgres -- "$NB/postgres" --describe-config | cut -f1 | ported
for k in ssl_cert_file ssl_key_file ssl_ca_file ssl_crl_file; do
  f=$(pg_conftool -s "$OLD" "$NAME" show "$k" 2>/dev/null) || continue
  case "$f" in /*) printf "%s = '%s'\n" "$k" "$f" >> "$D/ported.conf" ;; esac
done
{ echo "# Carried over from PostgreSQL $OLD by ha-control."; cat "$D/ported.conf"; } > "$NETC/conf.d/05-ha-upgraded.conf"
chown postgres:postgres "$NETC/conf.d/05-ha-upgraded.conf"; chmod 0640 "$NETC/conf.d/05-ha-upgraded.conf"
install -m 0640 -o postgres -g postgres "$D/hba_file" "$NETC/pg_hba.conf"
[ ! -s "$D/ident_file" ] || install -m 0640 -o postgres -g postgres "$D/ident_file" "$NETC/pg_ident.conf"
start_mode "$NEW" auto
unit start "$NEW" || die "PostgreSQL $NEW did not start: $(why "$NEW")"
runuser -u postgres -- "$NB/pg_isready" -q -t 60 -p "$PORT" || die "it does not answer: $(why "$NEW")"
echo "running PostgreSQL $NEW"
"""

STANDBY_DOCKER = r"""
if [ "$RT" = container ] && docker inspect "$RETIRED" >/dev/null 2>&1; then    # an earlier try
  docker rm -f "$SVC" >/dev/null 2>&1 || true; docker rename "$RETIRED" "$SVC"; fi
if [ -n "$BIND" ]; then
  [ ! -e "$BIND" ] || [ -z "$(ls -A "$BIND")" ] || die "the folder $BIND is not empty. If it is left from an earlier try, delete it first"
  mkdir -p "$BIND"; src=$BIND
else
  if docker volume inspect "$VOL" >/dev/null 2>&1; then
    [ -f "$D/created" ] || die "there is already a volume called $VOL"
    docker volume rm "$VOL" >/dev/null; fi
  docker volume create "$VOL" >/dev/null; src=$VOL
fi
: > "$D/created"
say "copying everything from the upgraded server"
# The connection string can hold a password: it goes in on stdin.
docker run --rm -i --network "$NET" -v "$src:$TARGET" --entrypoint sh "$IMG" -c '
  set -e; IFS= read -r c; mkdir -p "$PGDATA"; chown -R postgres:postgres "$1"; chmod 700 "$PGDATA"; cd /tmp
  exec "$(command -v gosu || command -v su-exec)" postgres pg_basebackup -d "$c" -D "$PGDATA" -X stream -R $2 --checkpoint=fast' \
  sh "$TARGET" "$with" < "$D/conninfo"
# Its own settings and rules again. A primary on Debian keeps those outside
# the data folder, so there may be no such files in the copy at all.
docker run --rm --entrypoint postgres -u postgres "$IMG" --describe-config | cut -f1 | ported
cat "$D/tls.conf" >> "$D/ported.conf"
inside() { docker run --rm -i --network none -u postgres -v "$src:$TARGET" --entrypoint sh "$IMG" -c "$1"; }
inside 'cat >> "$PGDATA/postgresql.auto.conf"
  [ -e "$PGDATA/postgresql.conf" ] || cp "$(pg_config --sharedir)/postgresql.conf.sample" "$PGDATA/postgresql.conf"' < "$D/ported.conf"
inside 'umask 077; cat > "$PGDATA/pg_hba.conf"' < "$D/hba_file"
inside 'umask 077; cat > "$PGDATA/pg_ident.conf"' < "$D/ident_file"
for k in ssl_cert_file ssl_key_file ssl_ca_file ssl_crl_file; do
  [ ! -s "$D/tls.$k" ] || inside "umask 077; cat > \"\$PGDATA/ha-$k\"" < "$D/tls.$k"; done
if [ "$RT" = swarm ]; then
  eval "docker service update --detach=true --replicas 1 $FORWARD \"\$SVC\"" >/dev/null
  c=$(wait_task "$NEW") || die "the service did not start: $(docker service ps --no-trunc --format '{{.Error}}' "$SVC" | grep -m1 .)"
else
  docker rename "$SVC" "$RETIRED"
  make_final || die "the new container could not be started"
  c=$SVC
fi
ready "$c" "$OLDP" 120 || die "it does not answer: $(why "$c")"
echo "running PostgreSQL $NEW"
"""


def _assign(values: dict) -> str:
    return "\n".join(f"{k}={shlex.quote(str(val))}" for k, val in values.items())


def script(ctx: dict, *parts: str, **extra) -> str:
    """The whole script: values, functions, then what to do.

    `ctx` is what `liveup` keeps about this upgrade; `extra` adds values
    that only one step needs.
    """
    rt = ctx["runtime"]
    values = {
        "RT": rt, "D": ctx["dir"], "OLD": int(ctx["old"]), "NEW": int(ctx["new"]),
        "NAME": ctx.get("pg_cluster") or "main", "PORT": int(ctx["port"]),
        "OLDP": int(ctx["inner_port"]), "NEWP": int(ctx.get("new_port") or 0),
        "SPARE": int(ctx.get("new_port") or 5433),
        "SU": ctx.get("su") or "postgres", "METHOD": ctx.get("method") or "live",
        "SVC": ctx.get("service") or "", "STAGE": ctx.get("stage") or "",
        "RETIRED": ctx.get("retired") or "", "POLICY": ctx.get("policy") or "no",
        "VOL": ctx.get("volume") or "", "BIND": ctx.get("bind") or "",
        "OLDVOL": ctx.get("old_volume") or "", "OLDBIND": ctx.get("old_bind") or "",
        "IMG": ctx.get("image") or "", "TARGET": ctx.get("target") or "",
        "SOCK": ctx.get("socket") or "127.0.0.1",
        "HBA_RW": 1 if ctx.get("hba_rw", True) else 0,
        "DBS": " ".join(ctx.get("databases") or []), "JOBS": int(ctx.get("jobs") or 2),
        "TABLES": TABLES, "NO_KEY": NO_KEY, "PORT_SQL": PORT_SQL, **extra}
    # pipefail: a query that fails inside a pipe must not look like an
    # empty answer, or two failed comparisons would "match".
    head = ["set -eu; set -o pipefail", _assign(values), COMMON]
    if rt == "host":
        head.append(HOST)
    else:
        head += ["old_container() { " + ctx["find"] + "; }", DOCKER]
    return "\n".join([*head, *parts])


def guarded(name: str, ctx: dict, *parts: str, **extra) -> str:
    """The same, but it runs on when the connection drops: what it prints
    goes to a file on the server first, and is shown at the end."""
    # No `&& ... ||` after the brackets: inside such a list `set -e` does
    # nothing, and a failed step would be passed over.
    body = script(ctx, *parts, **extra)
    log = shlex.quote(f"{ctx['dir']}/{name}.log")
    return ("(\n" + body + f"\n) > {log} 2> {log}.err </dev/null; rc=$?\n"
            f"cat {log}; tail -n 6 {log}.err >&2; exit \"$rc\"\n")
