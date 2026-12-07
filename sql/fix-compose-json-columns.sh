#!/bin/bash
# Fix the JSON/array columns on the ha-control compose row.
#   serviceNetworks must be a JSON ARRAY ([]), not an object ({}), or
#   Dokploy fails with "serviceNetworks.flatMap is not a function".
#   watchPaths must be an empty array, not the string '{}'.
DB=$(sudo docker ps --format '{{.Names}}' | grep -E 'dokploy-postgres' | head -1)

echo "=== 1. the fix ==="
sudo docker exec "$DB" /usr/bin/psql -U dokploy -d dokploy -c \
  "UPDATE compose
   SET \"serviceNetworks\" = '[]'::jsonb,
       \"watchPaths\" = '{}'
   WHERE \"appName\" = 'utilities-ha-control';" 2>&1 | sed 's/^/  /'

echo
echo "=== 2. comparing with pgdog (the reference) ==="
sudo docker exec "$DB" /usr/bin/psql -U dokploy -d dokploy -x -c \
  "select \"appName\", \"serviceNetworks\", \"watchPaths\" from compose
   where \"appName\" in ('utilities-pgdog-2vooxb-ijgrdm','utilities-ha-control');" 2>&1 | sed 's/^/  /'

echo
echo "=== 3. any other column that differs from a working compose? ==="
sudo docker exec "$DB" /usr/bin/psql -U dokploy -d dokploy -tA -c \
  "select a.column_name||' | pgdog='||coalesce(a.v,'<null>')||' | ha='||coalesce(b.v,'<null>')
   from (
     select attname as column_name from pg_attribute
     where attrelid='compose'::regclass and attnum>0 and not attisdropped
   ) c
   join lateral (select
       (select (\"serviceNetworks\")::text from compose where \"appName\"='utilities-pgdog-2vooxb-ijgrdm') as v
   ) a on true
   join lateral (select
       (select (\"serviceNetworks\")::text from compose where \"appName\"='utilities-ha-control') as v
   ) b on true
   where a.column_name='serviceNetworks';" 2>&1 | tr -d '\r' | sed 's/^/  /'
