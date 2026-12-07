#!/bin/bash
# The app's hostname does not follow the convention used by the other
# services on this host: they are <name>.service.serenity.health (and
# the apex services are <name>.serenity.health). There is no wildcard
# DNS record, so ha.serenity.health does not resolve.
#
# Rename the router to ha-control.service.serenity.health, which
# matches the convention and resolves.
set -uo pipefail
DIR=/etc/dokploy/compose/utilities-ha-control/code
DB=$(sudo docker ps --format '{{.Names}}' | grep -E 'dokploy-postgres' | head -1)
OLD='ha.serenity.health'
NEW='ha-control.service.serenity.health'

echo "=== 1. the compose file on disk ==="
sudo grep -n "routers.ha-control.rule" "$DIR/docker-compose.yml" | sed 's/^/  before: /'
sudo sed -i "s|Host(\`${OLD}\`)|Host(\`${NEW}\`)|" "$DIR/docker-compose.yml"
sudo grep -n "routers.ha-control.rule" "$DIR/docker-compose.yml" | sed 's/^/  after:  /'

echo
echo "=== 2. the compose row in dokploy ==="
sudo docker exec -i "$DB" /usr/bin/psql -U dokploy -d dokploy -v ON_ERROR_STOP=1 <<EOSQL 2>&1 \
  | grep -viE "^UPDATE" | sed 's/^/  /'
UPDATE compose
SET "composeFile" = replace("composeFile", '${OLD}', '${NEW}')
WHERE "appName" = 'utilities-ha-control';
EOSQL

echo
echo "=== 3. verify ==="
sudo docker exec "$DB" /usr/bin/psql -U dokploy -d dokploy -tA -c \
  "select \"composeFile\" like '%${NEW}%'::text from compose where \"appName\"='utilities-ha-control';" 2>&1 | tr -d '\r' | sed 's/^/  has_new_hostname: /'

echo
echo "=== 4. redeploy so the router picks up the new hostname ==="
T=$(sudo docker exec "$DB" /usr/bin/psql -U dokploy -d dokploy -tAc "select \"refreshToken\" from compose where \"appName\"='utilities-ha-control';" 2>/dev/null | tr -d '\r')
curl -s -X POST "http://127.0.0.1:3000/api/deploy/compose/${T}" -w "\n  HTTP: %{http_code}\n" --max-time 60 2>&1 | tail -3 | sed 's/^/  /'
