#!/bin/bash
# Point the deployed compose at the GHCR image that the CI publishes,
# instead of the locally built one.
set -uo pipefail
DIR=/etc/dokploy/compose/utilities-ha-control/code
DB=$(sudo docker ps --format '{{.Names}}' | grep -E 'dokploy-postgres' | head -1)

echo "=== 1. the compose file: use the registry image ==="
sudo grep -n "image:" "$DIR/docker-compose.yml" | sed 's/^/  before: /'
sudo sed -i 's|image: serenity/ha-control:1.0.0|image: ghcr.io/harrisyn/postgres-cluster-mgr:latest|' \
    "$DIR/docker-compose.yml"
sudo grep -n "image:" "$DIR/docker-compose.yml" | sed 's/^/  after:  /'

echo
echo "=== 2. the compose row in dokploy: same image + the command override ==="
sudo docker exec -i "$DB" /usr/bin/psql -U dokploy -d dokploy -v ON_ERROR_STOP=1 <<'EOSQL' 2>&1 \
  | grep -viE "^UPDATE" | sed 's/^/  /'
UPDATE compose
SET "composeFile" = replace("composeFile",
        'image: serenity/ha-control:1.0.0',
        'image: ghcr.io/harrisyn/postgres-cluster-mgr:latest'),
    "command" = 'compose -p utilities-ha-control --env-file /etc/dokploy/compose/utilities-ha-control/code/.env -f /etc/dokploy/compose/utilities-ha-control/code/docker-compose.yml up -d --build --remove-orphans --pull always --force-recreate'
WHERE "appName" = 'utilities-ha-control';
EOSQL

echo
echo "=== 3. verify ==="
sudo docker exec "$DB" /usr/bin/psql -U dokploy -d dokploy -tA -c \
  "select \"appName\"||' | auto='||\"autoDeploy\"::text||' | pull='||\"pullImages\"::text||' | has_ghcr='||(\"composeFile\" like '%postgres-cluster-mgr%')::text from compose where \"appName\"='utilities-ha-control';" 2>&1 | tr -d '\r' | sed 's/^/  /'

echo
echo "=== 4. pull the image on the host (so it is there before the deploy) ==="
sudo docker pull ghcr.io/harrisyn/postgres-cluster-mgr:latest 2>&1 | tail -2 | sed 's/^/  /'
