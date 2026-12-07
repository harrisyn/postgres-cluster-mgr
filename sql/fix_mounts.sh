#!/bin/bash
# The compose mounts ./cluster.yaml, ./pgpass and ./ssh from its own
# directory, but those files live in /etc/ha-control and /root/.ssh.
# Docker created empty DIRECTORIES in their place, so the app read a
# directory instead of a file and the status API returned 500.
#
# Fix: mount the real paths.
set -uo pipefail
DIR=/etc/dokploy/compose/utilities-ha-control/code
DB=$(sudo docker ps --format '{{.Names}}' | grep -E 'dokploy-postgres' | head -1)

echo "=== 1. remove the empty directories docker created ==="
sudo rm -rf "$DIR/cluster.yaml" "$DIR/pgpass" "$DIR/ssh"
sudo ls -la "$DIR" | sed 's/^/  /'

echo
echo "=== 2. fix the mount paths in the compose file ==="
sudo sed -i \
  -e 's|\./cluster.yaml:/etc/ha-control/cluster.yaml:ro|/etc/ha-control/cluster.yaml:/etc/ha-control/cluster.yaml:ro|' \
  -e 's|\./pgpass:/etc/ha-control/pgpass:ro|/etc/ha-control/pgpass:/etc/ha-control/pgpass:ro|' \
  -e 's|\./ssh:/root/.ssh:ro|/root/.ssh:/root/.ssh:ro|' \
  "$DIR/docker-compose.yml"
sudo grep -nE "cluster.yaml:|pgpass:|ssh:" "$DIR/docker-compose.yml" | sed 's/^/  /'

echo
echo "=== 3. the same in the compose row in dokploy ==="
sudo docker exec -i "$DB" /usr/bin/psql -U dokploy -d dokploy -v ON_ERROR_STOP=1 <<'EOSQL' 2>&1 \
  | grep -viE "^UPDATE" | sed 's/^/  /'
UPDATE compose
SET "composeFile" = replace(replace(replace("composeFile",
        './cluster.yaml:/etc/ha-control/cluster.yaml:ro',
        '/etc/ha-control/cluster.yaml:/etc/ha-control/cluster.yaml:ro'),
        './pgpass:/etc/ha-control/pgpass:ro',
        '/etc/ha-control/pgpass:/etc/ha-control/pgpass:ro'),
        './ssh:/root/.ssh:ro',
        '/root/.ssh:/root/.ssh:ro')
WHERE "appName" = 'utilities-ha-control';
EOSQL

echo
echo "=== 4. redeploy ==="
T=$(sudo docker exec "$DB" /usr/bin/psql -U dokploy -d dokploy -tAc "select \"refreshToken\" from compose where \"appName\"='utilities-ha-control';" 2>/dev/null | tr -d '\r')
curl -s -X POST "http://127.0.0.1:3000/api/deploy/compose/${T}" -w "\n  HTTP: %{http_code}\n" --max-time 60 2>&1 | tail -3 | sed 's/^/  /'
