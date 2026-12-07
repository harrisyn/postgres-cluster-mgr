#!/bin/bash
# Register ha-control in Dokploy, reading the compose file from disk.
set -uo pipefail
DB=$(sudo docker ps --format '{{.Names}}' | grep -E 'dokploy-postgres' | head -1)
CF=/etc/dokploy/compose/utilities-ha-control/code/docker-compose.yml

echo "=== 1. remove any previous registration ==="
sudo docker exec "$DB" psql -U dokploy -d dokploy -tAc \
  "delete from compose where \"appName\"='utilities-ha-control';" 2>&1 | tr -d '\r' | sed 's/^/  /'

echo
echo "=== 2. insert the registration ==="
sudo docker exec -i "$DB" psql -U dokploy -d dokploy -v ON_ERROR_STOP=1 \
  --set=compose_file="$(sudo cat "$CF")" <<'EOSQL' 2>&1 \
  | grep -viE "^INSERT\|^SET" | sed 's/^/  /'
INSERT INTO compose (
    "composeId", name, "appName", description, env, "composeFile",
    "sourceType", "composeType", repository, owner, branch, "autoDeploy",
    "composeStatus", "triggerType", "composePath", "serverId",
    "environmentId", "pullImages", "createEnvFile", "createdAt",
    "command", suffix, randomize, "isolatedDeployment", "watchPaths",
    "enableSubmodules", "serviceNetworks", icon
) VALUES (
    'ha-control-compose-01',
    'HA Control',
    'utilities-ha-control',
    'PostgreSQL HA control plane: monitors the primary/replica cluster and the pgdog pooler, and performs primary switches and replica changes.',
    '',
    :'compose_file',
    'raw', 'docker-compose', '', '', '', false, 'done', 'push',
    './docker-compose.yml', NULL, 'k7jJoGcxx5r81B2_ABcD1',
    true, true, now()::text,
    'compose -p utilities-ha-control --env-file /etc/dokploy/compose/utilities-ha-control/code/.env -f /etc/dokploy/compose/utilities-ha-control/code/docker-compose.yml up -d --build --remove-orphans --pull always --force-recreate',
    '', false, false, '{}', false, '{}', 'Database'
);
EOSQL

echo
echo "=== 3. verify ==="
sudo docker exec "$DB" psql -U dokploy -d dokploy -tAc \
  "select \"composeId\"||' | '||name||' | '||\"appName\"||' | status='||\"composeStatus\" from compose where \"appName\"='utilities-ha-control';" 2>&1 | tr -d '\r' | sed 's/^/  /'
