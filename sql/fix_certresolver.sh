#!/bin/bash
# The app's router used the wrong certificate resolver.
#
# This host's traefik has ONE resolver named `letsencrypt` (an ACME
# httpChallenge), and the `*.service.serenity.health` services all use
# it. The name `letsencrypt-dns` belongs to a different resolver that
# does not exist here, so traefik logged:
#   "Router uses a nonexistent certificate resolver"
#
# Fix: use `letsencrypt`, like the other service hostnames.
set -uo pipefail
DIR=/etc/dokploy/compose/utilities-ha-control/code
DB=$(sudo docker ps --format '{{.Names}}' | grep -E 'dokploy-postgres' | head -1)

echo "=== 1. the compose file on disk ==="
sudo grep -n "certresolver" "$DIR/docker-compose.yml" | sed 's/^/  before: /'
sudo sed -i 's/tls.certresolver=${CERT_RESOLVER:-letsencrypt-dns}/tls.certresolver=${CERT_RESOLVER:-letsencrypt}/' \
    "$DIR/docker-compose.yml"
sudo grep -n "certresolver" "$DIR/docker-compose.yml" | sed 's/^/  after:  /'

echo
echo "=== 2. the .env ==="
sudo sh -c "grep -q CERT_RESOLVER '$DIR/.env' 2>/dev/null && sed -i 's/^CERT_RESOLVER=.*/CERT_RESOLVER=letsencrypt/' '$DIR/.env' || echo 'CERT_RESOLVER=letsencrypt' >> '$DIR/.env'"
sudo grep -n CERT_RESOLVER "$DIR/.env" | sed 's/^/  /'

echo
echo "=== 3. the compose row in dokploy ==="
sudo docker exec -i "$DB" /usr/bin/psql -U dokploy -d dokploy -v ON_ERROR_STOP=1 <<'EOSQL' 2>&1 \
  | grep -viE "^UPDATE" | sed 's/^/  /'
UPDATE compose
SET "composeFile" = replace("composeFile",
        'tls.certresolver=${CERT_RESOLVER:-letsencrypt-dns}',
        'tls.certresolver=${CERT_RESOLVER:-letsencrypt}')
WHERE "appName" = 'utilities-ha-control';
EOSQL

echo
echo "=== 4. redeploy ==="
T=$(sudo docker exec "$DB" /usr/bin/psql -U dokploy -d dokploy -tAc "select \"refreshToken\" from compose where \"appName\"='utilities-ha-control';" 2>/dev/null | tr -d '\r')
curl -s -X POST "http://127.0.0.1:3000/api/deploy/compose/${T}" -w "\n  HTTP: %{http_code}\n" --max-time 60 2>&1 | tail -3 | sed 's/^/  /'
