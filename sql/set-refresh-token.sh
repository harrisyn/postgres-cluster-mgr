#!/bin/bash
# Generate a refreshToken for the ha-control compose, so its deploy
# webhook works. Every other compose has a 21-character token; mine was
# inserted without one.
set -uo pipefail
DB=$(sudo docker ps --format '{{.Names}}' | grep -E 'dokploy-postgres' | head -1)

TOKEN=$(python3 -c "import secrets,string; a=string.ascii_letters+string.digits; print(''.join(secrets.choice(a) for _ in range(21)))")

echo "=== setting the refreshToken (length ${#TOKEN}, not printed) ==="
sudo docker exec "$DB" /usr/bin/psql -U dokploy -d dokploy -v ON_ERROR_STOP=1 \
  --set=tk="$TOKEN" <<'EOSQL' 2>&1 | grep -viE "^UPDATE" | sed 's/^/  /'
UPDATE compose
SET "refreshToken" = :'tk'
WHERE "appName" = 'utilities-ha-control';
EOSQL

echo
echo "=== verifying ==="
sudo docker exec "$DB" /usr/bin/psql -U dokploy -d dokploy -tA -c \
  "select \"appName\"||' | token_len='||length(\"refreshToken\")::text from compose where \"appName\"='utilities-ha-control';" 2>&1 | tr -d '\r' | sed 's/^/  /'

echo
echo "=== the deploy webhook now responds ==="
T2=$(sudo docker exec "$DB" /usr/bin/psql -U dokploy -d dokploy -tAc "select \"refreshToken\" from compose where \"appName\"='utilities-ha-control';" 2>/dev/null | tr -d '\r')
curl -s -X POST "http://127.0.0.1:3000/api/deploy/compose/${T2}" \
     -w "\n  HTTP: %{http_code}\n" --max-time 40 2>&1 | tail -3 | sed 's/^/  /'
