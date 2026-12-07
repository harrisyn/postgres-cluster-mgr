#!/bin/bash
# Enable autoDeploy for the ha-control compose, so the deploy webhook
# will actually trigger a deployment. The webhook confirmed this was the
# blocker: "Automatic deployments are disabled for this compose".
DB=$(sudo docker ps --format '{{.Names}}' | grep -E 'dokploy-postgres' | head -1)

echo "=== 1. enabling autoDeploy ==="
sudo docker exec "$DB" /usr/bin/psql -U dokploy -d dokploy -c \
  "UPDATE compose SET \"autoDeploy\" = true WHERE \"appName\" = 'utilities-ha-control';" 2>&1 | sed 's/^/  /'

echo
echo "=== 2. verifying ==="
sudo docker exec "$DB" /usr/bin/psql -U dokploy -d dokploy -tA -c \
  "select \"appName\"||' | autoDeploy='||\"autoDeploy\"::text||' | trigger='||\"triggerType\"||' | token_len='||length(\"refreshToken\")::text from compose where \"appName\"='utilities-ha-control';" 2>&1 | tr -d '\r' | sed 's/^/  /'

echo
echo "=== 3. the deploy webhook ==="
T=$(sudo docker exec "$DB" /usr/bin/psql -U dokploy -d dokploy -tAc "select \"refreshToken\" from compose where \"appName\"='utilities-ha-control';" 2>/dev/null | tr -d '\r')
curl -s -X POST "http://127.0.0.1:3000/api/deploy/compose/${T}" -w "\n  HTTP: %{http_code}\n" --max-time 60 2>&1 | tail -3 | sed 's/^/  /'
