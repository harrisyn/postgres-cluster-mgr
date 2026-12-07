#!/bin/bash
# Move the ha-control compose from the Technote project to the utilities
# project. The environment determines the project, so moving the compose
# means changing its environmentId.
#
# utilities  -> project vAIcxv4mYYXwpSYYgC6W2
#               env     ZwS2IdP1_Cx9PuWNVXZp2 (production)
# Technote   -> project zmj57Oo9h_AV4gDxqCsmo
#               env     k7jJoGcxx5r81B2_ABcD1 (production)
set -uo pipefail
DB=$(sudo docker ps --format '{{.Names}}' | grep -E 'dokploy-postgres' | head -1)

UTILS_ENV=ZwS2IdP1_Cx9PuWNVXZp2
UTILS_PROJ=vAIcxv4mYYXwpSYYgC6W2

echo "=== 1. the environment and its project, verified ==="
sudo docker exec "$DB" psql -U dokploy -d dokploy -tAc \
  "select e.\"environmentId\"||' | '||e.name||' | '||p.name||' | '||p.\"projectId\"
   from environment e join project p on p.\"projectId\"=e.\"projectId\"
   where e.\"environmentId\"='${UTILS_ENV}';" 2>&1 | tr -d '\r' | sed 's/^/  /'

echo
echo "=== 2. before ==="
sudo docker exec "$DB" psql -U dokploy -d dokploy -tAc \
  "select name||' | '||\"appName\"||' | env='||\"environmentId\" from compose where \"appName\"='utilities-ha-control';" 2>&1 | tr -d '\r' | sed 's/^/  /'

echo
echo "=== 3. moving it to the utilities environment ==="
sudo docker exec "$DB" psql -U dokploy -d dokploy -v ON_ERROR_STOP=1 -tAc \
  "update compose set \"environmentId\"='${UTILS_ENV}' where \"appName\"='utilities-ha-control';" 2>&1 | tr -d '\r' | sed 's/^/  /'

echo
echo "=== 4. after ==="
sudo docker exec "$DB" psql -U dokploy -d dokploy -tAc \
  "select c.name||' | '||c.\"appName\"||' | env='||c.\"environmentId\"||' | project='||p.name
   from compose c join environment e on e.\"environmentId\"=c.\"environmentId\"
   join project p on p.\"projectId\"=e.\"projectId\"
   where c.\"appName\"='utilities-ha-control';" 2>&1 | tr -d '\r' | sed 's/^/  /'

echo
echo "=== 5. all the utilities composes, for comparison ==="
sudo docker exec "$DB" psql -U dokploy -d dokploy -tAc \
  "select c.\"appName\"||' | '||p.name||' | '||e.name
   from compose c join environment e on e.\"environmentId\"=c.\"environmentId\"
   join project p on p.\"projectId\"=e.\"projectId\"
   where c.\"appName\" like 'utilities-%' order by c.\"appName\";" 2>&1 | tr -d '\r' | sed 's/^/  /'
