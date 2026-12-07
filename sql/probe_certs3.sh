#!/bin/bash
echo "=== 1. the certresolver labels on the working services ==="
for C in $(sudo docker ps --format '{{.Names}}' | grep -E "pgdog|klargy|gowhatsapp|authentik" | head -4); do
  echo "  --- $C"
  sudo docker inspect "$C" --format '{{json .Config.Labels}}' 2>/dev/null | python3 -c "
import sys,json
try:
    d=json.load(sys.stdin)
    for k,v in sorted(d.items()):
        if 'certresolver' in k or 'routers' in k and 'rule' in k:
            print('    ',k,'=',v)
except Exception as e:
    print('    (err)',e)
"
done

echo
echo "=== 2. the acme store ==="
sudo ls -la /etc/dokploy/traefik/dynamic/acme.json 2>&1 | sed 's/^/  /'

echo
echo "=== 3. the certificates in the acme store ==="
sudo python3 -c "
import json
d=json.load(open('/etc/dokploy/traefik/dynamic/acme.json'))
for k,v in (d.get('Certificates') or {}).items():
    print('  ', k, '->', ','.join(sorted(v.get('domain',{}).keys())))
" 2>&1 | head -20 | sed 's/^/  /'

echo
echo "=== 4. the http challenge needs port 80 open for the domain ==="
for H in pgdog.service.serenity.health ha-control.service.serenity.health; do
  A=$(timeout 10 getent hosts "$H" | awk '{print $1}' | head -1)
  echo "  $H -> ${A:-NXDOMAIN}"
done
