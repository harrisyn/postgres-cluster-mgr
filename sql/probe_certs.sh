#!/bin/bash
# How do the working routers get their certificates?
echo "=== 1. a working router's labels (pgdog) ==="
C=$(sudo docker ps --format '{{.Names}}' | grep pgdog | head -1)
sudo docker inspect "$C" --format '{{json .Config.Labels}}' 2>/dev/null | python3 -c "
import sys,json
d=json.load(sys.stdin)
for k,v in sorted(d.items()):
    if 'router' in k and ('rule' in k or 'tls' in k or 'certresolver' in k):
        print('  ',k,'=',v)
" 2>&1 | sed 's/^/  /'

echo
echo "=== 2. the traefik cert store ==="
for D in /etc/dokploy/traefik/certs /etc/dokploy/traefik/acme /var/lib/dokploy/traefik; do
  if [ -d "$D" ]; then
    echo "  --- $D"
    sudo ls "$D" 2>/dev/null | head -12 | sed 's/^/      /'
  fi
done

echo
echo "=== 3. the certificate resolver names traefik knows ==="
sudo docker exec dokploy-traefik sh -c 'cat /etc/traefik/dynamic/*.yaml 2>/dev/null | grep -A12 "certificatesResolvers" | head -20' 2>&1 | sed 's/^/  /'

echo
echo "=== 4. the ACME store ==="
sudo docker exec dokploy-traefik sh -c 'ls -la /letsencrypt 2>/dev/null | head -15' 2>&1 | sed 's/^/  /'

echo
echo "=== 5. is there a cert for the working service hostnames? ==="
sudo docker exec dokploy-traefik sh -c 'ls /letsencrypt/acme-v02.api.letsencrypt.org-directory/ 2>/dev/null | head -12' 2>&1 | sed 's/^/  /'
