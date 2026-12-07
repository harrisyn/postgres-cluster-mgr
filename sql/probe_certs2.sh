#!/bin/bash
echo "=== 1. the traefik container + its mounts ==="
sudo docker inspect dokploy-traefik --format '{{json .Mounts}}' 2>/dev/null | python3 -c "
import sys,json
d=json.load(sys.stdin)
for m in d:
    print('  ',m.get('Type'),m.get('Source'),'->',m.get('Destination'))
" 2>&1 | sed 's/^/  /'

echo
echo "=== 2. the working pgdog router labels ==="
C=$(sudo docker ps --format '{{.Names}}' | grep pgdog | head -1)
sudo docker inspect "$C" --format '{{range $k, $v := .Config.Labels}}{{if contains (printf "%s" $k) "certresolver"}}{{$k}} = {{$v}}{{"\n"}}{{end}}{{end}}' 2>&1 | sed 's/^/  /'

echo
echo "=== 3. the traefik dynamic config location ==="
sudo docker exec dokploy-traefik sh -c 'ls -la /etc/traefik/ 2>/dev/null; echo ---; ls /etc/traefik/dynamic 2>/dev/null | head' 2>&1 | sed 's/^/  /'

echo
echo "=== 4. the certificatesResolvers block ==="
sudo docker exec dokploy-traefik sh -c 'grep -rh -A14 "certificatesResolvers" /etc/traefik/ 2>/dev/null | head -22' 2>&1 | sed 's/^/  /'

echo
echo "=== 5. the acme.json / cert store ==="
sudo docker exec dokploy-traefik sh -c 'find / -maxdepth 3 -name "acme.json" -o -maxdepth 3 -name "*.json" -path "*letsencrypt*" 2>/dev/null | head -5' 2>&1 | sed 's/^/  /'
