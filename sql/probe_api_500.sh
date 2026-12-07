#!/bin/bash
# The status API returns 500 inside the container. Find out why.
echo "=== 1. the mounted files ==="
sudo docker exec ha-control sh -c 'ls -la /etc/ha-control/ /root/.ssh/ 2>&1' | sed 's/^/  /'

echo
echo "=== 2. the environment ==="
sudo docker exec ha-control sh -c 'env | grep -E "HA_CONTROL|PGPASS"' | sed 's/^/  /'

echo
echo "=== 3. can it read the config? ==="
sudo docker exec ha-control sh -c 'head -3 /etc/ha-control/cluster.yaml 2>&1' | sed 's/^/  /'

echo
echo "=== 4. the pgpass - is it readable and does the format work? ==="
sudo docker exec ha-control sh -c 'cat /etc/ha-control/pgpass 2>&1 | sed -E "s/:([^:]+)$/:<REDACTED>/"' | sed 's/^/  /'

echo
echo "=== 5. the actual error from the API ==="
sudo docker exec ha-control python -c "
from ha_control import config as c, ops
try:
    cl = c.load()
    print('  config loaded:', cl.primary)
except Exception as e:
    print('  CONFIG ERROR:', type(e).__name__, e)
    raise SystemExit
try:
    st = ops.inspect_cluster(cl)
    print('  inspected ok, nodes:', len(st.nodes))
    for n in st.nodes:
        print('   ', n.name, n.reachable, n.error)
except Exception as e:
    import traceback; traceback.print_exc()
" 2>&1 | cut -c1-170 | sed 's/^/  /'

echo
echo "=== 6. can it resolve the primary? ==="
sudo docker exec ha-control sh -c 'getent hosts 10.0.0.1 2>/dev/null; echo "---"; nc -z -w 3 10.0.0.1 5432 && echo "5432 OPEN" || echo "5432 closed"' 2>&1 | sed 's/^/  /'
