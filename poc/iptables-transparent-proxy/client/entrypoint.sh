#!/bin/sh
set -eu

TRAJECT_IP=$(getent hosts traject | awk '{print $1}')
echo "=== resolved traject -> ${TRAJECT_IP} ==="

# Transparently force this container's own egress on 80/443 to traject,
# regardless of what it was actually addressed to. This is the DNAT
# equivalent of what a sidecar/init container would set up for a real
# workload; no client-side proxy config involved.
iptables -t nat -A OUTPUT -p tcp --dport 80  -j DNAT --to-destination "${TRAJECT_IP}:8080"
iptables -t nat -A OUTPUT -p tcp --dport 443 -j DNAT --to-destination "${TRAJECT_IP}:8080"

echo "=== iptables nat OUTPUT rules ==="
iptables -t nat -L OUTPUT -n -v

echo
echo "=== curl http://echoserver/ (transparently redirected to traject:8080) ==="
curl -m 5 -v -o /tmp/http.out http://echoserver/ 2>&1 || echo "curl exit=$?"
echo "--- body ---"
cat /tmp/http.out 2>/dev/null || true

echo
echo "=== curl https://echoserver/ (transparently redirected to traject:8080) ==="
curl -m 5 -k -v -o /tmp/https.out https://echoserver/ 2>&1 || echo "curl exit=$?"
echo "--- body ---"
cat /tmp/https.out 2>/dev/null || true

echo
echo "=== done. Container will stay up for manual inspection (docker compose exec client sh) ==="
sleep 3600
