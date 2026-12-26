#!/bin/bash
# Temporary public HTTPS tunnel to local-only 8088 via Pinggy (free, 60 min).
# Cloudflare Quick Tunnel is blocked on this network; localhost.run did not
# allocate a URL, Pinggy works and gives a URL immediately.
set -u
cd /home/kate || exit 1

pkill -f 'ssh .* -R0:localhost:8088 a\.pinggy\.io' 2>/dev/null || true
: > /home/kate/pinggy_tunnel.log

nohup ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \
    -p 443 -R0:localhost:8088 a.pinggy.io \
    >> /home/kate/pinggy_tunnel.log 2>&1 &

for i in $(seq 1 30); do
    URL=$(grep -aoE 'https://[a-zA-Z0-9.-]+\.(run\.pinggy-free\.link|free\.pinggy\.net)' /home/kate/pinggy_tunnel.log | head -1)
    if [ -n "$URL" ]; then
        echo "$URL"
        exit 0
    fi
    sleep 1
done

echo "URL не найден, смотри /home/kate/pinggy_tunnel.log" >&2
tail -30 /home/kate/pinggy_tunnel.log >&2
exit 1
