#!/bin/bash
# Temporary public HTTPS tunnel to the local-only 8088 vhost (localhost.run).
# Cloudflare Quick Tunnel is blocked by the provider on this network
# (api.trycloudflare.com resets the TLS connection), so localhost.run is used.
set -u
cd /home/kate || exit 1

pkill -f 'ssh .* -R 80:localhost:8088 .*localhost\.run' 2>/dev/null || true
: > /home/kate/lhr_tunnel.log

nohup ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \
    -o ExitOnForwardFailure=yes -N \
    -R 80:localhost:8088 nokey@localhost.run \
    >> /home/kate/lhr_tunnel.log 2>&1 &

for i in $(seq 1 45); do
    URL=$(grep -aoE '[a-zA-Z0-9-]+\.app\.lhr\.life' /home/kate/lhr_tunnel.log | head -1)
    if [ -n "$URL" ]; then
        echo "https://$URL"
        exit 0
    fi
    sleep 1
done

echo "URL не найден, смотри /home/kate/lhr_tunnel.log" >&2
tail -30 /home/kate/lhr_tunnel.log >&2
exit 1
