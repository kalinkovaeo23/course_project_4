#!/bin/bash
# Временный публичный HTTPS-туннель Cloudflare (Quick Tunnel) к панели.
# Открывает только 443 сервера; 8090/8091/8200 наружу не идут.
# Ссылка живёт, пока запущен cloudflared; при перезапуске меняется.
set -u
cd /home/kate || exit 1

pkill -f 'cloudflared tunnel --no-autoupdate --url https://127.0.0.1:443' 2>/dev/null || true
: > /home/kate/cloudflared.log

nohup cloudflared tunnel --no-autoupdate --url https://127.0.0.1:443 --no-tls-verify \
    >> /home/kate/cloudflared.log 2>&1 &

for i in $(seq 1 40); do
    URL=$(grep -oE 'https://[a-zA-Z0-9.-]+\.trycloudflare\.com' /home/kate/cloudflared.log | head -1)
    if [ -n "$URL" ]; then
        echo "$URL"
        exit 0
    fi
    sleep 1
done

echo "URL не найден, смотри /home/kate/cloudflared.log" >&2
tail -20 /home/kate/cloudflared.log >&2
exit 1
