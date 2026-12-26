#!/bin/bash
# Остановить публичный Quick Tunnel.
pkill -f 'cloudflared tunnel --no-autoupdate --url https://127.0.0.1:443' 2>/dev/null || true
echo "Туннель остановлен"
