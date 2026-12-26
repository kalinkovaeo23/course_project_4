#!/bin/bash
# F-03: Apache reaches torch-stream only through the loopback reverse tunnel.
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then echo "run with sudo" >&2; exit 1; fi
VH=/etc/apache2/sites-available/gdpr-ssl.conf
TS=$(date +%Y%m%d-%H%M%S)
cp "$VH" "$VH.bak-$TS"
sed -i \
  -e 's#ProxyPass /ws ws://192\.168\.56\.1:8081/#ProxyPass /ws ws://127.0.0.1:18081/#' \
  -e 's#ProxyPassReverse /ws ws://192\.168\.56\.1:8081/#ProxyPassReverse /ws ws://127.0.0.1:18081/#' \
  "$VH"
grep -n 'ProxyPass' "$VH"
apache2ctl configtest
systemctl reload apache2
echo "WS_TUNNEL_PROXY_APPLIED backup=$TS"
