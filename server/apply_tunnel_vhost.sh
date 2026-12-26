#!/bin/bash
# F-08: local-only HTTP vhost for a public HTTPS tunnel.
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then echo "run with sudo" >&2; exit 1; fi
install -m 644 /tmp/gdpr-tunnel.conf /etc/apache2/sites-available/gdpr-tunnel.conf
a2ensite gdpr-tunnel >/dev/null
apache2ctl configtest
systemctl reload apache2
echo "TUNNEL_VHOST_APPLIED"
ss -ltn | grep ':8088' || true
