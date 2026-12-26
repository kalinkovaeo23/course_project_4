#!/bin/bash
# F-01: HTTP 80 -> permanent redirect to HTTPS, no panel/ws on 80.
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then echo "run with sudo" >&2; exit 1; fi
TS=$(date +%Y%m%d-%H%M%S)
VH=/etc/apache2/sites-available/gdpr.conf
cp "$VH" "$VH.bak-$TS"
install -m 644 /tmp/gdpr.conf "$VH"
apache2ctl configtest
systemctl reload apache2
echo "F01_APPLIED backup=$TS"
