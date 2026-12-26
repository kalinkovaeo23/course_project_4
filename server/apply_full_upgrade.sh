#!/bin/bash
# F-10: finish the 5 remaining (held-back) upgrades with full-upgrade.
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then echo "run with sudo" >&2; exit 1; fi
export DEBIAN_FRONTEND=noninteractive
apt-get -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" full-upgrade
apt-get -y autoremove
apt-get -y clean
echo "FULL_UPGRADE_DONE"
apt list --upgradable 2>/dev/null | sed -n '2,20p'
