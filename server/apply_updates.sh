#!/bin/bash
# F-10: apply pending security updates (no VM snapshot available in this session).
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then echo "run with sudo" >&2; exit 1; fi
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" upgrade
apt-get -y autoremove
apt-get -y clean
echo "UPGRADE_DONE"
apt-get -s upgrade 2>/dev/null | grep -c '^Inst ' || true
