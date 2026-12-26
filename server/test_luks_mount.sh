#!/bin/bash
# Verify that crypttab/fstab can reopen and mount the LUKS archive.
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then echo "run with sudo" >&2; exit 1; fi
umount /mnt/zm-encrypted 2>/dev/null || true
cryptsetup luksClose zm_crypt 2>/dev/null || true
systemctl daemon-reload
systemctl start systemd-cryptsetup@zm_crypt.service
mount /mnt/zm-encrypted
df -h /mnt/zm-encrypted | tail -1
echo "LUKS_REOPEN_OK"
