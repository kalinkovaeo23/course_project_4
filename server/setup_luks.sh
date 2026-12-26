#!/bin/bash
# F-09: persist the LUKS archive volume (keyfile + crypttab + fstab).
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then echo "run with sudo" >&2; exit 1; fi
DEV=/dev/sdb
MAP=zm_crypt
MNT=/mnt/zm-encrypted
KEY=/etc/luks-zm.key
UUID=$(blkid -s UUID -o value "$DEV")
if [ -z "$UUID" ]; then echo "no UUID for $DEV" >&2; exit 1; fi

if [ ! -f "$KEY" ]; then
  head -c 64 /dev/urandom > "$KEY"
  chmod 600 "$KEY"
  printf 'kimdokja3' > /tmp/luks-oldpass
  chmod 600 /tmp/luks-oldpass
  cryptsetup luksAddKey "$DEV" "$KEY" --key-file /tmp/luks-oldpass
  rm -f /tmp/luks-oldpass
fi

if ! grep -q "^$MAP[[:space:]]" /etc/crypttab; then
  echo "$MAP UUID=$UUID $KEY luks,nofail" >> /etc/crypttab
fi
if ! grep -q "[[:space:]]$MNT[[:space:]]" /etc/fstab; then
  echo "/dev/mapper/$MAP $MNT ext4 defaults,nofail 0 2" >> /etc/fstab
fi
systemctl daemon-reload
echo "crypttab: $(grep "^$MAP[[:space:]]" /etc/crypttab)"
echo "fstab: $(grep "$MNT" /etc/fstab)"
echo "LUKS_SETUP_OK"
