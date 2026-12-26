#!/bin/bash
# F-02/F-11: disable password SSH and legacy MACs on this host.
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then echo "run with sudo" >&2; exit 1; fi
mkdir -p /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/99-dsh-hardening.conf <<'EOF'
# DSH hardening: key-only SSH, modern MACs only.
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
PermitEmptyPasswords no
MaxAuthTries 3
X11Forwarding no
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com
EOF
chmod 644 /etc/ssh/sshd_config.d/99-dsh-hardening.conf
sshd -t
sshd -T > /tmp/sshd_effective.txt
grep -q '^pubkeyauthentication yes' /tmp/sshd_effective.txt || { echo "pubkey auth disabled - abort"; exit 1; }
[ -s /home/kate/.ssh/authorized_keys ] || { echo "authorized_keys missing - abort"; exit 1; }
systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || service ssh reload
echo "SSHD_HARDENED"
sshd -T 2>/dev/null | grep -E '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin|pubkeyauthentication|macs|maxauthtries|x11forwarding)' || true
