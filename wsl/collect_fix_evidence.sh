#!/bin/bash
# Collect WSL-side evidence after F-02/F-03/F-07 fixes (23.12.2026).
set -u
echo "=== date ==="
date -Is; hostname
echo "=== containers ==="
docker ps --format '{{.Names}} | {{.Status}} | {{.Ports}}'
echo "=== keys directory (must be empty of shares) ==="
ls -la /home/kate/gdpr-project/keys 2>/dev/null || echo keys-dir-absent
find /home/kate/gdpr-project/keys -maxdepth 1 -type f 2>/dev/null || true
echo "=== key restore via Vault (no disk writes) ==="
docker exec gdpr_job_api_torch python3 -c 'from key_provider import get_master_key; k=get_master_key("torch"); print("key_len", len(k))'
echo "=== keys after restore ==="
ls -la /home/kate/gdpr-project/keys 2>/dev/null || echo keys-dir-absent
echo "=== sshd effective ==="
sshd -T 2>/dev/null | grep -E '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin|pubkeyauthentication|maxauthtries|x11forwarding|macs|allowusers)'
echo "=== SSH without auth (WSL) ==="
timeout 5 ssh -o BatchMode=yes -o PreferredAuthentications=none -o PubkeyAuthentication=no -o StrictHostKeyChecking=no kate@127.0.0.1 true 2>&1 | tail -1
echo "=== listeners 8081 on WSL ==="
ss -ltnp 2>/dev/null | grep 8081 || true
echo "=== reverse tunnel service ==="
systemctl is-active gdpr-ws-tunnel.service
ss -ltn 2>/dev/null | grep 18081 || true
echo "=== raw 8081 from WSL (must fail) ==="
timeout 4 bash -c 'cat < /dev/null > /dev/tcp/192.168.56.1/8081' 2>&1 && echo RAW_8081_OPEN || echo RAW_8081_CLOSED
echo "=== HTTP 80 from WSL ==="
curl -s -o /dev/null -D - http://192.168.56.240/ | grep -iE '^(HTTP/|location)'
echo "=== HTTPS 443 from WSL (with lab CA) ==="
curl -s --cacert /home/kate/gdpr-project/vault/certs/gdpr-ca.crt -o /dev/null -D - https://192.168.56.240/ | grep -iE '^(HTTP/|strict-transport-security|x-frame-options|x-content-type-options|referrer-policy)'
echo "=== TLS verify with IP SAN ==="
curl -s --cacert /home/kate/gdpr-project/vault/certs/gdpr-ca.crt -o /dev/null -w 'https_with_ca=%{http_code}\n' https://192.168.56.240/
echo "=== END ==="
