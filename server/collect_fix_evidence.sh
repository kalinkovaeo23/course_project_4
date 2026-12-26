#!/bin/bash
# Collect server-side evidence after F-01..F-11 fixes (23.12.2026).
set -u
echo "=== date ==="
date -Is; hostname
echo "=== listeners 22/80/443 ==="
ss -ltn | grep -E ':(22|80|443)[[:space:]]' || true
echo "=== HTTP 80 root ==="
curl -s -o /dev/null -D - http://127.0.0.1/ | sed -n '1,8p'
echo "=== HTTP 80 /ws ==="
curl -s -o /dev/null -D - http://127.0.0.1/ws | sed -n '1,6p'
echo "=== HTTPS 443 security headers ==="
curl -sk -o /dev/null -D - https://127.0.0.1/ | grep -iE '^(HTTP/|strict-transport-security|x-frame-options|x-content-type-options|referrer-policy|permissions-policy)'
echo "=== certificate SAN ==="
openssl x509 -in /etc/ssl/gdpr/server.crt -noout -subject -issuer -dates -ext subjectAltName
echo "=== TLS verify with lab CA (IP SAN) ==="
curl -s --cacert /etc/ssl/gdpr/ca.crt -o /dev/null -w 'https_with_ca=%{http_code}\n' https://192.168.56.240/
echo "=== sshd effective ==="
sshd -T 2>/dev/null | grep -E '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin|pubkeyauthentication|maxauthtries|x11forwarding|macs|allowusers)'
echo "=== SSH server without auth ==="
timeout 5 ssh -o BatchMode=yes -o PreferredAuthentications=none -o PubkeyAuthentication=no -o StrictHostKeyChecking=no kate@127.0.0.1 true 2>&1 | tail -1
echo "=== LUKS ==="
ls -l /etc/luks-zm.key 2>/dev/null || true
cat /etc/crypttab | grep -v '^#' | sed '/^$/d'
grep '/mnt/zm-encrypted' /etc/fstab
cryptsetup status zm_crypt 2>/dev/null | grep -E 'is active|type:|device:' || true
df -h /mnt/zm-encrypted | tail -1
echo "=== services ==="
for s in apache2 mysql; do echo -n "$s="; systemctl is-active $s; done
echo "=== ufw ==="
ufw status verbose | sed -n '1,12p'
echo "=== fail2ban ==="
fail2ban-client status 2>/dev/null | sed -n '1,10p'
echo "=== pending updates ==="
apt-get -s upgrade 2>/dev/null | grep -c '^Inst ' || true
echo "=== nmap server ports ==="
nmap -Pn -sT -p 22,80,443 192.168.56.240 2>/dev/null | sed -n '/PORT/,/Nmap done/p'
echo "=== nmap host ports ==="
nmap -Pn -sT -p 22,2222,8081,8090,8091,8200 192.168.56.1 2>/dev/null | sed -n '/PORT/,/Nmap done/p'
echo "=== root audit (sec-audit) ==="
/usr/local/sbin/sec-audit 2>/dev/null || true
echo "=== END ==="
