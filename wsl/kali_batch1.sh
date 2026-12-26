#!/bin/bash
export DISPLAY=:0
export SSH_ASKPASS=/tmp/kali_askpass.sh
export SSH_ASKPASS_REQUIRE=force
setsid -w ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o PreferredAuthentications=password -o PubkeyAuthentication=no \
  kate@192.168.56.60 'bash -s' <<'EOS' > /tmp/kali-batch1.txt 2>/tmp/kali-batch1.err
echo "=== 1. KALI ==="
date -u
hostname
ip -br a
ip route
echo "=== 2. NMAP SERVER 192.168.56.240 ==="
nmap -Pn -sT -p- --min-rate 1000 192.168.56.240
echo "=== 3. NMAP HOST 192.168.56.1 ==="
nmap -Pn -sT -p 22,80,443,2222,8081,8090,8091,8200 192.168.56.1
echo "=== 4. WEB WITHOUT AUTH ==="
code() { curl -sk -o /dev/null -w '%{http_code}' "$@"; }
echo -n "panel="; code 'https://192.168.56.240/'; echo
echo -n "api_vault_anon="; code 'https://192.168.56.240/api.php?action=vault'; echo
echo -n "upload_status_anon="; code 'https://192.168.56.240/upload.php?action=status&job=0123456789'; echo
echo -n "cache_job_token="; code 'https://192.168.56.240/cache/job_token.txt'; echo
echo -n "cache_users="; code 'https://192.168.56.240/cache/users.json'; echo
echo -n "cache_audit="; code 'https://192.168.56.240/cache/audit.log'; echo
echo -n "unmask_anon="; code 'https://192.168.56.240/unmask.php'; echo
echo -n "backup_index="; code 'https://192.168.56.240/index.html.bak-20261221-0200'; echo
echo -n "legacy_index_php="; code 'https://192.168.56.240/index.php'; echo
echo "=== 5. JOB API FROM KALI ==="
echo -n "jobapi_health="; curl -s --max-time 5 -o /dev/null -w '%{http_code}' 'http://192.168.56.1:8090/health'; echo
echo -n "jobapi_status_no_token="; curl -s --max-time 5 -o /dev/null -w '%{http_code}' 'http://192.168.56.1:8090/status?job=x'; echo
echo -n "paddle_status_no_token="; curl -s --max-time 5 -o /dev/null -w '%{http_code}' 'http://192.168.56.1:8091/status?job=x'; echo
echo "=== 6. OPERATOR RBAC ==="
rm -f /tmp/op.jar
echo -n "login_operator="; code -c /tmp/op.jar -X POST -d 'login=operator&password=Op-7vQ2mX9pL4sT8!' 'https://192.168.56.240/auth.php?action=login'; echo
echo -n "me_operator="; curl -sk -b /tmp/op.jar 'https://192.168.56.240/auth.php?action=me'; echo
echo -n "api_auth_operator="; code -b /tmp/op.jar -X POST -d 'password=x' 'https://192.168.56.240/api.php?action=auth'; echo
echo -n "upload_submit_operator="; code -b /tmp/op.jar 'https://192.168.56.240/upload.php?action=submit'; echo
echo -n "unmask_operator="; code -b /tmp/op.jar 'https://192.168.56.240/unmask.php'; echo
echo -n "audit_operator="; code -b /tmp/op.jar 'https://192.168.56.240/api.php?action=audit&limit=5'; echo
echo -n "audit_verify_operator="; code -b /tmp/op.jar 'https://192.168.56.240/api.php?action=audit_verify'; echo
echo "=== 7. TLS CERT ==="
timeout 5 openssl s_client -connect 192.168.56.240:443 -servername videoserver </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -ext subjectAltName 2>&1
EOS
rc=$?
echo "RC=$rc"
echo "OUT_LINES=$(wc -l < /tmp/kali-batch1.txt)"
echo "ERR_LINES=$(wc -l < /tmp/kali-batch1.err)"
