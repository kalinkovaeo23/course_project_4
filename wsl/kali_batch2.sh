#!/bin/bash
export DISPLAY=:0
export SSH_ASKPASS=/tmp/kali_askpass.sh
export SSH_ASKPASS_REQUIRE=force

setsid -w ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o PreferredAuthentications=password -o PubkeyAuthentication=no \
  kate@192.168.56.60 'cat > /tmp/job_token && chmod 600 /tmp/job_token' < /tmp/job_token

setsid -w ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o PreferredAuthentications=password -o PubkeyAuthentication=no \
  kate@192.168.56.60 'bash -s' <<'EOS' > /tmp/kali-batch2.txt 2>/tmp/kali-batch2.err
echo "=== 1. SSH AUTH METHODS (no auth) ==="
echo -n "server_ssh="; timeout 5 ssh -o BatchMode=yes -o PreferredAuthentications=none -o PubkeyAuthentication=no -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p 22 kate@192.168.56.240 true 2>&1 | tail -1
echo -n "wsl_ssh_2222="; timeout 5 ssh -o BatchMode=yes -o PreferredAuthentications=none -o PubkeyAuthentication=no -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p 2222 kate@192.168.56.1 true 2>&1 | tail -1
echo "=== 2. RAW STREAM PORT 8081 ==="
curl -sS -m 3 -o /dev/null -w 'raw_8081_http=%{http_code}\n' http://192.168.56.1:8081/ 2>&1
echo "=== 3. HTTP 80 ==="
curl -sI -m 5 http://192.168.56.240/ 2>&1 | head -5
echo "=== 4. TOKEN + RATE LIMIT ==="
T=$(cat /tmp/job_token)
echo -n "health_no_token="; curl -s --max-time 5 -o /dev/null -w '%{http_code}' http://192.168.56.1:8090/health; echo
echo -n "status_with_token="; curl -s --max-time 5 -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $T" 'http://192.168.56.1:8090/status?job=009280f392f11fb49869'; echo
echo "30x_enqueue_with_token:"
for i in $(seq 1 30); do curl -s --max-time 5 -o /dev/null -w '%{http_code}\n' -X POST -H "Authorization: Bearer $T" 'http://192.168.56.1:8090/enqueue'; done | sort | uniq -c
echo "429_headers:"
curl -s --max-time 5 -D - -o /dev/null -X POST -H "Authorization: Bearer $T" 'http://192.168.56.1:8090/enqueue' | grep -i '^HTTP/\|^Retry-After'
rm -f /tmp/job_token
EOS
rc=$?
rm -f /tmp/job_token
echo "RC=$rc"
echo "OUT_LINES=$(wc -l < /tmp/kali-batch2.txt)"
echo "ERR_LINES=$(wc -l < /tmp/kali-batch2.err)"
