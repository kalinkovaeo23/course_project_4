#!/bin/bash
export DISPLAY=:0
export SSH_ASKPASS=/tmp/kali_askpass.sh
export SSH_ASKPASS_REQUIRE=force
setsid -w ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o PreferredAuthentications=password -o PubkeyAuthentication=no \
  kate@192.168.56.60 'bash -s' <<'EOS' > /tmp/kali-security.txt 2>/tmp/kali-security.err
echo "=== NMAP SERVER SERVICES/SCRIPTS ==="
nmap -Pn -sV -sC --host-timeout 120s -p 22,80,443 192.168.56.240
echo "=== NMAP HOST SERVICES ==="
nmap -Pn -sV --version-light --host-timeout 90s -p 2222,8081,8090,8091,8200 192.168.56.1
echo "=== NMAP SSH/TLS ALGOS ==="
nmap -Pn --host-timeout 90s -p 22,80,443 --script ssh2-enum-algos,ssl-enum-ciphers 192.168.56.240
echo "=== NMAP SSH WSL ==="
nmap -Pn --host-timeout 60s -p 2222 --script ssh2-enum-algos 192.168.56.1
echo "=== WHATWEB ==="
whatweb -a 3 https://192.168.56.240 2>&1
echo "=== SSLSCAN ==="
sslscan 192.168.56.240:443 2>&1
echo "=== NIKTO ==="
timeout 120 nikto -h https://192.168.56.240 -ssl -nointeractive 2>&1
EOS
rc=$?
echo "RC=$rc"
echo "OUT_LINES=$(wc -l < /tmp/kali-security.txt)"
echo "ERR_LINES=$(wc -l < /tmp/kali-security.err)"
