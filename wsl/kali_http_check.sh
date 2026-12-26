#!/bin/bash
export DISPLAY=:0
export SSH_ASKPASS=/tmp/kali_askpass.sh
export SSH_ASKPASS_REQUIRE=force
setsid -w ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o PreferredAuthentications=password -o PubkeyAuthentication=no \
  kate@192.168.56.60 'bash -s' <<'EOS' > /tmp/kali-http.txt 2>/tmp/kali-http.err
echo "=== HTTP 80 LOGIN ==="
rm -f /tmp/httpop.jar /tmp/https2.jar
echo -n "http_login="; curl -s -o /dev/null -w '%{http_code}' -c /tmp/httpop.jar -X POST -d 'login=operator&password=Op-7vQ2mX9pL4sT8!' 'http://192.168.56.240/auth.php?action=login'; echo
echo -n "http_me="; curl -s -b /tmp/httpop.jar 'http://192.168.56.240/auth.php?action=me'; echo
echo -n "http_audit="; curl -s -o /dev/null -w '%{http_code}' -b /tmp/httpop.jar 'http://192.168.56.240/api.php?action=audit&limit=2'; echo
echo "set-cookie-over-http:"
curl -s -D - -o /dev/null -c /tmp/httpop2.jar -X POST -d 'login=operator&password=Op-7vQ2mX9pL4sT8!' 'http://192.168.56.240/auth.php?action=login' | grep -i '^set-cookie' | sed 's/gdpr_sid=[^;]*/gdpr_sid=<redacted>/'
echo "=== HTTPS SESSION ==="
echo -n "https_me="; curl -sk -b /tmp/op.jar 'https://192.168.56.240/auth.php?action=me'; echo
echo -n "https_vault="; curl -sk -b /tmp/op.jar 'https://192.168.56.240/api.php?action=vault' | head -c 300; echo
echo -n "https_audit="; curl -sk -o /dev/null -w '%{http_code}' -b /tmp/op.jar 'https://192.168.56.240/api.php?action=audit&limit=2'; echo
echo "set-cookie-over-https:"
curl -sk -D - -o /dev/null -c /tmp/https2.jar -X POST -d 'login=operator&password=Op-7vQ2mX9pL4sT8!' 'https://192.168.56.240/auth.php?action=login' | grep -i '^set-cookie' | sed 's/gdpr_sid=[^;]*/gdpr_sid=<redacted>/'
EOS
rc=$?
echo "RC=$rc"
echo "OUT_LINES=$(wc -l < /tmp/kali-http.txt)"
