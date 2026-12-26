#!/bin/bash
echo "=== TLS 1.2 ==="
echo | openssl s_client -connect 192.168.56.240:443 -servername videoserver \
    -CAfile /tmp/gdpr-ca.crt -tls1_2 2>&1 | grep -E 'Protocol|Cipher|Verify return code|subject='
echo "=== TLS 1.3 ==="
echo | openssl s_client -connect 192.168.56.240:443 -servername videoserver \
    -CAfile /tmp/gdpr-ca.crt -tls1_3 2>&1 | grep -E 'Protocol|Cipher|Verify return code|subject='
