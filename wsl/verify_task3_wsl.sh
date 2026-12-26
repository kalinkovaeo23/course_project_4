#!/bin/bash
cd ~/gdpr-project || exit 1
bash unseal.sh 2>&1 | tail -3
T=$(grep '^JOB_API_TOKEN=' .env | cut -d= -f2-)
echo ---TOKEN_TESTS---
curl -s -o /dev/null -w 'health_open=%{http_code}\n' http://127.0.0.1:8090/health
curl -s -o /dev/null -w 'no_token=%{http_code}\n' "http://127.0.0.1:8090/status?job=nope"
curl -s -o /dev/null -w 'wrong_token=%{http_code}\n' -H "Authorization: Bearer wrong" "http://127.0.0.1:8090/status?job=nope"
curl -s -o /dev/null -w 'with_token_vault=%{http_code}\n' -H "Authorization: Bearer $T" http://127.0.0.1:8090/vault
echo ---VAULT_BODY---
curl -s -H "Authorization: Bearer $T" http://127.0.0.1:8090/vault | head -c 200; echo
