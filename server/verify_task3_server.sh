#!/bin/bash
cd /var/www/html/gdpr || exit 1
JOB=009280f392f11fb49869
echo ---upload_log_with_token---
curl -sk "https://127.0.0.1/upload.php?action=log&job=$JOB" | head -c 300; echo
echo ---api_vault_with_token---
curl -sk "https://127.0.0.1/api.php?action=vault" | head -c 300; echo
echo ---callback_no_secret---
curl -sk -o /dev/null -w '%{http_code}\n' "https://127.0.0.1/upload.php?action=advance&job=nope"
echo ---callback_with_secret---
S=$(cat cache/callback_secret.txt)
curl -sk -o /dev/null -w '%{http_code}\n' -H "X-Callback-Secret: $S" "https://127.0.0.1/upload.php?action=advance&job=nope"
echo ---finalize_no_secret---
curl -sk -o /dev/null -w '%{http_code}\n' "https://127.0.0.1/upload.php?action=finalize&job=nope"
