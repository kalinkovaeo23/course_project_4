#!/bin/bash
cd /var/www/html/gdpr || exit 1
S=$(cat cache/callback_secret.txt)
code() { curl -sk -o /dev/null -w '%{http_code}' "$@"; }
echo "adv_no_secret=$(code "https://127.0.0.1/upload.php?action=advance&job=nope")"
echo "adv_with_secret=$(code -H "X-Callback-Secret: $S" "https://127.0.0.1/upload.php?action=advance&job=nope")"
echo "fin_no_secret=$(code "https://127.0.0.1/upload.php?action=finalize&job=nope")"
echo "fin_with_secret=$(code -H "X-Callback-Secret: $S" "https://127.0.0.1/upload.php?action=finalize&job=nope")"
