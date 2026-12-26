#!/bin/bash
B=https://127.0.0.1
C=/tmp
rm -f $C/op.jar $C/sec.jar $C/dir.jar
code() { curl -sk -o /dev/null -w '%{http_code}' "$@"; }

echo "me_anon:"; curl -sk "$B/auth.php?action=me"; echo
echo "api_anon=$(code "$B/api.php?action=vault")"
echo "upload_anon=$(code "$B/upload.php?action=status&job=0123456789")"
echo "login_wrong=$(code -X POST -d 'login=operator&password=wrong' "$B/auth.php?action=login")"

echo "---LOGIN_OPERATOR---"
curl -sk -D - -o /tmp/login.json -c $C/op.jar -X POST -d 'login=operator&password=Op-7vQ2mX9pL4sT8!' "$B/auth.php?action=login" | grep -i '^set-cookie' | sed 's/gdpr_sid=[^;]*/gdpr_sid=<redacted>/'
cat /tmp/login.json; echo
echo "me_operator:"; curl -sk -b $C/op.jar "$B/auth.php?action=me"; echo
echo "api_auth_operator=$(code -b $C/op.jar -X POST -d 'password=x' "$B/api.php?action=auth")"
echo "upload_submit_operator=$(code -b $C/op.jar "$B/upload.php?action=submit")"
echo "unmask_operator=$(code -b $C/op.jar "$B/unmask.php")"
echo "logout_operator=$(code -b $C/op.jar -X POST "$B/auth.php?action=logout")"
echo -n "me_after_logout: "; curl -sk -b $C/op.jar "$B/auth.php?action=me"; echo

echo "---LOGIN_SECURITY---"
curl -sk -o /dev/null -c $C/sec.jar -X POST -d 'login=security&password=Sec-4kR8nW2zB6qY1#' "$B/auth.php?action=login"
echo "api_auth_security_nopass:"; curl -sk -b $C/sec.jar -X POST "$B/api.php?action=auth"; echo
echo "upload_status_security:"; curl -sk -b $C/sec.jar "$B/upload.php?action=status&job=nope"; echo
echo "unmask_security=$(code -b $C/sec.jar "$B/unmask.php")"

echo "---LOGIN_DIRECTOR---"
curl -sk -o /dev/null -c $C/dir.jar -X POST -d 'login=director&password=Dir-9tF3hJ7cM5xP2@' "$B/auth.php?action=login"
echo -n "me_director: "; curl -sk -b $C/dir.jar "$B/auth.php?action=me"; echo

echo "---DENIED_BACKUPS---"
echo "bak_index=$(code "$B/index.html.bak-20261221-0200")"
echo "bak_api=$(code "$B/api.php.bak-20261221-0200")"
echo "old_inc=$(code "$B/gdpr_api_body.inc.php")"

echo "---SOURCE_CHECK---"
cd /var/www/html/gdpr
echo "index_sessionStorage=$(grep -c sessionStorage index.html)"
echo "index_CRED=$(grep -c 'const CRED' index.html)"
echo "users_hashes=$(grep -c password_hash cache/users.json)"
