#!/bin/bash
B=https://127.0.0.1
C=/tmp
cd /var/www/html/gdpr || exit 1
rm -f $C/audit_test.jar
code() { curl -sk -o /dev/null -w '%{http_code}' "$@"; }

echo "audit_anon=$(code "$B/api.php?action=audit")"
echo "verify_anon=$(code "$B/api.php?action=audit_verify")"
echo "login_fail=$(code -X POST -d 'login=operator&password=wrong' "$B/auth.php?action=login")"
curl -sk -o /dev/null -c $C/audit_test.jar -X POST -d 'login=operator&password=Op-7vQ2mX9pL4sT8!' "$B/auth.php?action=login"
echo "operator_forbidden=$(code -b $C/audit_test.jar -X POST -d 'password=x' "$B/api.php?action=auth")"
curl -sk -o /dev/null -b $C/audit_test.jar -X POST "$B/auth.php?action=logout"
curl -sk -o /dev/null -c $C/audit_test.jar -X POST -d 'login=security&password=Sec-4kR8nW2zB6qY1#' "$B/auth.php?action=login"
echo "---AUDIT_BEFORE---"
curl -sk -b $C/audit_test.jar "$B/api.php?action=audit&limit=20" | head -c 1600; echo
echo "---VERIFY1---"
curl -sk -b $C/audit_test.jar "$B/api.php?action=audit_verify"; echo

cp cache/audit.log /tmp/audit.log.testbak
cp cache/audit.head /tmp/audit.head.testbak
restore() {
    cp /tmp/audit.log.testbak cache/audit.log
    cp /tmp/audit.head.testbak cache/audit.head
    chmod 664 cache/audit.log cache/audit.head
    chgrp www-data cache/audit.log cache/audit.head
}
trap restore EXIT

N=$(wc -l < cache/audit.log)
echo "lines=$N"
echo "---DELETE_MIDDLE(2)---"
sed -i '2d' cache/audit.log
curl -sk -b $C/audit_test.jar "$B/api.php?action=audit_verify"; echo
restore
echo "---VERIFY_AFTER_RESTORE---"
curl -sk -b $C/audit_test.jar "$B/api.php?action=audit_verify"; echo

echo "---DELETE_LAST($N)---"
sed -i "${N}d" cache/audit.log
curl -sk -b $C/audit_test.jar "$B/api.php?action=audit_verify"; echo
restore
echo "---VERIFY_FINAL---"
curl -sk -b $C/audit_test.jar "$B/api.php?action=audit_verify"; echo
echo "---HEAD---"
cat cache/audit.head
