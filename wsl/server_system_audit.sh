#!/bin/bash
B=https://192.168.56.240
C=/tmp
rm -f $C/sysop.jar
curl -sk -c $C/sysop.jar -X POST -d 'login=operator&password=Op-7vQ2mX9pL4sT8!' "$B/auth.php?action=login" >/dev/null
curl -sk -b $C/sysop.jar "$B/api.php?action=system" > /tmp/sec-audit.json
echo "SIZE=$(wc -c < /tmp/sec-audit.json)"
echo "HEAD=$(head -c 160 /tmp/sec-audit.json)"
