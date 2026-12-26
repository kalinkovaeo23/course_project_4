#!/bin/bash
B=https://192.168.56.240
C=/tmp
rm -f $C/u_sec.jar $C/u_dir.jar
curl -sk -o /dev/null -c $C/u_sec.jar -X POST -d 'login=security&password=Sec-4kR8nW2zB6qY1#' "$B/auth.php?action=login"
SHARE_SB=$(docker exec gdpr_job_api_torch python3 -c 'import os, json, hvac
c = hvac.Client(url=os.getenv("VAULT_ADDR"), verify=os.getenv("VAULT_CACERT"))
c.auth.approle.login(role_id=os.getenv("VAULT_ROLE_ID"), secret_id=os.getenv("VAULT_SECRET_ID"))
s = c.secrets.kv.v2.read_secret_version(path="gdpr/shares/torch/sb")["data"]["data"]["share"]
if isinstance(s, str) and s.strip().startswith("{"):
    s = json.loads(s).get("value", s)
print(s)')
echo "sb_len=${#SHARE_SB}"
echo -n "security_unmask="
curl -sk -b $C/u_sec.jar --data-urlencode "password=$SHARE_SB" "$B/api.php?action=auth"; echo

curl -sk -o /dev/null -c $C/u_dir.jar -X POST -d 'login=director&password=Dir-9tF3hJ7cM5xP2@' "$B/auth.php?action=login"
SHARE_DIR=$(docker exec gdpr_job_api_torch python3 -c 'import os, json, hvac
c = hvac.Client(url=os.getenv("VAULT_ADDR"), verify=os.getenv("VAULT_CACERT"))
c.auth.approle.login(role_id=os.getenv("VAULT_ROLE_ID"), secret_id=os.getenv("VAULT_SECRET_ID"))
s = c.secrets.kv.v2.read_secret_version(path="gdpr/shares/torch/director")["data"]["data"]["share"]
if isinstance(s, str) and s.strip().startswith("{"):
    s = json.loads(s).get("value", s)
print(s)')
echo "dir_len=${#SHARE_DIR}"
echo -n "director_unmask="
curl -sk -b $C/u_dir.jar --data-urlencode "password=$SHARE_DIR" "$B/api.php?action=auth"; echo

echo "---AUDIT_LAST---"
curl -sk -b $C/u_sec.jar "$B/api.php?action=audit&limit=8"; echo
echo "---VERIFY---"
curl -sk -b $C/u_sec.jar "$B/api.php?action=audit_verify"; echo
rm -f $C/u_sec.jar $C/u_dir.jar
