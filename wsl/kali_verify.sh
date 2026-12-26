#!/bin/bash
export DISPLAY=:0
export SSH_ASKPASS=/tmp/kali_askpass.sh
export SSH_ASKPASS_REQUIRE=force
setsid -w ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o PreferredAuthentications=password -o PubkeyAuthentication=no \
  kate@192.168.56.60 "curl -sk -b /tmp/op.jar 'https://192.168.56.240/api.php?action=audit_verify'"
