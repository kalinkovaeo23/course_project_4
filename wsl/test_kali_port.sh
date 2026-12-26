#!/bin/bash
for ip in 192.168.56.60 192.168.56.240; do
  if timeout 3 bash -c "</dev/tcp/$ip/22" 2>/dev/null; then
    echo "$ip:22 open"
  else
    echo "$ip:22 closed"
  fi
done
