#!/bin/bash
cd ~/gdpr-project || exit 1
docker compose up -d --force-recreate job-api-torch job-api-paddle 2>&1 | tail -8
sleep 6
bash unseal.sh 2>&1 | tail -3
echo ---HEALTH---
curl -sS -m 5 http://127.0.0.1:8090/health 2>&1; echo
curl -sS -m 5 http://127.0.0.1:8091/health 2>&1; echo
