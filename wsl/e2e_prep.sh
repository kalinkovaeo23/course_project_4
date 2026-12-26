#!/bin/bash
cd ~/gdpr-project || exit 1
rm -rf data/jobs/t3testjob01 2>/dev/null
docker compose up -d vault 2>&1 | tail -3
sleep 3
bash unseal.sh 2>&1 | tail -3
curl -sS -m 5 http://127.0.0.1:8090/health; echo
