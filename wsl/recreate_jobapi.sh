#!/bin/bash
cd ~/gdpr-project || exit 1
docker compose up -d --force-recreate job-api-torch job-api-paddle 2>&1 | tail -6
sleep 8
echo ---HOST_CURL---
curl -sS -m 5 http://127.0.0.1:8090/health 2>&1; echo
echo ---PS---
docker compose ps 2>&1 | head -10
