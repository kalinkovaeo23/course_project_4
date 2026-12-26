#!/bin/bash
cd ~/gdpr-project || exit 1
echo ---CONTAINERS---
docker ps --format '{{.Names}}|{{.Status}}'
docker inspect gdpr_job_api_torch --format 'restarts={{.RestartCount}} started={{.State.StartedAt}} status={{.State.Status}}'
echo ---HEALTH---
curl -sS -m 5 http://127.0.0.1:8090/health; echo
echo ---JOBS_DIR---
ls -lt data/jobs | head -5
echo ---VAULT---
docker compose ps vault 2>&1 | tail -2
