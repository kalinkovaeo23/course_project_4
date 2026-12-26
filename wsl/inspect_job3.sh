#!/bin/bash
cd ~/gdpr-project || exit 1
echo ---STARTED---
docker inspect gdpr_job_api_torch --format 'started={{.State.StartedAt}} created={{.Created}}'
docker inspect gdpr_job_api_paddle --format 'started={{.State.StartedAt}} created={{.Created}}'
echo ---ALL_CONTAINERS---
docker ps -a --format '{{.Names}}|{{.Status}}|{{.Ports}}' | head -20
echo ---LOGS_WITH_TS---
docker logs --timestamps --since 15m gdpr_job_api_torch 2>&1 | head -40
echo ---SERVER_TIME---
date -u
