#!/bin/bash
cd ~/gdpr-project || exit 1
echo ---POSTS---
docker logs --timestamps gdpr_job_api_torch 2>&1 | grep -E 'POST|enqueue|c6632b19' | tail -20
echo ---VAULT_LOG---
docker logs --tail 12 gdpr_vault 2>&1
echo ---JOBAPI_RESTARTS---
docker inspect gdpr_job_api_torch --format 'restartcount={{.RestartCount}} started={{.State.StartedAt}}'
echo ---SERVER_E2E_JOB---
echo '(check on server separately)'
