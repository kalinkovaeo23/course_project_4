#!/bin/bash
JOB=c6632b19e0a0d754f72f
cd ~/gdpr-project || exit 1
echo ---STATE---
cat data/jobs/$JOB/state_torch.json 2>&1; echo
echo ---PIPELINE_LOG---
tail -30 data/jobs/$JOB/pipeline_torch.log 2>&1
echo ---JOBAPI_LOG---
docker logs --tail 30 gdpr_job_api_torch 2>&1
echo ---GPU---
docker exec gdpr_job_api_torch sh -c 'nvidia-smi --query-gpu=name,memory.used,memory.total,utilization.gpu --format=csv,noheader 2>&1 | head -3'
echo ---PS--- 
docker ps --format '{{.Names}} {{.Status}}' 2>&1
