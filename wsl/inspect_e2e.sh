#!/bin/bash
JOB=8b15c8c48cfb310cdfad
cd ~/gdpr-project || exit 1
echo ---STATE---
cat data/jobs/$JOB/state_torch.json 2>&1; echo
echo ---LOG---
tail -25 data/jobs/$JOB/pipeline_torch.log 2>&1
echo ---JOBAPI_LOG---
docker logs --tail 12 gdpr_job_api_torch 2>&1
echo ---OOM---
dmesg 2>&1 | grep -i -E 'killed process|out of memory|oom-kill' | tail -8
echo ---MEM---
free -m | head -3
