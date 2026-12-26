#!/bin/bash
JOB=c6632b19e0a0d754f72f
cd ~/gdpr-project || exit 1
echo ---DATA_JOBS_RECENT---
ls -lt data/jobs 2>&1 | head -8
echo ---FIND_JOB---
find data -maxdepth 3 -name "$JOB" 2>/dev/null
echo ---INNER_JOBS---
docker exec gdpr_job_api_torch sh -c 'ls -lt /data/jobs | head -8'
echo ---LOG_GREP---
docker logs gdpr_job_api_torch 2>&1 | grep -i 'enqueue\|c663\|Ошибка\|Traceback' | tail -30
echo ---MOUNTS---
docker inspect gdpr_job_api_torch --format '{{range .Mounts}}{{println .Source "->" .Destination}}{{end}}'
