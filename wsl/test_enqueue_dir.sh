#!/bin/bash
cd ~/gdpr-project || exit 1
T=$(grep '^JOB_API_TOKEN=' .env | cut -d= -f2-)
echo ---POST_BAD_SRC---
curl -s -o /dev/null -w '%{http_code}\n' -X POST -H "Authorization: Bearer $T" 'http://127.0.0.1:8090/enqueue?job=t3testjob01&src=ftp://bad'
echo ---HOST_DIR---
ls -ld data/jobs/t3testjob01 2>&1
echo ---INNER_DIR---
docker exec gdpr_job_api_torch ls -ld /data/jobs/t3testjob01 2>&1
echo ---LOG---
docker logs --timestamps gdpr_job_api_torch 2>&1 | grep -E 't3testjob|POST /enqueue' | tail -5
