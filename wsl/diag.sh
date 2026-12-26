#!/bin/bash
cd ~/gdpr-project || exit 1
echo ---ENV_NAMES---
cut -d= -f1 .env | tail -4
echo ---LEN---
awk -F= '/^JOB_API_TOKEN=/{print "job=" length($2)} /^CALLBACK_SECRET=/{print "cb=" length($2)}' .env
echo ---COMPOSE---
grep -n 'JOB_API_TOKEN\|CALLBACK_SECRET' docker-compose.yml
echo ---INSPECT---
docker inspect gdpr_job_api_torch --format '{{range .Config.Env}}{{println .}}{{end}}' | sed 's/=.*/=<hidden>/'
