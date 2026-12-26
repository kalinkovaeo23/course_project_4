#!/bin/bash
cd ~/gdpr-project || exit 1
echo ---INFO---
docker info --format '{{.ServerVersion}} mem={{.MemTotal}}' 2>&1
echo ---PS---
docker compose ps -a 2>&1 | head -20
echo ---HOST_CURL---
curl -sS -m 5 http://127.0.0.1:8090/health 2>&1; echo
echo ---INNER---
docker exec gdpr_job_api_torch python3 -c 'import urllib.request;print(urllib.request.urlopen("http://127.0.0.1:8090/health",timeout=5).read().decode())' 2>&1
