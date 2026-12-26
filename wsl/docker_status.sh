#!/bin/bash
cd ~/gdpr-project || exit 1
echo ---INFO---
docker info --format '{{.ServerVersion}} mem={{.MemTotal}}' 2>&1 | head -2
echo ---PS---
docker ps -a --format '{{.Names}}|{{.Status}}' 2>&1 | head -12
echo ---COMPOSE---
docker compose ps 2>&1 | head -12
echo ---HEALTH---
curl -sS -m 4 http://127.0.0.1:8090/health 2>&1; echo
