#!/bin/bash
# Проверка задачи 3 (токен + rate limit). Токен читаем из .env и не печатаем.
cd ~/gdpr-project || exit 1
T=$(grep '^JOB_API_TOKEN=' .env | cut -d= -f2-)
JOB=$(ls data/jobs 2>/dev/null | head -1)
echo "job_for_status=${JOB:-<none>}"

echo "--- /health без токена (должно быть 200) ---"
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8090/health
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8091/health

echo "--- без токена (должно быть 401) ---"
curl -s -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:8090/status?job=nope"
curl -s -o /dev/null -w '%{http_code}\n' -X POST "http://127.0.0.1:8090/enqueue"

echo "--- неверный токен (должно быть 401) ---"
curl -s -o /dev/null -w '%{http_code}\n' -H 'Authorization: Bearer wrong' "http://127.0.0.1:8090/status?job=nope"

echo "--- с токеном (должно быть 200 на существующем job) ---"
if [ -n "$JOB" ]; then
  curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $T" "http://127.0.0.1:8090/status?job=$JOB"
fi
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $T" http://127.0.0.1:8090/vault

echo "--- 30 запросов в /enqueue (ожидаем 5x400 + 25x429) ---"
for i in $(seq 1 30); do
  curl -s -o /dev/null -w '%{http_code}\n' -X POST -H "Authorization: Bearer $T" http://127.0.0.1:8090/enqueue
done | sort | uniq -c

echo "--- 429 с Retry-After ---"
curl -s -D - -o /dev/null -X POST -H "Authorization: Bearer $T" http://127.0.0.1:8090/enqueue | grep -i '^HTTP/\|^retry-after'

echo "--- 8091: без токена / с токеном ---"
curl -s -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:8091/status?job=nope"
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $T" http://127.0.0.1:8091/health
