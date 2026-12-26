#!/bin/bash
echo ---LISTEN---
ss -ltn 2>/dev/null | grep -E ':(8090|8091|8081|2222) ' || true
echo ---LO---
curl -sS -m 5 http://127.0.0.1:8090/health 2>&1; echo
echo ---IP---
curl -sS -m 5 http://172.23.96.50:8090/health 2>&1; echo
echo ---PROCS---
ps aux | grep -i 'docker' | grep -v grep | head -10
