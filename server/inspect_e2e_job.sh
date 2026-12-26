#!/bin/bash
cd /var/www/html/gdpr || exit 1
JOB=c6632b19e0a0d754f72f
ls -la --full-time jobs/$JOB 2>&1
echo ---PHASE---
cat jobs/$JOB/phase.txt 2>&1; echo
echo ---MAXFRAMES---
cat jobs/$JOB/max_frames.txt 2>&1; echo
