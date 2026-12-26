#!/bin/bash
cd /var/www/html/gdpr || exit 1
F=jobs/fd1c6f34c9e725dd9b19/input.mp4
R=$(curl -sk -F "video=@$F" -F "max_frames=50" https://127.0.0.1/upload.php)
echo "SUBMIT=$R"
JOB=$(echo "$R" | sed -n 's/.*"job":"\([^"]*\)".*/\1/p')
if [ -z "$JOB" ]; then echo "NO_JOB"; exit 1; fi
echo "JOB=$JOB"
LAST=""
for i in $(seq 1 90); do
  S=$(curl -sk "https://127.0.0.1/upload.php?action=status&job=$JOB")
  if [ "$S" != "$LAST" ]; then echo "poll$i: $S"; LAST="$S"; fi
  case "$S" in
    *'"state":"done"'*) echo "RESULT_DONE job=$JOB"; break;;
    *'"state":"error"'*) echo "RESULT_ERROR job=$JOB"; break;;
  esac
  sleep 4
done
echo "---LOG_TAIL---"
curl -sk "https://127.0.0.1/upload.php?action=log&job=$JOB" | tail -c 500; echo
ls -l results/job_$JOB.mp4 2>&1
