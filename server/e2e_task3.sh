#!/bin/bash
cd /var/www/html/gdpr || exit 1
F=$(ls -S jobs/*/input.mp4 2>/dev/null | tail -1)
echo "file=$F size=$(stat -c%s "$F" 2>/dev/null)"
R=$(curl -sk -F "video=@$F" -F "max_frames=50" https://127.0.0.1/upload.php)
echo "SUBMIT=$R"
JOB=$(echo "$R" | sed -n 's/.*"job":"\([^"]*\)".*/\1/p')
if [ -z "$JOB" ]; then echo "NO_JOB"; exit 1; fi
echo "JOB=$JOB"
for i in $(seq 1 80); do
  S=$(curl -sk "https://127.0.0.1/upload.php?action=status&job=$JOB")
  echo "poll$i: $S"
  case "$S" in
    *'"state":"done"'*) echo "RESULT_DONE"; break;;
    *'"state":"error"'*) echo "RESULT_ERROR"; break;;
  esac
  sleep 3
done
echo "---LOG_TAIL---"
curl -sk "https://127.0.0.1/upload.php?action=log&job=$JOB" | tail -c 600; echo
ls -l results/job_$JOB.mp4 2>&1
