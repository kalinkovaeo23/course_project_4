#!/bin/bash
cd ~/gdpr-project/ai-processor || exit 1
echo ---MANIFEST---
cat models.sha256
echo ---VERIFY_CLEAN---
python3 verify_models.py
cp yolo11n.pt /tmp/yolo11n.pt.task4bak
restore() { cp /tmp/yolo11n.pt.task4bak yolo11n.pt; chmod 755 yolo11n.pt; }
trap restore EXIT
echo ---CORRUPT---
python3 -c 'p="yolo11n.pt"; b=bytearray(open(p,"rb").read()); b[100]^=0xFF; open(p,"wb").write(b)'
python3 verify_models.py; echo "verify_exit=$?"
echo ---WORKER_TORCH---
docker run --rm --entrypoint python3 -v "$PWD:/app:ro" -w /app gdpr-project-job-api-torch torch_worker.py 2>&1 | tail -8
echo ---STREAM---
docker run --rm --entrypoint python3 -v "$PWD:/app:ro" -w /app gdpr-project-job-api-torch torch_stream.py 2>&1 | tail -8
restore
echo ---VERIFY_RESTORED---
python3 verify_models.py
