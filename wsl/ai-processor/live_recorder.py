"""Запись прямого эфира в архив сегментами.

Два независимых рекордера (input и masked) синхронизируются по общему
LiveSegmentClock: id сегмента = live_<YYYYMMDD>_<HHMMSS>_<4hex>. Оба файла
одного сегмента получают одинаковый id и уходят на сервер через
live_upload.php (общий callback-секрет). Сервер хранит input.mp4 в jobs/<id>/
и masked.mp4 в results/job_<id>.mp4; это те же пути, что у файлового архива,
поэтому список/снятие маски работают без отдельной ветки.
"""
import os
import queue
import subprocess
import threading
import time
import uuid


class LiveSegmentClock:
    """Общий источник id/времени сегмента для обоих рекордеров."""

    def __init__(self, segment_seconds=60):
        self.segment_seconds = max(10, int(segment_seconds))
        self._suffixes = {}
        self._lock = threading.Lock()

    def _suffix(self, bucket):
        with self._lock:
            s = self._suffixes.get(bucket)
            if s is None:
                s = uuid.uuid4().hex[:4]
                self._suffixes[bucket] = s
                if len(self._suffixes) > 8:
                    for k in sorted(self._suffixes)[:-8]:
                        self._suffixes.pop(k, None)
            return s

    def current(self, now=None):
        now = time.time() if now is None else now
        bucket = int(now // self.segment_seconds) * self.segment_seconds
        stamp = time.strftime("%Y%m%d_%H%M%S", time.localtime(bucket))
        return f"live_{stamp}_{self._suffix(bucket)}", bucket, bucket + self.segment_seconds


def segment_label(start_ts, end_ts):
    a = time.strftime("%H:%M", time.localtime(start_ts))
    b = time.strftime("%H:%M", time.localtime(end_ts))
    return f"Эфир {a}–{b}"


class StreamRecorder:
    """Пишет один поток BGR-кадров в H.264-сегменты и отправляет их на сервер."""

    def __init__(self, kind, clock, url, ca_cert, secret, fps=15.0,
                 enabled=True, segment_seconds=60):
        self.kind = kind
        self.clock = clock
        self.url = url
        self.ca_cert = ca_cert if ca_cert and os.path.exists(ca_cert) else False
        self.secret = secret
        self.fps = float(fps or 15.0)
        self.enabled = bool(enabled and url and secret)
        self.out_dir = "/tmp/live_rec"
        self.proc = None
        self.out_path = None
        self.seg_id = None
        self.start_ts = 0
        self.end_ts = 0
        self.width = 0
        self.height = 0
        self.q = queue.Queue(maxsize=8)
        self._failed = False
        if self.enabled:
            os.makedirs(self.out_dir, exist_ok=True)
            threading.Thread(target=self._upload_loop, daemon=True).start()
        else:
            print(f"[LIVE-REC] {kind}: выключен (нет URL/секрета)", flush=True)

    def _open(self, seg_id, start_ts, end_ts, shape):
        h, w = shape[:2]
        if w % 2: w -= 1
        if h % 2: h -= 1
        self.width, self.height = w, h
        self.seg_id, self.start_ts, self.end_ts = seg_id, start_ts, end_ts
        self.out_path = os.path.join(self.out_dir, f"{seg_id}_{self.kind}.mp4")
        cmd = [
            "ffmpeg", "-hide_banner", "-loglevel", "error", "-y",
            "-f", "rawvideo", "-pix_fmt", "bgr24",
            "-s", f"{w}x{h}", "-r", str(self.fps), "-i", "-",
            "-an", "-c:v", "libx264", "-preset", "ultrafast", "-crf", "28",
            "-threads", "2", "-pix_fmt", "yuv420p", "-movflags", "+faststart",
            self.out_path,
        ]
        self.proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def _roll(self):
        proc, path = self.proc, self.out_path
        sid, start, end = self.seg_id, self.start_ts, self.end_ts
        self.proc = None
        self.out_path = None
        self.seg_id = None
        if proc is not None:
            try:
                if proc.stdin:
                    proc.stdin.close()
                proc.wait(timeout=10)
            except Exception:
                try: proc.kill()
                except Exception: pass
        if path and os.path.exists(path):
            try:
                if os.path.getsize(path) > 1024:
                    self.q.put_nowait((path, sid, start, end))
                else:
                    os.remove(path)
            except Exception:
                pass

    def write(self, frame):
        if not self.enabled or frame is None:
            return
        try:
            seg_id, start_ts, end_ts = self.clock.current()
            if seg_id != self.seg_id:
                self._roll()
                self._open(seg_id, start_ts, end_ts, frame.shape)
            if self.proc is None or self.proc.stdin is None:
                return
            # ffmpeg ждёт ровно width x height; при смене разрешения
            # просто пропускаем кадр до следующего сегмента.
            if frame.shape[1] != self.width or frame.shape[0] != self.height:
                return
            self.proc.stdin.write(frame.tobytes())
        except Exception as e:
            if not self._failed:
                self._failed = True
                print(f"[LIVE-REC] {self.kind}: ошибка записи: {e}", flush=True)

    def _upload_loop(self):
        import requests
        while True:
            path, sid, start_ts, end_ts = self.q.get()
            ok = False
            for attempt in range(3):
                try:
                    with open(path, "rb") as fh:
                        r = requests.post(
                            self.url,
                            files={"file": (os.path.basename(path), fh, "video/mp4")},
                            data={
                                "id": sid,
                                "kind": self.kind,
                                "start_ts": str(int(start_ts)),
                                "end_ts": str(int(end_ts)),
                                "label": segment_label(start_ts, end_ts),
                            },
                            headers={"X-Live-Secret": self.secret},
                            verify=self.ca_cert,
                            timeout=120,
                        )
                    if r.status_code == 200 and r.json().get("success"):
                        ok = True
                        break
                    print(f"[LIVE-REC] {self.kind} upload HTTP {r.status_code}: {r.text[:160]}", flush=True)
                except Exception as e:
                    print(f"[LIVE-REC] {self.kind} upload ошибка ({attempt + 1}): {e}", flush=True)
                time.sleep(2 + attempt * 2)
            if ok:
                try: os.remove(path)
                except OSError: pass
            else:
                print(f"[LIVE-REC] {self.kind}: файл не отправлен, оставлен {path}", flush=True)
