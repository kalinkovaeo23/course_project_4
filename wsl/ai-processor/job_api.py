"""
HTTP-мост между панелью (videoserver) и GPU-пайплайном в WSL.

Зачем: раньше upload.php делал scp/ssh из www-data в WSL — это давало
"Ошибка SCP (код 255)" и отдавало старый ролик. Теперь сервер общается
с WSL по HTTP (так же, как уже работает прокси /ws), без ключей и SSH.

Один и тот же файл работает в двух ролях, роль задаётся STAGE:
  STAGE=torch  (образ torch):  вход input.mp4      -> выход video_masked.mp4
  STAGE=paddle (образ paddle): вход video_masked.mp4 -> выход video_operator.mp4

Эндпоинты:
  POST /enqueue?job=<id>&src=<url>   сервер даёт URL файла, мы забираем сами
  POST /upload?job=<id>              то же, но тело = байты файла
  GET  /status?job=<id>              состояние, стадия, прогресс, ошибка
  GET  /result?job=<id>              готовое видео этого этапа
  GET  /log?job=<id>                 хвост лога
  GET  /health                       живость сервиса

Задания выполняются по очереди: воркеры используют фиксированные пути /data.
"""
import hmac
import json
import math
import os
import re
import shutil
import ssl
import subprocess
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

STAGE = os.getenv("STAGE", "torch").strip().lower()
PORT = int(os.getenv("JOB_API_PORT", "8090"))
DATA = "/data"
JOBS = os.path.join(DATA, "jobs")

# --- Защита API инференса (задача 3) -------------------------------------
# Токен для заголовка Authorization: Bearer <token>. Пустой токен = отказ
# в обслуживании (fail closed), чтобы случайно не поднять API без защиты.
API_TOKEN = os.getenv("JOB_API_TOKEN", "").strip()
# Секрет для callback-ов в upload.php (advance/finalize): контейнер без сессии
# панели, поэтому подтверждаем вызов отдельным shared-секретом в заголовке.
CALLBACK_SECRET = os.getenv("CALLBACK_SECRET", "").strip()
# Rate limit: token-bucket на IP, пул в памяти процесса.
RATE_LIMIT_PER_MIN = max(1, int(os.getenv("RATE_LIMIT_PER_MIN", "60")))
RATE_ENQUEUE_PER_MIN = max(1, int(os.getenv("RATE_ENQUEUE_PER_MIN", "5")))

JOB_LOCK = threading.Lock()

_RATE_LOCK = threading.Lock()
_RATE_BUCKETS = {}


def rate_allow(ip: str, bucket: str, per_min: int):
    """Token-bucket по (IP, bucket). Возвращает (разрешено, секунд до повтора)."""
    now = time.monotonic()
    key = (ip, bucket)
    with _RATE_LOCK:
        # Не даём словарю расти бесконечно: подчищаем давно полные вёдра.
        if len(_RATE_BUCKETS) > 4096:
            for k, v in list(_RATE_BUCKETS.items()):
                if v["tokens"] >= v["cap"] - 1e-9 and now - v["ts"] > 60:
                    _RATE_BUCKETS.pop(k, None)
        b = _RATE_BUCKETS.get(key)
        if b is None:
            b = {"rate": per_min / 60.0, "cap": float(per_min),
                 "tokens": float(per_min), "ts": now}
            _RATE_BUCKETS[key] = b
        b["tokens"] = min(b["cap"], b["tokens"] + (now - b["ts"]) * b["rate"])
        b["ts"] = now
        if b["tokens"] >= 1.0:
            b["tokens"] -= 1.0
            return True, 0.0
        return False, (1.0 - b["tokens"]) / b["rate"]

# Что запускать на этом этапе и чем считать результат
if STAGE == "paddle":
    INPUT_NAME = "video_masked.mp4"
    STEPS = [("paddle", "paddle_worker.py"), ("merge", "merge_logs.py")]
    RESULT_NAME = "video_operator.mp4"
    ARTIFACTS = ["video_operator.mp4", "paddle_log.json", "single_pipeline_log.json"]
    # Нельзя чистить video_masked.mp4: это наш вход
    STALE_GLOBAL = ["video_operator.mp4", "temp_masked.mp4", "paddle_log.json", "single_pipeline_log.json"]
else:
    INPUT_NAME = "input_video.mp4"
    STEPS = [("torch", "torch_worker.py")]
    RESULT_NAME = "video_masked.mp4"
    ARTIFACTS = ["video_masked.mp4", "torch_log.json"]
    STALE_GLOBAL = ["input_video.mp4", "video_masked.mp4", "torch_log.json", "torch_done.marker"]


def job_dir(job: str) -> str:
    return os.path.join(JOBS, job)


def state_path(job: str) -> str:
    return os.path.join(job_dir(job), f"state_{STAGE}.json")


def read_state(job: str) -> dict:
    p = state_path(job)
    if not os.path.exists(p):
        return {"state": "unknown", "error": "Задание не найдено"}
    try:
        with open(p, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        return {"state": "error", "error": f"Битый state: {e}"}


def write_state(job: str, **kw):
    st = read_state(job)
    if st.get("state") == "unknown":
        st = {}
    st.update(kw)
    st["stage"] = STAGE
    st["updated"] = time.strftime("%Y-%m-%d %H:%M:%S")
    p = state_path(job)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f, ensure_ascii=False)
    os.replace(tmp, p)


def log_tail(job: str, n: int = 40) -> list:
    p = os.path.join(job_dir(job), f"pipeline_{STAGE}.log")
    if not os.path.exists(p):
        return []
    with open(p, "r", encoding="utf-8", errors="replace") as f:
        return f.readlines()[-n:]


def count_objects(job: str) -> int:
    d = job_dir(job)
    for name in ("single_pipeline_log.json", "torch_log.json", "paddle_log.json"):
        p = os.path.join(d, name)
        if os.path.exists(p):
            try:
                with open(p, "r", encoding="utf-8") as f:
                    objs = json.load(f).get("objects", [])
                if objs:
                    return len(objs)
            except Exception:
                pass
    return 0


def pipeline_failure_detail(log_path: str) -> str:
    """Вытащить из хвоста лога понятную причину (например, ошибку целостности модели)."""
    try:
        with open(log_path, "r", encoding="utf-8", errors="replace") as f:
            lines = [ln.strip() for ln in f.readlines()[-120:] if ln.strip()]
    except Exception:
        return ""
    for line in reversed(lines):
        low = line.lower()
        if "модель" in line or "model-integrity" in low or "повреждена" in line or "подменена" in line:
            return line[:400]
    for line in reversed(lines):
        if "runtimeerror" in line.lower() or "ошибка" in line.lower() or "traceback" in line.lower():
            return line[:400]
    return lines[-1][:400] if lines else ""


def run_pipeline(job: str):
    d = job_dir(job)
    out_log = os.path.join(d, f"pipeline_{STAGE}.log")
    try:
        write_state(job, state="running", stage=STAGE, error=None, percent=0)
        # ВАЖНО: этап paddle обязан работать по ЗАМАСКИРОВАННОМУ видео.
        # Раньше он первым делом брал input.mp4 (оригинал), поэтому финальный
        # ролик выходил без масок, хотя video_masked.mp4 был правильный.
        if STAGE == "paddle":
            src = os.path.join(d, "video_masked.mp4")
            if not os.path.exists(src) or os.path.getsize(src) == 0:
                src = os.path.join(d, "input.mp4")
        else:
            src = os.path.join(d, "input.mp4")
        if not os.path.exists(src) or os.path.getsize(src) == 0:
            raise RuntimeError("Нет входного файла для этого этапа")

        # Чистим только свои прошлые артефакты, вход не трогаем
        for name in STALE_GLOBAL:
            p = os.path.join(DATA, name)
            if os.path.exists(p):
                try:
                    os.remove(p)
                except OSError as e:
                    raise RuntimeError(f"Не удалил старый {name}: {e}")

        shutil.copy2(src, os.path.join(DATA, INPUT_NAME))

        if STAGE == "paddle":
            # paddle_worker ждёт маркер завершения torch — ставим его сами
            with open(os.path.join(DATA, "torch_done.marker"), "w") as f:
                f.write("done")

        env = dict(os.environ)
        env.setdefault("PYTHONUNBUFFERED", "1")
        # Лимит кадров выбирает пользователь в панели: 200 (быстро) или 0 (всё видео)
        try:
            with open(os.path.join(d, "max_frames.txt"), "r", encoding="utf-8") as f:
                env["MAX_FRAMES"] = str(int(f.read().strip()))
        except Exception:
            env.setdefault("MAX_FRAMES", "200")

        with open(out_log, "w", encoding="utf-8") as lf:
            for stage, script in STEPS:
                write_state(job, state="running", stage=stage, percent=0)
                lf.write(f"\n===== {stage}: {script} =====\n")
                lf.flush()
                proc = subprocess.Popen(
                    ["python3", script],
                    cwd="/app", env=env,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, bufsize=1,
                )
                for line in proc.stdout:
                    lf.write(line)
                    lf.flush()
                    m = re.search(r"Кадр (\d+)/(\d+)", line)
                    if m:
                        cur, total = int(m.group(1)), max(int(m.group(2)), 1)
                        write_state(job, percent=int(cur * 100 / total))
                rc = proc.wait()

                # merge_logs необязателен: без него не будет общего списка объектов
                if stage == "merge":
                    if rc != 0:
                        lf.write(f"[WARN] {script} код {rc} (не критично)\n")
                    continue
                if rc != 0:
                    detail = pipeline_failure_detail(out_log)
                    msg = f"{script} завершился с кодом {rc}"
                    msg += (f": {detail}" if detail else f". Смотри /log?job={job}")
                    raise RuntimeError(msg)

        # Копируем артефакты в каталог задания (вне /data, чтобы не затирались)
        for art in ARTIFACTS:
            p = os.path.join(DATA, art)
            if os.path.exists(p):
                shutil.copy2(p, os.path.join(d, art))

        result = os.path.join(d, RESULT_NAME)
        if not os.path.exists(result) or os.path.getsize(result) == 0:
            raise RuntimeError(f"Не получился {RESULT_NAME}")

        size = os.path.getsize(result)
        objs = count_objects(job)
        write_state(job, state="done", stage="done", percent=100,
                    error=None, objects=objs, size=size)
        with open(out_log, "a", encoding="utf-8") as lf:
            lf.write(f"\n[DONE] {RESULT_NAME} {size} байт, объектов: {objs}\n")

        # Убираем за собой глобальные временные файлы
        for name in STALE_GLOBAL:
            p = os.path.join(DATA, name)
            if os.path.exists(p):
                try:
                    os.remove(p)
                except OSError:
                    pass
        if STAGE == "paddle" and os.path.exists(os.path.join(DATA, "torch_done.marker")):
            try:
                os.remove(os.path.join(DATA, "torch_done.marker"))
            except OSError:
                pass
    except Exception as e:
        write_state(job, state="error", error=str(e))
        try:
            with open(out_log, "a", encoding="utf-8") as lf:
                lf.write(f"\n[ERROR] {e}\n")
        except OSError:
            pass


def worker_thread(job: str):
    with JOB_LOCK:
        run_pipeline(job)


def _validate_media(path: str):
    """Быстрая проверка, что файл — целый mp4 (а не обрезанный)."""
    try:
        p = subprocess.run(
            ["ffprobe", "-v", "error", "-show_entries", "format=duration",
             "-of", "default=nw=1", path],
            capture_output=True, text=True, timeout=120,
        )
    except FileNotFoundError:
        return  # ffprobe нет — пропускаем проверку
    if p.returncode != 0 or "duration=" not in p.stdout:
        raise RuntimeError(f"файл не читается как видео (обрезан?): {p.stderr.strip()[:200]}")


def download_source(job: str, src: str, expected: int = 0) -> int:
    """Тянем исходник с сервера сами: PHP не должен буферизовать видео в памяти."""
    d = job_dir(job)
    dst = os.path.join(d, "input.mp4" if STAGE == "torch" else "video_masked.mp4")
    tmp = dst + ".part"
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    # Докачка по Range: обрыв на 112 МБ из 177 уже случался, и без проверки
    # размера битый mp4 уходил в пайплайн ("moov atom not found").
    done = os.path.getsize(tmp) if os.path.exists(tmp) else 0
    last = None
    for attempt in range(6):
        try:
            headers = {"Range": f"bytes={done}-"} if done else {}
            req = urllib.request.Request(src, headers=headers)
            with urllib.request.urlopen(req, timeout=120, context=ctx) as r:
                partial = getattr(r, "status", 200) == 206
                mode = "ab" if (done and partial) else "wb"
                if mode == "wb":
                    done = 0
                with open(tmp, mode) as f:
                    while True:
                        chunk = r.read(1024 * 256)
                        if not chunk:
                            break
                        f.write(chunk)
                        done += len(chunk)
            if expected and done != expected:
                last = RuntimeError(f"размер {done} != ожидаемых {expected}")
                time.sleep(2)
                continue
            if done < 1024:
                last = RuntimeError(f"файл слишком мал ({done} байт)")
                continue
            try:
                _validate_media(tmp)
            except Exception as e:
                # битый файл не отдаём в пайплайн: качаем заново с нуля
                last = e
                try:
                    os.remove(tmp)
                except OSError:
                    pass
                done = 0
                continue
            os.replace(tmp, dst)
            return done
        except Exception as e:
            last = e
            time.sleep(2)
    raise RuntimeError(f"не смог скачать исходник с сервера ({done} байт): {last}")


def _call_back(url: str):
    """Сообщаем панели, что этап завершён, чтобы она запустила следующий.
    Без этого пайплайн стоял, если браузер закрыт."""
    if not url:
        return
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        headers = {}
        if CALLBACK_SECRET:
            headers["X-Callback-Secret"] = CALLBACK_SECRET
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=60, context=ctx) as r:
            r.read(2048)
        print(f"[JOB-API/{STAGE}] callback ок: {url}", flush=True)
    except Exception as e:
        print(f"[JOB-API/{STAGE}] callback не прошёл: {e}", flush=True)


def download_then_run(job: str, src: str, expected: int = 0, cb: str = ""):
    try:
        write_state(job, state="queued", stage="download", percent=0)
        size = download_source(job, src, expected)
        write_state(job, size=size, stage="queued")
    except Exception as e:
        write_state(job, state="error", error=str(e))
        return
    worker_thread(job)
    st = read_state(job)
    if st.get("state") == "done":
        _call_back(cb)


# SSRF-2026-12: доля sb НЕ монтируется в контейнер и не лежит на узле
# обработки. Она хранится на сервере и запрашивается на время операции
# (HTTPS + Bearer job-api + TOTP офицера СБ, с аудитом sb_share issued).
SB_SERVICE_URL = os.getenv("SB_SERVICE_URL", "https://192.168.56.240/sb_share_service.php")


def _totp_now(secret_b32: str) -> str:
    """TOTP (RFC 6238, SHA1, 6 цифр) — для проверки доли СБ через /sbcheck."""
    import base64
    import hashlib
    import hmac as _hmac
    import struct
    s = secret_b32.upper().replace(" ", "").replace("=", "")
    s += "=" * ((8 - len(s) % 8) % 8)
    key = base64.b32decode(s)
    c = int(time.time() // 30)
    h = _hmac.new(key, struct.pack(">Q", c), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    v = (struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000
    return str(v).zfill(6)


def _sb_service_post(path_parts: dict, timeout: int = 10) -> dict:
    """POST в сервис sb на сервере (Bearer job-api). Возвращает JSON."""
    token = os.getenv("JOB_API_TOKEN", "")
    if not token:
        raise RuntimeError("JOB_API_TOKEN не задан")
    data = urllib.parse.urlencode(path_parts).encode()
    req = urllib.request.Request(
        url, data=data, method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded",
                 "Authorization": "Bearer " + token,
                 "X-SB-Token": token})
    url = os.getenv("SB_SERVICE_URL") or SB_SERVICE_URL
    cafile = os.getenv("SB_CA_CERT", "/vault/certs/gdpr-ca.crt")
    if url.startswith("https://"):
        ctx = ssl.create_default_context(cafile=cafile) if os.path.exists(cafile) else ssl.create_default_context()
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
    else:
        opener = urllib.request.build_opener()
    try:
        with opener.open(req, timeout=timeout) as r:
            t = r.read().decode("utf-8", "replace")
            if t.startswith("\uFEFF"): t = t[1:]
            return json.loads(t)
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            j = json.loads(raw)
            j.setdefault("error", raw[:200])
            return j
        except Exception:
            return {"ok": False, "error": raw[:200]}


def read_sb_share_from_service(service: str) -> dict:
    """Запрашивает долю sb у сервиса на сервере на время операции (по TOTP)."""
    import base64 as _b64
    import hashlib as _hl
    import hmac as _hm
    import struct as _st
    def totp_now(secret_b32: str) -> str:
        s = secret_b32.upper().replace(" ", "").replace("=", "")
        s += "=" * ((8 - len(s) % 8) % 8)
        key = _b64.b32decode(s)
        c = int(time.time() // 30)
        h = _hm.new(key, _st.pack(">Q", c), _hl.sha1).digest()
        o = h[-1] & 0x0F
        return str((_st.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000).zfill(6)
    sec = os.getenv("SB_TOTP_SECRET_B32", "")
    totp = os.getenv("SB_TOTP", "") or (totp_now(sec) if sec else "")
    j = _sb_service_post({"action": "issue", "service": service, "totp": totp})
    if not j.get("ok") or not isinstance(j.get("share"), dict):
        raise RuntimeError(j.get("error") or "сервис sb не выдал долю")
    return j["share"]


def vault_items() -> list:
    """Список секретов Vault для панели (без ssh и без root-токена).
    Читаем ровно те пути, которые разрешены политике этого этапа.
    Доля 'sb' сюда не входит: она лежит вне Vault, в отдельном файле."""
    import hvac
    client = hvac.Client(
        url=os.getenv("VAULT_ADDR", "https://vault:8200"),
        verify=os.getenv("VAULT_CACERT", True),
    )
    client.auth.approle.login(
        role_id=os.getenv("VAULT_ROLE_ID"),
        secret_id=os.getenv("VAULT_SECRET_ID"),
    )
    paths = ["gdpr/rtsp", "gdpr/mysql"]
    for holder in ("director",):
        paths.append(f"gdpr/shares/{STAGE}/{holder}")

    items = []
    for p in paths:
        try:
            sec = client.secrets.kv.v2.read_secret_version(path=p)
            md = sec["data"].get("metadata", {}) or {}
            items.append({
                "path": "secret/" + p,
                "updated": md.get("created_time", ""),
                "fields": list(sec["data"]["data"].keys()),
                "ok": True,
            })
        except Exception as e:
            items.append({"path": "secret/" + p, "updated": "", "fields": [],
                          "ok": False, "error": type(e).__name__})
    return items


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        print(f"[JOB-API/{STAGE}] {self.address_string()} {fmt % args}", flush=True)

    def _json(self, obj, code=200, extra=None):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _authorize(self, path: str) -> bool:
        """Bearer-токен + rate limit. /health оставляем открытым (мониторинг)."""
        if path == "/health":
            return True
        if not API_TOKEN:
            self._json({"ok": False, "error": "JOB_API_TOKEN не задан на сервере"}, 503)
            return False
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer ") or not hmac.compare_digest(
                auth[7:].strip(), API_TOKEN):
            self._json(
                {"ok": False, "error": "Нужен заголовок Authorization: Bearer <token>"},
                401, extra={"WWW-Authenticate": 'Bearer realm="job-api"'},
            )
            return False
        ip = self.client_address[0] if self.client_address else "?"
        bucket = "enqueue" if path == "/enqueue" else "default"
        per_min = RATE_ENQUEUE_PER_MIN if bucket == "enqueue" else RATE_LIMIT_PER_MIN
        ok, wait = rate_allow(ip, bucket, per_min)
        if not ok:
            retry = max(1, int(math.ceil(wait)))
            self._json(
                {"ok": False, "error": "Слишком много запросов, повторите позже",
                 "retry_after": retry},
                429, extra={"Retry-After": str(retry)},
            )
            return False
        return True

    def _file(self, path: str, ctype="video/mp4"):
        size = os.path.getsize(path)
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(size))
        self.end_headers()
        with open(path, "rb") as f:
            shutil.copyfileobj(f, self.wfile, 1024 * 256)

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        job = (q.get("job") or [""])[0]

        if not self._authorize(u.path):
            return

        if u.path == "/health":
            return self._json({"ok": True, "stage": STAGE, "port": PORT, "busy": JOB_LOCK.locked()})

        if u.path == "/vault":
            try:
                return self._json({"ok": True, "stage": STAGE, "items": vault_items()})
            except Exception as e:
                return self._json({"ok": False, "error": f"Vault недоступен: {e}"}, 503)

        if u.path == "/authcheck":
            # Проверка доли Шамира для кнопки "Снять маску": значение не уходит
            # на сервер, сравнение идёт здесь, внутри WSL.
            holder = (q.get("holder") or [""])[0]
            value = (q.get("value") or [""])[0].strip()
            if holder not in ("sb", "director"):
                return self._json({"ok": False, "error": "holder: sb или director"}, 400)
            if not value:
                return self._json({"ok": False, "error": "Пустой ключ"}, 400)
            try:
                import hmac
                if holder == "sb":
                    # Доля СБ вне узла обработки: сравнивает сервис на сервере
                    # (в контейнере значения нет; запрос идёт по HTTPS с токеном).
                    j = _sb_service_post({"action": "verify", "service": STAGE, "value": value})
                    if not j.get("ok"):
                        return self._json({"ok": False, "error": j.get("error", "сервис sb недоступен")}, 503)
                    return self._json({"ok": True, "match": bool(j.get("match")), "stage": STAGE})
                else:
                    import hvac
                    client = hvac.Client(url=os.getenv("VAULT_ADDR", "https://vault:8200"),
                                         verify=os.getenv("VAULT_CACERT", True))
                    client.auth.approle.login(role_id=os.getenv("VAULT_ROLE_ID"),
                                              secret_id=os.getenv("VAULT_SECRET_ID"))
                    sec = client.secrets.kv.v2.read_secret_version(
                        path=f"gdpr/shares/{STAGE}/{holder}")
                    real = sec["data"]["data"]["share"]
                    if isinstance(real, str) and real.strip().startswith("{"):
                        try:
                            real = json.loads(real)["value"]
                        except Exception:
                            pass
                match = hmac.compare_digest(str(real).strip(), value)
                return self._json({"ok": True, "match": match, "stage": STAGE})
            except FileNotFoundError:
                return self._json({"ok": False, "error": "Доля sb вне Vault не найдена"}, 503)
            except Exception as e:
                return self._json({"ok": False, "error": f"Vault/файл: {e}"}, 503)

        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", job or ""):
            return self._json({"ok": False, "error": "Плохой или пустой job"}, 400)

        d = job_dir(job)
        if not os.path.isdir(d):
            return self._json({"ok": False, "error": "Задание не найдено"}, 404)

        if u.path == "/status":
            st = read_state(job)
            st["ok"] = True
            st["job"] = job
            st["api_stage"] = STAGE
            return self._json(st)

        if u.path == "/log":
            return self._json({"ok": True, "job": job, "lines": log_tail(job)})

        if u.path == "/result":
            # Проверяем только файл: state.json общий для двух этапов
            p = os.path.join(d, RESULT_NAME)
            if not os.path.exists(p) or os.path.getsize(p) == 0:
                return self._json({"ok": False, "error": f"{RESULT_NAME} ещё нет",
                                   "state": read_state(job).get("state")}, 409)
            return self._file(p)

        return self._json({"ok": False, "error": "Неизвестный путь"}, 404)

    def do_POST(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        job = (q.get("job") or [""])[0]

        if not self._authorize(u.path):
            return

        if u.path not in ("/upload", "/enqueue"):
            return self._json({"ok": False, "error": "Неизвестный путь"}, 404)
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", job or ""):
            return self._json({"ok": False, "error": "Плохой или пустой job"}, 400)

        d = job_dir(job)
        os.makedirs(d, exist_ok=True)

        if u.path == "/enqueue":
            src = (q.get("src") or [""])[0]
            if not src.startswith(("http://", "https://")):
                return self._json({"ok": False, "error": "Нужен src=http(s)://..."}, 400)
            try:
                expected = int((q.get("size") or ["0"])[0])
            except ValueError:
                expected = 0
            cb = (q.get("cb") or [""])[0]
            try:
                max_frames = int((q.get("max_frames") or ["200"])[0])
            except ValueError:
                max_frames = 200
            if max_frames < 0:
                max_frames = 200
            with open(os.path.join(d, "max_frames.txt"), "w", encoding="utf-8") as f:
                f.write(str(max_frames))
            write_state(job, state="queued", stage="download", percent=0, error=None,
                        max_frames=max_frames)
            threading.Thread(target=download_then_run,
                             args=(job, src, expected, cb), daemon=True).start()
            return self._json({"ok": True, "job": job, "queued": True, "stage": STAGE})

        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return self._json({"ok": False, "error": "Пустое тело запроса"}, 400)

        dst = os.path.join(d, "input.mp4")
        tmp = dst + ".part"
        left = length
        with open(tmp, "wb") as f:
            while left > 0:
                chunk = self.rfile.read(min(1024 * 256, left))
                if not chunk:
                    break
                f.write(chunk)
                left -= len(chunk)
        if left != 0:
            os.remove(tmp)
            return self._json({"ok": False, "error": "Файл недокачался"}, 400)
        os.replace(tmp, dst)

        write_state(job, state="queued", stage="queued", percent=0, error=None, size=length)
        threading.Thread(target=worker_thread, args=(job,), daemon=True).start()
        return self._json({"ok": True, "job": job, "size": length, "stage": STAGE})


def main():
    os.makedirs(JOBS, exist_ok=True)
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"[JOB-API/{STAGE}] Слушаю http://0.0.0.0:{PORT}, задания в {JOBS}, "
          f"вход {INPUT_NAME} -> выход {RESULT_NAME}", flush=True)
    if not API_TOKEN:
        print(f"[JOB-API/{STAGE}] ВНИМАНИЕ: JOB_API_TOKEN не задан — API будет "
              f"отвечать 503 на все запросы, кроме /health", flush=True)
    print(f"[JOB-API/{STAGE}] Защита: Bearer-токен, rate limit "
          f"{RATE_LIMIT_PER_MIN}/мин (enqueue {RATE_ENQUEUE_PER_MIN}/мин)", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
