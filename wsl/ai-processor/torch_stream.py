import cv2, asyncio, websockets, threading, time, os, base64, ssl, socket, re
import multiprocessing as mp
import numpy as np
import urllib.request
import hashlib, hmac, json
from urllib.parse import urlparse, parse_qs
from ultralytics import YOLO
from verify_models import verify_models

CAMERA_URL = os.getenv("CAMERA_URL", "http://192.168.100.208:8080/stream")
# Режим съёма кадров:
#   snapshot — тянем /snapshot по одному кадру (нет накопления, минимальная задержка)
#   stream   — VideoCapture по MJPEG/RTSP (может буферизовать секунды)
CAMERA_MODE = os.getenv("CAMERA_MODE", "snapshot").strip().lower()
CAMERA_IS_HTTP = urlparse(CAMERA_URL).scheme in ("http", "https")
SNAPSHOT_URL = os.getenv("SNAPSHOT_URL", "")
CAM_MAX_FPS = float(os.getenv("CAM_MAX_FPS", "20"))
WS_PORT = int(os.getenv("WS_PORT", "8081"))
JPEG_QUALITY = int(os.getenv("JPEG_QUALITY", "55"))
INFER_WIDTH = int(os.getenv("INFER_WIDTH", "640"))
SEND_FPS = float(os.getenv("SEND_FPS", "15"))
DETECT_FPS = float(os.getenv("DETECT_FPS", "8"))
SENSITIVE_COCO_CLASSES = {67, 63, 66, 73}
GADGETS = os.getenv("GADGETS", "0") == "1"
SHOW_OSD = os.getenv("SHOW_OSD", "1") == "1"

# F-03: эфир отдаётся только после проверки сессии панели. Снятие маски —
# только по короткоживущему grant, выданному api.php после проверки доли.
PANEL_URL = os.getenv("PANEL_URL", "https://192.168.56.240").rstrip("/")
WS_GRANT_SECRET = os.getenv("WS_GRANT_SECRET", "")
WS_CA_CERT = os.getenv("WS_CA_CERT", "/vault/certs/gdpr-ca.crt")
WS_SESSION_CHECK_INTERVAL = float(os.getenv("WS_SESSION_CHECK_INTERVAL", "10"))

# Архив прямого эфира: сегменты input/masked уходят на live_upload.php.
LIVE_ARCHIVE_ENABLED = os.getenv("LIVE_ARCHIVE_ENABLED", "0") == "1"
LIVE_SEGMENT_SECONDS = int(os.getenv("LIVE_SEGMENT_SECONDS", "60"))
LIVE_FPS = float(os.getenv("LIVE_FPS", "15"))
CALLBACK_SECRET = os.getenv("CALLBACK_SECRET", "")
LIVE_ARCHIVE_URL = os.getenv("LIVE_ARCHIVE_URL", "") or (PANEL_URL + "/live_upload.php")

latest_raw = None; raw_seq = 0; raw_ts = 0.0
# Маскированный и немаскированный кадры кодируются раздельно: снятие маски
# одним авторизованным клиентом не должно раскрывать поток остальным.
latest_masked = None; masked_seq = 0
latest_unmasked = None; unmasked_seq = 0
unmask_viewers = 0
cam_fps = 0.0; proc_fps = 0.0
current_boxes = []
lock = threading.Lock()
boxes_lock = threading.Lock()

live_orig_recorder = None
live_mask_recorder = None
if LIVE_ARCHIVE_ENABLED:
    try:
        from live_recorder import LiveSegmentClock, StreamRecorder
        _live_clock = LiveSegmentClock(LIVE_SEGMENT_SECONDS)
        live_orig_recorder = StreamRecorder(
            "input", _live_clock, LIVE_ARCHIVE_URL, WS_CA_CERT,
            CALLBACK_SECRET, fps=LIVE_FPS, segment_seconds=LIVE_SEGMENT_SECONDS)
        live_mask_recorder = StreamRecorder(
            "masked", _live_clock, LIVE_ARCHIVE_URL, WS_CA_CERT,
            CALLBACK_SECRET, fps=LIVE_FPS, segment_seconds=LIVE_SEGMENT_SECONDS)
        print(f"[LIVE-REC] архив эфира включён: {LIVE_ARCHIVE_URL}, "
              f"сегмент {LIVE_SEGMENT_SECONDS} с, {LIVE_FPS} fps", flush=True)
    except Exception as e:
        print(f"[LIVE-REC] не запущен: {e}", flush=True)
        live_orig_recorder = None
        live_mask_recorder = None


def draw_osd(frame):
    """Свои часы/фпс поверх кадра: в RTSP приложение IP_Cam их не рисует."""
    h, w = frame.shape[:2]
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    items = [
        (now, (10, 30)),
        (f"{cam_fps:.1f} fps", (10, h - 12)),
        (f"{w}x{h}", (max(10, w - 120), h - 12)),
    ]
    for text, org in items:
        cv2.putText(frame, text, org, cv2.FONT_HERSHEY_SIMPLEX, 0.65, (0, 0, 0), 4, cv2.LINE_AA)
        cv2.putText(frame, text, org, cv2.FONT_HERSHEY_SIMPLEX, 0.65, (255, 255, 255), 2, cv2.LINE_AA)


def _snapshot_url():
    if SNAPSHOT_URL:
        return SNAPSHOT_URL
    if CAMERA_URL.endswith("/stream"):
        return CAMERA_URL[:-len("/stream")] + "/snapshot"
    return CAMERA_URL.rstrip("/") + "/snapshot"


def snapshot_thread():
    """По одному кадру за запрос: у IP_Cam /snapshot снимает камеру здесь и сейчас,
    поэтому нет очереди кадров, которая давала отставание в секунды."""
    global latest_raw, raw_seq, raw_ts, cam_fps
    url = _snapshot_url()
    print(f"[TORCH-STREAM] Режим snapshot: {url}", flush=True)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    period = (1.0 / CAM_MAX_FPS) if CAM_MAX_FPS > 0 else 0.0
    n = 0; t0 = time.time(); errs = 0
    while True:
        started = time.time()
        try:
            with urllib.request.urlopen(url, timeout=10, context=ctx) as r:
                data = r.read()
            frame = cv2.imdecode(np.frombuffer(data, dtype=np.uint8), cv2.IMREAD_COLOR)
            if frame is None:
                raise RuntimeError("кадр не декодировался")
            with lock:
                latest_raw = frame; raw_seq += 1; raw_ts = time.time()
            errs = 0
        except Exception as e:
            errs += 1
            if errs == 1 or errs % 10 == 0:
                print(f"[TORCH-STREAM] snapshot ошибка ({errs}): {e}", flush=True)
            if errs >= 6:
                raise RuntimeError(f"snapshot нестабилен: {e}")
            time.sleep(0.5)
            continue
        n += 1
        now = time.time()
        if now - t0 >= 5:
            cam_fps = n / (now - t0)
            print(f"[TORCH-STREAM] камера ~{cam_fps:.1f} кадр/с", flush=True)
            n = 0; t0 = now
        left = period - (time.time() - started)
        if left > 0:
            time.sleep(left)


def reader_thread():
    global latest_raw, raw_seq, raw_ts, cam_fps
    while True:
        cap = cv2.VideoCapture(CAMERA_URL, cv2.CAP_FFMPEG)
        try: cap.set(cv2.CAP_PROP_BUFFERSIZE, 1)
        except Exception: pass
        if not cap.isOpened():
            print(f"[TORCH-STREAM] Не открылось {CAMERA_URL}, ждем 5 с...", flush=True); time.sleep(5); continue
        print(f"[TORCH-STREAM] Поток открыт: {CAMERA_URL}", flush=True)
        misses = 0; read_n = 0; t_read = time.time()
        while True:
            ok, frame = cap.read()
            if not ok or frame is None:
                misses += 1
                if misses > 50:
                    print("[TORCH-STREAM] Соединение потеряно. Переподключение...", flush=True); break
                time.sleep(0.02); continue
            misses = 0
            with lock:
                latest_raw = frame; raw_seq += 1; raw_ts = time.time()
            if live_orig_recorder is not None:
                try:
                    live_orig_recorder.write(frame)
                except Exception as e:
                    print(f"[LIVE-REC] input: {e}", flush=True)
            read_n += 1
            now = time.time()
            if now - t_read >= 5:
                cam_fps = read_n / (now - t_read)
                print(f"[TORCH-STREAM] камера ~{cam_fps:.1f} кадр/с", flush=True)
                read_n = 0; t_read = now
        cap.release(); time.sleep(2)


def detect_worker(in_q, out_q, infer_width, use_gadgets):
    """Отдельный ПРОЦЕСС для детекции.

    Всё дело в GIL: в одном процессе кодирование 720p (32 мс на кадр) и два
    YOLO на каждом проходе мешают друг другу, и эфир падал до ~13 к/с.
    В отдельном процессе детекция живёт параллельно, кадры идут своим темпом.
    """
    import numpy as np
    import cv2 as _cv2
    from ultralytics import YOLO

    # Задача 4: проверка весов и в процессе детекции (до загрузки моделей).
    verify_models()
    face = YOLO('yolov11n-face.pt').to('cuda')
    gadgets = YOLO('yolo11n.pt').to('cuda') if use_gadgets else None
    classes = {67, 63, 66, 73}
    print("[detect-proc] модели загружены", flush=True)
    while True:
        item = in_q.get()
        if item is None:
            break
        seq, frame = item
        h, w = frame.shape[:2]
        small = frame
        if w > infer_width:
            small = _cv2.resize(frame, (infer_width, int(infer_width * h / w)))
        scale = w / float(small.shape[1])
        boxes = []
        try:
            for r in face.predict(small, verbose=False):
                for b in r.boxes:
                    x1, y1, x2, y2 = b.xyxy[0].tolist()
                    boxes.append([x1 * scale, y1 * scale, x2 * scale, y2 * scale])
            if gadgets is not None:
                for r in gadgets.predict(small, verbose=False):
                    for b in r.boxes:
                        if int(b.cls[0]) in classes:
                            x1, y1, x2, y2 = b.xyxy[0].tolist()
                            boxes.append([x1 * scale, y1 * scale, x2 * scale, y2 * scale])
        except Exception as e:
            print(f"[detect-proc] ошибка: {e}", flush=True)
            boxes = []
        try:
            while True:
                out_q.get_nowait()      # старые результаты не нужны
        except Exception:
            pass
        try:
            out_q.put_nowait((seq, boxes))
        except Exception:
            pass


def detect_pump(in_q):
    """Кормит процесс детекции свежими кадрами с нужной частотой."""
    last_seq = -1
    interval = (1.0 / DETECT_FPS) if DETECT_FPS > 0 else 0.25
    while True:
        with lock:
            seq = raw_seq
            frame = None if (latest_raw is None or seq == last_seq) else latest_raw
        if frame is not None:
            last_seq = seq
            try:
                in_q.get_nowait()       # в очереди держим максимум один кадр
            except Exception:
                pass
            try:
                in_q.put_nowait((seq, frame.copy()))
            except Exception:
                pass
        time.sleep(interval)


def boxes_reader(out_q):
    """Читает боксы из процесса и следит, чтобы они не «залипали»."""
    global current_boxes
    last_update = time.time()
    while True:
        try:
            seq, boxes = out_q.get(timeout=1)
            with boxes_lock:
                current_boxes = boxes
            last_update = time.time()
        except Exception:
            if time.time() - last_update > 5:
                with boxes_lock:
                    current_boxes = []


def process_stream():
    global latest_masked, masked_seq, latest_unmasked, unmasked_seq
    global proc_fps, unmask_viewers
    print(f"[TORCH-STREAM] Подключение к {CAMERA_URL}...", flush=True)
    in_q = mp.Queue(maxsize=1)
    out_q = mp.Queue(maxsize=4)
    det = mp.Process(target=detect_worker,
                     args=(in_q, out_q, INFER_WIDTH, GADGETS), daemon=True)
    det.start()
    threading.Thread(target=detect_pump, args=(in_q,), daemon=True).start()
    threading.Thread(target=boxes_reader, args=(out_q,), daemon=True).start()
    last_seq = -1
    t0 = time.time(); n = 0
    while True:
        with lock:
            seq = raw_seq
            frame = None if (latest_raw is None or seq == last_seq) else latest_raw.copy()
        # Обрабатываем только НОВЫЙ кадр: раньше один и тот же кадр
        # перекодировался по кругу (~130/с) и забивал CPU впустую.
        if frame is None:
            time.sleep(0.003); continue
        last_seq = seq

        # F-03: маска рисуется всегда в отдельный кадр. Немаскированный кадр
        # кодируется только пока есть хотя бы один клиент с валидным grant.
        masked = frame.copy()
        with boxes_lock:
            boxes = list(current_boxes)
        for (x1, y1, x2, y2) in boxes:
            cv2.rectangle(masked, (int(x1), int(y1)), (int(x2), int(y2)), (0, 0, 0), -1)
        if SHOW_OSD:
            draw_osd(masked)
        if live_mask_recorder is not None:
            try:
                live_mask_recorder.write(masked)
            except Exception as e:
                print(f"[LIVE-REC] masked: {e}", flush=True)
        ok, jpeg = cv2.imencode('.jpg', masked, [cv2.IMWRITE_JPEG_QUALITY, JPEG_QUALITY])
        if ok:
            with lock:
                latest_masked = jpeg.tobytes(); masked_seq += 1
        if SHOW_OSD:
            draw_osd(frame)
        with lock:
            need_unmasked = unmask_viewers > 0
        if need_unmasked:
            ok2, jpeg2 = cv2.imencode('.jpg', frame, [cv2.IMWRITE_JPEG_QUALITY, JPEG_QUALITY])
            if ok2:
                with lock:
                    latest_unmasked = jpeg2.tobytes(); unmasked_seq += 1
        n += 1
        now = time.time()
        if now - t0 >= 5:
            proc_fps = n / (now - t0)
            print(f"[TORCH-STREAM] обработка ~{proc_fps:.1f} кадр/с", flush=True)
            t0, n = time.time(), 0


# ===== F-03: проверка сессии/роли и grant для снятия маски =====
_SSL_CTX = None


def _ssl_context():
    global _SSL_CTX
    if _SSL_CTX is None:
        if WS_CA_CERT and os.path.exists(WS_CA_CERT):
            _SSL_CTX = ssl.create_default_context(cafile=WS_CA_CERT)
        else:
            print(f"[WS] ВНИМАНИЕ: CA {WS_CA_CERT} не найден, проверка TLS по системным CA", flush=True)
            _SSL_CTX = ssl.create_default_context()
    return _SSL_CTX


def _panel_get(path, cookie=None):
    headers = {}
    if cookie:
        headers["Cookie"] = cookie
    req = urllib.request.Request(PANEL_URL + path, headers=headers)
    with urllib.request.urlopen(req, timeout=10, context=_ssl_context()) as r:
        return json.loads(r.read().decode("utf-8-sig"))


def validate_session(cookie):
    """Сессия проверяется на сервере панели, а не по ?unmask=true в URL."""
    if not cookie or "gdpr_sid=" not in cookie:
        return None
    try:
        j = _panel_get("/auth.php?action=me", cookie)
    except Exception as e:
        print(f"[WS] Проверка сессии не удалась: {e}", flush=True)
        return None
    if j.get("logged_in") and j.get("user") and j.get("role"):
        return {"login": str(j["user"]), "role": str(j["role"])}
    return None


def _b64url_decode(s):
    s = s + "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s.encode("ascii"))


def verify_grant(token, session):
    if not WS_GRANT_SECRET:
        return None
    try:
        payload_b64, sig_b64 = token.split(".", 1)
        expected = hmac.new(WS_GRANT_SECRET.encode("utf-8"),
                            payload_b64.encode("ascii"), hashlib.sha256).digest()
        if not hmac.compare_digest(_b64url_decode(sig_b64), expected):
            return None
        p = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception:
        return None
    now = time.time()
    if int(p.get("exp", 0)) < now:
        return None
    if int(p.get("iat", 0)) > now + 60:
        return None
    if p.get("role") not in ("security", "director"):
        return None
    if p.get("sub") != session["login"] or p.get("role") != session["role"]:
        return None
    return p


def audit_event(action, details, user="anon", role="-"):
    """Пишет событие в hash-chain аудит панели через защищённый endpoint."""
    if not WS_GRANT_SECRET:
        return
    try:
        body = json.dumps({"action": action, "details": details,
                           "user": user, "role": role}, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            PANEL_URL + "/api.php?action=ws_audit", data=body,
            headers={"Content-Type": "application/json",
                     "X-WS-Audit-Secret": WS_GRANT_SECRET},
        )
        with urllib.request.urlopen(req, timeout=5, context=_ssl_context()) as r:
            r.read(512)
    except Exception as e:
        print(f"[WS] Аудит не записан ({action}): {e}", flush=True)


async def handler(websocket, path=None):
    global unmask_viewers

    cookie = ""
    try:
        if hasattr(websocket, "request_headers"):
            cookie = websocket.request_headers.get("Cookie", "")
        else:
            cookie = websocket.request.headers.get("Cookie", "")
    except Exception:
        cookie = ""
    if path is None:
        path = getattr(websocket, "path", "") or ""
    client = getattr(websocket, "remote_address", None)

    session = await asyncio.to_thread(validate_session, cookie)
    if session is None:
        print(f"[WS] Отказ (нет сессии): {client}", flush=True)
        await asyncio.to_thread(
            audit_event, "ws_denied",
            {"reason": "not_logged_in", "peer": str(client)})
        await websocket.close(code=4401, reason="Требуется вход")
        return

    grant = (parse_qs(urlparse(path).query).get("grant") or [None])[0]
    unmasked = False
    if grant:
        payload = verify_grant(grant, session)
        if payload is None:
            print(f"[WS] Отказ (неверный grant): {client}", flush=True)
            await asyncio.to_thread(
                audit_event, "unmask",
                {"result": "denied", "reason": "invalid_grant", "peer": str(client)},
                session["login"], session["role"])
            await websocket.close(code=4403, reason="Недействительный grant")
            return
        unmasked = True
        print(f"[WS] Снятие маски разрешено: {client}, {session['login']}/{session['role']}", flush=True)
        await asyncio.to_thread(
            audit_event, "unmask",
            {"result": "success", "via": "ws_grant", "jti": payload.get("jti", ""),
             "peer": str(client)},
            session["login"], session["role"])
    else:
        print(f"[WS] Клиент подключился (маска): {client}, {session['login']}/{session['role']}", flush=True)

    if unmasked:
        with lock:
            unmask_viewers += 1

    last = -1
    sent = 0; t0 = time.time(); age_sum = 0.0
    last_check = time.time()
    period = 1.0 / SEND_FPS if SEND_FPS > 0 else 0.04
    try:
        while True:
            started = time.time()
            with lock:
                if unmasked:
                    data, seq = latest_unmasked, unmasked_seq
                else:
                    data, seq = latest_masked, masked_seq
                ts = raw_ts
            if data is not None and seq != last:
                await websocket.send(data); last = seq
                sent += 1
                age_sum += (time.time() - ts) * 1000 if ts else 0.0
            now = time.time()
            if now - t0 >= 5:
                print(f"[WS] отправка ~{sent/(now-t0):.1f} кадр/с, возраст кадра при отправке ~{age_sum/max(sent,1):.0f} мс", flush=True)
                sent = 0; age_sum = 0.0; t0 = now
            # Периодически перепроверяем сессию: после logout/истечения
            # сессии снятие маски прекращается, соединение закрывается.
            if now - last_check >= WS_SESSION_CHECK_INTERVAL:
                last_check = now
                cur = await asyncio.to_thread(validate_session, cookie)
                if cur != session:
                    print(f"[WS] Сессия отозвана: {client}", flush=True)
                    await asyncio.to_thread(
                        audit_event, "ws_denied",
                        {"reason": "session_revoked", "peer": str(client)},
                        session["login"], session["role"])
                    await websocket.close(code=4401, reason="Сессия завершена")
                    break
            # пауза с учётом уже потраченного на отправку времени,
            # иначе send(20ms) + sleep(40ms) давало 17 к/с вместо 25
            left = period - (time.time() - started)
            await asyncio.sleep(left if left > 0 else 0.0)
    except websockets.exceptions.ConnectionClosed:
        pass
    finally:
        if unmasked:
            with lock:
                unmask_viewers = max(0, unmask_viewers - 1)
        print(f"[WS] Клиент отключился: {client}", flush=True)


def mjpeg_thread():
    """Свой разбор MJPEG по сокету, с учётом особенностей IP_Cam:

    1. Ответ приходит с Transfer-Encoding: chunked — сначала раскрываем chunked,
       иначе служебные hex-строки попадают внутрь кадра (были "помехи").
    2. Внутри multipart у каждой части есть Content-Length — берём ровно его,
       не полагаясь на поиск маркеров FFD8/FFD9 (в EXIF бывает своя миниатюра).
    3. Декодируем только самый свежий кадр из уже пришедших, остальные выбрасываем.
    """
    global latest_raw, raw_seq, raw_ts, cam_fps
    p = urlparse(CAMERA_URL)
    host = p.hostname
    port = p.port or 80
    path = p.path or "/"
    print(f"[TORCH-STREAM] Режим mjpeg-socket: {host}:{port}{path}", flush=True)
    n = 0; t0 = time.time(); errs = 0

    def take_part(buf):
        end = buf.find(b"\r\n\r\n")
        if end < 0:
            return None, buf
        head = buf[:end]
        body = buf[end + 4:]
        m = re.search(rb"Content-Length:\s*(\d+)", head, re.I)
        if not m:
            return b"", body            # часть без длины — заголовки пропускаем
        need = int(m.group(1))
        if len(body) < need:
            return None, buf
        return body[:need], body[need:]

    while True:
        try:
            s = socket.create_connection((host, port), timeout=8)
            s.settimeout(10)
            s.sendall(
                f"GET {path} HTTP/1.0\r\nHost: {host}\r\n"
                f"Accept: */*\r\nConnection: close\r\n\r\n".encode()
            )
            raw = s.makefile("rb")
            raw.readline()                        # статус-строка
            headers = {}
            while True:
                ln = raw.readline()
                if ln in (b"\r\n", b"\n", b""):
                    break
                k, _, v = ln.partition(b":")
                headers[k.strip().lower()] = v.strip()
            chunked = b"chunked" in headers.get(b"transfer-encoding", b"").lower()

            buf = b""
            errs = 0
            while True:
                if chunked:
                    ln = raw.readline()
                    if not ln:
                        raise RuntimeError("поток закрыт (chunked)")
                    try:
                        size = int(ln.strip().split(b";")[0] or b"0", 16)
                    except ValueError:
                        raise RuntimeError(f"плохой chunk-размер: {ln[:40]!r}")
                    if size == 0:
                        raise RuntimeError("поток завершён (chunk 0)")
                    data = raw.read(size)
                    raw.read(2)
                else:
                    data = raw.read(65536)
                    if not data:
                        raise RuntimeError("поток закрыт")
                buf += data

                newest = None
                while True:
                    part, buf = take_part(buf)
                    if part is None:
                        break
                    if part:
                        newest = part
                if newest is None:
                    continue
                frame = cv2.imdecode(np.frombuffer(newest, np.uint8), cv2.IMREAD_COLOR)
                if frame is not None:
                    with lock:
                        latest_raw = frame; raw_seq += 1; raw_ts = time.time()
                    n += 1
                    now = time.time()
                    if now - t0 >= 5:
                        cam_fps = n / (now - t0)
                        print(f"[TORCH-STREAM] камера ~{cam_fps:.1f} кадр/с", flush=True)
                        n = 0; t0 = now
                if len(buf) > 4_000_000:
                    buf = b""
        except Exception as e:
            errs += 1
            if errs == 1 or errs % 10 == 0:
                print(f"[TORCH-STREAM] mjpeg: {e} (переподключение)", flush=True)
            if errs >= 5:
                raise RuntimeError(f"mjpeg нестабилен: {e}")
            time.sleep(2)


def capture_supervisor():
    """Держит эфир живым: snapshot (низкая задержка) с автоматическим откатом
    на mjpeg, если телефон перестаёт отвечать на частые запросы, и обратно."""
    mode = CAMERA_MODE if CAMERA_MODE in ("snapshot", "mjpeg", "stream") else "snapshot"
    if not CAMERA_IS_HTTP and mode != "stream":
        print(f"[TORCH-STREAM] {CAMERA_URL} — не HTTP, режим {mode} недоступен; переключаю на stream", flush=True)
        mode = "stream"
    while True:
        try:
            print(f"[TORCH-STREAM] захват в режиме {mode}", flush=True)
            if mode == "snapshot":
                snapshot_thread()
            elif mode == "mjpeg":
                mjpeg_thread()
            else:
                reader_thread()
            time.sleep(1)
        except Exception as e:
            print(f"[TORCH-STREAM] режим {mode} сдался: {e}", flush=True)
            if CAMERA_IS_HTTP:
                mode = "mjpeg" if mode != "mjpeg" else "snapshot"
            else:
                # RTSP/RTMP: snapshot/mjpeg по такому URL не работают;
                # reader_thread сам переподключается, поэтому остаёмся в stream.
                mode = "stream"
            time.sleep(3)


async def main():
    # Задача 4: при подмене/повреждении весов контейнер эфира не стартует.
    verify_models()
    if not WS_GRANT_SECRET:
        print("[WS] ВНИМАНИЕ: WS_GRANT_SECRET не задан — снятие маски по grant невозможно", flush=True)
    if not os.path.exists(WS_CA_CERT):
        print(f"[WS] ВНИМАНИЕ: CA {WS_CA_CERT} не найден — проверка сессии может не пройти", flush=True)
    threading.Thread(target=capture_supervisor, daemon=True).start()
    threading.Thread(target=process_stream, daemon=True).start()
    print(f"WebSocket запущен: ws://0.0.0.0:{WS_PORT} (режим {CAMERA_MODE}); "
          f"панель для проверки сессии: {PANEL_URL}", flush=True)
    async with websockets.serve(handler, "0.0.0.0", WS_PORT, max_size=None):
        await asyncio.Future()

if __name__ == "__main__":
    asyncio.run(main())
