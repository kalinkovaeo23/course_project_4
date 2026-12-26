import cv2
import json
import os
import base64
import time
import shutil
import subprocess
import numpy as np
from datetime import datetime
from paddleocr import PaddleOCR
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from key_provider import get_master_key
from verify_models import verify_models


# ============================================
# НАСТРОЙКИ
# ============================================
INPUT_VIDEO = "/data/video_masked.mp4"
OUTPUT_VIDEO = "/data/video_operator.mp4"
LOG_PATH = "/data/paddle_log.json"
TORCH_MARKER = "/data/torch_done.marker"

MAX_FRAMES = int(os.getenv("MAX_FRAMES", "200"))
OCR_EVERY_N_FRAMES = 10


# ============================================
# ФУНКЦИИ
# ============================================
def mask_polygon(frame, poly):
    pts = np.array(poly, dtype=np.int32).reshape(-1, 2)
    cv2.fillPoly(frame, [pts], (0, 0, 0))


def extract_ocr_results(ocr_result):
    results = []
    if not ocr_result:
        return results
    if (isinstance(ocr_result, list) and len(ocr_result) > 0
            and isinstance(ocr_result[0], list)):
        ocr_result = ocr_result[0]
    for res in ocr_result:
        texts, scores, polys = [], [], []
        if hasattr(res, 'get'):
            texts = res.get('rec_texts', []) or []
            scores = res.get('rec_scores', []) or []
            polys = res.get('rec_polys', []) or []
        for t, s, p in zip(texts, scores, polys):
            results.append((t, float(s), p))
    return results


def safe_crop(frame, x1, y1, x2, y2, min_size=10):
    h, w = frame.shape[:2]
    x1, y1 = max(0, x1), max(0, y1)
    x2, y2 = min(w, x2), min(h, y2)
    if x2 - x1 < min_size or y2 - y1 < min_size:
        return None, None, None, None, None
    roi = frame[y1:y2, x1:x2].copy()
    if roi.size == 0:
        return None, None, None, None, None
    return roi, x1, y1, x2, y2


def encrypt_roi(roi, aesgcm):
    _, roi_encoded = cv2.imencode('.jpg', roi, [cv2.IMWRITE_JPEG_QUALITY, 90])
    nonce = os.urandom(12)
    encrypted = aesgcm.encrypt(nonce, roi_encoded.tobytes(), None)
    return {
        "nonce": base64.b64encode(nonce).decode('utf-8'),
        "data": base64.b64encode(encrypted).decode('utf-8'),
    }


def wait_for_torch():
    print("[PADDLE] Ожидание завершения torch-воркера...")
    while not os.path.exists(TORCH_MARKER):
        time.sleep(2)

    print("[PADDLE] Ждем 5 секунд для синхронизации файловой системы...")
    time.sleep(5)

    if not os.path.exists(INPUT_VIDEO):
        print("[PADDLE] ОШИБКА: video_masked.mp4 не существует")
        return False

    print("[PADDLE] Начинаем OCR")
    return True


# ============================================
# ОСНОВНОЙ ПАЙПЛАЙН
# ============================================
def main():
    # Задача 4: проверяем общий набор весов до ожидания/загрузки моделей.
    verify_models()
    if not wait_for_torch():
        return

    MASTER_KEY = get_master_key("paddle")
    aesgcm = AESGCM(MASTER_KEY)

    print("\n✅ Загрузка PaddleOCR...")
    ocr = PaddleOCR(
        use_textline_orientation=True, lang='ru', device='gpu:0',
        text_det_thresh=0.3, text_det_box_thresh=0.6,
        text_det_unclip_ratio=1.5, text_det_limit_side_len=1280,
        text_det_limit_type='max',
    )
    print("PaddleOCR загружен")

    # Копируем файл, чтобы обойти кеш Docker (он думает, что файл старый)
    temp_video = "/data/temp_masked.mp4"
    try:
        shutil.copy2(INPUT_VIDEO, temp_video)
        print(f"[PADDLE] Скопировано во временный файл: {temp_video}")
    except Exception as e:
        print(f"[PADDLE] ОШИБКА копирования: {e}")
        return

    # Читаем видео через cv2 (он умеет читать mp4)
    cap = cv2.VideoCapture(temp_video)
    if not cap.isOpened():
        print(f"[PADDLE] ОШИБКА: не удалось открыть {temp_video}")
        return

    width = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH))
    height = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))
    fps = cap.get(cv2.CAP_PROP_FPS)
    if not fps or fps != fps or fps <= 0:
        fps = 25.0
    if fps > 60:
        fps = 30.0
    # libx264: только чётные размеры (иначе "height not divisible by 2")
    width -= width % 2
    height -= height % 2
    if width < 2 or height < 2:
        print(f"[PADDLE] Некорректный размер: {width}x{height}")
        return

    print(f"[PADDLE] Видео: {width}x{height}, {fps} FPS")

    # Запускаем FFmpeg для записи результата
    ffmpeg_write_cmd = [
        "ffmpeg", "-y", "-f", "rawvideo", "-vcodec", "rawvideo",
        "-pix_fmt", "bgr24", "-s", f"{width}x{height}", "-r", str(fps),
        "-i", "-", "-c:v", "libx264", "-preset", "fast",
        "-crf", "23", "-pix_fmt", "yuv420p", "-movflags", "+faststart",
        OUTPUT_VIDEO
    ]
    ffmpeg_write = subprocess.Popen(ffmpeg_write_cmd, stdin=subprocess.PIPE)

    frame_count = 0
    objects_log = []
    frames_log = []
    seen_tracks = set()

    print("=" * 60)

    while cap.isOpened():
        ret, frame = cap.read()
        if not ret or frame is None:
            break

        frame_count += 1
        if MAX_FRAMES > 0 and frame_count > MAX_FRAMES:
            break
        if frame_count % 50 == 0:
            print(f"[PADDLE] Кадр {frame_count}/{MAX_FRAMES}")

        current_time = datetime.now().isoformat()
        frame_crypto_containers = []

        # --- OCR ---
        if frame_count % OCR_EVERY_N_FRAMES == 0:
            try:
                h, w = frame.shape[:2]
                if w > 1280:
                    scale = 1280.0 / w
                    frame_for_ocr = cv2.resize(frame, (1280, int(h * scale)))
                    scale_back = w / 1280.0
                else:
                    frame_for_ocr = frame
                    scale_back = 1.0

                ocr_result = ocr.predict(frame_for_ocr)
                ocr_items = extract_ocr_results(ocr_result)

                for text, confidence, poly in ocr_items:
                    if confidence < 0.6 or len(text.strip()) < 3:
                        continue

                    pts = np.array(poly, dtype=np.float32) * scale_back
                    xs, ys = pts[:, 0], pts[:, 1]
                    x1, y1 = int(xs.min()), int(ys.min())
                    x2, y2 = int(xs.max()), int(ys.max())

                    roi, x1, y1, x2, y2 = safe_crop(frame, x1, y1, x2, y2, min_size=10)
                    if roi is None:
                        continue

                    if np.mean(roi) < 10:
                        continue

                    crypto = encrypt_roi(roi, aesgcm)
                    crypto["type"] = "text"
                    crypto["coords"] = [x1, y1, x2, y2]
                    crypto["text"] = text
                    frame_crypto_containers.append(crypto)

                    mask_polygon(frame, pts)

                    key = ("text", text.strip())
                    if key not in seen_tracks:
                        objects_log.append({
                            "timestamp": current_time, "frame": frame_count,
                            "object_type": "text", "text": text,
                            "bbox": [x1, y1, x2, y2],
                        })
                        seen_tracks.add(key)
            except Exception as e:
                print(f"OCR error: {e}")

        if frame_crypto_containers:
            frames_log.append({
                "frame": frame_count, "timestamp": current_time,
                "crypto_containers": frame_crypto_containers,
            })

        # Отправляем кадр в FFmpeg для записи
        ffmpeg_write.stdin.write(frame.tobytes())

    # Закрываем пайпы и удаляем временный файл
    cap.release()
    ffmpeg_write.stdin.close()
    ffmpeg_write.wait()
    
    if os.path.exists(temp_video):
        os.remove(temp_video)

    final_log = {
        "key_scheme": "shamir(2,2):paddle",
        "objects": objects_log,
        "frames": frames_log,
    }

    with open(LOG_PATH, "w", encoding="utf-8") as f:
        json.dump(final_log, f, indent=2, ensure_ascii=False)

    print("\n" + "=" * 60)
    print("[PADDLE] ИТОГОВАЯ СТАТИСТИКА")
    print(f"Кадров: {frame_count}")
    print(f"Уникальных объектов: {len(objects_log)}")
    print(f"Видео: {OUTPUT_VIDEO}")
    print(f"Лог: {LOG_PATH}")
    print("=" * 60)


if __name__ == "__main__":
    main()
