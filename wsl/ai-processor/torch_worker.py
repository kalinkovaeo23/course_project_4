import cv2
import json
import os
import base64
import subprocess
import numpy as np
from datetime import datetime
from ultralytics import YOLO
from insightface.app import FaceAnalysis
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from key_provider import get_master_key
from verify_models import verify_models


# ============================================
# НАСТРОЙКИ
# ============================================
INPUT_VIDEO = "/data/input_video.mp4"
OUTPUT_VIDEO = "/data/video_masked.mp4"
LOG_PATH = "/data/torch_log.json"
DONE_MARKER = "/data/torch_done.marker"

MAX_FRAMES = int(os.getenv("MAX_FRAMES", "200"))
TARGET_WIDTH = int(os.getenv("TARGET_WIDTH", "1280"))
FR_EVERY = int(os.getenv("FR_EVERY", "5"))

SENSITIVE_COCO_CLASSES = {
    67: "cell phone",
    63: "laptop",
    66: "keyboard",
    73: "book",
}


def mask_bbox(frame, xyxy):
    x1, y1, x2, y2 = map(int, xyxy)
    cv2.rectangle(frame, (x1, y1), (x2, y2), (0, 0, 0), -1)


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


def main():
    # Задача 4: не грузим веса, пока их SHA-256 не совпал с манифестом.
    verify_models()
    MASTER_KEY = get_master_key("torch")
    aesgcm = AESGCM(MASTER_KEY)

    print("\n✅ Загрузка моделей YOLO и InsightFace...")
    model_face = YOLO('yolov11n-face.pt').to('cuda')
    model_plate = YOLO('license-plate-finetune-v1n.pt').to('cuda')
    model_gadgets = YOLO('yolo11n.pt').to('cuda')

    app = FaceAnalysis(name='buffalo_l')
    # 1024 вместо 640: лица людей в толпе мелкие, при 640 они теряются
    app.prepare(ctx_id=0, det_size=(1024, 1024))
    print("✅ Модели загружены")

    cap = cv2.VideoCapture(INPUT_VIDEO)
    if not cap.isOpened():
        print(f"Не удалось открыть {INPUT_VIDEO}")
        return

    orig_width = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH))
    orig_height = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))
    fps = cap.get(cv2.CAP_PROP_FPS)
    # У некоторых mp4 FPS не определяется (0/nan) — иначе падает ffmpeg
    if not fps or fps != fps or fps <= 0:
        fps = 25.0
    # Некоторые телефоны пишут 120 fps — для демонстрации это лишнее
    if fps > 60:
        fps = 30.0

    if orig_width > TARGET_WIDTH:
        scale = TARGET_WIDTH / orig_width
        width = TARGET_WIDTH
        height = int(orig_height * scale)
    else:
        width = orig_width
        height = orig_height
    # libx264 требует ЧЁТНЫЕ width/height, иначе:
    # "height not divisible by 2" -> ffmpeg падает -> BrokenPipe
    width -= width % 2
    height -= height % 2
    if width < 2 or height < 2:
        print(f"Некорректный размер кадра: {orig_width}x{orig_height}")
        return

    print(f"\n[TORCH] Оригинал: {orig_width}x{orig_height} -> Ресайз: {width}x{height}")

    # Запускаем FFmpeg для записи видео через пайп (самый надежный способ)
    ffmpeg_cmd = [
        "ffmpeg", "-y", "-f", "rawvideo", "-vcodec", "rawvideo",
        "-pix_fmt", "bgr24", "-s", f"{width}x{height}", "-r", str(fps),
        "-i", "-", "-c:v", "libx264", "-preset", "fast",
        "-crf", "23", "-pix_fmt", "yuv420p", "-movflags", "+faststart",
        OUTPUT_VIDEO
    ]
    ffmpeg_process = subprocess.Popen(ffmpeg_cmd, stdin=subprocess.PIPE)

    frame_count = 0
    objects_log = []
    frames_log = []
    fr_events = []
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
            print(f"[TORCH] Кадр {frame_count}/{MAX_FRAMES}")

        if frame.shape[1] != width:
            frame = cv2.resize(frame, (width, height))

        current_time = datetime.now().isoformat()
        frame_crypto_containers = []

        # --- FR (InsightFace): и для отчёта, и для масок мелких лиц ---
        # YOLO-face на 640-1280 теряет лица в 20-30 px, а InsightFace их ловит.
        # Поэтому боксы InsightFace тоже закрываются, но события в лог пишем
        # реже (FR_EVERY), чтобы не раздувать JSON.
        try:
            fr_faces = app.get(frame)
        except Exception as e:
            fr_faces = []
            print(f"FR error: {e}")

        for f in fr_faces:
            x1, y1, x2, y2 = map(int, f.bbox.tolist())
            roi, x1, y1, x2, y2 = safe_crop(frame, x1, y1, x2, y2, 12)
            if roi is None:
                continue
            crypto = encrypt_roi(roi, aesgcm)
            crypto["type"] = "face_insight"
            crypto["coords"] = [x1, y1, x2, y2]
            frame_crypto_containers.append(crypto)
            mask_bbox(frame, [x1, y1, x2, y2])
            if FR_EVERY > 0 and frame_count % FR_EVERY == 1:
                fr_events.append({
                    "timestamp": current_time, "frame": frame_count,
                    "bbox": [x1, y1, x2, y2],
                    "embedding_sample": f.normed_embedding[:5].tolist(),
                })

        # --- ЛИЦА ---
        # imgsz=1280 и conf=0.15: на 640 мелкие лица (30-40 px) терялись,
        # и в кадре оставались незакрытые люди
        face_results = model_face.track(frame, persist=True, tracker='bytetrack.yaml',
                                        imgsz=1280, conf=0.15, verbose=False)
        for result in face_results:
            for box in result.boxes:
                x1, y1, x2, y2 = map(int, box.xyxy[0].tolist())
                roi, x1, y1, x2, y2 = safe_crop(frame, x1, y1, x2, y2, 20)
                if roi is None: continue

                crypto = encrypt_roi(roi, aesgcm)
                crypto["type"] = "face"
                crypto["coords"] = [x1, y1, x2, y2]
                frame_crypto_containers.append(crypto)
                mask_bbox(frame, [x1, y1, x2, y2])

                track_id = int(box.id[0]) if box.id is not None else None
                key = ("face", track_id)
                if track_id is None or key not in seen_tracks:
                    objects_log.append({"timestamp": current_time, "frame": frame_count,
                                        "object_type": "face", "track_id": track_id, "bbox": [x1, y1, x2, y2]})
                    if track_id is not None: seen_tracks.add(key)

        # --- НОМЕРА ---
        plate_results = model_plate.track(frame, persist=True, tracker='bytetrack.yaml',
                                          imgsz=1280, conf=0.2, verbose=False)
        for result in plate_results:
            for box in result.boxes:
                x1, y1, x2, y2 = map(int, box.xyxy[0].tolist())
                roi, x1, y1, x2, y2 = safe_crop(frame, x1, y1, x2, y2, 10)
                if roi is None: continue

                crypto = encrypt_roi(roi, aesgcm)
                crypto["type"] = "license_plate"
                crypto["coords"] = [x1, y1, x2, y2]
                frame_crypto_containers.append(crypto)
                mask_bbox(frame, [x1, y1, x2, y2])

                track_id = int(box.id[0]) if box.id is not None else None
                key = ("license_plate", track_id)
                if track_id is None or key not in seen_tracks:
                    objects_log.append({"timestamp": current_time, "frame": frame_count,
                                        "object_type": "license_plate", "track_id": track_id, "bbox": [x1, y1, x2, y2]})
                    if track_id is not None: seen_tracks.add(key)

        # --- ГАДЖЕТЫ ---
        gadgets_results = model_gadgets.track(frame, persist=True, tracker='bytetrack.yaml', verbose=False)
        for result in gadgets_results:
            for box in result.boxes:
                cls_id = int(box.cls[0])
                if cls_id not in SENSITIVE_COCO_CLASSES: continue

                x1, y1, x2, y2 = map(int, box.xyxy[0].tolist())
                roi, x1, y1, x2, y2 = safe_crop(frame, x1, y1, x2, y2, 20)
                if roi is None: continue

                crypto = encrypt_roi(roi, aesgcm)
                crypto["type"] = SENSITIVE_COCO_CLASSES[cls_id]
                crypto["coords"] = [x1, y1, x2, y2]
                frame_crypto_containers.append(crypto)
                mask_bbox(frame, [x1, y1, x2, y2])

                track_id = int(box.id[0]) if box.id is not None else None
                key = (SENSITIVE_COCO_CLASSES[cls_id], track_id)
                if track_id is None or key not in seen_tracks:
                    objects_log.append({"timestamp": current_time, "frame": frame_count,
                                        "object_type": SENSITIVE_COCO_CLASSES[cls_id], "track_id": track_id, "bbox": [x1, y1, x2, y2]})
                    if track_id is not None: seen_tracks.add(key)

        if frame_crypto_containers:
            frames_log.append({"frame": frame_count, "timestamp": current_time, "crypto_containers": frame_crypto_containers})

        # Отправляем кадр прямо в FFmpeg
        ffmpeg_process.stdin.write(frame.tobytes())

    cap.release()
    
    # Закрываем пайп и ждем завершения ffmpeg
    ffmpeg_process.stdin.close()
    ffmpeg_process.wait()

    # Принудительно сбрасываем данные на диск (обход кеша Docker/WSL2)
    print("[TORCH] Синхронизация файловой системы...")
    try:
        with open(OUTPUT_VIDEO, 'rb+') as f:
            os.fsync(f.fileno())
        print("[TORCH] Данные записаны на диск")
    except Exception as e:
        print(f"[TORCH] Ошибка fsync: {e}")


    final_log = {
        "key_scheme": "shamir(2,2):torch",
        "objects": objects_log,
        "frames": frames_log,
        "fr_events": fr_events,
    }

    with open(LOG_PATH, "w", encoding="utf-8") as f:
        json.dump(final_log, f, indent=2, ensure_ascii=False)

    with open(DONE_MARKER, "w") as f:
        f.write("done")

    print("\n" + "=" * 60)
    print("[TORCH] ИТОГОВАЯ СТАТИСТИКА")
    print(f"Кадров: {frame_count}")
    print(f"Уникальных объектов: {len(objects_log)}")
    print(f"Видео: {OUTPUT_VIDEO}")
    print("=" * 60)


if __name__ == "__main__":
    main()
