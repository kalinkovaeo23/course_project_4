import cv2
import os
import time
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from ultralytics import YOLO
from insightface.app import FaceAnalysis
import numpy as np

# ============================================
# НАСТРОЙКИ
# ============================================
# ВСТАВЬ СЮДА RTSP-ССЫЛКУ ОТ ТВОЕЙ КАМЕРЫ ИЗ ZONEMINDER
RTSP_URL = "rtsp://192.168.100.208:8080/h264.sdp" 
PORT = 8081

SENSITIVE_COCO_CLASSES = {67: "cell phone", 63: "laptop", 66: "keyboard", 73: "book"}

# Глобальная переменная для последнего кадра (её будет читать HTTP-сервер)
latest_frame = None
lock = threading.Lock()

# ============================================
# ЛОГИКА ОБРАБОТКИ
# ============================================
def process_stream():
    global latest_frame
    
    print(f"[TORCH-STREAM] Подключение к {RTSP_URL}...")
    
    # Загружаем модели ОДИН РАЗ при старте
    print("✅ Загрузка моделей YOLO и InsightFace...")
    model_face = YOLO('yolov11n-face.pt').to('cuda')
    model_gadgets = YOLO('yolo11n.pt').to('cuda')
    app = FaceAnalysis(name='buffalo_l')
    app.prepare(ctx_id=0, det_size=(640, 640))
    print("✅ Модели загружены. Начинаем стрим.")

    while True:
        cap = cv2.VideoCapture(RTSP_URL)
        if not cap.isOpened():
            print("[TORCH-STREAM] Ошибка RTSP. Ждем 5 секунд...")
            time.sleep(5)
            continue

        while cap.isOpened():
            ret, frame = cap.read()
            if not ret:
                break # Если связь оборвалась, переподключаемся
            
            # Ресайз для стабильности
            frame = cv2.resize(frame, (1280, 720))
            
            # --- Маскировка лиц ---
            face_results = model_face.track(frame, persist=True, verbose=False)
            for result in face_results:
                for box in result.boxes:
                    x1, y1, x2, y2 = map(int, box.xyxy[0].tolist())
                    cv2.rectangle(frame, (x1, y1), (x2, y2), (0, 0, 0), -1)
            
            # --- Маскировка гаджетов ---
            gadgets_results = model_gadgets.track(frame, persist=True, verbose=False)
            for result in gadgets_results:
                for box in result.boxes:
                    if int(box.cls[0]) in SENSITIVE_COCO_CLASSES:
                        x1, y1, x2, y2 = map(int, box.xyxy[0].tolist())
                        cv2.rectangle(frame, (x1, y1), (x2, y2), (0, 0, 0), -1)

            # Кодируем в JPEG для HTTP-стрима
            _, jpeg = cv2.imencode('.jpg', frame, [cv2.IMWRITE_JPEG_QUALITY, 80])
            
            with lock:
                latest_frame = jpeg.tobytes()

        cap.release()
        print("[TORCH-STREAM] Соединение потеряно. Переподключение...")
        time.sleep(2)

# ============================================
# HTTP-СЕРВЕР ДЛЯ ОТДАЧИ MJPEG
# ============================================
class StreamHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/stream':
            self.send_response(200)
            self.send_header('Content-Type', 'multipart/x-mixed-replace; boundary=frame')
            self.end_headers()
            
            try:
                while True:
                    with lock:
                        if latest_frame is None:
                            time.sleep(0.1)
                            continue
                        frame_data = latest_frame
                    
                    self.wfile.write(b'--frame\r\n')
                    self.send_header('Content-Type', 'image/jpeg')
                    self.send_header('Content-Length', str(len(frame_data)))
                    self.end_headers()
                    self.wfile.write(frame_data)
                    self.wfile.write(b'\r\n')
                    time.sleep(0.03) # ~30 FPS
            except BrokenPipeError:
                pass # Клиент закрыл вкладку
        else:
            self.send_response(404)
            self.end_headers()

# ============================================
# ЗАПУСК
# ============================================
if __name__ == "__main__":
    # Запускаем обработку видео в отдельном потоке
    t = threading.Thread(target=process_stream)
    t.daemon = True
    t.start()

    # Запускаем HTTP-сервер
    print(f"🌐 MJPEG Stream: http://0.0.0.0:{PORT}/stream")
    server = HTTPServer(('0.0.0.0', PORT), StreamHandler)
    server.serve_forever()
