#!/usr/bin/env python3
"""Задача 4. Проверка целостности весов моделей по SHA-256.

Манифест models.sha256 лежит рядом (в /app), формат как у sha256sum:
    <64 hex>  <имя файла>

Использование:
    python3 verify_models.py            # проверить (код 1 при ошибке)
    python3 verify_models.py --update   # пересчитать манифест после штатной
                                        # замены/обновления модели
"""
import hashlib
import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MANIFEST = os.path.join(BASE_DIR, "models.sha256")

# Файлы, которые включает штатная генерация --update.
MODEL_FILES = [
    "yolov11n-face.pt",
    "license-plate-finetune-v1n.pt",
    "yolo11n.pt",
]


def sha256_file(path, chunk_size=1024 * 1024):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(chunk_size), b""):
            h.update(chunk)
    return h.hexdigest()


def read_manifest(path=MANIFEST):
    """Прочитать манифест: список (sha256, имя файла)."""
    if not os.path.isfile(path):
        raise RuntimeError(f"Нет манифеста моделей: {path}")
    entries = []
    with open(path, "r", encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) != 2:
                raise RuntimeError(f"Битая строка манифеста {lineno}: {line}")
            digest, name = parts[0].lower(), parts[1]
            if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
                raise RuntimeError(f"Плохой SHA-256 в строке {lineno}: {digest}")
            entries.append((digest, name))
    if not entries:
        raise RuntimeError("Манифест моделей пуст")
    return entries


def verify_models(manifest=MANIFEST, base_dir=BASE_DIR):
    """Проверить все файлы из манифеста.

    Возвращает dict {имя: sha256}. При отсутствии/несовпадении бросает
    RuntimeError с понятным текстом (его увидят лог задания и панель).
    """
    entries = read_manifest(manifest)
    checked = {}
    for expected, name in entries:
        path = name if os.path.isabs(name) else os.path.join(base_dir, name)
        if not os.path.isfile(path):
            raise RuntimeError(f"Модель {name} не найдена: {path}")
        actual = sha256_file(path)
        if actual != expected:
            raise RuntimeError(
                f"Модель {name} повреждена/подменена: "
                f"ожидалось {expected}, получено {actual}"
            )
        checked[name] = actual
    return checked


def write_manifest(base_dir=BASE_DIR, manifest=MANIFEST, files=None):
    """Штатно пересчитать манифест (после смены/обновления модели)."""
    files = files or MODEL_FILES
    lines = []
    for name in files:
        path = name if os.path.isabs(name) else os.path.join(base_dir, name)
        if not os.path.isfile(path):
            raise RuntimeError(f"Модель {name} не найдена: {path}")
        lines.append(f"{sha256_file(path)}  {name}")
    with open(manifest, "w", encoding="utf-8", newline="\n") as f:
        f.write("# SHA-256 весов моделей. Обновление: python3 verify_models.py --update\n")
        f.write("\n".join(lines) + "\n")
    return manifest


if __name__ == "__main__":
    try:
        if "--update" in sys.argv:
            print("Записан манифест:", write_manifest())
        checked = verify_models()
        for name in checked:
            print(f"OK  {name}")
        print(f"Проверено моделей: {len(checked)}")
    except Exception as e:  # noqa: BLE001 — CLI должен показать причину и выйти 1
        print(f"[MODEL-INTEGRITY] {e}", file=sys.stderr)
        sys.exit(1)
