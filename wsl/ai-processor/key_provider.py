import os
import json
import urllib.parse
import urllib.request
import ssl
import shamirs

PRIME_MODULUS = (1 << 521) - 1

# Держатели долей: Офицер СБ (sb) и Директор (director). Нужны ОБЕ доли (порог 2 из 2).
SHARE_HOLDERS = ("sb", "director")
KEY_BYTES = 32

# SSRF-2026-12: доля sb теперь НЕ лежит на узле обработки. Она хранится на
# сервере (вне Vault и вне контейнеров WSL) и выдаётся узлу обработки на время
# операции: по HTTPS с проверкой Bearer-токена job-api, вторым фактором TOTP
# офицера СБ и записью в журнал аудита. В контейнере доля не сохраняется.
SB_SERVICE_URL = os.getenv("SB_SERVICE_URL", "https://192.168.56.240/sb_share_service.php")
SB_CA_CERT = os.getenv("SB_CA_CERT", "/vault/certs/gdpr-ca.crt")
SB_PINNED_IP = os.getenv("SB_PINNED_IP", "")  # необязательно: принудительный адрес сервера


def _totp_now(secret_b32: str) -> str:
    """TOTP (RFC 6238, SHA1, 6 цифр) для запроса доли sb у сервиса."""
    import base64
    import hashlib
    import hmac
    import struct
    import time
    s = secret_b32.upper().replace(" ", "").replace("=", "")
    s += "=" * ((8 - len(s) % 8) % 8)
    key = base64.b32decode(s)
    c = int(time.time() // 30)
    h = hmac.new(key, struct.pack(">Q", c), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    v = (struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000
    return str(v).zfill(6)


def _share_from_data(data):
    if isinstance(data, str):
        data = json.loads(data)
    if isinstance(data, dict) and "share" in data:
        data = data["share"]
        if isinstance(data, str):
            data = json.loads(data)
    return shamirs.share(
        int(data["index"]), int(data["value"]), int(data["modulus"])
    )


def _fetch_share_from_vault(client, service_name: str, holder: str):
    """Читает долю из Vault (secret/gdpr/shares/<service>/<holder>)."""
    path = f"gdpr/shares/{service_name}/{holder}"
    secret = client.secrets.kv.v2.read_secret_version(path=path)
    return _share_from_data(secret["data"]["data"]["share"])


def _fetch_sb_share_online(service_name: str, totp: str):
    """Запрашивает долю sb у сервиса на сервере (на время операции).

    Сервис проверяет Bearer-токен job-api и одноразовый TOTP офицера СБ,
    пишет запись sb_share issued в аудит и возвращает {index,value,modulus}.
    Доля существует только в памяти процесса — на диск не пишется.
    """
    token = os.getenv("JOB_API_TOKEN", "")
    if not token:
        raise RuntimeError("не задан JOB_API_TOKEN для запроса доли sb (fail closed)")
    if not totp:
        sec = os.getenv("SB_TOTP_SECRET_B32", "")
        if sec:
            totp = _totp_now(sec)
    if not totp:
        raise RuntimeError("не задан TOTP для запроса доли sb (fail closed)")

    body = urllib.parse.urlencode({"service": service_name, "totp": totp}).encode()
    req = urllib.request.Request(
        SB_SERVICE_URL,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Authorization": f"Bearer {token}",
            "X-SB-Token": token,
        },
    )
    ctx = ssl.create_default_context(cafile=SB_CA_CERT) if os.path.exists(SB_CA_CERT) else ssl.create_default_context()
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
    try:
        with opener.open(req, timeout=10) as r:
            raw = r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            j = json.loads(raw)
            msg = j.get("error", raw[:200])
        except Exception:
            msg = raw[:200]
        raise RuntimeError(f"сервис sb вернул HTTP {e.code}: {msg}") from e
    if raw.startswith("\uFEFF"):
        raw = raw[1:]
    j = json.loads(raw)
    if not j.get("ok") or not isinstance(j.get("share"), dict):
        raise RuntimeError(f"сервис sb не выдал долю: {j.get('error', 'нет ответа')}")
    return j["share"]


def get_master_key(service_name: str, sb_totp: str = None) -> bytes:
    """
    Ключ собирается из ДВУХ долей Шамира из РАЗНЫХ мест:
      * sb       — сервис на сервере (вне узла обработки): по HTTPS + TOTP,
                   с аудитом каждого получения; в контейнере доля не хранится;
      * director — Vault (secret/gdpr/shares/<service>/director, AppRole).

    F-07: доли НЕ записываются на диск. Полный ключ существует только в памяти
    воркера. Если недоступен любой из двух источников, ключ не выдаётся
    (fail closed).

    TOTP офицера СБ передаётся в SB_TOTP (переменная окружения на время
    операции) или аргументом sb_totp. Без TOTP сервис долю не выдаёт.
    """
    if not os.getenv("VAULT_ADDR"):
        raise RuntimeError(
            f"[{service_name}] Vault не настроен (VAULT_ADDR отсутствует): "
            "ключ не выдан, локальная генерация и запись долей на диск запрещены"
        )

    import hvac

    totp = sb_totp if sb_totp is not None else os.getenv("SB_TOTP", "")
    if not totp:
        sec = os.getenv("SB_TOTP_SECRET_B32", "")
        if sec:
            totp = _totp_now(sec)
    # Сначала доля sb: без неё ключ не собирается (fail closed), и это видно
    # в логе сервиса как запись sb_share denied.
    try:
        sb_share = _share_from_data(_fetch_sb_share_online(service_name, totp))
    except Exception as e:
        raise RuntimeError(f"[{service_name}] Доля 'sb' не получена от сервиса: {e}") from e

    client = hvac.Client(
        url=os.getenv("VAULT_ADDR"),
        verify=os.getenv("VAULT_CACERT", True),
    )
    client.auth.approle.login(
        role_id=os.getenv("VAULT_ROLE_ID"),
        secret_id=os.getenv("VAULT_SECRET_ID"),
    )

    try:
        director_share = _fetch_share_from_vault(client, service_name, "director")
    except Exception as e:
        raise RuntimeError(
            f"[{service_name}] Не удалось получить долю 'director' из Vault: {e}"
        ) from e

    shares = [sb_share, director_share]
    key_int = shamirs.reconstruct(shares, modulus=PRIME_MODULUS)
    key = key_int.to_bytes(KEY_BYTES, "big")

    print(f"[{service_name}] Ключ восстановлен из {len(shares)} долей Шамира "
          "(sb — с сервера по TOTP, director — Vault); доли на диск не сохраняются")
    return key
