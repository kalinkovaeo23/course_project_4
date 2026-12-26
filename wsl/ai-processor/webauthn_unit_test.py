#!/usr/bin/env python3
"""Драйвер юнит-теста WebAuthn на сервере (через HTTPS к панели).

Запуск из WSL (в контейнере с requests, напр. job-api torch):
  python3 webauthn_unit_test.py
Сценарий:
  1) пароль + TOTP (оператор) -> сессия после TOTP;
  2) регистрация фиктивного ES256-ключа (CBOR attestation "none");
  3) assertion: успех, затем негативы: повтор challenge, чужой origin,
     чужая подпись; после успеха /auth.php?action=me -> logged_in=true.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import ssl
import struct
import time
import urllib3

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

urllib3.disable_warnings()

BASE = os.getenv("WA_BASE", "https://192.168.56.240")
RP_ID = os.getenv("WEBAUTHN_RP_ID", "192.168.56.240")
ORIGIN = os.getenv("WEBAUTHN_ORIGIN", "https://192.168.56.240")
LOGIN = os.getenv("MFA_TEST_LOGIN", "operator")
PASSWORD = os.getenv("MFA_TEST_PASS", "Op-7vQ2mX9pL4sT8!")


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def cbor_len(major, n):
    m = major << 5
    if n < 24:
        return bytes([m | n])
    if n < 256:
        return bytes([m | 24, n])
    if n < 65536:
        return bytes([m | 25]) + struct.pack(">H", n)
    return bytes([m | 26]) + struct.pack(">I", n)


def cbor_int(n):
    return cbor_len(0, n) if n >= 0 else cbor_len(1, -1 - n)


def cbor_text(s):
    b = s.encode()
    return cbor_len(3, len(b)) + b


def cbor_bytes(b):
    return cbor_len(2, len(b)) + b


def cbor_map(pairs):
    out = cbor_len(5, len(pairs))
    for k, v in pairs:
        out += (cbor_text(k) if isinstance(k, str) else cbor_int(k)) + v
    return out


def make_key():
    priv = ec.generate_private_key(ec.SECP256R1())
    nums = priv.public_key().public_numbers()
    x = nums.x.to_bytes(32, "big")
    y = nums.y.to_bytes(32, "big")
    return priv, x, y


def attestation(challenge, cred_id, x, y):
    cd = json.dumps({"type": "webauthn.create", "challenge": challenge,
                     "origin": ORIGIN, "crossOrigin": False}, separators=(",", ":")).encode()
    cose = cbor_map([(1, cbor_int(2)), (3, cbor_int(-7)), (-1, cbor_int(1)),
                     (-2, cbor_bytes(x)), (-3, cbor_bytes(y))])
    ad = (hashlib.sha256(RP_ID.encode()).digest() + bytes([0x45])
          + struct.pack(">I", 0) + b"\x00" * 16
          + struct.pack(">H", len(cred_id)) + cred_id + cose)
    att = cbor_map([("fmt", cbor_text("none")), ("attStmt", cbor_map([])),
                    ("authData", cbor_bytes(ad))])
    return {"id": b64u(cred_id), "clientDataJSON": b64u(cd), "attestationObject": b64u(att)}


def assertion(challenge, cred_id, priv, sign_count, origin=None):
    cd = json.dumps({"type": "webauthn.get", "challenge": challenge,
                     "origin": origin or ORIGIN, "crossOrigin": False},
                    separators=(",", ":")).encode()
    ad = hashlib.sha256(RP_ID.encode()).digest() + bytes([0x05]) + struct.pack(">I", sign_count)
    signed = ad + hashlib.sha256(cd).digest()
    sig = priv.sign(signed, ec.ECDSA(hashes.SHA256()))
    return {"id": b64u(cred_id), "clientDataJSON": b64u(cd),
            "authenticatorData": b64u(ad), "signature": b64u(sig)}


def jnum(resp):
    """json с возможным UTF-8 BOM (PHP-файлы в UTF-8 без BOM всё равно может
    добавлять BOM Apache)."""
    text = resp.content.decode("utf-8-sig")
    return json.loads(text) if text.strip() else {}


def main():
    s = requests.Session()
    s.verify = False

    r = s.post(BASE + "/auth.php?action=login", data={"login": LOGIN, "password": PASSWORD})
    print("login:", r.status_code, jnum(r).get("mfa_required"))

    # TOTP оператора (секрет читается на сервере, сюда передаётся через env или
    # вычисляется по файлу mfa.json; см. wsl/webauthn_totp_helper.py)
    totp = os.getenv("MFA_TEST_TOTP", "")
    if not totp:
        print("FAIL: не задан MFA_TEST_TOTP")
        return 1
    r = s.post(BASE + "/auth.php?action=mfa", data={"code": totp})
    d = jnum(r)
    print("mfa:", r.status_code, d.get("success"), "webauthn_required=", d.get("webauthn_required"))

    # 2) регистрация
    r = s.post(BASE + "/webauthn.php?action=register_begin")
    beg = jnum(r)
    print("register_begin:", r.status_code, "rp=", (beg.get("rp") or {}).get("id"),
          "challenge=", (beg.get("challenge") or "-")[:10])

    priv, x, y = make_key()
    cred_id = secrets.token_bytes(32)

    bad = attestation("FakeChallenge000", cred_id, x, y)
    r = s.post(BASE + "/webauthn.php?action=register_finish", data=json.dumps(bad),
               headers={"Content-Type": "application/json"})
    print("register_finish (fake challenge):", r.status_code, jnum(r).get("error"))

    att = attestation(beg["challenge"], cred_id, x, y)
    r = s.post(BASE + "/webauthn.php?action=register_finish", data=json.dumps(att),
               headers={"Content-Type": "application/json"})
    print("register_finish:", r.status_code, jnum(r).get("success"), jnum(r).get("message"))

    # 3) assertion
    r = s.post(BASE + "/webauthn.php?action=login_begin")
    lb = jnum(r)
    print("login_begin:", r.status_code, "creds=", len(lb.get("allowCredentials") or []))
    a1 = assertion(lb["challenge"], cred_id, priv, 1)
    r = s.post(BASE + "/webauthn.php?action=login_finish", data=json.dumps(a1),
               headers={"Content-Type": "application/json"})
    print("login_finish #1:", r.status_code, jnum(r).get("success") or jnum(r).get("error"))
    r = s.post(BASE + "/webauthn.php?action=login_finish", data=json.dumps(a1),
               headers={"Content-Type": "application/json"})
    print("login_finish #2 (repeat challenge):", r.status_code, jnum(r).get("error"))

    r = s.post(BASE + "/webauthn.php?action=login_begin")
    lb = jnum(r)
    bad = assertion(lb["challenge"], cred_id, priv, 2, origin="https://evil.example")
    r = s.post(BASE + "/webauthn.php?action=login_finish", data=json.dumps(bad),
               headers={"Content-Type": "application/json"})
    print("login_finish (wrong origin):", r.status_code, jnum(r).get("error"))

    priv2, _, _ = make_key()
    r = s.post(BASE + "/webauthn.php?action=login_begin")
    lb = jnum(r)
    bad = assertion(lb["challenge"], cred_id, priv2, 3)
    r = s.post(BASE + "/webauthn.php?action=login_finish", data=json.dumps(bad),
               headers={"Content-Type": "application/json"})
    print("login_finish (wrong key):", r.status_code, jnum(r).get("error"))

    r = s.post(BASE + "/webauthn.php?action=login_begin")
    lb = jnum(r)
    ok = assertion(lb["challenge"], cred_id, priv, 4)
    r = s.post(BASE + "/webauthn.php?action=login_finish", data=json.dumps(ok),
               headers={"Content-Type": "application/json"})
    print("login_finish (correct):", r.status_code, jnum(r).get("success"))

    r = s.get(BASE + "/auth.php?action=me")
    print("me (after WebAuthn):", r.status_code, jnum(r).get("logged_in"), jnum(r).get("user"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
