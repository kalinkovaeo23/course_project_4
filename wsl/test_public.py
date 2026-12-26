#!/usr/bin/env python3
"""Verify the public Pinggy URL reaches login and WebSocket (F-03/F-08)."""
import asyncio
import base64
import hashlib
import hmac
import json
import os
import struct
import time

import hvac
import requests
import websockets

BASE = os.environ.get("PUBLIC_BASE", "https://bmrtv-37-212-48-90.free.pinggy.net")


def _totp(secret, step):
    s = secret.upper().replace("=", "")
    s += "=" * ((8 - len(s) % 8) % 8)
    key = base64.b32decode(s)
    h = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"


def test_mfa_code(name):
    path = os.environ.get("MFA_TEST_FILE", "/tmp/mfa-test.json")
    data = json.load(open(path))
    return _totp(data[name]["secret"], int(time.time()) // 30)


def login(name, password):
    s = requests.Session()
    r = s.post(BASE + "/auth.php?action=login",
               data={"login": name, "password": password}, timeout=20)
    try:
        d = r.json()
    except Exception:
        d = {}
    if d.get("mfa_required"):
        r = s.post(BASE + "/auth.php?action=mfa",
                   data={"code": test_mfa_code(name)}, timeout=20)
        try:
            d = r.json()
        except Exception:
            d = {}
    print(f"public_login_{name}: http={r.status_code} success={d.get('success')} "
          f"cookie_secure={'secure' in r.headers.get('set-cookie', '').lower()}")
    return s, s.cookies.get("gdpr_sid")


def share(holder):
    # sb хранится вне Vault — в файле, смонтированном read-only.
    if holder == "sb":
        path = os.getenv("SB_SHARE_FILE", "/run/secrets/gdpr/sb_share_torch.json")
        data = json.load(open(path))
        return str(data["value"])
    c = hvac.Client(url=os.getenv("VAULT_ADDR"), verify=os.getenv("VAULT_CACERT"))
    c.auth.approle.login(role_id=os.getenv("VAULT_ROLE_ID"),
                         secret_id=os.getenv("VAULT_SECRET_ID"))
    s = c.secrets.kv.v2.read_secret_version(path=f"gdpr/shares/torch/{holder}")["data"]["data"]["share"]
    if isinstance(s, str) and s.strip().startswith("{"):
        s = json.loads(s).get("value", s)
    return s


async def probe(label, url, headers):
    try:
        async with websockets.connect(url, extra_headers=headers,
                                      open_timeout=6, close_timeout=2) as ws:
            try:
                await asyncio.wait_for(ws.recv(), timeout=1.0)
            except asyncio.TimeoutError:
                pass
            await ws.close()
            print(f"{label}: OPEN")
    except websockets.exceptions.ConnectionClosed as e:
        print(f"{label}: CLOSED code={e.code} reason={e.reason!r}")
    except Exception as e:
        print(f"{label}: ERROR {type(e).__name__}: {e}")


async def main():
    op, op_sid = login("operator", "Op-7vQ2mX9pL4sT8!")
    sec, sec_sid = login("security", "Sec-4kR8nW2zB6qY1#")
    await probe("public_ws_no_cookie", "wss://bmrtv-37-212-48-90.free.pinggy.net/ws", {})
    await probe("public_ws_operator", "wss://bmrtv-37-212-48-90.free.pinggy.net/ws",
                {"Cookie": f"gdpr_sid={op_sid}"})
    r = sec.post(BASE + "/api.php?action=auth", data={"password": share("sb")}, timeout=30)
    d = r.json()
    print(f"public_security_auth: http={r.status_code} success={d.get('success')} "
          f"grant_len={len(d.get('grant', ''))}")
    grant = d.get("grant", "")
    await probe("public_ws_security_grant",
                "wss://bmrtv-37-212-48-90.free.pinggy.net/ws?grant=" + grant,
                {"Cookie": f"gdpr_sid={sec_sid}"})


if __name__ == "__main__":
    asyncio.run(main())
