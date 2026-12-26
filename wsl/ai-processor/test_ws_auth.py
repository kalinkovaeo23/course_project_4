#!/usr/bin/env python3
"""F-03 integration test: session/grant checks for the panel WebSocket.

Run inside gdpr_torch_stream (has websockets + hvac + requests).
Prints only test results, never passwords, shares or grants.
"""
import asyncio
import base64
import hashlib
import hmac
import json
import os
import ssl
import struct
import time
import warnings

import hvac
import requests
import websockets

warnings.filterwarnings("ignore", category=DeprecationWarning)

BASE = "https://192.168.56.240"
CA = "/vault/certs/gdpr-ca.crt"
TLS = ssl.create_default_context(cafile=CA)

# MFA: тестовый фикстур с секретами TOTP (временный файл, не в репозитории).
# Путь задаётся переменной MFA_TEST_FILE; без неё MFA-вход не пройдёт.
_mfa_last_step = {}


def _b32decode(s):
    s = s.upper().replace("=", "")
    s += "=" * ((8 - len(s) % 8) % 8)
    return base64.b32decode(s)


def _totp(secret, step):
    h = hmac.new(_b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"


def _mfa_code(login_name):
    path = os.environ.get("MFA_TEST_FILE", "/tmp/mfa-test.json")
    data = json.load(open(path))
    secret = data[login_name]["secret"]
    step = int(time.time()) // 30
    # Повторный вход тем же пользователем в том же 30-секундном окне
    # невозможен (защита от replay) — ждём следующий шаг.
    while _mfa_last_step.get(login_name) == step:
        time.sleep(1)
        step = int(time.time()) // 30
    _mfa_last_step[login_name] = step
    return _totp(secret, step)


def login(login_name, password):
    s = requests.Session()
    s.verify = CA
    r = s.post(BASE + "/auth.php?action=login",
               data={"login": login_name, "password": password}, timeout=10)
    d = r.json()
    if d.get("mfa_required"):
        code = _mfa_code(login_name)
        r = s.post(BASE + "/auth.php?action=mfa", data={"code": code}, timeout=10)
        d = r.json()
    if not d.get("success"):
        raise RuntimeError(f"login failed: HTTP {r.status_code} {d.get('error')}")
    return s, s.cookies.get("gdpr_sid")


def share(holder):
    # sb хранится вне Vault — в файле, смонтированном read-only.
    if holder == "sb":
        path = os.getenv("SB_SHARE_FILE", "/run/secrets/gdpr/sb_share_torch.json")
        data = json.load(open(path))
        return str(data["value"])
    c = hvac.Client(url=os.getenv("VAULT_ADDR"),
                    verify=os.getenv("VAULT_CACERT"))
    c.auth.approle.login(role_id=os.getenv("VAULT_ROLE_ID"),
                         secret_id=os.getenv("VAULT_SECRET_ID"))
    s = c.secrets.kv.v2.read_secret_version(path=f"gdpr/shares/torch/{holder}")["data"]["data"]["share"]
    if isinstance(s, str) and s.strip().startswith("{"):
        s = json.loads(s).get("value", s)
    return s


def grant_for(session, holder):
    r = session.post(BASE + "/api.php?action=auth",
                     data={"password": share(holder)}, timeout=20)
    try:
        return r.json()
    except Exception:
        return {"success": False, "error": f"HTTP {r.status_code}"}


def cookie_header(sid):
    return {"Cookie": f"gdpr_sid={sid}"} if sid else {}


async def probe(label, url, headers):
    try:
        kw = {"ssl": TLS} if url.startswith("wss://") else {}
        async with websockets.connect(url, extra_headers=headers,
                                      open_timeout=5, close_timeout=2, **kw) as ws:
            try:
                msg = await asyncio.wait_for(ws.recv(), timeout=1.0)
                kind = "frame" if isinstance(msg, bytes) else "text"
            except asyncio.TimeoutError:
                kind = "no_frame"
            await ws.close()
            print(f"{label}: OPEN ({kind})")
            return "open"
    except websockets.exceptions.ConnectionClosed as e:
        print(f"{label}: CLOSED code={e.code} reason={e.reason!r}")
    except websockets.exceptions.InvalidStatusCode as e:
        print(f"{label}: HANDSHAKE_HTTP={e.status_code}")
    except ConnectionRefusedError:
        # F-03: сырой 8081 привязан к loopback WSL, снаружи/из контейнера
        # через 192.168.56.1 недоступен — это ожидаемо.
        print(f"{label}: UNAVAILABLE (connection refused, loopback-only)")
        return "unavailable"
    except Exception as e:
        print(f"{label}: ERROR {type(e).__name__}: {e}")


async def main():
    t0 = time.time()
    op, op_sid = login("operator", "Op-7vQ2mX9pL4sT8!")
    sec, sec_sid = login("security", "Sec-4kR8nW2zB6qY1#")
    dir_, dir_sid = login("director", "Dir-9tF3hJ7cM5xP2@")
    print("logins: ok")

    # 1. no session -> rejected
    await probe("wss_no_cookie", "wss://192.168.56.240/ws", {})

    # 2. operator may watch the masked stream, but must not get a grant
    await probe("wss_operator_masked", "wss://192.168.56.240/ws",
                cookie_header(op_sid))
    g = grant_for(op, "sb")
    print(f"operator_auth_grant: success={g.get('success')} error={g.get('error')}")

    # 3. security gets a grant only after the share check
    gsec = grant_for(sec, "sb")
    print(f"security_auth_grant: success={gsec.get('success')} ttl={gsec.get('expires_in')}")
    grant_sec = gsec.get("grant", "")

    # 4. old ?unmask=true parameter is ignored (opens as a masked client)
    await probe("wss_old_unmask_param", "wss://192.168.56.240/ws?unmask=true",
                cookie_header(sec_sid))

    # 5. operator + security grant -> rejected
    await probe("wss_operator_with_foreign_grant",
                "wss://192.168.56.240/ws?grant=" + grant_sec,
                cookie_header(op_sid))

    # 6. bad grant -> rejected
    await probe("wss_bad_grant", "wss://192.168.56.240/ws?grant=invalid",
                cookie_header(sec_sid))

    # 7. raw 8081 without cookie -> rejected
    await probe("raw8081_no_cookie", "ws://192.168.56.1:8081/", {})

    # 8. director + own grant -> accepted
    gdir = grant_for(dir_, "director")
    grant_dir = gdir.get("grant", "")
    print(f"director_auth_grant: success={gdir.get('success')}")
    await probe("wss_director_grant", "wss://192.168.56.240/ws?grant=" + grant_dir,
                cookie_header(dir_sid))

    # 9. session revocation closes an unmasked connection
    sec2, sec2_sid = login("security", "Sec-4kR8nW2zB6qY1#")
    g2 = grant_for(sec2, "sb")
    grant2 = g2.get("grant", "")
    async with websockets.connect("wss://192.168.56.240/ws?grant=" + grant2,
                                  extra_headers=cookie_header(sec2_sid), ssl=TLS,
                                  open_timeout=5, close_timeout=2) as ws:
        print("wss_revocation: connected")
        r = sec2.post(BASE + "/auth.php?action=logout", timeout=10)
        print(f"wss_revocation: logout_http={r.status_code}")
        try:
            await asyncio.wait_for(ws.recv(), timeout=16)
            print("wss_revocation: STILL_OPEN (unexpected)")
        except websockets.exceptions.ConnectionClosed as e:
            print(f"wss_revocation: CLOSED code={e.code} reason={e.reason!r}")
        except asyncio.TimeoutError:
            print("wss_revocation: TIMEOUT_NO_CLOSE (unexpected)")

    print(f"elapsed={time.time()-t0:.1f}s")


if __name__ == "__main__":
    asyncio.run(main())
