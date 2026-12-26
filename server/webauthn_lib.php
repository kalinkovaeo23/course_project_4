<?php
/**
 * WebAuthn (FIDO2) — второй фактор без общего секрета (W3C WebAuthn Level 2).
 *
 * Только ядро, наиболее распространённый случай: ES256 (ECDSA P-256) + SHA-256
 * + attestation "none". Реализовано без внешних библиотек: DER-подпись
 * разбирается вручную, CBOR-декодирование — минимальное (нужно для
 * authenticatorData/flags и расширений).
 *
 * Хранилище: cache/webauthn.json (вне web-root, файл 0640 www-data:www-data):
 *   {"users": {"login": {"credentials": [ {id, public_key(hex PEM), sign_count,
 *     created, origin, transports} ], "enabled": true}}}
 *   плюс временные challenge: cache/webauthn_challenge.json (одноразовые).
 *
 * Проверки: тип/operation, challenge (одноразовый, не старше 120 с),
 * origin RP, rpIdHash = SHA-256(rpId), flags UP, sign_count не убывает,
 * подпись ECDSA по authenticatorData || SHA-256(clientDataJSON).
 * Записи аудита: webauthn (register/verify/failed).
 */
require_once __DIR__ . '/audit_lib.php';

define('WEBAUTHN_CHALLENGE_TTL', 120);
define('WEBAUTHN_MAX_CHALLENGES', 64);

/* ===== файлы ===== */
function webauthn_file() { return __DIR__ . '/cache/webauthn.json'; }
function webauthn_challenge_file() { return __DIR__ . '/cache/webauthn_challenge.json'; }

function webauthn_load() {
    $f = webauthn_file();
    if (!is_readable($f)) return ['users' => []];
    $j = json_decode((string)file_get_contents($f), true);
    if (!is_array($j) || !isset($j['users']) || !is_array($j['users'])) return ['users' => []];
    return $j;
}

/** Сохраняет webauthn.json через flock без rename (как mfa.json). */
function webauthn_save($data) {
    $f = webauthn_file();
    $fh = @fopen($f, 'c+');
    if (!$fh) throw new RuntimeException('Не удалось открыть cache/webauthn.json');
    if (!flock($fh, LOCK_EX)) { fclose($fh); throw new RuntimeException('Не удалось заблокировать cache/webauthn.json'); }
    ftruncate($fh, 0); rewind($fh);
    fwrite($fh, json_encode($data, JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT));
    fflush($fh); flock($fh, LOCK_UN); fclose($fh);
}

function webauthn_save_challenges($data) {
    $f = webauthn_challenge_file();
    $fh = @fopen($f, 'c+');
    if (!$fh) return;
    if (!flock($fh, LOCK_EX)) { fclose($fh); return; }
    $now = time();
    foreach ($data as $k => $v) {
        if (($now - (int)($v['ts'] ?? 0)) > WEBAUTHN_CHALLENGE_TTL) unset($data[$k]);
    }
    if (count($data) > WEBAUTHN_MAX_CHALLENGES) {
        uasort($data, function ($a, $b) { return ($a['ts'] ?? 0) <=> ($b['ts'] ?? 0); });
        $data = array_slice($data, -WEBAUTHN_MAX_CHALLENGES, null, true);
    }
    ftruncate($fh, 0); rewind($fh);
    fwrite($fh, json_encode($data));
    fflush($fh); flock($fh, LOCK_UN); fclose($fh);
}

/* ===== RP (origin) — из запроса и/или переменных окружения ===== */
function webauthn_rp_id() {
    $env = getenv('WEBAUTHN_RP_ID');
    if ($env) return $env;
    return (string)($_SERVER['HTTP_HOST'] ?? 'localhost');
}

function webauthn_origin() {
    $env = getenv('WEBAUTHN_ORIGIN');
    if ($env) return rtrim($env, '/');
    $scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
    return $scheme . '://' . (string)($_SERVER['HTTP_HOST'] ?? 'localhost');
}

/**
 * Проверка, что origin совпадает с RP (точное совпадение origin или
 * его поддомен? По спецификации — точное совпадение origin страницы).
 */
function webauthn_origin_ok($clientOrigin) {
    $exp = webauthn_origin();
    if ($exp !== '') return hash_equals($exp, (string)$clientOrigin);
    $rp = webauthn_rp_id();
    $u = parse_url((string)$clientOrigin);
    return is_array($u) && (($u['host'] ?? '') === $rp);
}

/* ===== base64url ===== */
function webauthn_b64url_decode($s) {
    $s = strtr((string)$s, '-_', '+/');
    $pad = strlen($s) % 4;
    if ($pad) $s .= str_repeat('=', 4 - $pad);
    $out = base64_decode($s, true);
    return $out === false ? '' : $out;
}
function webauthn_b64url_encode($b) {
    return rtrim(strtr(base64_encode((string)$b), '+/', '-_'), '=');
}

/* ===== CBOR (минимальный декодер) ===== */
function webauthn_cbor_decode($buf, &$pos) {
    if ($pos >= strlen($buf)) throw new RuntimeException('CBOR: конец данных');
    $b = ord($buf[$pos++]);
    $major = $b >> 5;
    $ai = $b & 0x1F;
    $readN = function ($n) use ($buf, &$pos) {
        if ($pos + $n > strlen($buf)) throw new RuntimeException('CBOR: обрезано');
        $v = 0;
        for ($i = 0; $i < $n; $i++) $v = ($v << 8) | ord($buf[$pos++]);
        return $v;
    };
    if ($major === 7) {
        // simple/float: для simple (ai<24) значичение = ai, для остальных —
        // только распознаём, числовое значение не нужно (CBOR-поля не проверяются)
        if ($ai === 20) return false;
        if ($ai === 21) return true;
        if ($ai === 22) return null;
        if ($ai < 24) return $ai;
        if ($ai === 24) return $readN(1);
        if ($ai === 25 || $ai === 26 || $ai === 27) { $readN($ai === 25 ? 2 : ($ai === 26 ? 4 : 8)); return 0.0; }
        throw new RuntimeException('CBOR: неподдерживаемый простой тип');
    }
    if ($ai < 24) $val = $ai;
    elseif ($ai === 24) $val = $readN(1);
    elseif ($ai === 25) $val = $readN(2);
    elseif ($ai === 26) $val = $readN(4);
    elseif ($ai === 27) { $hi = $readN(4); $lo = $readN(4); $val = ($hi << 32) | $lo; if ($val < 0) $val = 0; }
    else throw new RuntimeException('CBOR: неподдерживаемое целое');

    switch ($major) {
        case 0: return $val;
        case 1: return (-1) - $val;
        case 2: $s = substr($buf, $pos, $val); $pos += $val; return $s;
        case 3: $s = substr($buf, $pos, $val); $pos += $val; return $s;
        case 4:
            $out = [];
            for ($i = 0; $i < $val; $i++) $out[] = webauthn_cbor_decode($buf, $pos);
            return $out;
        case 5:
            $out = [];
            for ($i = 0; $i < $val; $i++) {
                $k = webauthn_cbor_decode($buf, $pos);
                $v = webauthn_cbor_decode($buf, $pos);
                if (is_string($k) && $k === 'attStmt') {
                    $out['attStmt'] = $v;
                    continue;
                }
                // Строковые ключи CBOR — это карта JSON-совместимая (object).
                // Ключи BLOB/структурные кодируем в строку, чтобы не
                // превращать карту в PHP-список (с потерей ключей).
                if (is_int($k) || (is_string($k) && preg_match('/^[\x20-\x7e]+$/', $k) && $k !== '')) {
                    $key = (string)$k;
                } elseif (is_string($k)) {
                    $key = 'blob:' . bin2hex($k);
                } else {
                    $key = 'key:' . json_encode($k);
                }
                $out[$key] = $v;
            }
            return $out;
        case 7: // simple / float: только true/false/null/float
            if ($ai === 20) return false;
            if ($ai === 21) return true;
            if ($ai === 22) return null;
            if ($ai === 25 || $ai === 26 || $ai === 27) return 0.0; // float32/64 (не используется в проверке)
            if ($ai === 24) return $val;
            throw new RuntimeException('CBOR: неподдерживаемый простой тип');
        default: throw new RuntimeException('CBOR: неподдерживаемый major тип');
    }
}

/* ===== DER (ECDSA signature) ===== */
function webauthn_der_to_raw($der) {
    $pos = 0;
    $len = strlen($der);
    if ($len < 8 || ord($der[0]) !== 0x30) throw new RuntimeException('DER: нет SEQUENCE');
    $pos = 1;
    $seqLen = ord($der[$pos++]);
    if ($seqLen & 0x80) { $n = $seqLen & 0x7F; $seqLen = 0; for ($i = 0; $i < $n; $i++) $seqLen = ($seqLen << 8) | ord($der[$pos++]); }
    $readInt = function () use ($der, &$pos, $len) {
        if ($pos >= $len || ord($der[$pos++]) !== 0x02) throw new RuntimeException('DER: нет INTEGER');
        $l = ord($der[$pos++]);
        if ($l & 0x80) { $n = $l & 0x7F; $l = 0; for ($i = 0; $i < $n; $i++) $l = ($l << 8) | ord($der[$pos++]); }
        $v = substr($der, $pos, $l); $pos += $l;
        $v = ltrim($v, "\x00");
        if (strlen($v) > 32) throw new RuntimeException('DER: INTEGER больше 32 байт');
        return str_pad($v, 32, "\x00", STR_PAD_LEFT);
    };
    $r = $readInt();
    $s = $readInt();
    return $r . $s;
}

/* ===== ECDSA P-256 (ES256) через OpenSSL ===== */
/** Преобразует SPKI DER (alg ES256, crv P-256) в PEM для openssl_verify(). */
function webauthn_spki_to_pem($spki) {
    $b64 = chunk_split(base64_encode($spki), 64, "\n");
    return "-----BEGIN PUBLIC KEY-----\n" . $b64 . "-----END PUBLIC KEY-----\n";
}

function webauthn_verify_es256($pem, $data, $sigDer) {
    try {
        $raw = webauthn_der_to_raw($sigDer);
    } catch (Exception $e) {
        return false;
    }
    // openssl_verify в PHP 8 поддерживает только DER для EC-ключей? Для EVP-ключей
    // нужно перевести raw (r||s) обратно в DER.
    $der = webauthn_raw_to_der($raw);
    return openssl_verify($data, $der, $pem, OPENSSL_ALGO_SHA256) === 1;
}

function webauthn_raw_to_der($raw) {
    $r = substr($raw, 0, 32);
    $s = substr($raw, 32, 32);
    $encode = function ($v) {
        $v = ltrim($v, "\x00");
        if ($v === '') $v = "\x00";
        if (ord($v[0]) & 0x80) $v = "\x00" . $v;
        return "\x02" . chr(strlen($v)) . $v;
    };
    $body = $encode($r) . $encode($s);
    return "\x30" . chr(strlen($body)) . $body;
}

/* ===== challenge ===== */
function webauthn_ch_key($challenge) {
    $f = __DIR__ . '/cache/webauthn.key';
    if (!is_readable($f)) return webauthn_b64url_encode(hash_hmac('sha256', (string)$challenge, 'dsh-webauthn-2026', true));
    $k = trim((string)file_get_contents($f));
    return webauthn_b64url_encode(hash_hmac('sha256', (string)$challenge, $k, true));
}

function webauthn_new_challenge($kind, $login) {
    $val = webauthn_b64url_encode(random_bytes(32));
    $f = webauthn_challenge_file();
    $fh = @fopen($f, 'c+');
    $data = [];
    if ($fh) {
        if (flock($fh, LOCK_EX)) {
            $data = json_decode((string)stream_get_contents($fh), true);
            if (!is_array($data)) $data = [];
            $data[webauthn_ch_key($val)] = ['kind' => $kind, 'login' => $login, 'ts' => time()];
            $now = time();
            foreach ($data as $k => $v) if (($now - (int)($v['ts'] ?? 0)) > WEBAUTHN_CHALLENGE_TTL) unset($data[$k]);
            if (count($data) > WEBAUTHN_MAX_CHALLENGES) {
                uasort($data, function ($a, $b) { return ($a['ts'] ?? 0) <=> ($b['ts'] ?? 0); });
                $data = array_slice($data, -WEBAUTHN_MAX_CHALLENGES, null, true);
            }
            ftruncate($fh, 0); rewind($fh);
            fwrite($fh, json_encode($data)); fflush($fh);
            flock($fh, LOCK_UN);
        }
        fclose($fh);
    }
    return $val;
}

/** Забирает challenge (одноразово). Возвращает запись или null. */
function webauthn_consume_challenge($val, $kind, $login = null) {
    $f = webauthn_challenge_file();
    $fh = @fopen($f, 'c+');
    if (!$fh) return null;
    if (!flock($fh, LOCK_EX)) { fclose($fh); return null; }
    $data = json_decode((string)stream_get_contents($fh), true);
    if (!is_array($data)) $data = [];
    $key = webauthn_ch_key($val);
    $rec = $data[$key] ?? null;
    if (is_array($rec)) unset($data[$key]);
    ftruncate($fh, 0); rewind($fh);
    fwrite($fh, json_encode($data)); fflush($fh);
    flock($fh, LOCK_UN); fclose($fh);
    if (!is_array($rec)) return null;
    if (($rec['kind'] ?? '') !== $kind) return null;
    if ($login !== null && ($rec['login'] ?? '') !== $login) return null;
    if ((time() - (int)($rec['ts'] ?? 0)) > WEBAUTHN_CHALLENGE_TTL) return null;
    return $rec;
}

/* ===== разбор clientDataJSON ===== */
function webauthn_parse_client_data($clientDataJSON) {
    $j = json_decode((string)$clientDataJSON, true);
    if (!is_array($j)) return null;
    return $j;
}

/**
 * Проверка clientDataJSON: $base — один из "webauthn.create"/"webauthn.get",
 * challenge = ожидаемый b64url, origin допустим, crossOrigin не нужен.
 */
function webauthn_client_data_ok($cd, $expectedType, $expectedChallenge, $expectedOrigin = null) {
    if (!is_array($cd)) return [false, 'bad_json'];
    if (($cd['type'] ?? '') !== $expectedType) return [false, 'wrong_type'];
    if (!hash_equals($expectedChallenge, (string)($cd['challenge'] ?? ''))) return [false, 'wrong_challenge'];
    $origin = (string)($cd['origin'] ?? '');
    if ($expectedOrigin !== null) {
        if (!hash_equals($expectedOrigin, $origin)) return [false, 'wrong_origin'];
    } elseif (!webauthn_origin_ok($origin)) {
        return [false, 'wrong_origin'];
    }
    if (!empty($cd['crossOrigin'])) return [false, 'cross_origin'];
    return [true, null];
}

/* ===== authenticatorData ===== */
/** Разбор authenticatorData: возвращает [rpIdHash, flags, signCount, [ext...]] или null. */
function webauthn_parse_auth_data($ad) {
    if (strlen($ad) < 37) return null;
    $rpIdHash = substr($ad, 0, 32);
    $flags = ord($ad[32]);
    $signCount = unpack('N', substr($ad, 33, 4))[1];
    return ['rpIdHash' => $rpIdHash, 'flags' => $flags, 'signCount' => $signCount, 'raw' => $ad];
}

function webauthn_rp_hash_ok($ad, $rpId) {
    return hash_equals(hash('sha256', (string)$rpId, true), $ad['rpIdHash']);
}

/** Разбор registration: attestationObject -> authData + COSE ключ. */
function webauthn_parse_attestation($attestationObject) {
    $pos = 0;
    $obj = webauthn_cbor_decode((string)$attestationObject, $pos);
    if (!is_array($obj)) throw new RuntimeException('attestationObject не карта');
    if (array_is_list($obj) && count($obj) % 2 === 0) {
        // CBOR-карта, декодированная как список пар [key, value, ...]
        $m = [];
        for ($i = 0; $i < count($obj); $i += 2) $m[$obj[$i]] = $obj[$i + 1];
        $obj = $m;
    }
    $authData = $obj['authData'] ?? '';
    if (!is_string($authData) || strlen($authData) < 37) throw new RuntimeException('нет authData');
    $ad = webauthn_parse_auth_data($authData);
    $hasAttData = ($ad['flags'] & 0x40) !== 0;
    if (!$hasAttData) throw new RuntimeException('authData без attestedCredentialData');
    $pos = 37;
    $aaguid = substr($authData, $pos, 16); $pos += 16;
    $credLen = unpack('n', substr($authData, $pos, 2))[1]; $pos += 2;
    $credId = substr($authData, $pos, $credLen); $pos += $credLen;
    $coseBuf = substr($authData, $pos);
    $cpos = 0;
    $cose = webauthn_cbor_decode($coseBuf, $cpos);
    if (!is_array($cose)) throw new RuntimeException('COSE ключ не карта');
    if (!isset($cose[1], $cose[3], $cose[-1], $cose[-2], $cose[-3])) throw new RuntimeException('COSE: нет полей');
    if ((int)$cose[1] !== 2 || (int)$cose[3] !== -7 || (int)$cose[-1] !== 1) {
        throw new RuntimeException('Поддерживается только ES256/P-256');
    }
    $x = (string)$cose[-2]; $y = (string)$cose[-3];
    if (strlen($x) !== 32 || strlen($y) !== 32) throw new RuntimeException('COSE: x/y не 32 байта');
    return ['ad' => $ad, 'credId' => $credId, 'x' => $x, 'y' => $y,
            'alg' => (int)$cose[3], 'aaguid' => $aaguid];
}

/** Собирает SubjectPublicKeyInfo DER для P-256 и PEM. */
function webauthn_spki_from_xy($x, $y) {
    // id-ecPublicKey (OID 1.2.840.10045.2.1) + prime256v1 (1.2.840.10045.3.1.7)
    $alg = "\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07";
    $point = "\x04" . str_pad($x, 32, "\x00", STR_PAD_LEFT) . str_pad($y, 32, "\x00", STR_PAD_LEFT);
    $bit = "\x03" . chr(1 + strlen($point)) . "\x00" . $point;
    $body = $alg . $bit;
    $spki = "\x30" . chr(strlen($body)) . $body;
    return webauthn_spki_to_pem($spki);
}

/* ===== учётные данные пользователя ===== */
function webauthn_user($login) {
    $d = webauthn_load();
    $u = $d['users'][$login] ?? null;
    return is_array($u) ? $u : null;
}

function webauthn_set_user($login, $rec) {
    $d = webauthn_load();
    $d['users'][$login] = $rec;
    webauthn_save($d);
}

function webauthn_add_credentials($login, $cred) {
    $d = webauthn_load();
    $rec = $d['users'][$login] ?? ['credentials' => [], 'enabled' => true];
    if (!isset($rec['credentials']) || !is_array($rec['credentials'])) $rec['credentials'] = [];
    foreach ($rec['credentials'] as $i => $c) {
        if (hash_equals((string)$c['id'], (string)$cred['id'])) $rec['credentials'][$i] = $cred;
    }
    $exists = false;
    foreach ($rec['credentials'] as $c) if (hash_equals((string)$c['id'], (string)$cred['id'])) $exists = true;
    if (!$exists) $rec['credentials'][] = $cred;
    $rec['enabled'] = true;
    $d['users'][$login] = $rec;
    webauthn_save($d);
}

function webauthn_has_credentials($login) {
    $u = webauthn_user($login);
    return $u !== null && !empty($u['enabled']) && !empty($u['credentials']);
}

function webauthn_find_credential($login, $credId) {
    $u = webauthn_user($login);
    if ($u === null || empty($u['credentials'])) return null;
    $wantHex = bin2hex((string)$credId);
    foreach ($u['credentials'] as $c) {
        $haveHex = (string)($c['idHex'] ?? '');
        if ($haveHex === '') {
            $haveHex = bin2hex(webauthn_b64url_decode((string)($c['id'] ?? '')));
        }
        if ($haveHex !== '' && hash_equals($haveHex, $wantHex)) return $c;
    }
    return null;
}

/** Обновляет счётчик подписи (после успешной проверки). */
function webauthn_update_counter($login, $credId, $newCount) {
    $d = webauthn_load();
    if (!isset($d['users'][$login]['credentials']) || !is_array($d['users'][$login]['credentials'])) return;
    foreach ($d['users'][$login]['credentials'] as $i => $c) {
        if (hash_equals((string)$c['id'], (string)$credId)) {
            $d['users'][$login]['credentials'][$i]['sign_count'] = (int)$newCount;
            $d['users'][$login]['credentials'][$i]['last_used'] = time();
        }
    }
    webauthn_save($d);
}

/**
 * Полная проверка assertion (вход по второму фактору).
 * $body: {id(b64url), clientDataJSON(b64url), authenticatorData(b64url),
 *         signature(b64url), userHandle?}
 * Возвращает ['ok'=>true, 'login'=>..., 'signCount'=>...] или ['ok'=>false,'error'=>...].
 */
function webauthn_verify_assertion($login, $body) {
    $credId = webauthn_b64url_decode((string)($body['id'] ?? ''));
    $cred = webauthn_find_credential($login, $credId);
    if ($cred === null) {
        audit_log('webauthn', ['result' => 'failed', 'reason' => 'unknown_credential', 'login' => $login],
            $login, webauthn_role($login));
        return ['ok' => false, 'error' => 'Неизвестный ключ'];
    }
    $clientDataJSON = webauthn_b64url_decode((string)($body['clientDataJSON'] ?? ''));
    $authData = webauthn_b64url_decode((string)($body['authenticatorData'] ?? ''));
    $sig = webauthn_b64url_decode((string)($body['signature'] ?? ''));
    $cd = webauthn_parse_client_data($clientDataJSON);
    $challengeB64 = (string)($cd['challenge'] ?? '');
    $rec = webauthn_consume_challenge($challengeB64, 'authn', $login);
    if ($rec === null) {
        audit_log('webauthn', ['result' => 'failed', 'reason' => 'bad_or_used_challenge', 'login' => $login],
            $login, webauthn_role($login));
        return ['ok' => false, 'error' => 'Просроченный или повторно использованный challenge'];
    }
    [$ok, $reason] = webauthn_client_data_ok($cd, 'webauthn.get', $challengeB64);
    if (!$ok) {
        audit_log('webauthn', ['result' => 'failed', 'reason' => $reason, 'login' => $login], $login, webauthn_role($login));
        return ['ok' => false, 'error' => 'Неверные данные клиента: ' . $reason];
    }
    $ad = webauthn_parse_auth_data($authData);
    if ($ad === null) {
        audit_log('webauthn', ['result' => 'failed', 'reason' => 'bad_auth_data', 'login' => $login], $login, webauthn_role($login));
        return ['ok' => false, 'error' => 'Повреждённые authenticatorData'];
    }
    if (!webauthn_rp_hash_ok($ad, webauthn_rp_id())) {
        audit_log('webauthn', ['result' => 'failed', 'reason' => 'rp_mismatch', 'login' => $login], $login, webauthn_role($login));
        return ['ok' => false, 'error' => 'Ключ привязан к другому origin/RP'];
    }
    if (($ad['flags'] & 0x01) === 0) {
        audit_log('webauthn', ['result' => 'failed', 'reason' => 'up_flag_missing', 'login' => $login], $login, webauthn_role($login));
        return ['ok' => false, 'error' => 'Не подтверждено присутствие пользователя'];
    }
    $stored = (int)$cred['sign_count'];
    if ($stored > 0 && (int)$ad['signCount'] <= $stored && (int)$ad['signCount'] >= 0) {
        audit_log('webauthn', ['result' => 'failed', 'reason' => 'counter_rollback', 'login' => $login,
            'stored' => $stored, 'got' => (int)$ad['signCount']], $login, webauthn_role($login));
        return ['ok' => false, 'error' => 'Счётчик подписи не увеличился (возможна подделка/клонирование)'];
    }
    $signed = $authData . hash('sha256', $clientDataJSON, true);
    $pub = hex2bin((string)$cred['public_key']);
    // хранение: 64 байта x||y (без 0x04); собираем SPKI
    $pem = webauthn_spki_from_xy(substr($pub, 0, 32), substr($pub, 32, 32));
    if (!webauthn_verify_es256($pem, $signed, $sig)) {
        audit_log('webauthn', ['result' => 'failed', 'reason' => 'bad_signature', 'login' => $login],
            $login, webauthn_role($login));
        return ['ok' => false, 'error' => 'Подпись WebAuthn не прошла проверку'];
    }
    webauthn_update_counter($login, $credId, (int)$ad['signCount']);
    return ['ok' => true, 'signCount' => (int)$ad['signCount']];
}

function webauthn_role($login) {
    $users = auth_users();
    return (string)($users[$login]['role'] ?? '-');
}
