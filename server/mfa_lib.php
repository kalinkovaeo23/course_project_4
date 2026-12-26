<?php
/**
 * Задача 1 (дополнение). Второй фактор TOTP (RFC 6238) для панели GDPR.
 *
 * Секреты хранятся в cache/mfa.json (вне web-root, файл 0640 www-data:www-data).
 * Код — 6 цифр, период 30 с, HMAC-SHA1, допуск ±1 шаг; повтор шага запрещён
 * полем last_used_step. Резервные коды хранятся только как password_hash().
 *
 * Функции не выводят секреты в журнал и не пишут их в логи.
 */
require_once __DIR__ . '/audit_lib.php';

define('MFA_PERIOD', 30);
define('MFA_DIGITS', 6);
define('MFA_WINDOW', 1);
define('MFA_ISSUER', 'GDPR System');
define('MFA_PENDING_TTL', 300);      // время на ввод кода после пароля, с
define('MFA_FAIL_WINDOW', 300);      // окно ограничения попыток, с
define('MFA_FAIL_MAX', 5);           // попыток на IP за окно
define('MFA_BACKUP_COUNT', 10);

function mfa_file() { return __DIR__ . '/cache/mfa.json'; }
function mfa_fail_file() { return __DIR__ . '/cache/mfa_fail.json'; }

function mfa_load() {
    $f = mfa_file();
    if (!is_readable($f)) return ['users' => []];
    $j = json_decode((string)file_get_contents($f), true);
    if (!is_array($j) || !isset($j['users']) || !is_array($j['users'])) {
        return ['users' => []];
    }
    return $j;
}

/**
 * Сохраняет mfa.json. Файл создаётся заранее с правами www-data:www-data 0640,
 * поэтому пишем через flock без rename (каталог cache для www-data не writable).
 */
function mfa_save($data) {
    $f = mfa_file();
    $fh = @fopen($f, 'c+');
    if (!$fh) {
        throw new RuntimeException('Не удалось открыть cache/mfa.json для записи');
    }
    if (!flock($fh, LOCK_EX)) {
        fclose($fh);
        throw new RuntimeException('Не удалось заблокировать cache/mfa.json');
    }
    ftruncate($fh, 0);
    rewind($fh);
    fwrite($fh, json_encode($data, JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT));
    fflush($fh);
    flock($fh, LOCK_UN);
    fclose($fh);
}

function mfa_user($login) {
    $data = mfa_load();
    $rec = $data['users'][$login] ?? null;
    return is_array($rec) ? $rec : null;
}

function mfa_is_enabled($login) {
    $rec = mfa_user($login);
    return $rec !== null && !empty($rec['enabled']);
}

function mfa_set_user($login, $rec) {
    $data = mfa_load();
    $data['users'][$login] = $rec;
    mfa_save($data);
}

function mfa_del_user($login) {
    $data = mfa_load();
    unset($data['users'][$login]);
    mfa_save($data);
}

/* ===== Base32 (RFC 4648, без внешних библиотек) ===== */
function mfa_b32_encode($bytes) {
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $out = '';
    $buffer = 0;
    $bits = 0;
    $n = strlen($bytes);
    for ($i = 0; $i < $n; $i++) {
        $buffer = ($buffer << 8) | ord($bytes[$i]);
        $bits += 8;
        while ($bits >= 5) {
            $out .= $alphabet[($buffer >> ($bits - 5)) & 31];
            $bits -= 5;
        }
    }
    if ($bits > 0) {
        $out .= $alphabet[($buffer << (5 - $bits)) & 31];
    }
    while (strlen($out) % 8 !== 0) $out .= '=';
    return $out;
}

function mfa_b32_decode($s) {
    $s = strtoupper(preg_replace('/[^A-Z2-7]/i', '', (string)$s));
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $map = array_flip(str_split($alphabet));
    $out = '';
    $buffer = 0;
    $bits = 0;
    $n = strlen($s);
    for ($i = 0; $i < $n; $i++) {
        if (!isset($map[$s[$i]])) continue;
        $buffer = ($buffer << 5) | $map[$s[$i]];
        $bits += 5;
        if ($bits >= 8) {
            $out .= chr(($buffer >> ($bits - 8)) & 0xFF);
            $bits -= 8;
        }
    }
    return $out;
}

function mfa_new_secret() {
    return mfa_b32_encode(random_bytes(20));
}

function mfa_otpauth_uri($login, $secret) {
    $label = rawurlencode(MFA_ISSUER . ':' . $login);
    return 'otpauth://totp/' . $label
        . '?secret=' . rawurlencode($secret)
        . '&issuer=' . rawurlencode(MFA_ISSUER)
        . '&algorithm=SHA1&digits=' . MFA_DIGITS . '&period=' . MFA_PERIOD;
}

/* ===== TOTP ===== */
function mfa_hotp($secret_b32, $counter) {
    $key = mfa_b32_decode($secret_b32);
    if ($key === '') return null;
    $counter = (int)$counter;
    // 8-байтовый big-endian счётчик; до 2106 достаточно младших 32 бит.
    $bin = pack('N2', 0, $counter & 0xFFFFFFFF);
    $hash = hash_hmac('sha1', $bin, $key, true);
    $offset = ord($hash[19]) & 0x0F;
    $code = ((ord($hash[$offset]) & 0x7F) << 24)
        | ((ord($hash[$offset + 1]) & 0xFF) << 16)
        | ((ord($hash[$offset + 2]) & 0xFF) << 8)
        | (ord($hash[$offset + 3]) & 0xFF);
    return str_pad((string)($code % (10 ** MFA_DIGITS)), MFA_DIGITS, '0', STR_PAD_LEFT);
}

function mfa_totp_step($time = null) {
    return intdiv($time === null ? time() : (int)$time, MFA_PERIOD);
}

/** Проверка TOTP без изменения состояния; возвращает использованный шаг или null. */
function mfa_check_totp($login, $code) {
    $rec = mfa_user($login);
    if ($rec === null || empty($rec['secret'])) return null;
    $code = preg_replace('/\D/', '', (string)$code);
    if (strlen($code) !== MFA_DIGITS) return null;
    $nowStep = mfa_totp_step();
    $last = isset($rec['last_used_step']) ? (int)$rec['last_used_step'] : -1;
    for ($i = -MFA_WINDOW; $i <= MFA_WINDOW; $i++) {
        $step = $nowStep + $i;
        $c = mfa_hotp((string)$rec['secret'], $step);
        if ($c !== null && hash_equals($c, $code) && $step > $last) {
            return $step;
        }
    }
    return null;
}

/** Фиксирует использованный шаг (защита от повторного входа по тому же коду). */
function mfa_mark_step($login, $step) {
    $data = mfa_load();
    if (!isset($data['users'][$login]) || !is_array($data['users'][$login])) return;
    $data['users'][$login]['last_used_step'] = (int)$step;
    mfa_save($data);
}

/* ===== Резервные коды (одноразовые) ===== */
function mfa_backup_generate() {
    $plain = [];
    $hashes = [];
    for ($i = 0; $i < MFA_BACKUP_COUNT; $i++) {
        $code = bin2hex(random_bytes(5)); // 10 hex-символов
        $plain[] = $code;
        $hashes[] = password_hash($code, PASSWORD_DEFAULT);
    }
    return [$plain, $hashes];
}

/** Проверяет и погашает резервный код. */
function mfa_check_backup($login, $code) {
    $data = mfa_load();
    if (!isset($data['users'][$login]) || !is_array($data['users'][$login])) return false;
    $hashes = $data['users'][$login]['backup_codes'] ?? [];
    if (!is_array($hashes)) return false;
    $code = strtolower(trim((string)$code));
    foreach ($hashes as $i => $h) {
        if (is_string($h) && password_verify($code, $h)) {
            unset($hashes[$i]);
            $data['users'][$login]['backup_codes'] = array_values($hashes);
            mfa_save($data);
            return true;
        }
    }
    return false;
}

/* ===== Ограничение попыток MFA (5 ошибок / 5 мин на IP) ===== */
function mfa_rate_check($ip) {
    $f = mfa_fail_file();
    if (!is_readable($f)) return [true, 0];
    $data = json_decode((string)file_get_contents($f), true);
    if (!is_array($data)) return [true, 0];
    $now = time();
    $arr = array_values(array_filter((array)($data[$ip] ?? []),
        function ($t) use ($now) { return ($now - (int)$t) < MFA_FAIL_WINDOW; }));
    if (count($arr) >= MFA_FAIL_MAX) {
        $oldest = min(array_map('intval', $arr));
        return [false, max(1, MFA_FAIL_WINDOW - ($now - $oldest))];
    }
    return [true, 0];
}

/** Записывает попытку; возвращает число ошибок в текущем окне. */
function mfa_rate_update($ip, $record) {
    $f = mfa_fail_file();
    $fh = @fopen($f, 'c+');
    if (!$fh) return 0;
    if (!flock($fh, LOCK_EX)) { fclose($fh); return 0; }
    $data = json_decode((string)stream_get_contents($fh), true);
    if (!is_array($data)) $data = [];
    $now = time();
    foreach ($data as $k => $v) {
        $data[$k] = array_values(array_filter((array)$v,
            function ($t) use ($now) { return ($now - (int)$t) < MFA_FAIL_WINDOW; }));
        if (!$data[$k]) unset($data[$k]);
    }
    $count = 0;
    if ($record) {
        $data[$ip] = $data[$ip] ?? [];
        $data[$ip][] = $now;
        $count = count($data[$ip]);
    } else {
        unset($data[$ip]);
    }
    ftruncate($fh, 0);
    rewind($fh);
    fwrite($fh, json_encode($data));
    fflush($fh);
    flock($fh, LOCK_UN);
    fclose($fh);
    return $count;
}
