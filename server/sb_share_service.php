<?php
/**
 * Сервис выдачи доли Шамира 'sb' (офицер СБ) узлу обработки.
 *
 * Доля sb НЕ лежит на узле обработки: она хранится только на сервере
 * (~/gdpr-admin/sb/sb_share_<service>.json, права 600) — вне Vault и вне
 * контейнеров WSL. Контейнер получает её на время сборки ключа по HTTPS
 * и не сохраняет на диск (только память процесса), с TOTP-подтверждением
 * и записью в hash-chain журнал аудита.
 *
 * Запрос (POST, form-urlencoded, Bearer JOB_API_TOKEN):
 *   action=issue   (по умолчанию) service=torch|paddle  totp=<6 цифр>
 *   action=verify  service=torch|paddle  value=<значение доли>
 *   action=status  (без секретов: enabled, есть ли доля, источник)
 *
 * Хранилище секрета сервиса: ~/gdpr-admin/sb_secret.json
 *   {"job_api_token":"...", "totp_secret_b32":"...", "last_used_step":N}
 * Файл создаётся администратором один раз, права 600.
 */
ini_set('display_errors', '0');
error_reporting(E_ALL);
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
require __DIR__ . '/audit_lib.php';

define('SB_ADMIN_DIR', getenv('SB_ADMIN_DIR') ?: (getenv('HOME') ?: '/home/kate') . '/gdpr-admin');
define('SB_DIR', SB_ADMIN_DIR . '/sb');
define('SB_TOTP_PERIOD', 30);
define('SB_TOTP_WINDOW', 1);
define('SB_FAIL_WINDOW', 300);
define('SB_FAIL_MAX', 5);

function sb_out($arr, $code = 200) {
    http_response_code($code);
    echo json_encode($arr, JSON_UNESCAPED_UNICODE);
    exit;
}

function sb_secret_file() { return SB_ADMIN_DIR . '/sb_secret.json'; }
function sb_secret() {
    $f = sb_secret_file();
    if (!is_readable($f)) return null;
    $j = json_decode((string)file_get_contents($f), true);
    return is_array($j) ? $j : null;
}

/* ===== TOTP (RFC 6238, SHA1, 6 цифр, ±1 шаг) ===== */
function sb_b32_decode($s) {
    $s = strtoupper(preg_replace('/[^A-Z2-7]/i', '', (string)$s));
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $map = array_flip(str_split($alphabet));
    $out = ''; $buffer = 0; $bits = 0;
    for ($i = 0, $n = strlen($s); $i < $n; $i++) {
        $buffer = ($buffer << 5) | $map[$s[$i]];
        $bits += 5;
        if ($bits >= 8) { $out .= chr(($buffer >> ($bits - 8)) & 0xFF); $bits -= 8; }
    }
    return $out;
}
function sb_totp($secretB32, $step) {
    $key = sb_b32_decode($secretB32);
    if ($key === '') return null;
    $bin = pack('N2', 0, $step & 0xFFFFFFFF);
    $hash = hash_hmac('sha1', $bin, $key, true);
    $offset = ord($hash[19]) & 0x0F;
    $code = ((ord($hash[$offset]) & 0x7F) << 24)
        | ((ord($hash[$offset + 1]) & 0xFF) << 16)
        | ((ord($hash[$offset + 2]) & 0xFF) << 8)
        | (ord($hash[$offset + 3]) & 0xFF);
    return str_pad((string)($code % 1000000), 6, '0', STR_PAD_LEFT);
}
function sb_check_totp($code) {
    $sec = sb_secret();
    if ($sec === null || empty($sec['totp_secret_b32'])) return null;
    $code = preg_replace('/\D/', '', (string)$code);
    if (strlen($code) !== 6) return null;
    $now = intdiv(time(), SB_TOTP_PERIOD);
    $last = isset($sec['last_used_step']) ? (int)$sec['last_used_step'] : -1;
    for ($i = -SB_TOTP_WINDOW; $i <= SB_TOTP_WINDOW; $i++) {
        $step = $now + $i;
        $c = sb_totp((string)$sec['totp_secret_b32'], $step);
        if ($c !== null && hash_equals($c, $code) && $step > $last) return $step;
    }
    return null;
}
function sb_mark_step($step) {
    $f = sb_secret_file();
    $j = sb_secret();
    if ($j === null) return;
    $j['last_used_step'] = (int)$step;
    $fh = @fopen($f, 'c+');
    if (!$fh) return;
    if (flock($fh, LOCK_EX)) {
        ftruncate($fh, 0); rewind($fh);
        fwrite($fh, json_encode($j, JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT));
        fflush($fh); flock($fh, LOCK_UN);
    }
    fclose($fh);
}

/* ===== ограничение попыток (5 ошибок / 5 мин на IP) ===== */
function sb_rate_file() { return SB_ADMIN_DIR . '/sb_fail.json'; }
function sb_rate_check($ip) {
    $f = sb_rate_file();
    if (!is_readable($f)) return [true, 0];
    $d = json_decode((string)file_get_contents($f), true);
    if (!is_array($d)) return [true, 0];
    $now = time();
    $arr = array_values(array_filter((array)($d[$ip] ?? []),
        function ($t) use ($now) { return ($now - (int)$t) < SB_FAIL_WINDOW; }));
    if (count($arr) >= SB_FAIL_MAX) {
        return [false, max(1, SB_FAIL_WINDOW - ($now - min(array_map('intval', $arr))))];
    }
    return [true, 0];
}
function sb_rate_update($ip, $record) {
    $f = sb_rate_file();
    $fh = @fopen($f, 'c+');
    if (!$fh) return 0;
    if (!flock($fh, LOCK_EX)) { fclose($fh); return 0; }
    $d = json_decode((string)stream_get_contents($fh), true);
    if (!is_array($d)) $d = [];
    $now = time();
    foreach ($d as $k => $v) {
        $d[$k] = array_values(array_filter((array)$v,
            function ($t) use ($now) { return ($now - (int)$t) < SB_FAIL_WINDOW; }));
        if (!$d[$k]) unset($d[$k]);
    }
    if ($record) { $d[$ip] = $d[$ip] ?? []; $d[$ip][] = $now; }
    else unset($d[$ip]);
    ftruncate($fh, 0); rewind($fh);
    fwrite($fh, json_encode($d)); fflush($fh);
    flock($fh, LOCK_UN); fclose($fh);
    return $record ? count($d[$ip] ?? []) : 0;
}

/* ===== обработка запроса ===== */
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    sb_out(['ok' => false, 'error' => 'Метод не поддерживается'], 405);
}

$ip = (string)($_SERVER['REMOTE_ADDR'] ?? 'unknown');
$action = preg_replace('/[^a-z]/', '', (string)($_POST['action'] ?? 'issue'));
if ($action === '') $action = 'issue';
$service = preg_replace('/[^a-z0-9_]/', '', (string)($_POST['service'] ?? ''));

// Токен job-api: либо Authorization: Bearer, либо X-SB-Token (Apache+mod_php
// на этом сервере не передаёт Authorization в $_SERVER, поэтому есть второй
// заголовок; URL не содержит токен — только заголовки).
$auth = $_SERVER['HTTP_AUTHORIZATION'] ?? ($_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '');
$given = '';
if (preg_match('/^Bearer\s+(\S+)$/', (string)$auth, $m)) {
    $given = $m[1];
} elseif (!empty($_SERVER['HTTP_X_SB_TOKEN'])) {
    $given = (string)$_SERVER['HTTP_X_SB_TOKEN'];
}
$sec = sb_secret();
$tokenOk = $sec !== null && !empty($sec['job_api_token'])
    && $given !== ''
    && hash_equals((string)$sec['job_api_token'], $given);
if (!$tokenOk) {
    audit_log('sb_share', ['result' => 'denied', 'reason' => 'bad_token', 'action' => $action,
        'service' => $service, 'ip' => $ip], 'service', 'job-api');
    sb_out(['ok' => false, 'error' => 'Недостаточно прав'], 403);
}
if ($sec === null) {
    sb_out(['ok' => false, 'error' => 'Сервис не настроен (sb_secret.json)'], 503);
}

if ($action === 'status') {
    sb_out(['ok' => true, 'enabled' => true,
        'totp_configured' => !empty($sec['totp_secret_b32']),
        'share_torch' => is_readable(SB_DIR . '/sb_share_torch.json'),
        'share_paddle' => is_readable(SB_DIR . '/sb_share_paddle.json'),
        'source' => 'сервер (вне Vault и вне узла обработки)']);
}

if (!in_array($service, ['torch', 'paddle'], true)) {
    audit_log('sb_share', ['result' => 'denied', 'reason' => 'bad_service', 'service' => $service,
        'ip' => $ip], 'service', 'job-api');
    sb_out(['ok' => false, 'error' => 'Неизвестный сервис'], 400);
}

$shareFile = SB_DIR . '/sb_share_' . $service . '.json';
if (!is_readable($shareFile)) {
    audit_log('sb_share', ['result' => 'error', 'reason' => 'share_missing', 'service' => $service,
        'ip' => $ip], 'service', 'job-api');
    sb_out(['ok' => false, 'error' => 'Файл доли не найден'], 500);
}
$data = json_decode((string)file_get_contents($shareFile), true, 512, JSON_BIGINT_AS_STRING);
if (!is_array($data) || !isset($data['index'], $data['value'], $data['modulus'])) {
    audit_log('sb_share', ['result' => 'error', 'reason' => 'share_invalid', 'service' => $service,
        'ip' => $ip], 'service', 'job-api');
    sb_out(['ok' => false, 'error' => 'Файл доли повреждён'], 500);
}

if ($action === 'verify') {
    // Сравнение значения доли для кнопки «Снять маску». Значение приходит
    // от job-api и на диск не пишется; в аудит — только результат.
    $given = trim((string)($_POST['value'] ?? ''));
    $match = $given !== '' && hash_equals((string)$data['value'], $given);
    audit_log('sb_share', ['result' => $match ? 'verified' : 'mismatch', 'service' => $service,
        'ip' => $ip], 'service', 'job-api');
    sb_out(['ok' => true, 'match' => $match]);
}

/* issue: выдача доли узлу обработки на время операции (TOTP обязателен) */
[$ok, $retry] = sb_rate_check($ip);
if (!$ok) {
    audit_log('sb_share', ['result' => 'denied', 'reason' => 'rate_limited', 'service' => $service,
        'ip' => $ip], 'service', 'job-api');
    header('Retry-After: ' . $retry);
    sb_out(['ok' => false, 'error' => 'Слишком много попыток, повторите позже',
        'retry_after' => $retry], 429);
}

$code = trim((string)($_POST['totp'] ?? ''));
$step = sb_check_totp($code);
if ($step === null) {
    $count = sb_rate_update($ip, true);
    audit_log('sb_share', ['result' => 'denied', 'reason' => 'bad_totp', 'service' => $service,
        'ip' => $ip, 'attempt' => $count], 'service', 'job-api');
    $http = ($count >= SB_FAIL_MAX) ? 429 : 401;
    if ($http === 429) header('Retry-After: ' . SB_FAIL_WINDOW);
    sb_out(['ok' => false, 'error' => 'Неверный или повторно использованный код'], $http);
}
sb_mark_step($step);
sb_rate_update($ip, false);
audit_log('sb_share', ['result' => 'issued', 'service' => $service, 'ip' => $ip,
    'totp_step' => $step, 'mfa' => 'totp'], 'service', 'job-api');
sb_out(['ok' => true, 'service' => $service, 'share' => $data,
    'note' => 'Доля выдана узлу обработки только на время операции; аудит: sb_share issued']);
