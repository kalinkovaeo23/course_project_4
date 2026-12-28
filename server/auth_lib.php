<?php
/**
 * Задача 1. Сессия PHP и RBAC панели GDPR.
 * Подключается из auth.php, api.php, upload.php.
 *
 * Пароли не хранятся в коде: только password_hash() в cache/users.json.
 * Cookie сессии: HttpOnly, SameSite=Lax, Secure под HTTPS.
 */
require_once __DIR__ . '/audit_lib.php';
require_once __DIR__ . '/webauthn_lib.php';

if (session_status() !== PHP_SESSION_ACTIVE) {
    $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || ((int)($_SERVER['SERVER_PORT'] ?? 0) === 443);
    session_name('gdpr_sid');
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'domain'   => '',
        'secure'   => $https,
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    session_start();
}

/** Пользователи из cache/users.json: [login => [role, password_hash]]. */
function auth_users() {
    $f = __DIR__ . '/cache/users.json';
    if (!is_readable($f)) return [];
    $j = json_decode((string)file_get_contents($f), true);
    return (is_array($j) && isset($j['users']) && is_array($j['users'])) ? $j['users'] : [];
}

/** Текущий пользователь сессии или null. Незавершённый MFA — не вход. */
function auth_current() {
    if (empty($_SESSION['login']) || empty($_SESSION['role'])) return null;
    // MFA: сессия с паролем, но без второго фактора не даёт доступа ни к API,
    // ни к WebSocket, ни к загрузке файлов.
    if (!empty($_SESSION['mfa_pending'])) return null;
    // WebAuthn: если у пользователя зарегистрирован ключ, после TOTP нужен
    // ещё и ключ (assertion). Сессия без подтверждения ключом доступа не даёт.
    if (empty($_SESSION['webauthn_ok'])) {
        $u = (string)$_SESSION['login'];
        if (webauthn_has_credentials($u)) return null;
    }
    return ['login' => (string)$_SESSION['login'], 'role' => (string)$_SESSION['role']];
}

/** Незавершённый вход после TOTP (ожидается WebAuthn-ключ) или null. */
function auth_pending_webauthn() {
    if (empty($_SESSION['login']) || empty($_SESSION['role']) || !empty($_SESSION['webauthn_ok'])) {
        return null;
    }
    $u = (string)$_SESSION['login'];
    if (!webauthn_has_credentials($u)) return null;
    return ['login' => $u, 'role' => (string)$_SESSION['role']];
}

/** Незавершённая сессия после пароля (ожидает код TOTP) или null. */
function auth_pending_mfa() {
    if (empty($_SESSION['mfa_pending']) || empty($_SESSION['login']) || empty($_SESSION['role'])) {
        return null;
    }
    return [
        'login'   => (string)$_SESSION['login'],
        'role'    => (string)$_SESSION['role'],
        'started' => (int)($_SESSION['mfa_started_at'] ?? 0),
    ];
}

function auth_json_error($code, $msg) {
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['success' => false, 'error' => $msg], JSON_UNESCAPED_UNICODE);
    exit;
}

/** Требуется любая валидная сессия. */
function auth_require_login() {
    $u = auth_current();
    if ($u === null) {
        audit_log('access_denied', [
            'reason' => 'not_logged_in',
            'method' => $_SERVER['REQUEST_METHOD'] ?? '',
            'uri'    => $_SERVER['REQUEST_URI'] ?? '',
        ]);
        auth_json_error(401, 'Требуется вход');
    }
    return $u;
}

/** Требуется сессия с одной из ролей (operator, security, director). */
function auth_require_role($roles) {
    $u = auth_require_login();
    if (!in_array($u['role'], (array)$roles, true)) {
        audit_log('access_denied', [
            'reason'   => 'forbidden_role',
            'role'     => $u['role'],
            'required' => array_values((array)$roles),
            'method'   => $_SERVER['REQUEST_METHOD'] ?? '',
            'uri'      => $_SERVER['REQUEST_URI'] ?? '',
        ]);
        auth_json_error(403, 'Недостаточно прав');
    }
    return $u;
}

/* ===== F-03: короткоживущий grant для WebSocket-снятия маски ===== */
define('WS_GRANT_TTL', 120);

function ws_grant_secret() {
    $f = __DIR__ . '/cache/ws_grant_secret.txt';
    return is_readable($f) ? trim((string)file_get_contents($f)) : '';
}

function b64url_encode($s) {
    return rtrim(strtr(base64_encode($s), '+/', '-_'), '=');
}

function b64url_decode($s) {
    $s = strtr((string)$s, '-_', '+/');
    $pad = strlen($s) % 4;
    if ($pad) $s .= str_repeat('=', 4 - $pad);
    $out = base64_decode($s, true);
    return $out === false ? null : $out;
}

/** Подписать grant для role security/director; null, если секрет не настроен. */
function ws_grant_for($user) {
    $secret = ws_grant_secret();
    if ($secret === '' || !in_array($user['role'], ['security', 'director'], true)) {
        return null;
    }
    $now = time();
    $payload = [
        'sub'  => $user['login'],
        'role' => $user['role'],
        'iat'  => $now,
        'exp'  => $now + WS_GRANT_TTL,
        'jti'  => bin2hex(random_bytes(8)),
    ];
    $p = b64url_encode(json_encode($payload, JSON_UNESCAPED_UNICODE));
    return $p . '.' . b64url_encode(hash_hmac('sha256', $p, $secret, true));
}

/* ===== Архив: отдельный grant на оригинал выбранной записи =====
 * Используем производный ключ от ws_grant_secret, чтобы grant архива нельзя
 * было предъявить живому WebSocket и наоборот. Payload дополнительно
 * привязан к job, логину и роли. */
define('ARCHIVE_GRANT_TTL', 120);
define('ARCHIVE_PLAY_TTL', 600);   // окно воспроизведения после проверки доли

function archive_grant_key() {
    $secret = ws_grant_secret();
    if ($secret === '') return '';
    return hash_hmac('sha256', 'archive-grant-v1', $secret, true);
}

function archive_grant_for($user, $job) {
    $key = archive_grant_key();
    if ($key === '' || !in_array($user['role'] ?? '', ['security', 'director'], true)) {
        return null;
    }
    if (!is_string($job) || preg_match('/^[A-Za-z0-9_-]{8,64}$/', $job) !== 1) return null;
    $now = time();
    $payload = [
        'sub'  => $user['login'],
        'role' => $user['role'],
        'job'  => $job,
        'kind' => 'archive',
        'iat'  => $now,
        'exp'  => $now + ARCHIVE_GRANT_TTL,
        'jti'  => bin2hex(random_bytes(8)),
    ];
    $p = b64url_encode(json_encode($payload, JSON_UNESCAPED_UNICODE));
    return $p . '.' . b64url_encode(hash_hmac('sha256', $p, $key, true));
}

/** Проверка archive-grant; $user (если передан) должен совпасть с sub/role. */
function archive_grant_verify($grant, $job, $user = null) {
    $key = archive_grant_key();
    if ($key === '' || !is_string($grant) || strpos($grant, '.') === false) return null;
    $parts = explode('.', $grant, 2);
    if (count($parts) !== 2) return null;
    list($p, $sig) = $parts;
    $want = b64url_encode(hash_hmac('sha256', $p, $key, true));
    if (!hash_equals($want, $sig)) return null;
    $raw = b64url_decode($p);
    if ($raw === null) return null;
    $payload = json_decode($raw, true);
    if (!is_array($payload)) return null;
    if (($payload['kind'] ?? '') !== 'archive') return null;
    if (($payload['job'] ?? '') !== $job) return null;
    if (empty($payload['exp']) || (int)$payload['exp'] < time()) return null;
    if (!in_array($payload['role'] ?? '', ['security', 'director'], true)) return null;
    if ($user !== null) {
        if (($payload['sub'] ?? '') !== ($user['login'] ?? '')) return null;
        if (($payload['role'] ?? '') !== ($user['role'] ?? '')) return null;
    }
    return $payload;
}

/** Проверка shared-секрета для служебного endpoint'а аудита WS. */
function ws_audit_secret_ok() {
    $secret = ws_grant_secret();
    $given = $_SERVER['HTTP_X_WS_AUDIT_SECRET'] ?? '';
    return $secret !== '' && is_string($given) && hash_equals($secret, $given);
}
