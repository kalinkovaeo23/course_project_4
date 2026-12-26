<?php
/**
 * Задача 1. Вход/выход/текущий пользователь через серверную сессию.
 *
 *   POST auth.php?action=login   login + password -> сессия (или mfa_required)
 *   POST auth.php?action=mfa     login-сессия + код TOTP -> полная сессия
 *   GET  auth.php?action=me      {logged_in, user, role, mfa_enabled}
 *   POST auth.php?action=logout  завершить сессию
 *   POST auth.php?action=mfa_setup   (после входа) выдать секрет/otpauth://
 *   POST auth.php?action=mfa_enable  (после входа) подтвердить код и включить
 */
ini_set('display_errors', '0');
error_reporting(E_ALL);
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
require __DIR__ . '/auth_lib.php';
require_once __DIR__ . '/mfa_lib.php';

function auth_out($arr, $code = 200) {
    http_response_code($code);
    echo json_encode($arr, JSON_UNESCAPED_UNICODE);
    exit;
}

/* ===== F-06: ограничение попыток входа (5 ошибок / 60 с на IP) ===== */
define('LOGIN_FAIL_WINDOW', 60);
define('LOGIN_FAIL_MAX', 5);

function login_fail_file() { return __DIR__ . '/cache/login_fail.json'; }

function login_rate_check($ip) {
    $f = login_fail_file();
    if (!is_readable($f)) return [true, 0];
    $data = json_decode((string)file_get_contents($f), true);
    if (!is_array($data)) return [true, 0];
    $now = time();
    $arr = array_values(array_filter((array)($data[$ip] ?? []),
        function ($t) use ($now) { return ($now - (int)$t) < LOGIN_FAIL_WINDOW; }));
    if (count($arr) >= LOGIN_FAIL_MAX) {
        $oldest = min(array_map('intval', $arr));
        return [false, max(1, LOGIN_FAIL_WINDOW - ($now - $oldest))];
    }
    return [true, 0];
}

function login_rate_update($ip, $record) {
    $f = login_fail_file();
    $fh = @fopen($f, 'c+');
    if (!$fh) return;
    if (!flock($fh, LOCK_EX)) { fclose($fh); return; }
    $data = json_decode((string)stream_get_contents($fh), true);
    if (!is_array($data)) $data = [];
    $now = time();
    foreach ($data as $k => $v) {
        $data[$k] = array_values(array_filter((array)$v,
            function ($t) use ($now) { return ($now - (int)$t) < LOGIN_FAIL_WINDOW; }));
        if (!$data[$k]) unset($data[$k]);
    }
    if ($record) {
        $data[$ip] = $data[$ip] ?? [];
        $data[$ip][] = $now;
    } else {
        unset($data[$ip]);
    }
    ftruncate($fh, 0);
    rewind($fh);
    fwrite($fh, json_encode($data));
    fflush($fh);
    flock($fh, LOCK_UN);
    fclose($fh);
}

$action = $_GET['action'] ?? '';

if ($action === 'login') {
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
        auth_out(['success' => false, 'error' => 'Метод не поддерживается'], 405);
    }
    $login = trim((string)($_POST['login'] ?? ''));
    $password = (string)($_POST['password'] ?? '');
    $ip = (string)($_SERVER['REMOTE_ADDR'] ?? 'unknown');

    [$rate_ok, $retry_after] = login_rate_check($ip);
    if (!$rate_ok) {
        audit_log('login', ['result' => 'rate_limited', 'login' => $login, 'ip' => $ip], 'anon', '-');
        header('Retry-After: ' . $retry_after);
        auth_out(['success' => false,
                  'error' => 'Слишком много попыток входа, повторите позже',
                  'retry_after' => $retry_after], 429);
    }

    $users = auth_users();
    $user = ($login !== '' && isset($users[$login])) ? $users[$login] : null;
    // Одинаковый ответ для «нет пользователя» и «неверный пароль».
    if ($user === null || empty($user['password_hash'])
        || !password_verify($password, (string)$user['password_hash'])) {
        login_rate_update($ip, true);
        audit_log('login', ['result' => 'failed', 'login' => $login, 'ip' => $ip], 'anon', '-');
        auth_out(['success' => false, 'error' => 'Неверный логин или пароль'], 401);
    }

    login_rate_update($ip, false);
    $role = (string)($user['role'] ?? 'operator');

    // Второй фактор: пароль верный, но до кода MFA сессия не даёт доступа.
    $mfaRec = mfa_user($login);
    if ($mfaRec !== null && !empty($mfaRec['enabled'])) {
        session_regenerate_id(true);
        $_SESSION = [
            'mfa_pending'    => true,
            'login'          => $login,
            'role'           => $role,
            'login_at'       => time(),
            'mfa_started_at' => time(),
        ];
        audit_log('login', ['result' => 'password_ok', 'mfa_required' => true,
                            'login' => $login, 'ip' => $ip], $login, $role);
        auth_out(['success' => false, 'mfa_required' => true, 'user' => $login,
                  'role' => $role,
                  'error' => 'Требуется код из приложения-аутентификатора'], 401);
    }

    // Защита от фиксации сессии: новый id, старые данные сессии сбрасываем.
    session_regenerate_id(true);
    $_SESSION = [
        'login'    => $login,
        'role'     => $role,
        'login_at' => time(),
    ];
    audit_log('login', ['result' => 'success', 'login' => $login, 'ip' => $ip]);
    auth_out(['success' => true, 'user' => $login, 'role' => $_SESSION['role']]);
}

elseif ($action === 'mfa') {
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
        auth_out(['success' => false, 'error' => 'Метод не поддерживается'], 405);
    }
    $p = auth_pending_mfa();
    if ($p === null) {
        auth_out(['success' => false, 'mfa_required' => false,
                  'error' => 'Нет незавершённого входа, введите пароль заново'], 401);
    }
    if (time() - $p['started'] > MFA_PENDING_TTL) {
        audit_log('mfa', ['result' => 'expired', 'login' => $p['login']], $p['login'], $p['role']);
        $_SESSION = [];
        session_destroy();
        auth_out(['success' => false, 'mfa_required' => false,
                  'error' => 'Время на ввод кода истекло, войдите заново'], 401);
    }

    $ip = (string)($_SERVER['REMOTE_ADDR'] ?? 'unknown');
    [$rate_ok, $retry_after] = mfa_rate_check($ip);
    if (!$rate_ok) {
        audit_log('mfa', ['result' => 'rate_limited', 'login' => $p['login'], 'ip' => $ip],
                  $p['login'], $p['role']);
        header('Retry-After: ' . $retry_after);
        auth_out(['success' => false, 'error' => 'Слишком много попыток MFA, повторите позже',
                  'retry_after' => $retry_after], 429);
    }

    $code = trim((string)($_POST['code'] ?? ''));
    $digits = preg_replace('/\s+/', '', $code);
    $method = null;
    $ok = false;
    $step = null;
    if (preg_match('/^\d{6}$/', $digits)) {
        $method = 'totp';
        $step = mfa_check_totp($p['login'], $digits);
        $ok = $step !== null;
    } else {
        $method = 'backup';
        $ok = $code !== '' && mfa_check_backup($p['login'], $code);
    }

    if ($ok) {
        if ($method === 'totp') mfa_mark_step($p['login'], $step);
        mfa_rate_update($ip, false);
        session_regenerate_id(true);
        $_SESSION = [
            'login'      => $p['login'],
            'role'       => $p['role'],
            'login_at'   => time(),
            'mfa_at'     => time(),
            'mfa_method' => $method,
        ];
        audit_log('mfa', ['result' => 'success', 'method' => $method,
                          'login' => $p['login'], 'ip' => $ip], $p['login'], $p['role']);
        // Если у пользователя зарегистрирован WebAuthn-ключ, после TOTP нужен
        // ещё и ключ (assertion): до него сессия не даёт доступа.
        $wa = webauthn_has_credentials($p['login']);
        auth_out(['success' => !$wa, 'webauthn_required' => $wa,
                  'user' => $p['login'], 'role' => $p['role'],
                  'mfa_method' => $method,
                  'error' => $wa ? 'Подтвердите вход ключом WebAuthn' : null]);
    }

    $count = mfa_rate_update($ip, true);
    audit_log('mfa', ['result' => 'failed', 'method' => $method,
                      'login' => $p['login'], 'ip' => $ip], $p['login'], $p['role']);
    if ($count >= MFA_FAIL_MAX) {
        header('Retry-After: ' . MFA_FAIL_WINDOW);
        auth_out(['success' => false, 'error' => 'Слишком много попыток MFA, повторите позже',
                  'retry_after' => MFA_FAIL_WINDOW], 429);
    }
    auth_out(['success' => false, 'error' => 'Неверный код'], 401);
}

elseif ($action === 'mfa_setup') {
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
        auth_out(['success' => false, 'error' => 'Метод не поддерживается'], 405);
    }
    $u = auth_require_login();
    $rec = mfa_user($u['login']);
    if ($rec !== null && !empty($rec['enabled'])) {
        auth_out(['success' => false, 'error' => 'MFA уже включён'], 409);
    }
    $secret = mfa_new_secret();
    mfa_set_user($u['login'], [
        'secret'         => $secret,
        'enabled'        => false,
        'created'        => time(),
        'last_used_step' => -1,
        'backup_codes'   => [],
    ]);
    audit_log('mfa', ['result' => 'setup_started'], $u['login'], $u['role']);
    auth_out(['success' => true, 'secret' => $secret,
              'otpauth_uri' => mfa_otpauth_uri($u['login'], $secret),
              'issuer' => MFA_ISSUER, 'period' => MFA_PERIOD, 'digits' => MFA_DIGITS]);
}

elseif ($action === 'mfa_enable') {
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
        auth_out(['success' => false, 'error' => 'Метод не поддерживается'], 405);
    }
    $u = auth_require_login();
    $rec = mfa_user($u['login']);
    if ($rec === null || empty($rec['secret'])) {
        auth_out(['success' => false, 'error' => 'Сначала запустите настройку MFA'], 400);
    }
    if (!empty($rec['enabled'])) {
        auth_out(['success' => false, 'error' => 'MFA уже включён'], 409);
    }
    $ip = (string)($_SERVER['REMOTE_ADDR'] ?? 'unknown');
    [$rate_ok, $retry_after] = mfa_rate_check($ip);
    if (!$rate_ok) {
        header('Retry-After: ' . $retry_after);
        auth_out(['success' => false, 'error' => 'Слишком много попыток MFA, повторите позже',
                  'retry_after' => $retry_after], 429);
    }
    $code = trim((string)($_POST['code'] ?? ''));
    $step = mfa_check_totp($u['login'], $code);
    if ($step === null) {
        mfa_rate_update($ip, true);
        audit_log('mfa', ['result' => 'enable_failed', 'login' => $u['login']], $u['login'], $u['role']);
        auth_out(['success' => false, 'error' => 'Неверный код'], 401);
    }
    [$plain, $hashes] = mfa_backup_generate();
    $rec['enabled'] = true;
    $rec['enabled_at'] = time();
    $rec['last_used_step'] = $step;
    $rec['backup_codes'] = $hashes;
    mfa_set_user($u['login'], $rec);
    mfa_rate_update($ip, false);
    audit_log('mfa', ['result' => 'enabled', 'login' => $u['login']], $u['login'], $u['role']);
    auth_out(['success' => true, 'backup_codes' => $plain,
              'message' => 'MFA включён. Сохраните резервные коды в надёжном месте.']);
}

elseif ($action === 'me') {
    $u = auth_current();
    if ($u === null) {
        $p = auth_pending_mfa();
        if ($p !== null) {
            auth_out(['logged_in' => false, 'mfa_required' => true,
                      'user' => $p['login'], 'role' => $p['role']]);
        }
        // Сессия после TOTP, но без второго фактора WebAuthn: нужен ключ.
        $w = auth_pending_webauthn();
        if ($w !== null) {
            auth_out(['logged_in' => false, 'webauthn_required' => true,
                      'user' => $w['login'], 'role' => $w['role']]);
        }
        auth_out(['logged_in' => false, 'user' => null, 'role' => null]);
    }
    $rec = mfa_user($u['login']);
    auth_out(['logged_in' => true, 'user' => $u['login'], 'role' => $u['role'],
              'mfa_enabled' => ($rec !== null && !empty($rec['enabled'])),
              'webauthn_enabled' => webauthn_has_credentials($u['login'])]);
}

elseif ($action === 'logout') {
    $u = auth_current();
    if ($u !== null) audit_log('logout', [], $u['login'], $u['role']);
    $_SESSION = [];
    if (ini_get('session.use_cookies')) {
        $p = session_get_cookie_params();
        setcookie(session_name(), '', time() - 42000, $p['path'], $p['domain'],
                  (bool)$p['secure'], (bool)$p['httponly']);
    }
    session_destroy();
    auth_out(['success' => true]);
}

else {
    auth_out(['success' => false, 'error' => 'Неизвестное действие'], 400);
}
