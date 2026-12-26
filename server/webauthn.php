<?php
/**
 * WebAuthn (FIDO2) — второй фактор без общего секрета.
 *
 *   POST webauthn.php?action=register_begin  (после входа) -> challenge + опции
 *   POST webauthn.php?action=register_finish (после входа) -> проверка attestation
 *   POST webauthn.php?action=login_begin     (сессия после TOTP) -> challenge
 *   POST webauthn.php?action=login_finish    (сессия после TOTP) -> проверка assertion
 *   POST webauthn.php?action=status          -> состояние ключей пользователя
 *
 * Данные: cache/webauthn.json (публичные ключи, счётчики), challenge —
 * одноразовые, 120 с. Аудит: webauthn (register/failed/enabled).
 */
ini_set('display_errors', '0');
error_reporting(E_ALL);
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
require __DIR__ . '/auth_lib.php';
require_once __DIR__ . '/webauthn_lib.php';

function wa_out($arr, $code = 200) {
    http_response_code($code);
    // без BOM: PHP-файлы в UTF-8 без BOM не должны добавлять \xEF\xBB\xBF
    $out = json_encode($arr, JSON_UNESCAPED_UNICODE);
    while (ob_get_level() > 0) { ob_end_clean(); }
    echo $out;
    exit;
}

$action = $_GET['action'] ?? '';
$body = [];
$raw = file_get_contents('php://input');
if ($raw !== false && $raw !== '') {
    // ВАЖНО: json_decode(..., true) превращает ПУСТУЮ карту {} (excludeCredentials,
    // transports и т.п.) в [], поэтому пустой объект не отличить от массива.
    // Читаем как объект (JSONBIGINT_AS_STRING, чтобы не терять большие числа),
    // затем приводим верхний уровень к массиву для формы.
    $j = json_decode($raw, false);
    if ($j !== null) {
        $body = json_decode(json_encode($j), true);
        if (!is_array($body)) $body = [];
    }
}
if (!$body && !empty($_POST)) $body = $_POST;

/** Пользователь с завершённым TOTP (но ещё без WebAuthn). */
function wa_post_totp_user() {
    if (empty($_SESSION['login']) || empty($_SESSION['role']) || !empty($_SESSION['mfa_pending'])) return null;
    return ['login' => (string)$_SESSION['login'], 'role' => (string)$_SESSION['role']];
}

if ($action === 'status') {
    $u = wa_post_totp_user();
    if ($u === null) wa_out(['success' => false, 'error' => 'Требуется вход'], 401);
    $rec = webauthn_user($u['login']);
    $creds = [];
    if ($rec !== null && !empty($rec['credentials'])) {
        foreach ($rec['credentials'] as $c) {
            $creds[] = ['id' => $c['id'], 'created' => $c['created'] ?? null,
                        'sign_count' => $c['sign_count'] ?? 0];
        }
    }
    wa_out(['success' => true, 'login' => $u['login'], 'enabled' => webauthn_has_credentials($u['login']),
            'credentials' => $creds]);
}

elseif ($action === 'register_begin') {
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') wa_out(['success' => false, 'error' => 'Метод не поддерживается'], 405);
    $u = wa_post_totp_user();
    if ($u === null) wa_out(['success' => false, 'error' => 'Требуется вход (TOTP)'], 401);
    $challenge = webauthn_new_challenge('reg', $u['login']);
    $rp = webauthn_rp_id();
    $rec = webauthn_user($u['login']);
    $exclude = [];
    if ($rec !== null && !empty($rec['credentials'])) {
        foreach ($rec['credentials'] as $c) $exclude[] = ['type' => 'public-key', 'id' => $c['id']];
    }
    $uid = webauthn_b64url_encode(substr(hash('sha256', $u['login'], true), 0, 16));
    audit_log('webauthn', ['result' => 'register_started'], $u['login'], $u['role']);
    wa_out([
        'success' => true,
        'challenge' => $challenge,
        'rp' => ['id' => $rp, 'name' => 'GDPR System'],
        'user' => ['id' => $uid, 'name' => $u['login'], 'displayName' => $u['login']],
        'pubKeyCredParams' => [['type' => 'public-key', 'alg' => -7]],
        'timeout' => WEBAUTHN_CHALLENGE_TTL * 1000,
        'attestation' => 'none',
        'authenticatorSelection' => ['residentKey' => 'preferred', 'userVerification' => 'preferred'],
        'excludeCredentials' => $exclude,
    ]);
}

elseif ($action === 'register_finish') {
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') wa_out(['success' => false, 'error' => 'Метод не поддерживается'], 405);
    $u = wa_post_totp_user();
    if ($u === null) wa_out(['success' => false, 'error' => 'Требуется вход (TOTP)'], 401);
    $resp = $body['response'] ?? $body;
    $clientDataJSON = webauthn_b64url_decode((string)($resp['clientDataJSON'] ?? ''));
    $attestationObject = webauthn_b64url_decode((string)($resp['attestationObject'] ?? ''));
    $cd = webauthn_parse_client_data($clientDataJSON);
    $challengeB64 = (string)($cd['challenge'] ?? '');
    $rec = webauthn_consume_challenge($challengeB64, 'reg', $u['login']);
    if ($rec === null) {
        audit_log('webauthn', ['result' => 'failed', 'reason' => 'bad_or_used_challenge'], $u['login'], $u['role']);
        wa_out(['success' => false, 'error' => 'Просроченный или повторно использованный challenge'], 401);
    }
    [$ok, $reason] = webauthn_client_data_ok($cd, 'webauthn.create', $challengeB64);
    if (!$ok) {
        audit_log('webauthn', ['result' => 'failed', 'reason' => $reason], $u['login'], $u['role']);
        wa_out(['success' => false, 'error' => 'Неверные данные клиента: ' . $reason], 400);
    }
    try {
        $att = webauthn_parse_attestation($attestationObject);
    } catch (Exception $e) {
        audit_log('webauthn', ['result' => 'failed', 'reason' => 'bad_attestation'], $u['login'], $u['role']);
        wa_out(['success' => false, 'error' => 'Некорректный attestationObject: ' . $e->getMessage()], 400);
    }
    $ad = $att['ad'];
    if (!webauthn_rp_hash_ok($ad, webauthn_rp_id())) {
        audit_log('webauthn', ['result' => 'failed', 'reason' => 'rp_mismatch'], $u['login'], $u['role']);
        wa_out(['success' => false, 'error' => 'Ключ привязан к другому origin/RP'], 400);
    }
    if (($ad['flags'] & 0x01) === 0) {
        audit_log('webauthn', ['result' => 'failed', 'reason' => 'up_flag_missing'], $u['login'], $u['role']);
        wa_out(['success' => false, 'error' => 'Не подтверждено присутствие пользователя'], 400);
    }
    if (($ad['flags'] & 0x04) === 0) {
        audit_log('webauthn', ['result' => 'failed', 'reason' => 'uv_flag_missing'], $u['login'], $u['role']);
        wa_out(['success' => false, 'error' => 'Требуется верификация пользователя на ключе'], 400);
    }
    if (strlen($att['credId']) > 1024 || strlen($att['credId']) < 16) {
        wa_out(['success' => false, 'error' => 'Некорректный идентификатор ключа'], 400);
    }
    // Транспорты (необязательный Base64url-список из клиента)
    $transports = [];
    if (!empty($body['transports']) && is_array($body['transports'])) {
        $transports = array_values(array_slice(array_filter(array_map('strval', $body['transports'])), 0, 8));
    }
    $cred = [
        'id'         => webauthn_b64url_encode($att['credId']),
        'idHex'      => bin2hex($att['credId']),
        'public_key' => bin2hex($att['x'] . $att['y']),
        'alg'        => $att['alg'],
        'sign_count' => (int)$ad['signCount'],
        'created'    => time(),
        'origin'     => webauthn_origin(),
        'transports' => $transports,
        'aaguid'     => bin2hex($att['aaguid']),
    ];
    webauthn_add_credentials($u['login'], $cred);
    audit_log('webauthn', ['result' => 'enabled', 'credential' => $cred['id'], 'alg' => -7,
        'transports' => $transports], $u['login'], $u['role']);
    wa_out(['success' => true, 'message' => 'WebAuthn-ключ зарегистрирован',
            'credential' => $cred['id']]);
}

elseif ($action === 'login_begin') {
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') wa_out(['success' => false, 'error' => 'Метод не поддерживается'], 405);
    $u = wa_post_totp_user();
    if ($u === null) wa_out(['success' => false, 'error' => 'Сначала введите пароль и код MFA'], 401);
    $rec = webauthn_user($u['login']);
    if ($rec === null || empty($rec['credentials'])) {
        wa_out(['success' => false, 'error' => 'WebAuthn-ключ не зарегистрирован'], 404);
    }
    $challenge = webauthn_new_challenge('authn', $u['login']);
    $allow = [];
    foreach ($rec['credentials'] as $c) {
        $allow[] = ['type' => 'public-key', 'id' => $c['id'],
                    'transports' => $c['transports'] ?? []];
    }
    audit_log('webauthn', ['result' => 'login_started'], $u['login'], $u['role']);
    wa_out([
        'success' => true,
        'challenge' => $challenge,
        'rpId' => webauthn_rp_id(),
        'timeout' => WEBAUTHN_CHALLENGE_TTL * 1000,
        'userVerification' => 'preferred',
        'allowCredentials' => $allow,
    ]);
}

elseif ($action === 'login_finish') {
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') wa_out(['success' => false, 'error' => 'Метод не поддерживается'], 405);
    $u = wa_post_totp_user();
    if ($u === null) wa_out(['success' => false, 'error' => 'Сначала введите пароль и код MFA'], 401);
    $ip = (string)($_SERVER['REMOTE_ADDR'] ?? 'unknown');
    $res = webauthn_verify_assertion($u['login'], $body);
    if (!$res['ok']) {
        wa_out(['success' => false, 'error' => $res['error']], 401);
    }
    session_regenerate_id(true);
    $_SESSION['webauthn_ok'] = true;
    $_SESSION['webauthn_at'] = time();
    $_SESSION['webauthn_sign_count'] = $res['signCount'];
    audit_log('webauthn', ['result' => 'verified', 'sign_count' => $res['signCount'], 'ip' => $ip],
        $u['login'], $u['role']);
    wa_out(['success' => true, 'user' => $u['login'], 'role' => $u['role'],
            'webauthn' => true]);
}

else {
    wa_out(['success' => false, 'error' => 'Неизвестное действие'], 400);
}