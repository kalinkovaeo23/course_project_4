<?php
/**
 * Просмотр оригинала записи из архива (без масок).
 *
 * Требуется:
 *   1) сессия панели с ролью security/director;
 *   2) короткоживущий archive-grant, выданный api.php?action=archive_unmask
 *      после проверки доли Шамира.
 * После первого запроса с валидным grant на job открывается окно
 * воспроизведения ARCHIVE_PLAY_TTL (10 минут) для Range-запросов этого job.
 * Все выдачи оригинала фиксируются в аудите (action=archive_view).
 */
require __DIR__ . '/auth_lib.php';
require __DIR__ . '/media_lib.php';

$u = auth_require_login();
if (!in_array($u['role'], ['security', 'director'], true)) {
    audit_log('access_denied', [
        'reason' => 'archive_forbidden_role',
        'role' => $u['role'],
        'job' => (string)($_GET['job'] ?? ''),
    ], $u['login'], $u['role']);
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'Недостаточно прав';
    exit;
}

$job = (string)($_GET['job'] ?? '');
if (!media_valid_job($job)) {
    http_response_code(400);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'Некорректное задание';
    exit;
}
$path = media_job_path($job, 'input');
if ($path === null || !is_file($path)) {
    http_response_code(404);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'Оригинал записи не найден';
    exit;
}

// Чистим просроченные окна, чтобы сессия не росла.
$unlocked = (isset($_SESSION['archive_unlocked']) && is_array($_SESSION['archive_unlocked']))
    ? $_SESSION['archive_unlocked'] : [];
foreach ($unlocked as $k => $until) {
    if (!is_int($until) || $until < time()) unset($unlocked[$k]);
}

$grant = (string)($_GET['grant'] ?? '');
$payload = null;
if ($grant !== '') {
    $payload = archive_grant_verify($grant, $job, $u);
}
$wasUnlocked = isset($unlocked[$job]) && $unlocked[$job] > time();
if ($payload !== null) {
    $unlocked[$job] = time() + ARCHIVE_PLAY_TTL;
    $_SESSION['archive_unlocked'] = $unlocked;
    // Пишем в аудит факт фактического открытия оригинала. Дальнейшие
    // Range-запросы используют уже открытое окно и не плодят записи.
    if (!$wasUnlocked) {
        audit_log('archive_view', [
            'job' => $job,
            'via' => 'grant',
            'jti' => (string)($payload['jti'] ?? ''),
        ], $u['login'], $u['role']);
    }
} elseif ($wasUnlocked) {
    $_SESSION['archive_unlocked'] = $unlocked;
} else {
    audit_log('access_denied', [
        'reason' => 'archive_not_unlocked',
        'job' => $job,
    ], $u['login'], $u['role']);
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'Снятие маски для этой записи не подтверждено';
    exit;
}

session_write_close();
header('Referrer-Policy: no-referrer');
ini_set('display_errors', '0');
media_stream($path, 'video/mp4', 'original_' . $job . '.mp4');
