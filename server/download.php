<?php
/**
 * Внутренняя выдача исходников/промежуточных роликов для WSL (job-api).
 * Доступ только по короткоживущей HMAC-ссылке, которую формирует upload.php.
 * Прямой доступ к jobs/ закрыт .htaccess.
 */
require __DIR__ . '/media_lib.php';

$job  = (string)($_GET['job'] ?? '');
$kind = (string)($_GET['kind'] ?? '');
$exp  = (string)($_GET['exp'] ?? '');
$sig  = (string)($_GET['sig'] ?? '');

if (!media_verify_signed($job, $kind, $exp, $sig)) {
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'Ссылка недействительна или истекла';
    exit;
}

$path = media_job_path($job, $kind);
if ($path === null) {
    http_response_code(404);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'Файл не найден';
    exit;
}
ini_set('display_errors', '0');
media_stream($path, 'video/mp4', ($kind === 'input' ? 'original_' : 'masked_') . $job . '.mp4');
