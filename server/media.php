<?php
/**
 * Выдача готового замаскированного ролика (results/job_<id>.mp4) только
 * вошедшему пользователю. Прямой доступ к results/ закрыт .htaccess.
 */
require __DIR__ . '/auth_lib.php';
require __DIR__ . '/media_lib.php';

$u = auth_require_login();
$job = (string)($_GET['job'] ?? '');
if (!media_valid_job($job)) {
    http_response_code(400);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'Некорректное задание';
    exit;
}
$path = media_result_path($job);
if ($path === null || !is_file($path)) {
    http_response_code(404);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'Ролик не найден';
    exit;
}

// Освобождаем session lock: иначе параллельные Range-запросы видео ждут.
session_write_close();
ini_set('display_errors', '0');
media_stream($path, 'video/mp4', 'job_' . $job . '.mp4');
