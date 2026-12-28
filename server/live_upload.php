<?php
/**
 * Приём сегментов прямого эфира от torch_stream (WSL).
 *
 * Защищено общим callback-секретом (X-Live-Secret). Каждый рекордер шлёт
 * отдельный файл kind=input|masked; после обоих файлов сегмент появляется
 * в архиве (jobs/<id>/input.mp4 + results/job_<id>.mp4). Пути совпадают с
 * файловым архивом, поэтому media.php / archive_file.php работают без
 * отдельной ветки.
 */
header('Content-Type: application/json; charset=utf-8');
ini_set('display_errors', '0');
set_time_limit(120);
require __DIR__ . '/audit_lib.php';

$RESULTS = __DIR__ . '/results/';
$JOBS    = __DIR__ . '/jobs/';
const LIVE_KEEP_SECONDS = 3600;
const LIVE_MAX_BYTES = 2000 * 1024 * 1024;   // ~2 ГБ на сегменты эфира

function live_out($a, $code = 200) {
    http_response_code($code);
    echo json_encode($a, JSON_UNESCAPED_UNICODE);
    exit;
}

function live_secret() {
    $f = __DIR__ . '/cache/callback_secret.txt';
    return is_readable($f) ? trim((string)file_get_contents($f)) : '';
}

function live_rm_rf($dir) {
    if (!is_dir($dir)) return;
    foreach (glob($dir . '/*') ?: [] as $f) {
        if (is_file($f)) @unlink($f);
    }
    @rmdir($dir);
}

/** Удалить старые/лишние сегменты эфира, не трогая загруженные задания. */
function live_prune($JOBS, $RESULTS) {
    $lock = @fopen(__DIR__ . '/cache/live_prune.lock', 'c');
    if ($lock) @flock($lock, LOCK_EX);
    $items = [];
    $total = 0;
    foreach (glob($JOBS . 'live_*', GLOB_ONLYDIR) ?: [] as $d) {
        $id = basename($d);
        if (!preg_match('/^live_[A-Za-z0-9_-]+$/', $id)) continue;
        $meta = @json_decode((string)@file_get_contents($d . '/live.json'), true);
        $start = (is_array($meta) && !empty($meta['start_ts'])) ? (int)$meta['start_ts'] : 0;
        if (!$start) $start = (int)@filemtime($d);
        $sz = 0;
        foreach ([$d . '/input.mp4', $RESULTS . 'job_' . $id . '.mp4', $d . '/masked.mp4'] as $f) {
            if (is_file($f)) $sz += (int)@filesize($f);
        }
        $total += $sz;
        $items[] = ['id' => $id, 'dir' => $d, 'start' => $start, 'size' => $sz];
    }
    usort($items, function ($a, $b) { return $a['start'] <=> $b['start']; });
    $now = time();
    foreach ($items as $it) {
        $old = ($now - $it['start']) > LIVE_KEEP_SECONDS;
        $too_big = $total > LIVE_MAX_BYTES;
        if (!$old && !$too_big) continue;
        @unlink($it['dir'] . '/input.mp4');
        @unlink($it['dir'] . '/masked.mp4');
        @unlink($RESULTS . 'job_' . $it['id'] . '.mp4');
        live_rm_rf($it['dir']);
        $total -= $it['size'];
    }
    if ($lock) { @flock($lock, LOCK_UN); @fclose($lock); }
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    live_out(['success' => false, 'error' => 'POST required'], 405);
}
$secret = live_secret();
$given = $_SERVER['HTTP_X_LIVE_SECRET'] ?? '';
if ($secret === '' || !hash_equals($secret, (string)$given)) {
    live_out(['success' => false, 'error' => 'forbidden'], 403);
}

$id = (string)($_POST['id'] ?? '');
$kind = (string)($_POST['kind'] ?? '');
if (!preg_match('/^live_[0-9]{8}_[0-9]{6}_[A-Za-z0-9]{4}$/', $id)) {
    live_out(['success' => false, 'error' => 'bad id'], 400);
}
if (!in_array($kind, ['input', 'masked'], true)) {
    live_out(['success' => false, 'error' => 'bad kind'], 400);
}
if (empty($_FILES['file']) || ($_FILES['file']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
    live_out(['success' => false, 'error' => 'no file'], 400);
}
$size = (int)($_FILES['file']['size'] ?? 0);
if ($size < 1024 || $size > 250 * 1024 * 1024) {
    live_out(['success' => false, 'error' => 'bad size ' . $size], 400);
}

$start_ts = (int)($_POST['start_ts'] ?? 0);
$end_ts   = (int)($_POST['end_ts'] ?? 0);
$label    = trim((string)($_POST['label'] ?? ''));
$label    = str_replace(["\r", "\n", "\0"], ' ', substr($label, 0, 200));

$job_dir = $JOBS . $id . '/';
if (!is_dir($job_dir) && !@mkdir($job_dir, 0775, true)) {
    live_out(['success' => false, 'error' => 'mkdir failed'], 500);
}
if (!is_dir($RESULTS) && !@mkdir($RESULTS, 0775, true)) {
    live_out(['success' => false, 'error' => 'results mkdir failed'], 500);
}

$target = ($kind === 'input')
    ? $job_dir . 'input.mp4'
    : $RESULTS . 'job_' . $id . '.mp4';
$tmp = $target . '.part';
if (!@move_uploaded_file($_FILES['file']['tmp_name'], $tmp)) {
    live_out(['success' => false, 'error' => 'move failed'], 500);
}
if (!@rename($tmp, $target)) {
    @unlink($tmp);
    live_out(['success' => false, 'error' => 'rename failed'], 500);
}

@file_put_contents($job_dir . 'max_frames.txt', '0');
if ($label !== '') @file_put_contents($job_dir . 'orig_name.txt', $label);
$meta = [
    'id' => $id,
    'start_ts' => $start_ts ?: time(),
    'end_ts' => $end_ts ?: time(),
    'label' => $label,
];
@file_put_contents($job_dir . 'live.json', json_encode($meta, JSON_UNESCAPED_UNICODE));

// Не плодим записи в аудите на каждый минутный сегмент: факт снятия маски
// и открытия оригинала пишется отдельно (archive_unmask/archive_view).
live_prune($JOBS, $RESULTS);
live_out(['success' => true, 'id' => $id, 'kind' => $kind, 'size' => $size]);
