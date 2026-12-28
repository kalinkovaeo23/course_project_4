<?php
/**
 * Анонимизация видео: панель -> сервер -> WSL (job-api) по HTTP.
 *
 * Почему так, а не scp/ssh:
 *   1. У www-data нет и не должно быть ключа к WSL: сервер ходит в WSL по HTTP
 *      (как уже работает прокси /ws). Старый scp давал "Ошибка SCP (код 255)".
 *   2. Раньше результат всегда назывался video_operator.mp4, поэтому при сбое
 *      панель отдавала старый ролик. Теперь у каждого задания свой job_id и
 *      свой файл results/job_<id>.mp4.
 *   3. Большой файл не буферизуется в памяти PHP: WSL забирает его с сервера
 *      по URL и докачивает при обрыве.
 *   4. Пайплайн продолжается БЕЗ участия браузера: когда WSL закончил этап,
 *      он дёргает callback (action=advance / action=finalize).
 *
 * Этапы: torch (лица, номера, гаджеты) -> paddle (текст).
 *
 * API:
 *   POST upload.php                              -> {success, job}
 *   GET  upload.php?action=status&job=<id>       -> {state, percent, stage, error, video_filename}
 *   GET  upload.php?action=advance&job=<id>      -> запуск этапа 2 (вызывает WSL)
 *   GET  upload.php?action=finalize&job=<id>     -> забрать результат (вызывает WSL)
 *   GET  upload.php?action=log&job=<id>          -> лог обоих этапов
 *   GET  upload.php?action=clean                 -> убрать задания старше суток
 */
header('Content-Type: application/json; charset=utf-8');
ini_set('display_errors', '0');
error_reporting(E_ALL);
set_time_limit(0);
require __DIR__ . '/auth_lib.php';
require __DIR__ . '/media_lib.php';

$TORCH_API  = getenv('TORCH_API')  ?: 'http://192.168.56.1:8090';
$PADDLE_API = getenv('PADDLE_API') ?: 'http://192.168.56.1:8091';
$RESULTS    = __DIR__ . '/results/';
$JOBS       = __DIR__ . '/jobs/';
$BASE_PATH  = rtrim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '/')), '/');
// Если панель открыли как localhost/127.0.0.1, то WSL по такой ссылке файл
// не заберёт (127.0.0.1 внутри контейнера — это он сам). Подставляем реальный IP.
$HOST = $_SERVER['HTTP_HOST'] ?? '192.168.56.240';
if (preg_match('#^(127\.0\.0\.1|localhost)(:\d+)?$#i', $HOST)) {
    $HOST = '192.168.56.240';
}
$PUBLIC     = (isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off' ? 'https' : 'http')
              . '://' . $HOST . $BASE_PATH;
$SELF       = $PUBLIC . '/upload.php';

@mkdir($RESULTS, 0775, true);
@mkdir($JOBS, 0775, true);

function out($arr, $code = 200) {
    http_response_code($code);
    echo json_encode($arr, JSON_UNESCAPED_UNICODE);
    exit;
}

/** Токен job-api (задача 3): лежит в cache/, не в репозитории и не в коде. */
function job_api_token() {
    $f = __DIR__ . '/cache/job_token.txt';
    return is_readable($f) ? trim((string)file_get_contents($f)) : '';
}

/** Проверка shared-секрета для callback-ов advance/finalize (контейнер без сессии). */
function callback_secret_ok() {
    $f = __DIR__ . '/cache/callback_secret.txt';
    $secret = is_readable($f) ? trim((string)file_get_contents($f)) : '';
    $given = $_SERVER['HTTP_X_CALLBACK_SECRET'] ?? '';
    return $secret !== '' && is_string($given) && hash_equals($secret, $given);
}

/** GET JSON к job-api с Bearer-токеном. */
function api_get($url, $timeout = 20) {
    $token = job_api_token();
    if ($token === '') {
        return [false, null, 'не задан токен job-api (cache/job_token.txt)'];
    }
    $ctx = stream_context_create(['http' => [
        'method' => 'GET', 'timeout' => $timeout, 'ignore_errors' => true,
        'header' => "Authorization: Bearer " . $token . "\r\n",
    ]]);
    $resp = @file_get_contents($url, false, $ctx);
    if ($resp === false || $resp === '') {
        return [false, null, 'нет ответа от ' . $url];
    }
    $json = json_decode($resp, true);
    if (!is_array($json)) {
        return [false, null, 'не JSON: ' . substr($resp, 0, 120)];
    }
    $status = 0;
    if (!empty($http_response_header) && preg_match('#HTTP/\S+\s+(\d{3})#', $http_response_header[0], $m)) {
        $status = (int)$m[1];
    }
    if ($status === 401 || $status === 429) {
        return [false, null, (string)($json['error'] ?? ('HTTP ' . $status))];
    }
    return [true, $json, null];
}

/** POST к job-api с Bearer-токеном. */
function api_post($url, $timeout = 30) {
    $token = job_api_token();
    if ($token === '') {
        return [false, null, 'не задан токен job-api (cache/job_token.txt)'];
    }
    $ctx = stream_context_create(['http' => [
        'method' => 'POST', 'timeout' => $timeout, 'ignore_errors' => true,
        'header' => "Authorization: Bearer " . $token . "\r\nContent-Length: 0\r\n",
        'content' => '',
    ]]);
    $resp = @file_get_contents($url, false, $ctx);
    if ($resp === false || $resp === '') {
        return [false, null, 'нет ответа от ' . $url];
    }
    $json = json_decode($resp, true);
    if (!is_array($json)) {
        return [false, null, 'не JSON: ' . substr($resp, 0, 120)];
    }
    $status = 0;
    if (!empty($http_response_header) && preg_match('#HTTP/\S+\s+(\d{3})#', $http_response_header[0], $m)) {
        $status = (int)$m[1];
    }
    if ($status === 401 || $status === 429) {
        return [false, null, (string)($json['error'] ?? ('HTTP ' . $status))];
    }
    return [true, $json, null];
}

/** Скачать файл с job-api потоком, с Bearer-токеном (для /result). */
function api_download($url, $target, $timeout = 600) {
    $token = job_api_token();
    $hdr = $token !== '' ? "Authorization: Bearer " . $token . "\r\n" : '';
    $ctx = stream_context_create(['http' => [
        'method' => 'GET', 'timeout' => $timeout, 'header' => $hdr,
    ]]);
    return @copy($url, $target, $ctx);
}

function valid_job($job) {
    return is_string($job) && preg_match('/^[A-Za-z0-9_-]{8,64}$/', $job) === 1;
}

function phase_get($JOBS, $job) {
    $p = $JOBS . $job . '/phase.txt';
    return is_readable($p) ? trim((string)file_get_contents($p)) : 'torch';
}

function phase_set($JOBS, $job, $phase) {
    @file_put_contents($JOBS . $job . '/phase.txt', $phase);
}

/** Скачать промежуточное видео torch -> на сервер (потоком, без памяти). */
function fetch_masked($JOB_API_TORCH, $JOBS, $job) {
    $target = $JOBS . $job . '/masked.mp4';
    clearstatcache(true, $target);
    if (file_exists($target) && filesize($target) > 1024) {
        return [true, filesize($target), null];
    }
    $ok = api_download($JOB_API_TORCH . '/result?job=' . $job, $target);
    clearstatcache(true, $target);
    if (!$ok || !file_exists($target) || filesize($target) < 1024) {
        @unlink($target);
        return [false, 0, 'промежуточное видео не скачалось с WSL'];
    }
    return [true, filesize($target), null];
}

/** Поставить этап 2 (paddle). Он сам заберёт masked.mp4 с сервера. */
function enqueue_paddle($PADDLE_API, $PUBLIC, $SELF, $JOBS, $job, $size) {
    $signed = media_signed_url($job, 'masked', 3600);
    if ($signed === '') {
        return [false, 'не настроен секрет медиа (cache/callback_secret.txt)'];
    }
    $src = $PUBLIC . '/' . $signed;
    $cb  = $SELF . '?action=finalize&job=' . $job;
    // тот же лимит кадров, что выбрал пользователь на первом этапе
    $mf_file = $JOBS . $job . '/max_frames.txt';
    $max_frames = is_readable($mf_file) ? max(0, (int)trim((string)file_get_contents($mf_file))) : 200;
    $url = $PADDLE_API . '/enqueue?job=' . $job
         . '&src=' . urlencode($src)
         . '&size=' . (int)$size
         . '&max_frames=' . $max_frames
         . '&cb=' . urlencode($cb);
    list($ok, $resp, $err) = api_post($url, 30);
    if (!$ok || empty($resp['ok'])) {
        return [false, $err ?: ($resp['error'] ?? 'этап 2 не запустился')];
    }
    return [true, null];
}

/** Забрать финальный video_operator.mp4 на сервер. */
function fetch_result($PADDLE_API, $RESULTS, $JOBS, $job) {
    $target = $RESULTS . 'job_' . $job . '.mp4';
    clearstatcache(true, $target);
    if (file_exists($target) && filesize($target) > 1024) {
        return [true, filesize($target), null];
    }
    $ok = api_download($PADDLE_API . '/result?job=' . $job, $target);
    clearstatcache(true, $target);
    if (!$ok || !file_exists($target) || filesize($target) < 1024) {
        @unlink($target);
        return [false, 0, 'результат не скачался с WSL (gdpr_job_api_paddle)'];
    }
    return [true, filesize($target), null];
}

$action = $_GET['action'] ?? 'submit';

// Задача 1: сессия обязательна для всех действий панели. Исключение —
// callback-и advance/finalize: их вызывает контейнер WSL без сессии, и они
// защищены отдельным shared-секретом (задача 3, callback_secret_ok()).
if ($action !== 'advance' && $action !== 'finalize') {
    auth_require_login();
}

// ---------- 1. Приём файла и запуск этапа 1 ----------
if ($action === 'submit') {
    // operator — роль «только просмотр», загрузка/запуск ей недоступны
    auth_require_role(['security', 'director']);
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        out(['success' => false, 'error' => 'Ожидается POST с файлом'], 405);
    }

    $src = null;
    $client_size = 0;
    if (!empty($_FILES['video']['tmp_name']) && is_uploaded_file($_FILES['video']['tmp_name'])) {
        if (($_FILES['video']['error'] ?? 1) !== UPLOAD_ERR_OK) {
            out(['success' => false, 'error' => 'Ошибка загрузки файла (код ' . $_FILES['video']['error'] . '). Вероятно, файл больше лимита PHP']);
        }
        $src = $_FILES['video']['tmp_name'];
        $client_size = (int)($_FILES['video']['size'] ?? 0);
    } elseif (!empty($_POST['zm_event'])) {
        $ev = preg_replace('/\D/', '', (string)$_POST['zm_event']);
        $candidates = glob('/var/cache/zoneminder/events/*/*/*/*.mp4') ?: [];
        $found = null;
        foreach ($candidates as $c) {
            if ($ev !== '' && preg_match('#/' . preg_quote($ev, '#') . '/#', $c)) { $found = $c; break; }
        }
        if (!$found && $candidates) { $found = end($candidates); }
        if (!$found) {
            out(['success' => false, 'error' => 'Видео из ZoneMinder не найдено на диске сервера']);
        }
        $src = $found;
        $client_size = (int)@filesize($src);
    }

    if (!$src) {
        out(['success' => false, 'error' => 'Видео не выбрано']);
    }

    $job = bin2hex(random_bytes(10));
    $job_dir = $JOBS . $job . '/';
    if (!@mkdir($job_dir, 0775, true)) {
        out(['success' => false, 'error' => 'Не смог создать каталог задания']);
    }

    $local = $job_dir . 'input.mp4';
    $saved = is_uploaded_file($src) ? @move_uploaded_file($src, $local) : @copy($src, $local);
    clearstatcache(true, $local);
    if (!$saved || !file_exists($local) || filesize($local) < 1024) {
        out(['success' => false, 'error' => 'Не смог сохранить файл на сервере']);
    }
    $size = filesize($local);

    // Проверка, что файл дошёл целиком (обрыв аплоада даёт "moov atom not found")
    if ($client_size > 0 && abs($size - $client_size) > 4096) {
        out(['success' => false,
             'error' => 'Файл недогрузился: на сервере ' . $size . ' байт, браузер отправил ' . $client_size . '. Попробуй ещё раз']);
    }

    $orig_name = '';
    if (!empty($_FILES['video']['name'])) {
        $orig_name = basename((string)$_FILES['video']['name']);
    } elseif (!empty($_POST['zm_event'])) {
        $orig_name = 'ZoneMinder #' . preg_replace('/\D/', '', (string)$_POST['zm_event']);
    }
    if ($orig_name !== '') {
        $orig_name = str_replace(["\r", "\n", "\0"], ' ', $orig_name);
        @file_put_contents($job_dir . 'orig_name.txt', substr($orig_name, 0, 200));
    }

    $signed = media_signed_url($job, 'input', 3600);
    if ($signed === '') {
        @unlink($local);
        out(['success' => false, 'error' => 'Не настроен секрет медиа (cache/callback_secret.txt)']);
    }
    $public_url = $PUBLIC . '/' . $signed;
    $cb = $SELF . '?action=advance&job=' . $job;
    // 0 = всё видео целиком, 200 = только начало (быстро)
    $max_frames = isset($_POST['max_frames']) ? max(0, (int)$_POST['max_frames']) : 200;
    @file_put_contents($job_dir . 'max_frames.txt', (string)$max_frames);
    $url = $TORCH_API . '/enqueue?job=' . $job
         . '&src=' . urlencode($public_url)
         . '&size=' . (int)$size
         . '&max_frames=' . $max_frames
         . '&cb=' . urlencode($cb);
    list($ok, $resp, $err) = api_post($url, 30);

    if (!$ok || empty($resp['ok'])) {
        @unlink($local);
        $detail = $err ?: ($resp['error'] ?? 'job-api отказал');
        out(['success' => false, 'error' => 'WSL недоступен, анонимизация не запущена: ' . $detail]);
    }

    phase_set($JOBS, $job, 'torch');
    audit_log('upload', ['job' => $job, 'size' => $size]);
    audit_log('job_start', ['job' => $job, 'stage' => 'torch']);
    out(['success' => true, 'job' => $job, 'size' => $size,
         'message' => 'Файл принят (' . round($size / 1048576, 1) . ' МБ), идёт анонимизация']);
}

// ---------- 2. Состояние задания ----------
if ($action === 'status') {
    $job = $_GET['job'] ?? '';
    if (!valid_job($job) || !is_dir($JOBS . $job)) {
        out(['success' => false, 'error' => 'Задание не найдено на сервере']);
    }
    $phase = phase_get($JOBS, $job);

    if ($phase === 'torch') {
        list($ok, $st, $err) = api_get($TORCH_API . '/status?job=' . $job, 15);
        if (!$ok) { out(['success' => false, 'error' => 'Этап 1 (torch): ' . $err]); }
        $state = $st['state'] ?? 'unknown';
        if ($state === 'error') {
            out(['success' => true, 'job' => $job, 'state' => 'error',
                 'error' => 'Этап 1 (лица/номера): ' . ($st['error'] ?? 'ошибка')]);
        }
        if ($state !== 'done') {
            out(['success' => true, 'job' => $job, 'state' => 'running', 'phase' => 'torch',
                 'stage' => $st['stage'] ?? 'torch',
                 'percent' => (int)round(((int)($st['percent'] ?? 0)) * 0.5)]);
        }
        // этап 1 готов, а callback не дошёл (WSL перезапускали) — доводим сами
        list($mok, $msize, $merr) = fetch_masked($TORCH_API, $JOBS, $job);
        if (!$mok) {
            out(['success' => true, 'job' => $job, 'state' => 'error', 'error' => 'Этап 1 прошёл, но ' . $merr]);
        }
        list($pok, $perr) = enqueue_paddle($PADDLE_API, $PUBLIC, $SELF, $JOBS, $job, $msize);
        if (!$pok) {
            out(['success' => true, 'job' => $job, 'state' => 'error',
                 'error' => 'Этап 1 готов, но этап 2 (текст) не запустился: ' . $perr]);
        }
        phase_set($JOBS, $job, 'paddle');
        audit_log('job_start', ['job' => $job, 'stage' => 'paddle'], 'job-api', 'system');
        out(['success' => true, 'job' => $job, 'state' => 'running', 'phase' => 'paddle',
             'stage' => 'paddle', 'percent' => 50]);
    }

    if ($phase === 'done') {
        $f = $RESULTS . 'job_' . $job . '.mp4';
        out(['success' => true, 'job' => $job, 'state' => 'done', 'percent' => 100,
             'video_filename' => 'job_' . $job . '.mp4',
             'video_url' => 'media.php?job=' . rawurlencode($job),
             'objects' => is_file($JOBS . $job . '/objects.txt') ? (int)file_get_contents($JOBS . $job . '/objects.txt') : 0]);
    }

    list($ok, $st, $err) = api_get($PADDLE_API . '/status?job=' . $job, 15);
    if (!$ok) { out(['success' => false, 'error' => 'Этап 2 (paddle): ' . $err]); }
    $state = $st['state'] ?? 'unknown';
    if ($state === 'error') {
        out(['success' => true, 'job' => $job, 'state' => 'error',
             'error' => 'Этап 2 (текст): ' . ($st['error'] ?? 'ошибка')]);
    }
    if ($state !== 'done') {
        out(['success' => true, 'job' => $job, 'state' => 'running', 'phase' => 'paddle',
             'stage' => $st['stage'] ?? 'paddle',
             'percent' => 50 + (int)round(((int)($st['percent'] ?? 0)) * 0.5)]);
    }
    list($fok, $fsize, $ferr) = fetch_result($PADDLE_API, $RESULTS, $JOBS, $job);
    if (!$fok) {
        out(['success' => true, 'job' => $job, 'state' => 'error', 'error' => $ferr]);
    }
    @file_put_contents($JOBS . $job . '/objects.txt', (string)(int)($st['objects'] ?? 0));
    if (phase_get($JOBS, $job) !== 'done') {
        audit_log('job_end', ['job' => $job, 'objects' => (int)($st['objects'] ?? 0)],
                  'job-api', 'system');
    }
    phase_set($JOBS, $job, 'done');
    out(['success' => true, 'job' => $job, 'state' => 'done', 'percent' => 100,
         'video_filename' => 'job_' . $job . '.mp4',
         'video_url' => 'media.php?job=' . rawurlencode($job),
         'objects' => (int)($st['objects'] ?? 0)]);
}

// ---------- 3. Callback от WSL: этап 1 готов -> запускаем этап 2 ----------
if ($action === 'advance') {
    if (!callback_secret_ok()) {
        audit_log('access_denied', ['reason' => 'bad_callback_secret',
                                    'action' => 'advance', 'job' => $_GET['job'] ?? ''],
                  'anon', '-');
        out(['success' => false, 'error' => 'Неверный секрет callback'], 403);
    }
    $job = $_GET['job'] ?? '';
    if (!valid_job($job) || !is_dir($JOBS . $job)) {
        out(['success' => false, 'error' => 'Задание не найдено']);
    }
    list($mok, $msize, $merr) = fetch_masked($TORCH_API, $JOBS, $job);
    if (!$mok) { out(['success' => false, 'error' => $merr]); }
    list($pok, $perr) = enqueue_paddle($PADDLE_API, $PUBLIC, $SELF, $JOBS, $job, $msize);
    if (!$pok) { out(['success' => false, 'error' => $perr]); }
    phase_set($JOBS, $job, 'paddle');
    audit_log('job_start', ['job' => $job, 'stage' => 'paddle'], 'job-api', 'system');
    out(['success' => true, 'job' => $job, 'phase' => 'paddle']);
}

// ---------- 4. Callback от WSL: этап 2 готов -> забираем результат ----------
if ($action === 'finalize') {
    if (!callback_secret_ok()) {
        audit_log('access_denied', ['reason' => 'bad_callback_secret',
                                    'action' => 'finalize', 'job' => $_GET['job'] ?? ''],
                  'anon', '-');
        out(['success' => false, 'error' => 'Неверный секрет callback'], 403);
    }
    $job = $_GET['job'] ?? '';
    if (!valid_job($job) || !is_dir($JOBS . $job)) {
        out(['success' => false, 'error' => 'Задание не найдено']);
    }
    list($fok, $fsize, $ferr) = fetch_result($PADDLE_API, $RESULTS, $JOBS, $job);
    if (!$fok) { out(['success' => false, 'error' => $ferr]); }
    list($ok, $st, $err) = api_get($PADDLE_API . '/status?job=' . $job, 10);
    $objs = $ok ? (int)($st['objects'] ?? 0) : 0;
    @file_put_contents($JOBS . $job . '/objects.txt', (string)$objs);
    if (phase_get($JOBS, $job) !== 'done') {
        audit_log('job_end', ['job' => $job, 'objects' => $objs], 'job-api', 'system');
    }
    phase_set($JOBS, $job, 'done');
    out(['success' => true, 'job' => $job, 'video_filename' => 'job_' . $job . '.mp4', 'objects' => $objs]);
}

// ---------- 5. Лог обоих этапов ----------
if ($action === 'log') {
    $job = $_GET['job'] ?? '';
    if (!valid_job($job)) {
        out(['success' => false, 'error' => 'Не указан или плохой job']);
    }
    $lines = [];
    foreach ([['torch', $TORCH_API], ['paddle', $PADDLE_API]] as $pair) {
        list($ok, $data, $err) = api_get($pair[1] . '/log?job=' . $job, 15);
        $lines[] = '===== ' . $pair[0] . ' =====';
        $lines = array_merge($lines, $ok ? ($data['lines'] ?? []) : [$err]);
    }
    out(['success' => true, 'job' => $job, 'lines' => $lines]);
}

// ---------- 6. Уборка (на сервере всего 3 ГБ свободно) ----------
if ($action === 'clean') {
    auth_require_role(['security', 'director']);
    $removed = 0;
    foreach (glob($JOBS . '*', GLOB_ONLYDIR) ?: [] as $d) {
        if (filemtime($d) < time() - 86400) {
            foreach (glob($d . '/*') ?: [] as $f) { @unlink($f); }
            if (@rmdir($d)) { $removed++; }
        }
    }
    foreach (glob($RESULTS . 'job_*.mp4') ?: [] as $f) {
        if (filemtime($f) < time() - 86400) { @unlink($f); $removed++; }
    }
    audit_log('clean', ['removed' => $removed]);
    out(['success' => true, 'removed' => $removed]);
}

out(['success' => false, 'error' => 'Неизвестное действие: ' . $action]);
