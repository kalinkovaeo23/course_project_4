<?php
/**
 * Защищённая отдача видео и подписанные ссылки для внутреннего обмена.
 *
 * Прямой HTTP-доступ к каталогам jobs/ (оригиналы) и results/ (готовые
 * ролики) закрыт .htaccess. Наружу файлы отдаются только так:
 *   - download.php  — подписанная короткоживущая ссылка для WSL (job-api);
 *   - media.php     — сессия панели, замаскированный результат;
 *   - archive_file.php — сессия security/director + короткий grant, оригинал.
 *
 * Здесь нет session_start(): download.php вызывает этот файл до проверки
 * подписи, и сессия ему не нужна.
 */

function media_secret_value($name) {
    $f = __DIR__ . '/cache/' . $name;
    return is_readable($f) ? trim((string)file_get_contents($f)) : '';
}

function media_valid_job($job) {
    return is_string($job) && preg_match('/^[A-Za-z0-9_-]{8,64}$/', $job) === 1;
}

/** Подпись ссылки на скачивание input/masked. */
function media_signature($job, $kind, $exp) {
    if (!media_valid_job($job) || !in_array($kind, ['input', 'masked'], true)) {
        return null;
    }
    $secret = media_secret_value('callback_secret.txt');
    if ($secret === '') return null;
    // domain separation: та же соль callback-ов не должна подписывать медиа
    return hash_hmac('sha256', 'media-download-v1|' . $job . '|' . $kind . '|' . (int)$exp, $secret);
}

/** Относительная ссылка download.php?… (signature + expiry). */
function media_signed_url($job, $kind, $ttl = 3600) {
    $exp = time() + max(60, (int)$ttl);
    $sig = media_signature($job, $kind, $exp);
    if ($sig === null) return '';
    return 'download.php?job=' . rawurlencode($job)
         . '&kind=' . rawurlencode($kind)
         . '&exp=' . $exp
         . '&sig=' . $sig;
}

function media_verify_signed($job, $kind, $exp, $sig) {
    if (!media_valid_job($job) || !in_array($kind, ['input', 'masked'], true)) return false;
    if (!ctype_digit((string)$exp)) return false;
    if ((int)$exp < time()) return false;
    $want = media_signature($job, $kind, (int)$exp);
    return $want !== null && is_string($sig) && hash_equals($want, $sig);
}

/** Файл задания для внутренней отдачи (input.mp4 / masked.mp4). */
function media_job_path($job, $kind) {
    if (!media_valid_job($job) || !in_array($kind, ['input', 'masked'], true)) return null;
    return __DIR__ . '/jobs/' . $job . '/' . ($kind === 'input' ? 'input.mp4' : 'masked.mp4');
}

/** Готовый замаскированный результат задания. */
function media_result_path($job) {
    if (!media_valid_job($job)) return null;
    return __DIR__ . '/results/job_' . $job . '.mp4';
}

/**
 * Потоковая отдача файла с поддержкой Range (нужно <video> и докачке job-api).
 * Не вызывает session_write_close(): это обязан сделать вызывающий код.
 */
function media_stream($path, $content_type = 'video/mp4', $download_name = null) {
    if (!is_string($path) || !is_file($path) || !is_readable($path)) {
        http_response_code(404);
        header('Content-Type: text/plain; charset=utf-8');
        echo 'Файл не найден';
        exit;
    }
    $size = filesize($path);
    if ($size <= 0) {
        http_response_code(404);
        header('Content-Type: text/plain; charset=utf-8');
        echo 'Файл пуст';
        exit;
    }

    $start = 0;
    $end = $size - 1;
    $partial = false;
    if (!empty($_SERVER['HTTP_RANGE']) && preg_match('/^bytes=(\d*)-(\d*)$/', trim((string)$_SERVER['HTTP_RANGE']), $m)) {
        $a = $m[1];
        $b = $m[2];
        if ($a === '' && $b === '') {
            http_response_code(416);
            header('Content-Range: bytes */' . $size);
            exit;
        } elseif ($a === '') {
            // bytes=-N — последние N байт
            $n = (int)$b;
            if ($n <= 0) {
                http_response_code(416);
                header('Content-Range: bytes */' . $size);
                exit;
            }
            $start = max(0, $size - $n);
        } else {
            $start = (int)$a;
            if ($b !== '') $end = min((int)$b, $size - 1);
        }
        if ($start > $end || $start >= $size) {
            http_response_code(416);
            header('Content-Range: bytes */' . $size);
            exit;
        }
        $partial = true;
    }

    $length = $end - $start + 1;
    $method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
    if ($method !== 'GET' && $method !== 'HEAD') {
        http_response_code(405);
        header('Allow: GET, HEAD');
        exit;
    }

    @ini_set('zlib.output_compression', '0');
    @ini_set('default_charset', '');
    while (ob_get_level() > 0) @ob_end_clean();

    http_response_code($partial ? 206 : 200);
    header('Content-Type: ' . $content_type);
    header('Accept-Ranges: bytes');
    header('Content-Length: ' . $length);
    header('Cache-Control: no-store, private');
    header('X-Content-Type-Options: nosniff');
    if ($partial) header('Content-Range: bytes ' . $start . '-' . $end . '/' . $size);
    if (is_string($download_name) && $download_name !== '') {
        header('Content-Disposition: inline; filename="' . str_replace('"', '', $download_name) . '"');
    }
    if ($method === 'HEAD') exit;

    @set_time_limit(0);
    $fp = @fopen($path, 'rb');
    if (!$fp) {
        http_response_code(500);
        exit;
    }
    @fseek($fp, $start);
    $left = $length;
    while ($left > 0 && !feof($fp)) {
        $chunk = @fread($fp, min(262144, $left));
        if ($chunk === false || $chunk === '') break;
        echo $chunk;
        $left -= strlen($chunk);
        @flush();
        if (connection_aborted()) break;
    }
    @fclose($fp);
    exit;
}
