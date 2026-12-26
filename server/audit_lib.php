<?php
/**
 * Задача 2. Журнал аудита с цепочкой хешей (JSON Lines, append-only).
 *
 * Строка: {"ts","user","role","action","details","prev","hash"}
 *   hash = sha256( prev + canonical_json(запись без поля "hash") )
 *   первая запись: prev = "0" * 64
 *
 * canonical_json: рекурсивно сортируем ключи (array_is_list сохраняет
 * порядок), затем json_encode с JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES.
 *
 * Дополнительно cache/audit.head хранит {count,last} — якорь, чтобы
 * замечать удаление последней строки: сама цепочка этого не видит.
 */
function audit_path() { return __DIR__ . '/cache/audit.log'; }
function audit_head_path() { return __DIR__ . '/cache/audit.head'; }

function audit_canonical($v) {
    if (is_array($v)) {
        if (array_is_list($v)) {
            $out = [];
            foreach ($v as $item) $out[] = audit_canonical($item);
            return $out;
        }
        ksort($v, SORT_STRING);
        $out = [];
        foreach ($v as $k => $item) $out[(string)$k] = audit_canonical($item);
        return $out;
    }
    return $v;
}

function audit_json($v) {
    return json_encode($v, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
}

/** $rec — поля без hash (ts, user, role, action, details, prev). */
function audit_hash_of($rec, $prev) {
    return hash('sha256', $prev . audit_json(audit_canonical($rec)));
}

/**
 * Добавить запись. $userOverride/$roleOverride нужны для неудачного входа
 * и системных callback-ов, когда сессии нет.
 */
function audit_log($action, $details = [], $userOverride = null, $roleOverride = null) {
    $f = audit_path();
    $head = audit_head_path();
    $ts = date('c');
    $user = $userOverride !== null ? $userOverride : ($_SESSION['login'] ?? 'anon');
    $role = $roleOverride !== null ? $roleOverride : ($_SESSION['role'] ?? '-');
    if (!is_array($details)) $details = ['value' => $details];

    $fh = @fopen($f, 'c+');
    if (!$fh) return false;
    if (!flock($fh, LOCK_EX)) { fclose($fh); return false; }
    $content = stream_get_contents($fh);
    if ($content === false) $content = '';

    $prev = str_repeat('0', 64);
    $count = 0;
    foreach (preg_split('/\r?\n/', $content) as $ln) {
        if (trim($ln) === '') continue;
        $count++;
        $last = json_decode($ln, true);
        if (is_array($last) && isset($last['hash'])) $prev = (string)$last['hash'];
    }

    $rec = [
        'ts'      => $ts,
        'user'    => (string)$user,
        'role'    => (string)$role,
        'action'  => (string)$action,
        'details' => $details,
        'prev'    => $prev,
    ];
    $hash = audit_hash_of($rec, $prev);
    $rec['hash'] = $hash;
    $line = audit_json($rec);

    $needs_nl = ($content !== '' && substr($content, -1) !== "\n");
    fseek($fh, 0, SEEK_END);
    fwrite($fh, ($needs_nl ? "\n" : '') . $line . "\n");
    fflush($fh);
    flock($fh, LOCK_UN);
    fclose($fh);

    // Якорь (best-effort). Файл предсоздан, каталог www-data не пишет.
    $hfh = @fopen($head, 'c+');
    if ($hfh) {
        if (flock($hfh, LOCK_EX)) {
            ftruncate($hfh, 0);
            rewind($hfh);
            fwrite($hfh, audit_json(['count' => $count + 1, 'last' => $hash]) . "\n");
            fflush($hfh);
            flock($hfh, LOCK_UN);
        }
        fclose($hfh);
    }
    return true;
}

/** Все записи в порядке файла; каждой добавляется 1-based номер строки. */
function audit_read_all() {
    $f = audit_path();
    if (!is_readable($f)) return [];
    $lines = file($f, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if ($lines === false) return [];
    $out = [];
    $n = 0;
    foreach ($lines as $line) {
        $n++;
        $rec = json_decode($line, true);
        if (is_array($rec)) {
            $rec['line'] = $n;
        } else {
            $rec = ['line' => $n, 'error' => 'bad_json'];
        }
        $out[] = $rec;
    }
    return $out;
}

function audit_tail($limit = 50) {
    $all = audit_read_all();
    $limit = max(1, (int)$limit);
    return array_slice($all, -$limit);
}

/** Пересчёт цепочки. При ошибке: {"ok":false,"broken_at":N}. */
function audit_verify() {
    $all = audit_read_all();
    $prev = str_repeat('0', 64);
    $n = 0;
    foreach ($all as $rec) {
        $n++;
        if (isset($rec['error'])) {
            return ['ok' => false, 'broken_at' => $n, 'error' => 'Некорректная JSON-строка'];
        }
        if (!isset($rec['prev'], $rec['hash'])
            || !is_string($rec['prev']) || !is_string($rec['hash'])) {
            return ['ok' => false, 'broken_at' => $n, 'error' => 'Нет prev/hash'];
        }
        if (!hash_equals($prev, $rec['prev'])) {
            return ['ok' => false, 'broken_at' => $n,
                    'error' => 'prev не совпадает с предыдущим hash'];
        }
        $copy = $rec;
        unset($copy['hash'], $copy['line']);
        $calc = audit_hash_of($copy, $rec['prev']);
        if (!hash_equals($rec['hash'], $calc)) {
            return ['ok' => false, 'broken_at' => $n, 'error' => 'hash не совпадает'];
        }
        $prev = $rec['hash'];
    }

    // Якорь: ловит удаление последней строки.
    $hf = audit_head_path();
    if (is_readable($hf)) {
        $raw = trim((string)file_get_contents($hf));
        if ($raw !== '') {
            $head = json_decode($raw, true);
            if (is_array($head) && isset($head['count'], $head['last'])) {
                $hc = (int)$head['count'];
                $hl = (string)$head['last'];
                if ($n < $hc) {
                    return ['ok' => false, 'broken_at' => $n + 1,
                            'error' => 'Строка удалена в конце журнала (якорь: ' . $hc . ' записей)'];
                }
                if ($n > $hc) {
                    return ['ok' => false, 'broken_at' => $hc + 1,
                            'error' => 'Лишние строки после якоря'];
                }
                if ($n > 0 && !hash_equals($hl, $prev)) {
                    return ['ok' => false, 'broken_at' => $n,
                            'error' => 'Последний hash не совпадает с якорем'];
                }
            }
        }
    }
    return ['ok' => true, 'count' => $n, 'last_hash' => $prev];
}
