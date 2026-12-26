<?php
/**
 * API панели. Данные из WSL берутся по HTTP через мост (job-api),
 * а не по ssh из www-data: ключа к WSL у www-data нет и быть не должно.
 */
ini_set('display_errors', 0);
error_reporting(E_ALL);
header('Content-Type: application/json; charset=utf-8');
require __DIR__ . '/auth_lib.php';

$action = $_GET['action'] ?? '';

// F-03: служебный аудит событий WebSocket (снятие маски/отказы). Endpoint
// не требует сессии, но защищён shared-секретом и пишет в тот же hash-chain.
if ($action === 'ws_audit') {
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST' || !ws_audit_secret_ok()) {
        auth_json_error(403, 'Недостаточно прав');
    }
    $raw = file_get_contents('php://input');
    $body = json_decode((string)$raw, true);
    if (!is_array($body)) $body = [];
    $act = preg_replace('/[^a-zA-Z0-9_]/', '', (string)($body['action'] ?? 'ws'));
    $details = (isset($body['details']) && is_array($body['details'])) ? $body['details'] : [];
    $user = substr((string)($body['user'] ?? 'anon'), 0, 64);
    $role = substr((string)($body['role'] ?? '-'), 0, 32);
    audit_log($act !== '' ? $act : 'ws', $details, $user, $role);
    echo json_encode(['success' => true], JSON_UNESCAPED_UNICODE);
    exit;
}

// Задача 1: API панели только для вошедшего пользователя (роль — из сессии).
auth_require_login();

$TORCH_API  = getenv('TORCH_API')  ?: 'http://192.168.56.1:8090';
$PADDLE_API = getenv('PADDLE_API') ?: 'http://192.168.56.1:8091';
$gns3_host  = '192.168.56.101';

/** Токен job-api (задача 3): лежит в cache/, не в репозитории и не в коде. */
function job_api_token() {
    $f = __DIR__ . '/cache/job_token.txt';
    return is_readable($f) ? trim((string)file_get_contents($f)) : '';
}

/** GET JSON с таймаутом (без php-curl: его на сервере нет). */
function api_json($url, $timeout = 10) {
    $token = job_api_token();
    $ctx = stream_context_create(['http' => [
        'method' => 'GET', 'timeout' => $timeout, 'ignore_errors' => true,
        'header' => $token !== '' ? "Authorization: Bearer " . $token . "\r\n" : '',
    ]]);
    $raw = @file_get_contents($url, false, $ctx);
    if ($raw === false || $raw === '') {
        return null;
    }
    $j = json_decode($raw, true);
    return is_array($j) ? $j : null;
}

$response = ['success' => false, 'error' => 'Неизвестное действие'];

// 1. VAULT — список секретов из двух мостов (torch читает свои доли, paddle свои)
if ($action === 'vault') {
    $items = [];
    $any = false;
    foreach ([$TORCH_API, $PADDLE_API] as $api) {
        $j = api_json($api . '/vault', 12);
        if (is_array($j) && !empty($j['ok'])) {
            $any = true;
            foreach ($j['items'] as $it) {
                $path = (string)($it['path'] ?? '');
                if ($path === '' || isset($items[$path])) continue;
                $items[$path] = $it;
            }
        }
    }
    if (!$any) {
        $response = ['success' => false,
                     'error' => 'Мост WSL (8090/8091) недоступен: проверь контейнеры gdpr_job_api_*'];
    } else {
        $secrets = [];
        foreach ($items as $path => $it) {
            $updated = '—';
            if (!empty($it['updated'])) {
                $t = strtotime($it['updated']);
                if ($t) $updated = date('d.m.Y H:i', $t);
            }
            $secrets[] = [
                'name'    => $path,
                'updated' => $updated,
                'fields'  => $it['fields'] ?? [],
                'status'  => !empty($it['ok']) ? 'Active' : 'Нет доступа',
            ];
        }
        usort($secrets, function ($a, $b) { return strcmp($a['name'], $b['name']); });
        $response = [
            'success'      => true,
            'status'       => 'Работает (Unsealed)',
            'status_class' => 'status-ok',
            'secrets'      => $secrets,
            'count'        => count($secrets),
        ];
    }
}

// 2. HONEYPOT — журнал cowrie с GNS3 VM.
// Крон на сервере (каждые 2 мин) забирает его по паролю в /tmp/cowrie_tail.json,
// потому что у www-data нет и не должно быть ключа к GNS3.
elseif ($action === 'honeypot') {
    // Apache работает с PrivateTmp=true, то есть свой /tmp он НЕ видит:
    // поэтому cron кладёт журнал в cache/ рядом с панелью.
    $cached = __DIR__ . '/cache/cowrie_tail.json';
    $raw = '';
    $source = '';
    if (is_readable($cached)) {
        $raw = (string)file_get_contents($cached);
        $source = 'cron';
    }
    if (trim($raw) === '' && is_readable('/tmp/cowrie_tail.json')) {
        $raw = (string)file_get_contents('/tmp/cowrie_tail.json');
        $source = 'cron-tmp';
    }
    if (trim($raw) === '') {
        // запасной путь: прямой ssh (сработает, если у www-data появится ключ)
        $logPath = '/home/gns3/cowrie/logs/cowrie.json';
        $cmd = "ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=5 gns3@{$GNS3_HOST} "
             . "'tail -100 {$logPath} 2>/dev/null' 2>&1";
        $raw = (string)@shell_exec($cmd);
        $source = 'ssh';
    }

    $attacks = [];
    foreach (explode("\n", $raw) as $line) {
        $data = json_decode(trim($line), true);
        if ($data && isset($data['eventid'])) {
            if ($data['eventid'] === 'cowrie.login.success' || $data['eventid'] === 'cowrie.login.failed') {
                $attacks[] = [
                    'time'     => date('H:i:s', strtotime($data['timestamp'] ?? 'now')),
                    'ip'       => $data['src_ip'] ?? '?',
                    'login'    => $data['username'] ?? '?',
                    'password' => $data['password'] ?? '?',
                    'status'   => $data['eventid'] === 'cowrie.login.success' ? 'Успех' : 'Провал',
                ];
            }
        }
    }

    if (!$attacks && stripos($raw, 'Permission denied') !== false) {
        $response = ['success' => false, 'error' => 'GNS3: нет доступа (ни cron, ни ssh)'];
    } else {
        $response = ['success' => true,
                     'source' => $source,
                     'attacks' => array_slice(array_reverse($attacks), 0, 10)];
    }
}

// 3. YARA — журнал сканера. Домашний каталог kate недоступен www-data (750),
// поэтому читаем копию в cache/; снимаем ANSI-коды (из-за них grep считал
// журнал бинарным) и разбираем строки вида "yara_scanner | Rule /path/file".
elseif ($action === 'yara') {
    $raw = '';
    foreach (['/var/www/html/gdpr/cache/yara-scan.log', '/home/kate/yara-scan.log'] as $f) {
        if (is_readable($f)) {
            $raw = (string)file_get_contents($f);
            break;
        }
    }
    if (trim($raw) === '') {
        $raw = (string)@shell_exec("grep -a . /home/kate/yara-scan.log 2>/dev/null | tail -200");
    }

    $results = [];
    $seen = [];
    foreach (preg_split('/\r?\n/', $raw) as $line) {
        $line = preg_replace('/\x1b\[[0-9;]*m/', '', $line);   // ANSI-цвета
        if (!preg_match('/Webshell|generic|obfuscated/i', $line)) continue;
        if (stripos($line, 'warning') !== false) continue;
        if (strpos($line, '|') !== false) {
            $line = substr($line, strrpos($line, '|') + 1);    // отрезать префикс compose
        }
        $parts = preg_split('/\s+/', trim($line));
        if (count($parts) < 2) continue;
        $rule = $parts[0];
        $path = $parts[1];
        if (strpos($path, 'yara-target') !== false) continue;  // тестовые образцы
        $file = basename($path);
        $key = $rule . '|' . $file;
        if (isset($seen[$key])) continue;
        $seen[$key] = true;
        $results[] = ['file' => $file, 'rule' => $rule, 'status' => 'Обнаружен!'];
    }
    $results = array_slice($results, -10);
    $response = ['success' => true, 'results' => array_reverse($results), 'count' => count($results)];
}

// 4. ML
elseif ($action === 'ml') {
    $out = @shell_exec("pgrep -f detect_anomaly.py");
    $isRunning = !empty(trim((string)$out));
    $events = [];
    $logFile = '/home/kate/ml-anomaly/ml_output.log';
    if (file_exists($logFile) && is_readable($logFile)) {
        $lines = array_reverse(file($logFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: []);
        $count = 0;
        foreach ($lines as $line) {
            if (strpos($line, 'ВНИМАНИЕ') !== false) {
                $events[] = ['time' => date('H:i:s'), 'type' => 'Аномалия', 'details' => htmlspecialchars($line)];
                if (++$count >= 5) break;
            }
        }
    }
    $response = ['success' => true,
                 'status' => $isRunning ? 'Активен' : 'Остановлен',
                 'status_class' => $isRunning ? 'status-ok' : 'status-warn',
                 'events' => $events];
}

// 5. ZONE MINDER
elseif ($action === 'zm_events') {
    $json = @file_get_contents('http://localhost/zm/api/events.json?limit=10');
    $events = [];
    if ($json) {
        $data = json_decode($json, true);
        if (isset($data['events'])) {
            foreach ($data['events'] as $ev) {
                $e = $ev['Event'];
                $events[] = ['id' => $e['Id'], 'name' => 'Событие #' . $e['Id'] . ' (Монитор ' . ($e['MonitorId'] ?? '?') . ')'];
            }
        }
    }
    $response = ['success' => true, 'events' => $events];
}

// 6. ЗАЩИТА СИСТЕМЫ
elseif ($action === 'system') {
    $raw = @shell_exec('sudo -n /usr/local/sbin/sec-audit 2>/dev/null');
    $data = json_decode((string)$raw, true);
    if (!is_array($data)) {
        $response = ['success' => false, 'error' => 'Аудит недоступен: ' . substr((string)$raw, 0, 200)];
    } else {
        $remote = [];
        $th = api_json($TORCH_API . '/health', 5);
        $remote[] = ['label' => 'Мост torch', 'detail' => $TORCH_API, 'ok' => !empty($th['ok'])];
        $ph = api_json($PADDLE_API . '/health', 5);
        $remote[] = ['label' => 'Мост paddle', 'detail' => $PADDLE_API, 'ok' => !empty($ph['ok'])];
        $data['remote'] = $remote;
        $data['wsl_docker'] = !empty($th['ok']);
        $data['remote_containers'] = [];
        $response = $data;
    }
}

// 7. ЖУРНАЛ АУДИТА (задача 2)
elseif ($action === 'audit') {
    $limit = isset($_GET['limit']) ? (int)$_GET['limit'] : 50;
    if ($limit < 1) $limit = 50;
    if ($limit > 500) $limit = 500;
    $entries = audit_tail($limit);
    $response = ['success' => true, 'entries' => $entries, 'count' => count($entries)];
}
elseif ($action === 'audit_verify') {
    $response = audit_verify();
}

// 8. СНЯТИЕ МАСКИ — проверка доли Шамира идёт внутри WSL, сюда только ответ
elseif ($action === 'auth') {
    // Задача 1: роль берём ТОЛЬКО из сессии, а не из POST.
    $me = auth_require_role(['security', 'director']);
    $role = $me['role'];
    $password = trim((string)($_POST['password'] ?? ''));

    $holder = ['director' => 'director', 'security' => 'sb'][$role] ?? null;
    if ($holder === null || $password === '') {
        audit_log('unmask', ['result' => 'failed', 'reason' => 'empty_key']);
        $response = ['success' => false, 'error' => 'Не указана роль или ключ'];
    } else {
        $url = $TORCH_API . '/authcheck?holder=' . $holder . '&value=' . urlencode($password);
        $j = api_json($url, 15);
        if ($j === null) {
            audit_log('unmask', ['result' => 'error', 'reason' => 'bridge_unavailable']);
            $response = ['success' => false, 'error' => 'Мост WSL недоступен (8090)'];
        } elseif (!empty($j['ok']) && !empty($j['match'])) {
            $grant = ws_grant_for($me);
            if ($grant === null) {
                audit_log('unmask', ['result' => 'error', 'reason' => 'ws_secret_missing']);
                $response = ['success' => false,
                             'error' => 'WebSocket-секрет не настроен (cache/ws_grant_secret.txt)'];
            } else {
                audit_log('unmask', ['result' => 'success', 'grant_ttl' => WS_GRANT_TTL]);
                $response = ['success' => true, 'message' => 'Доступ разрешён',
                             'grant' => $grant, 'expires_in' => WS_GRANT_TTL];
            }
        } elseif (!empty($j['ok'])) {
            audit_log('unmask', ['result' => 'failed', 'reason' => 'wrong_key']);
            $response = ['success' => false, 'error' => 'Неверный ключ'];
        } else {
            audit_log('unmask', ['result' => 'error', 'reason' => 'vault_unavailable']);
            $response = ['success' => false, 'error' => $j['error'] ?? 'Vault недоступен'];
        }
    }
}

echo json_encode($response, JSON_UNESCAPED_UNICODE);
