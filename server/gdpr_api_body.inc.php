// Отключаем вывод ошибок в HTML, чтобы не ломать JSON
ini_set('display_errors', 0);
error_reporting(E_ALL);
header('Content-Type: application/json; charset=utf-8');

$action = $_GET['action'] ?? '';

// Настройки SSH
$wsl_host = '192.168.56.1'; // WSL
$wsl_port = 2222;
$wsl_user = 'kate';

$gns3_host = '192.168.56.101'; // GNS3 VM
$gns3_port = 22;
$gns3_user = 'gns3';

// Функция для SSH
function ssh_exec($host, $port, $user, $command) {
    $cmd = "ssh -p $port -o StrictHostKeyChecking=no -o ConnectTimeout=5 $user@$host '" . str_replace("'", "'\\''", $command) . "' 2>&1";
    return shell_exec($cmd);
}

$response = ['success' => false, 'error' => 'Неизвестное действие'];

// 1. VAULT
if ($action === 'vault') {
    $probe = ssh_exec($wsl_host, $wsl_port, $wsl_user, "test -x /usr/bin/docker && echo DOCKER_OK || echo DOCKER_MISSING");
    if (strpos($probe, 'DOCKER_OK') === false) {
        $response = [
            'success' => true,
            'status' => 'Docker Desktop не запущен',
            'status_class' => 'status-err',
            'secrets' => []
        ];
    } else {
        $raw = (string)ssh_exec($wsl_host, $wsl_port, $wsl_user, "python3 /home/kate/vault_dump.py");
        $dump = json_decode(trim($raw), true);
        $items = (is_array($dump) && !empty($dump['items'])) ? $dump['items'] : [];

        $secrets = [];
        foreach ($items as $it) {
            $updated = !empty($it['updated']) ? date('d.m.Y H:i', strtotime($it['updated'])) : '—';
            $secrets[] = [
                'name' => $it['path'],
                'updated' => $updated,
                'fields' => $it['fields'] ?? [],
                'status' => 'Active',
            ];
        }

        $sealed = (strpos($raw, 'Sealed') !== false);
        $response = [
            'success' => true,
            'status' => $sealed ? 'Запечатан (нужен unseal)' : 'Работает (Unsealed)',
            'status_class' => $sealed ? 'status-warn' : 'status-ok',
            'secrets' => $secrets,
            'count' => count($secrets),
        ];
    }
}

// 2. HONEYPOT (Читаем JSON файл напрямую с GNS3 VM)
elseif ($action === 'honeypot') {
    $logPath = '/home/gns3/cowrie/logs/cowrie.json';
    $out = ssh_exec($gns3_host, $gns3_port, $gns3_user, "cat $logPath 2>/dev/null | tail -100");

    $attacks = [];
    foreach (explode("\n", $out) as $line) {
        $data = json_decode($line, true);
        if ($data && isset($data['eventid'])) {
            if ($data['eventid'] === 'cowrie.login.success' || $data['eventid'] === 'cowrie.login.failed') {
                $attacks[] = [
                    'time' => date('H:i:s', strtotime($data['timestamp'] ?? 'now')),
                    'ip' => $data['src_ip'] ?? '?',
                    'login' => $data['username'] ?? '?',
                    'password' => $data['password'] ?? '?',
                    'status' => $data['eventid'] === 'cowrie.login.success' ? 'Успех' : 'Провал'
                ];
            }
        }
    }
    $response = ['success' => true, 'attacks' => array_slice(array_reverse($attacks), 0, 5)];
}

// 3. YARA (Локальный лог)
elseif ($action === 'yara') {
    $logFile = '/home/kate/yara-scan.log';
    $out = shell_exec("cat $logFile 2>/dev/null | grep -E 'Webshell|generic|obfuscated' | grep -v 'warning' | tail -10");

    $results = [];
    foreach (explode("\n", trim($out)) as $line) {
        if (!empty($line)) {
            $parts = preg_split('/\s+/', trim($line));
            if (count($parts) >= 2) {
                $results[] = [
                    'file' => basename($parts[1]),
                    'rule' => $parts[0],
                    'status' => 'Обнаружен!'
                ];
            }
        }
    }
    $response = ['success' => true, 'results' => $results];
}

// 4. ML (Читаем локальный лог через PHP, без консоли)
elseif ($action === 'ml') {
    $out = shell_exec("pgrep -f detect_anomaly.py");
    $isRunning = !empty(trim($out));

    $events = [];
    $logFile = '/home/kate/ml-anomaly/ml_output.log'; 
    if (file_exists($logFile) && is_readable($logFile)) {
        $lines = file($logFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        $lines = array_reverse($lines); // С конца
        
        $count = 0;
        foreach ($lines as $line) {
            if (strpos($line, 'ВНИМАНИЕ') !== false) {
                $events[] = ['time' => date('H:i:s'), 'type' => 'Аномалия', 'details' => htmlspecialchars($line)];
                $count++;
                if ($count >= 5) break; // Берем только 5 последних
            }
        }
    }

    $response = [
        'success' => true,
        'status' => $isRunning ? 'Активен' : 'Остановлен',
        'status_class' => $isRunning ? 'status-ok' : 'status-warn',
        'events' => $events
    ];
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
                $events[] = [
                    'id' => $e['Id'],
                    'name' => 'Событие #' . $e['Id'] . ' (Монитор ' . ($e['MonitorId'] ?? '?') . ')'
                ];
            }
        }
    }

    $response = ['success' => true, 'events' => $events];
}

// 6. ЗАЩИТА СИСТЕМЫ — полный аудит через root-скрипт /usr/local/sbin/sec-audit
elseif ($action === 'system') {
    $raw = @shell_exec('sudo -n /usr/local/sbin/sec-audit 2>/dev/null');
    $data = json_decode((string)$raw, true);

    if (!is_array($data)) {
        $response = ['success' => false, 'error' => 'Аудит недоступен: ' . substr((string)$raw, 0, 200)];
    } else {
        // доступность удалённых узлов
        $remote = [];
        foreach ([['WSL', $wsl_host, $wsl_port, $wsl_user], ['GNS3 VM', $gns3_host, $gns3_port, $gns3_user]] as $h) {
            $o = ssh_exec($h[1], $h[2], $h[3], 'echo ok');
            $remote[] = ['label' => $h[0], 'detail' => $h[1] . ':' . $h[2], 'ok' => strpos((string)$o, 'ok') !== false];
        }
        $data['remote'] = $remote;

        // контейнеры в WSL (docker может быть недоступен, если Docker Desktop не запущен)
        $probe = (string)ssh_exec($wsl_host, $wsl_port, $wsl_user, "test -x /usr/bin/docker && echo DOCKER_OK || echo DOCKER_MISSING");
        $docker_ok = strpos($probe, 'DOCKER_OK') !== false;
        $wsl_containers = [];
        if ($docker_ok) {
            $dock = (string)ssh_exec($wsl_host, $wsl_port, $wsl_user, "/usr/bin/docker ps --format '{{.Names}}|{{.Status}}'");
            foreach (explode("\n", trim($dock)) as $ln) {
                if (strpos($ln, '|') !== false) {
                    list($n, $st) = explode('|', $ln, 2);
                    $wsl_containers[] = ['name' => trim($n), 'status' => trim($st)];
                }
            }
        }
        $data['wsl_docker'] = $docker_ok;
        $data['remote_containers'] = $wsl_containers;
        $response = $data;
    }
}

// 7. СНЯТИЕ МАСКИ — проверка доли Шамира в Vault
elseif ($action === 'auth') {
    $role = $_POST['role'] ?? '';
    $password = trim($_POST['password'] ?? '');

    $map = [
        'director' => 'shares/torch/director',
        'security' => 'shares/torch/sb',
    ];

    if (!isset($map[$role]) || $password === '') {
        $response = ['success' => false, 'error' => 'Не указана роль или ключ'];
    } else {
        $expected = trim((string)ssh_exec($wsl_host, $wsl_port, $wsl_user,
            "python3 /home/kate/vault_dump.py --get {$map[$role]} share"));

        if ($expected !== '' && hash_equals($expected, $password)) {
            $response = ['success' => true, 'message' => 'Доступ разрешён'];
        } else {
            $response = ['success' => false, 'error' => 'Неверный ключ'];
        }
    }
}

echo json_encode($response);
