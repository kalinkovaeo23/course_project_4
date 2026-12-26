<?php
/**
 * Административный CLI для MFA (не размещать в web-root).
 *
 *   php mfa_admin.php status
 *   php mfa_admin.php disable <login>   — выключить MFA (секрет остаётся)
 *   php mfa_admin.php reset <login>     — удалить секрет и резервные коды
 *
 * Пример (на сервере):
 *   php /home/kate/gdpr-admin/mfa_admin.php status
 *
 * Путь к web-root можно переопределить переменной GDPR_WEB_ROOT.
 */
if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}
$webRoot = getenv('GDPR_WEB_ROOT') ?: '/var/www/html/gdpr';
require $webRoot . '/mfa_lib.php';

$cmd = $argv[1] ?? 'status';
$login = $argv[2] ?? '';

if ($cmd === 'status') {
    $data = mfa_load();
    if (empty($data['users'])) {
        echo "MFA не настроен ни для одного пользователя\n";
        exit(0);
    }
    foreach ($data['users'] as $u => $rec) {
        $enabled = !empty($rec['enabled']) ? 'включён' : 'не подтверждён';
        $backup = isset($rec['backup_codes']) && is_array($rec['backup_codes'])
            ? count($rec['backup_codes']) : 0;
        echo sprintf("%s\t%s\tрезервных кодов: %d\n", $u, $enabled, $backup);
    }
    exit(0);
}

if ($login === '') {
    fwrite(STDERR, "Использование: php mfa_admin.php <status|disable|reset> <login>\n");
    exit(2);
}

$rec = mfa_user($login);
if ($rec === null) {
    fwrite(STDERR, "MFA для '$login' не настроен\n");
    exit(1);
}

if ($cmd === 'disable') {
    $rec['enabled'] = false;
    mfa_set_user($login, $rec);
    audit_log('mfa', ['result' => 'admin_disabled', 'login' => $login], $login, '-');
    echo "MFA для '$login' выключен (секрет сохранён, вход по паролю)\n";
    exit(0);
}

if ($cmd === 'reset') {
    mfa_del_user($login);
    audit_log('mfa', ['result' => 'admin_reset', 'login' => $login], $login, '-');
    echo "MFA для '$login' удалён, при следующем входе потребуется настройка заново\n";
    exit(0);
}

fwrite(STDERR, "Неизвестная команда: $cmd\n");
exit(2);
