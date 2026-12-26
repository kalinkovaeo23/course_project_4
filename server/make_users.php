<?php
// Одноразовый генератор cache/users.json. Пароли F-06 (только хеши в файле).
$plain = [
    'operator' => ['role' => 'operator', 'password' => '<REDACTED>'],
    'security' => ['role' => 'security', 'password' => '<REDACTED>'],
    'director' => ['role' => 'director', 'password' => '<REDACTED>'],
];
$users = [];
foreach ($plain as $login => $u) {
    $users[$login] = [
        'role' => $u['role'],
        'password_hash' => password_hash($u['password'], PASSWORD_DEFAULT),
    ];
}
echo json_encode(['users' => $users], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), "\n";
