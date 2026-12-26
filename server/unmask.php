<?php
/**
 * Задача 1. Старый эндпоинт, который по SSH отдавал ОБЕ доли Шамира.
 * Он не используется текущей панелью (index.html) и отключён: иначе это
 * обход RBAC и утечка долей. Штатный путь — api.php?action=auth
 * (проверка доли в WSL, значение наружу не возвращается).
 */
header('Content-Type: application/json; charset=utf-8');
require __DIR__ . '/auth_lib.php';

// Сначала сессия (401 для анонима), затем роль (403 для operator).
auth_require_role(['security', 'director']);
http_response_code(410);
echo json_encode([
    'success' => false,
    'error' => 'Устаревший эндпоинт отключён. Используйте api.php?action=auth',
], JSON_UNESCAPED_UNICODE);
exit;
