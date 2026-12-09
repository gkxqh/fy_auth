<?php
// bootstrap.php — fy_auth 公共引导：配置、PDO、通用助手
// 约定（与 focapi 后端一致）：
//   - 一切与 NOW() 比较的时间用 MySQL NOW() 写入（PHP 容器 UTC / MySQL +08:00）
//   - JSON 响应统一 json_out()；错误不泄漏内部细节
//   - 服务端错误防御：外部输入全部类型守护（见 foc_app/AGENT.md 第 4 节教训）

declare(strict_types=1);

// 生产环境不回显错误细节（路径/密钥/堆栈只进 php-fpm 日志）
ini_set('display_errors', '0');
ini_set('log_errors', '1');
error_reporting(E_ALL);

function fy_config(): array {
    static $config = null;
    if ($config === null) {
        $config = include __DIR__ . '/../config.php';
        if (!is_array($config)) {
            http_response_code(500);
            exit('config error');
        }
    }
    return $config;
}

function fy_db(): PDO {
    static $pdo = null;
    if ($pdo === null) {
        $c = fy_config()['db'];
        $pdo = new PDO(
            "mysql:host={$c['host']};dbname={$c['dbname']};charset=utf8mb4",
            $c['username'],
            $c['password'],
            [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]
        );
    }
    return $pdo;
}

function fy_json_out(array $data, int $status = 200): void {
    http_response_code($status);
    header('Content-Type: application/json; charset=UTF-8');
    echo json_encode($data, JSON_UNESCAPED_UNICODE);
    exit;
}

function fy_json_body(): array {
    $raw = file_get_contents('php://input');
    $data = json_decode($raw === false ? '' : $raw, true);
    return is_array($data) ? $data : [];
}

function fy_b64url_encode(string $bin): string {
    return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
}

function fy_b64url_decode(string $str): string {
    $pad = strlen($str) % 4;
    if ($pad) { $str .= str_repeat('=', 4 - $pad); }
    return (string)base64_decode(strtr($str, '-_', '+/'), true);
}

function fy_sha256(string $v): string {
    return hash('sha256', $v);
}

function fy_client_ip(): string {
    // 与 focapi 一致：1Panel OpenResty 注入 X-Real-IP
    $ip = $_SERVER['HTTP_X_REAL_IP'] ?? $_SERVER['REMOTE_ADDR'] ?? '';
    return is_string($ip) ? substr($ip, 0, 64) : '';
}

function fy_user_agent(): string {
    $ua = $_SERVER['HTTP_USER_AGENT'] ?? '';
    return is_string($ua) ? substr($ua, 0, 255) : '';
}

function fy_now_mysql(): string {
    // 供需要 PHP 侧生成时间戳的少数场景（JWT exp 用 unix 时间戳，与库无关）
    return gmdate('Y-m-d H:i:s');
}

// 过期时间统一由 SQL 计：DATE_ADD(NOW(), INTERVAL x SECOND)
function fy_require_https(): void {
    if (PHP_SAPI === 'cli') { return; }   // bin/cleanup.php 等 CLI 入口跳过
    $isLocal = ($_SERVER['HTTP_HOST'] ?? '') === '127.0.0.1';
    if (!$isLocal && (($_SERVER['HTTPS'] ?? '') !== 'on' && ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') !== 'https')) {
        http_response_code(400);
        exit('https required');
    }
}

fy_require_https();
