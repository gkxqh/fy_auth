<?php
// cleanup.php — 过期数据清理（cron 每小时；ECS 宿主机执行：
//   docker exec php8-0 php /www/sites/auth.feiyang.ac.cn/app/bin/cleanup.php
// 保留窗口：授权码 1 天 / 会话到点即清 / 短信码 1 天 / access 30 天 / refresh 90 天 / 频控桶 2 天

declare(strict_types=1);

if (PHP_SAPI !== 'cli') { exit('cli only'); }

require __DIR__ . '/../src/bootstrap.php';
require __DIR__ . '/../src/Jwt.php';
require __DIR__ . '/../src/Identity.php';
require __DIR__ . '/../src/RateGuard.php';
require __DIR__ . '/../src/SmsAuth.php';
require __DIR__ . '/../src/Sms.php';
require __DIR__ . '/../src/Wechat.php';
require __DIR__ . '/../src/TokenService.php';
require __DIR__ . '/../src/Authorize.php';
require __DIR__ . '/../src/QrLogin.php';
require __DIR__ . '/../src/Verify.php';
require __DIR__ . '/../src/Manage.php';

$pdo = fy_db();
$jobs = [
    'auth_codes'    => ["DELETE FROM fy_oauth_auth_codes WHERE expires_at < DATE_SUB(NOW(), INTERVAL 1 DAY)", 1],
    'sessions'      => ["DELETE FROM fy_oidc_sessions WHERE expires_at < NOW()", 0],
    'sms_codes'     => ["DELETE FROM fy_oauth_sms_codes WHERE expires_at < DATE_SUB(NOW(), INTERVAL 1 DAY)", 1],
    'access_tokens' => ["DELETE FROM fy_oauth_access_tokens WHERE expires_at < DATE_SUB(NOW(), INTERVAL 30 DAY)", 30],
    'refresh_tokens'=> ["DELETE FROM fy_oauth_refresh_tokens WHERE expires_at < DATE_SUB(NOW(), INTERVAL 90 DAY)", 90],
    'rate_guard'    => ["DELETE FROM fy_oauth_rate_guard WHERE bucket < DATE_FORMAT(DATE_SUB(NOW(), INTERVAL 2 DAY), '%Y%m%d%H')", 2],
];
$total = 0;
foreach ($jobs as $name => [$sql, $days]) {
    $n = $pdo->exec($sql);
    $total += $n;
    echo gmdate('Y-m-d\TH:i:s\Z') . " {$name}: {$n} rows (>{$days}d)\n";
}
echo "total: {$total}\n";
