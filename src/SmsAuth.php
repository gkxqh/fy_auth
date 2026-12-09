<?php
// SmsAuth.php — IdP 短信验证码：发送（频控）与校验（fy_oauth_sms_codes，只存 sha256）
// 发送通道收编 focapi 生产 utils/sms.php 的 Sms 类（数字 PNVS / 标准 SMS_xxx 双模板、
// POST+RFC3986 签名，生产验证过）；本类不再自造签名。
// 频控三层：按手机号 60s 冷却+每小时 5 条（沿 fy_sms_log）；按 IP 每小时 20 条（防换号轰炸）。

declare(strict_types=1);

final class SmsAuth {

    private const IP_HOURLY_LIMIT = 20;

    public static function send(string $phone): array {
        if (!preg_match('/^1\d{10}$/', $phone)) {
            return ['success' => false, 'status' => 'invalid_phone'];
        }
        $pdo = fy_db();

        // 防轰炸：按 IP 每小时配额（守卫不可用=-1 时放行，不阻断登录主链路）
        $ipCount = RateGuard::hit('ip:' . fy_client_ip(), 'sms_hour', 'hour');
        if ($ipCount >= 0 && $ipCount > self::IP_HOURLY_LIMIT) {
            return ['success' => false, 'status' => 'ip_hourly_limit'];
        }

        // 按手机号：60 秒冷却 + 每小时 5 条（与 phoneregsend 同口径）
        $st = $pdo->prepare(
            "SELECT COUNT(*) FROM fy_sms_log WHERE phone = ? AND type = 'fyauth_sms'
             AND created_at > DATE_SUB(NOW(), INTERVAL 60 SECOND)");
        $st->execute([$phone]);
        if ((int)$st->fetchColumn() > 0) { return ['success' => false, 'status' => 'too_frequent']; }
        $st = $pdo->prepare(
            "SELECT COUNT(*) FROM fy_sms_log WHERE phone = ? AND type = 'fyauth_sms'
             AND created_at > DATE_SUB(NOW(), INTERVAL 1 HOUR)");
        $st->execute([$phone]);
        if ((int)$st->fetchColumn() >= 5) { return ['success' => false, 'status' => 'hourly_limit']; }

        $code = (string)random_int(100000, 999999);
        $cfg = fy_config()['sms'];

        // 同号同用途覆盖式入库：旧码立即作废
        $st = $pdo->prepare(
            "INSERT INTO fy_oauth_sms_codes (phone, code_hash, purpose, expires_at)
             VALUES (?, ?, 'login', DATE_ADD(NOW(), INTERVAL ? SECOND))
             ON DUPLICATE KEY UPDATE code_hash = VALUES(code_hash), attempts = 0,
                 used_at = NULL, expires_at = VALUES(expires_at)");
        $st->execute([$phone, fy_sha256($code), fy_config()['sms_code_ttl']]);

        $st = $pdo->prepare(
            "INSERT INTO fy_sms_log (openid, created_at, phone, type) VALUES ('fyauth', NOW(), ?, 'fyauth_sms')");
        $st->execute([$phone]);

        // 与 focapi phoneregsend 同款调用：verification 模板（数字 PNVS 由 Sms 类自行路由）
        $sms = new Sms(fy_config());
        $response = $sms->sendSms('verification', $phone, ['code' => $code, 'min' => (string)($cfg['template_param_min'] ?? '10')]);

        if (Sms::isSuccessful($response)) {
            return ['success' => true, 'status' => 'code_sent'];
        }
        error_log('[SmsAuth] send failed code=' . Sms::safeIdentifier((string)($response['Code'] ?? 'UNKNOWN')));
        return ['success' => false, 'status' => 'sms_failed'];
    }

    /** 校验并一次性消费；不匹配时累计 attempts，≥5 次作废 */
    public static function verifyCode(string $phone, string $purpose, string $code): bool {
        $pdo = fy_db();
        $st = $pdo->prepare(
            "SELECT code_hash, attempts, used_at, expires_at FROM fy_oauth_sms_codes
             WHERE phone = ? AND purpose = ? LIMIT 1");
        $st->execute([$phone, $purpose]);
        $row = $st->fetch();
        if ($row === false || $row['used_at'] !== null || strtotime((string)$row['expires_at']) <= time()) {
            return false;
        }
        if ((int)$row['attempts'] >= 5) { return false; }
        if (!hash_equals((string)$row['code_hash'], fy_sha256($code))) {
            $st = $pdo->prepare(
                "UPDATE fy_oauth_sms_codes SET attempts = attempts + 1 WHERE phone = ? AND purpose = ?");
            $st->execute([$phone, $purpose]);
            return false;
        }
        $st = $pdo->prepare(
            "UPDATE fy_oauth_sms_codes SET used_at = NOW() WHERE phone = ? AND purpose = ? AND used_at IS NULL");
        $st->execute([$phone, $purpose]);
        return $st->rowCount() === 1;
    }
}
