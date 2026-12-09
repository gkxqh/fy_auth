<?php
// EmailAuth.php — IdP 邮箱验证码：发送/校验（fy_oauth_email_codes，只存 sha256）
// 频控：同邮箱 60s 冷却 + 每小时 6 条；同 IP 每小时 120 条（RateGuard）
// 邮箱唯一性由 Identity::setEmail() 的 bindings(provider='email') 唯一约束保证

declare(strict_types=1);

final class EmailAuth {

    /** 归一化并校验邮箱格式（与 Identity::setEmail 同规则；长度钳到 128=bindings.provider_uid 列宽） */
    public static function normalize(string $email): ?string {
        $email = strtolower(trim($email));
        if (strlen($email) > 128 || !filter_var($email, FILTER_VALIDATE_EMAIL)) { return null; }
        return $email;
    }

    public static function send(string $email, string $purpose = 'login'): array {
        $email = self::normalize($email);
        if ($email === null) { return ['success' => false, 'status' => 'invalid_email']; }
        if (!in_array($purpose, ['login', 'bind'], true)) { return ['success' => false, 'status' => 'invalid_purpose']; }

        // 防轰炸：同邮箱每小时 6 条 + 同 IP 每小时 120 条
        if (RateGuard::count('rcpt:' . $email, 'email_hour', 'hour') >= 6) {
            return ['success' => false, 'status' => 'hourly_limit'];
        }
        $ipCount = RateGuard::hit('ip:' . fy_client_ip(), 'email_ip_hour', 'hour');
        if ($ipCount >= 0 && $ipCount > 120) { return ['success' => false, 'status' => 'ip_hourly_limit']; }

        $pdo = fy_db();
        // 同邮箱 60 秒冷却（读现有行 created_at，SQL 侧比较）
        $st = $pdo->prepare(
            "SELECT created_at FROM fy_oauth_email_codes
             WHERE email = ? AND purpose = ? AND created_at > DATE_SUB(NOW(), INTERVAL 60 SECOND) LIMIT 1");
        $st->execute([$email, $purpose]);
        if ($st->fetch() !== false) { return ['success' => false, 'status' => 'too_frequent']; }

        $code = (string)random_int(100000, 999999);
        // 同邮箱同用途覆盖：旧码作废
        $st = $pdo->prepare(
            "INSERT INTO fy_oauth_email_codes (email, code_hash, purpose, expires_at)
             VALUES (?, ?, ?, DATE_ADD(NOW(), INTERVAL ? SECOND))
             ON DUPLICATE KEY UPDATE code_hash = VALUES(code_hash), attempts = 0,
                 used_at = NULL, expires_at = VALUES(expires_at), created_at = NOW()");
        $st->execute([$email, fy_sha256($code), $purpose, fy_config()['sms_code_ttl']]);

        if (!Mail::deliver($email, $code, $purpose)) {
            return ['success' => false, 'status' => 'mail_failed'];
        }
        RateGuard::hit('rcpt:' . $email, 'email_hour', 'hour');
        return ['success' => true, 'status' => 'code_sent'];
    }

    /** 校验并一次性消费；过期判定在 SQL 侧（时区红线）；不匹配累计 attempts，≥5 作废 */
    public static function verifyCode(string $email, string $purpose, string $code): bool {
        $pdo = fy_db();
        $st = $pdo->prepare(
            "SELECT code_hash, attempts, used_at FROM fy_oauth_email_codes
             WHERE email = ? AND purpose = ? AND expires_at > NOW() LIMIT 1");
        $st->execute([$email, $purpose]);
        $row = $st->fetch();
        if ($row === false || $row['used_at'] !== null) { return false; }
        if ((int)$row['attempts'] >= 5) { return false; }
        if (!hash_equals((string)$row['code_hash'], fy_sha256($code))) {
            $pdo->prepare(
                "UPDATE fy_oauth_email_codes SET attempts = attempts + 1 WHERE email = ? AND purpose = ?"
            )->execute([$email, $purpose]);
            return false;
        }
        $st = $pdo->prepare(
            "UPDATE fy_oauth_email_codes SET used_at = NOW()
             WHERE email = ? AND purpose = ? AND used_at IS NULL");
        $st->execute([$email, $purpose]);
        return $st->rowCount() === 1;
    }
}
