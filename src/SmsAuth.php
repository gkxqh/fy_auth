<?php
// SmsAuth.php — IdP 短信验证码：发送（频控沿用 fy_sms_log）与校验（fy_oauth_sms_codes，只存 sha256）
// 阿里云发送逻辑与 focapi utils/sms.php 同款 RPC 签名；模板见 config.php sms 段。

declare(strict_types=1);

final class SmsAuth {

    public static function send(string $phone): array {
        if (!preg_match('/^1\d{10}$/', $phone)) {
            return ['success' => false, 'status' => 'invalid_phone'];
        }
        $pdo = fy_db();
        // 频控 1：60 秒冷却；频控 2：每小时 5 条（与 phoneregsend 同口径）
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

        $resp = self::aliyunSend($phone, $code);
        if ($resp['ok']) { return ['success' => true, 'status' => 'code_sent']; }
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

    // ───────────────── 阿里云 SMS（Dysmsapi 2017-05-25 RPC 签名） ─────────────────

    private static function aliyunSend(string $phone, string $code): array {
        $cfg = fy_config()['sms'];
        $params = [
            'AccessKeyId' => $cfg['access_key_id'],
            'Action' => 'SendSms',
            'Format' => 'JSON',
            'PhoneNumbers' => $phone,
            'RegionId' => 'cn-hangzhou',
            'SignName' => $cfg['sign_name'],
            'SignatureMethod' => 'HMAC-SHA1',
            'SignatureNonce' => bin2hex(random_bytes(8)),
            'SignatureVersion' => '1.0',
            'TemplateCode' => $cfg['template_code'],
            'TemplateParam' => json_encode(['code' => $code, 'min' => (string)($cfg['template_param_min'] ?? '10')], JSON_UNESCAPED_UNICODE),
            'Timestamp' => gmdate('Y-m-d\TH:i:s\Z'),
            'Version' => '2017-05-25',
        ];
        ksort($params);
        $query = http_build_query($params);
        $stringToSign = 'GET&%2F&' . rawurlencode($query);
        $signature = fy_b64url_encode(hash_hmac('sha1', $stringToSign, $cfg['access_key_secret'] . '&', true));
        $url = 'https://dysmsapi.aliyuncs.com/?' . $query . '&Signature=' . rawurlencode($signature);

        $ch = curl_init($url);
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 8]);
        $body = curl_exec($ch);
        $err = curl_error($ch);
        curl_close($ch);
        if ($body === false || $body === '' || $err !== '') { return ['ok' => false]; }
        $data = json_decode((string)$body, true);
        return ['ok' => is_array($data) && ($data['Code'] ?? '') === 'OK'];
    }
}
