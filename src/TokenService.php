<?php
// TokenService.php — 令牌签发与各 grant 的处理
// grants：
//   authorization_code —— 标准授权码（+强制 S256 PKCE for 公共客户端），web 系统用
//   refresh_token      —— 轮换式刷新；检测到已轮换令牌重放 → 吊销该身份全部该客户端令牌
//   fy_sms             —— 首方 App/网页直连：手机号+验证码
//   fy_wechat_mp       —— 首方小程序直连：wx.login code（code2session + 绑定/建号）
//   fy_qr              —— 首方扫码直连：poll_token（会话已在 confirm 侧被绑定身份）
// access_token = RS256 JWT；refresh = 随机 64hex，库内只存 sha256

declare(strict_types=1);

final class TokenService {

    public const SCOPE_DEFAULT = 'openid profile fy_role';

    // ─────────────────────────── 内部：签发 ───────────────────────────

    /** @return array{access_token:string, refresh_token:string, id_token:string, expires_in:int} */
    public static function issue(array $identity, string $clientId, string $nonce = '', string $authMethod = 'sms'): array {
        $cfg = fy_config();
        $now = time();
        $jti = bin2hex(random_bytes(24));
        $scopes = self::SCOPE_DEFAULT;

        $base = [
            'iss' => $cfg['issuer'],
            'aud' => $clientId,
            'sub' => (string)$identity['id'],
            'iat' => $now,
            'fy_role' => $identity['role'] ?? 'user',
            'fy_department' => $identity['department'] ?? '无',
            'fy_dept_head' => (int)($identity['is_dept_head'] ?? 0),
        ];

        $access = $base + [
            'exp' => $now + $cfg['access_ttl'],
            'jti' => $jti,
            'scope' => $scopes,
            'nickname' => (string)($identity['nickname'] ?? ''),
            'campus' => (string)($identity['campus'] ?? ''),
        ];
        $accessToken = Jwt::sign($access);

        $idClaims = $base + [
            'exp' => $now + $cfg['id_token_ttl'],
            'nickname' => (string)($identity['nickname'] ?? ''),
        ];
        if ($nonce !== '') { $idClaims['nonce'] = $nonce; }
        if (!empty($identity['email'])) { $idClaims['email'] = $identity['email']; }
        $idToken = Jwt::sign($idClaims);

        $refresh = bin2hex(random_bytes(32));
        $st = fy_db()->prepare(
            "INSERT INTO fy_oauth_refresh_tokens (token_hash, identity_id, client_id, scopes, expires_at)
             VALUES (?, ?, ?, ?, DATE_ADD(NOW(), INTERVAL ? SECOND))");
        $st->execute([fy_sha256($refresh), $identity['id'], $clientId, $scopes, $cfg['refresh_ttl']]);

        $st = fy_db()->prepare(
            "INSERT INTO fy_oauth_access_tokens (jti, identity_id, client_id, scopes, ip, user_agent, expires_at)
             VALUES (?, ?, ?, ?, ?, ?, DATE_ADD(NOW(), INTERVAL ? SECOND))");
        $st->execute([$jti, $identity['id'], $clientId, $scopes, fy_client_ip(), fy_user_agent(), $cfg['access_ttl']]);

        return [
            'access_token' => $accessToken,
            'token_type' => 'Bearer',
            'expires_in' => $cfg['access_ttl'],
            'refresh_token' => $refresh,
            'scope' => $scopes,
            'id_token' => $idToken,
            'auth_method' => $authMethod,
        ];
    }

    // ─────────────────────────── 客户端校验 ───────────────────────────

    public static function loadClient(string $clientId): ?array {
        $st = fy_db()->prepare("SELECT * FROM fy_oauth_clients WHERE client_id = ? LIMIT 1");
        $st->execute([substr($clientId, 0, 64)]);
        $row = $st->fetch();
        return $row === false ? null : $row;
    }

    /** 机密客户端校验（HTTP Basic 或 body client_secret），公共客户端直接通过 */
    public static function authenticateClient(array $client, array $body): bool {
        if ((int)$client['is_confidential'] !== 1) { return true; }
        $secret = '';
        if (isset($_SERVER['PHP_AUTH_USER']) && $_SERVER['PHP_AUTH_USER'] === $client['client_id']) {
            $secret = (string)$_SERVER['PHP_AUTH_PW'];
        } elseif (isset($body['client_secret']) && is_string($body['client_secret'])) {
            $secret = $body['client_secret'];
        }
        if ($secret === '' || empty($client['secret_hash'])) { return false; }
        return password_verify($secret, (string)$client['secret_hash']);
    }

    private static function requireClient(array $body): ?array {
        $clientId = isset($body['client_id']) && is_string($body['client_id']) ? $body['client_id'] : '';
        if ($clientId === '') { return null; }
        $client = self::loadClient($clientId);
        if ($client === null || !self::authenticateClient($client, $body)) { return null; }
        return $client;
    }

    // ─────────────────────────── 端点入口 ───────────────────────────

    public static function handleToken(array $body): void {
        $grant = isset($body['grant_type']) && is_string($body['grant_type']) ? $body['grant_type'] : '';
        switch ($grant) {
            case 'authorization_code': self::grantAuthCode($body); break;
            case 'refresh_token':      self::grantRefresh($body); break;
            case 'fy_sms':             self::grantSms($body); break;
            case 'fy_email':           self::grantEmail($body); break;
            case 'fy_wechat_mp':       self::grantWechat($body); break;
            case 'fy_qr':              self::grantQr($body); break;
            default: fy_json_out(['error' => 'unsupported_grant_type'], 400);
        }
    }

    // ─────────────────────── revoke（RFC 7009 简化版） ───────────────────────

    /**
     * 令牌吊销：App 退出登录时调用（P3 接入新增）。
     * - refresh_token：吊销该身份在该客户端的整族令牌（access+refresh，覆盖轮换链）——与重放检测同口径
     * - access_token（JWT）：按 payload 的 jti 定位库行吊销自身（jti 为 48hex 随机值不可枚举，
     *   且必须与 client_id 同时命中，库行存在本身即验证）
     * 未知/无效 token 一律返回 200（RFC 7009：避免 token 探测）
     */
    public static function handleRevoke(array $body): void {
        $client = self::requireClient($body);
        if ($client === null) { fy_json_out(['error' => 'invalid_client'], 401); }
        $token = isset($body['token']) && is_string($body['token']) ? $body['token'] : '';
        if ($token === '') { fy_json_out(['error' => 'invalid_request'], 400); }

        $pdo = fy_db();

        // refresh token → 家族吊销（须未过期：过期 refresh 本就换不出令牌，
        // 若允许它吊销活会话，等于给了跨设备 DoS 面——评审 P2-1）
        $st = $pdo->prepare(
            "SELECT identity_id FROM fy_oauth_refresh_tokens
             WHERE token_hash = ? AND client_id = ? AND expires_at > NOW() LIMIT 1");
        $st->execute([fy_sha256($token), $client['client_id']]);
        $row = $st->fetch();
        if ($row !== false) {
            $st = $pdo->prepare(
                "UPDATE fy_oauth_access_tokens SET revoked = 1
                 WHERE identity_id = ? AND client_id = ? AND revoked = 0");
            $st->execute([(int)$row['identity_id'], $client['client_id']]);
            $st = $pdo->prepare(
                "UPDATE fy_oauth_refresh_tokens SET revoked = 1
                 WHERE identity_id = ? AND client_id = ? AND revoked = 0");
            $st->execute([(int)$row['identity_id'], $client['client_id']]);
            fy_json_out(['revoked' => true]);
        }

        // access token（JWT）→ 吊销自身
        if (substr_count($token, '.') === 2) {
            $parts = explode('.', $token);
            $claims = json_decode(fy_b64url_decode($parts[1]) ?: '', true);
            $jti = is_array($claims) && isset($claims['jti']) && is_string($claims['jti']) ? $claims['jti'] : '';
            if ($jti !== '') {
                $st = $pdo->prepare(
                    "SELECT identity_id FROM fy_oauth_access_tokens
                     WHERE jti = ? AND client_id = ? LIMIT 1");
                $st->execute([$jti, $client['client_id']]);
                if ($st->fetch() !== false) {
                    $st = $pdo->prepare("UPDATE fy_oauth_access_tokens SET revoked = 1 WHERE jti = ?");
                    $st->execute([$jti]);
                }
            }
        }

        fy_json_out(['revoked' => true]);
    }

    // ─────────────────────── authorization_code ───────────────────────

    private static function grantAuthCode(array $body): void {
        $client = self::requireClient($body);
        if ($client === null) { fy_json_out(['error' => 'invalid_client'], 401); }
        $code = isset($body['code']) && is_string($body['code']) ? $body['code'] : '';
        $redirect = isset($body['redirect_uri']) && is_string($body['redirect_uri']) ? $body['redirect_uri'] : '';
        $verifier = isset($body['code_verifier']) && is_string($body['code_verifier']) ? $body['code_verifier'] : '';
        if ($code === '') { fy_json_out(['error' => 'invalid_request'], 400); }

        $pdo = fy_db();
        $codeHash = fy_sha256($code);
        // 先只读校验、后原子消费：顺序反过来会让任何拿到 code 的人都能把它烧掉（校验失败也消耗）
        $st = $pdo->prepare(
            "SELECT * FROM fy_oauth_auth_codes
             WHERE code_hash = ? AND used_at IS NULL AND expires_at > NOW() LIMIT 1");
        $st->execute([$codeHash]);
        $row = $st->fetch();
        if ($row === false
            || $row['client_id'] !== $client['client_id']
            || $row['redirect_uri'] !== $redirect) {
            fy_json_out(['error' => 'invalid_grant'], 400);
        }

        // PKCE：授权码带 challenge 就必须验；公共客户端在 authorize 侧强制要求 challenge
        if (!empty($row['code_challenge'])) {
            // S256：BASE64URL(SHA256(verifier))，必须用原始二进制摘要（fy_sha256 返回 hex）
            $expected = fy_b64url_encode(hash('sha256', $verifier, true));
            if ($verifier === '' || !hash_equals((string)$row['code_challenge'], $expected)) {
                fy_json_out(['error' => 'invalid_grant', 'error_description' => 'pkce'], 400);
            }
        }

        // 原子消费：并发下只有一个请求能把 used_at 从 NULL 改成功
        $st = $pdo->prepare(
            "UPDATE fy_oauth_auth_codes SET used_at = NOW()
             WHERE code_hash = ? AND used_at IS NULL AND expires_at > NOW()");
        $st->execute([$codeHash]);
        if ($st->rowCount() !== 1) { fy_json_out(['error' => 'invalid_grant', 'error_description' => 'code expired or replayed'], 400); }

        $identity = Identity::findActive((int)$row['identity_id']);
        if ($identity === null) { fy_json_out(['error' => 'invalid_grant'], 400); }
        $resp = self::issue($identity, $client['client_id'], (string)($row['nonce'] ?? ''), (string)$row['auth_method']);
        fy_json_out($resp);
    }

    // ─────────────────────── refresh_token ───────────────────────

    private static function grantRefresh(array $body): void {
        $client = self::requireClient($body);
        if ($client === null) { fy_json_out(['error' => 'invalid_client'], 401); }
        $refresh = isset($body['refresh_token']) && is_string($body['refresh_token']) ? $body['refresh_token'] : '';
        if ($refresh === '') { fy_json_out(['error' => 'invalid_request'], 400); }

        $pdo = fy_db();
        // 过期判定在 SQL 侧（时区红线：expires_at 为 MySQL +08:00 墙钟，PHP 侧 strtotime 按 UTC 解析会错 8 小时）
        $st = $pdo->prepare(
            "SELECT * FROM fy_oauth_refresh_tokens WHERE token_hash = ? AND expires_at > NOW() LIMIT 1");
        $st->execute([fy_sha256($refresh)]);
        $row = $st->fetch();
        if ($row === false || $row['client_id'] !== $client['client_id']) {
            fy_json_out(['error' => 'invalid_grant'], 400);
        }
        // 重放检测：已轮换的 refresh 再次出现 → 视为泄露，吊销该身份在该客户端的全部令牌
        if ($row['rotated_to'] !== null) {
            $st = $pdo->prepare(
                "UPDATE fy_oauth_access_tokens SET revoked = 1 WHERE identity_id = ? AND client_id = ?");
            $st->execute([$row['identity_id'], $client['client_id']]);
            $st = $pdo->prepare(
                "UPDATE fy_oauth_refresh_tokens SET revoked = 1 WHERE identity_id = ? AND client_id = ?");
            $st->execute([$row['identity_id'], $client['client_id']]);
            fy_json_out(['error' => 'invalid_grant', 'error_description' => 'token reuse detected'], 400);
        }
        if ((int)$row['revoked'] === 1) {
            fy_json_out(['error' => 'invalid_grant'], 400);
        }

        $identity = Identity::findActive((int)$row['identity_id']);
        if ($identity === null) { fy_json_out(['error' => 'invalid_grant'], 400); }

        $resp = self::issue($identity, $client['client_id'], '', 'refresh');
        if ((int)$client['rotate_refresh'] === 1) {
            $st = $pdo->prepare(
                "UPDATE fy_oauth_refresh_tokens SET revoked = 1, rotated_to = ?
                 WHERE token_hash = ?");
            $st->execute([fy_sha256($resp['refresh_token']), fy_sha256($refresh)]);
        }
        fy_json_out($resp);
    }

    // ─────────────────────── fy_sms ───────────────────────

    private static function grantSms(array $body): void {
        $client = self::requireClient($body);
        if ($client === null) { fy_json_out(['error' => 'invalid_client'], 401); }
        $phone = isset($body['phone']) && is_string($body['phone']) ? trim($body['phone']) : '';
        $code = isset($body['code']) && is_string($body['code']) ? trim($body['code']) : '';
        if (!preg_match('/^1\d{10}$/', $phone) || !preg_match('/^\d{6}$/', $code)) {
            fy_json_out(['error' => 'invalid_request'], 400);
        }
        // 防爆破：10 分钟内同号失败 ≥5 锁定（沿用 fy_sms_log，语义与 phonelogin 一致）
        $st = fy_db()->prepare(
            "SELECT COUNT(*) FROM fy_sms_log WHERE phone = ? AND type = 'fyauth_fail'
             AND created_at > DATE_SUB(NOW(), INTERVAL 10 MINUTE)");
        $st->execute([$phone]);
        if ((int)$st->fetchColumn() >= 5) {
            fy_json_out(['error' => 'slow_down', 'error_description' => 'locked 10min'], 429);
        }

        $ok = SmsAuth::verifyCode($phone, 'login', $code);
        if (!$ok) {
            $st = fy_db()->prepare(
                "INSERT INTO fy_sms_log (openid, created_at, phone, type) VALUES ('fyauth', NOW(), ?, 'fyauth_fail')");
            $st->execute([$phone]);
            fy_json_out(['error' => 'invalid_grant', 'error_description' => 'bad code'], 400);
        }

        $identity = Identity::findByPhone($phone);
        if ($identity === null) {
            // 与 phonelogin 语义一致：登录不建号，注册走专用端点
            fy_json_out(['error' => 'unregistered', 'error_description' => 'register first'], 400);
        }
        fy_json_out(self::issue($identity, $client['client_id'], '', 'sms'));
    }

    // ─────────────────────── fy_email ───────────────────────

    private static function grantEmail(array $body): void {
        $client = self::requireClient($body);
        if ($client === null) { fy_json_out(['error' => 'invalid_client'], 401); }
        $email = isset($body['email']) && is_string($body['email']) ? trim($body['email']) : '';
        $code = isset($body['code']) && is_string($body['code']) ? trim($body['code']) : '';
        $email = EmailAuth::normalize($email);
        if ($email === null || !preg_match('/^\d{6}$/', $code)) {
            fy_json_out(['error' => 'invalid_request'], 400);
        }
        // 防爆破：同邮箱 10 分钟失败 ≥5 锁定（与短信同款口径）
        if (RateGuard::count('rcpt:' . $email, 'email_fail') >= 5) {
            fy_json_out(['error' => 'slow_down', 'error_description' => 'locked 10min'], 429);
        }

        if (!EmailAuth::verifyCode($email, 'login', $code)) {
            RateGuard::hit('rcpt:' . $email, 'email_fail');
            fy_json_out(['error' => 'invalid_grant', 'error_description' => 'bad code'], 400);
        }

        // 邮箱登录不建号：必须已通过绑定流程关联飞扬账号
        $identity = Identity::findByBinding('email', $email);
        if ($identity === null) {
            fy_json_out(['error' => 'unregistered', 'error_description' => 'email not bound'], 400);
        }
        RateGuard::reset('rcpt:' . $email, 'email_fail');
        fy_json_out(self::issue($identity, $client['client_id'], '', 'email'));
    }

    // ─────────────────────── fy_wechat_mp ───────────────────────

    private static function grantWechat(array $body): void {
        $client = self::requireClient($body);
        if ($client === null) { fy_json_out(['error' => 'invalid_client'], 401); }
        $code = isset($body['code']) && is_string($body['code']) ? $body['code'] : '';
        if ($code === '') { fy_json_out(['error' => 'invalid_request'], 400); }

        $openid = Wechat::code2session($code);
        if ($openid === null) { fy_json_out(['error' => 'invalid_grant', 'error_description' => 'wechat'], 400); }

        $identity = Identity::findByBinding('wechat_mp', $openid);
        if ($identity === null) {
            // 小程序老链路语义：微信登录建号（无手机号）；后续绑手机号走 register/bind
            $id = Identity::create(['nickname' => null]);
            Identity::bind($id, 'wechat_mp', $openid);
            $identity = Identity::find($id);
            if ($identity === null) { fy_json_out(['error' => 'server_error'], 500); }
        }
        fy_json_out(self::issue($identity, $client['client_id'], '', 'wechat_mp'));
    }

    // ─────────────────────── fy_qr ───────────────────────

    private static function grantQr(array $body): void {
        $client = self::requireClient($body);
        if ($client === null) { fy_json_out(['error' => 'invalid_client'], 401); }
        $pollToken = isset($body['poll_token']) && is_string($body['poll_token']) ? $body['poll_token'] : '';
        if ($pollToken === '') { fy_json_out(['error' => 'invalid_request'], 400); }

        $pdo = fy_db();
        // 原子消费：确认后 5 分钟内未来取视为过期（与 qrlogin_poll 口径一致）
        $st = $pdo->prepare(
            "UPDATE fy_qr_login_sessions SET consumed_at = NOW(), status = 'consumed'
             WHERE poll_token_hash = ? AND status = 'confirmed'
               AND expires_at > NOW() AND confirmed_at > DATE_SUB(NOW(), INTERVAL 5 MINUTE)");
        $st->execute([fy_sha256($pollToken)]);
        if ($st->rowCount() !== 1) {
            fy_json_out(['error' => 'invalid_grant', 'error_description' => 'qr session not confirmable'], 400);
        }
        $st = $pdo->prepare("SELECT * FROM fy_qr_login_sessions WHERE poll_token_hash = ?");
        $st->execute([fy_sha256($pollToken)]);
        $row = $st->fetch();
        if ($row === false || $row['user_id'] === null) { fy_json_out(['error' => 'invalid_grant'], 400); }

        // confirmer 写的是 fy_users.id → 经 links 解析 identity
        $st = $pdo->prepare(
            "SELECT identity_id FROM fy_identity_links WHERE fy_user_id = ? LIMIT 1");
        $st->execute([(int)$row['user_id']]);
        $link = $st->fetch();
        if ($link === false) { fy_json_out(['error' => 'invalid_grant'], 400); }
        $identity = Identity::findActive((int)$link['identity_id']);
        if ($identity === null) { fy_json_out(['error' => 'invalid_grant'], 400); }
        fy_json_out(self::issue($identity, $client['client_id'], '', 'qr'));
    }
}
