<?php
// QrLogin.php — 扫码登录（IdP 版）。二维码内容保持 "[fylogin];session_id" 不变，
// 存量 App 的 QrLoginCodec / ScanGivePage 无需改动；差异仅在确认与消费侧：
//   - confirm 鉴权改为 IdP Bearer JWT（过渡期亦可接受旧 fy_app_tokens，由 focapi 代发场景）
//   - poll 侧由 token 端点 grant=fy_qr 直接签发 IdP 令牌（本类只做状态查询）
// 会话表复用 fy_qr_login_sessions（结构不变）；confirmer user_id 写主业务行 id，
// 消费时经 fy_identity_links 解析 identity。

declare(strict_types=1);

final class QrLogin {

    /** POST route=qr/create —— 免鉴权，每 IP 每分钟 10 次 */
    public static function create(): void {
        $pdo = fy_db();
        $ip = fy_client_ip();
        $body = fy_json_body();
        $platform = isset($body['platform']) && is_string($body['platform']) ? substr($body['platform'], 0, 64) : '';

        $st = $pdo->prepare(
            "SELECT COUNT(*) FROM fy_qr_login_sessions
             WHERE requester_ip = ? AND created_at > DATE_SUB(NOW(), INTERVAL 1 MINUTE)");
        $st->execute([$ip]);
        if ((int)$st->fetchColumn() >= 10) {
            fy_json_out(['success' => false, 'status' => 'rate_limited'], 429);
        }
        $st = $pdo->prepare("DELETE FROM fy_qr_login_sessions WHERE expires_at < DATE_SUB(NOW(), INTERVAL 1 DAY)");
        $st->execute();

        $sessionId = fy_sha256(random_bytes(32));
        $pollToken = fy_sha256(random_bytes(32));
        $st = $pdo->prepare(
            "INSERT INTO fy_qr_login_sessions (session_id, poll_token_hash, status, requester_ip, requester_platform, created_at, expires_at)
             VALUES (?, ?, 'pending', ?, ?, NOW(), DATE_ADD(NOW(), INTERVAL 120 SECOND))");
        $st->execute([$sessionId, fy_sha256($pollToken), $ip, $platform]);

        fy_json_out(['success' => true, 'session_id' => $sessionId, 'poll_token' => $pollToken, 'expires_in' => 120]);
    }

    /** POST route=qr/confirm —— 需 Bearer（IdP JWT；过渡期兼容 focapi 存量 token）；mode=scan/confirm/cancel */
    public static function confirm(): void {
        $identity = Verify::identityFromBearerOrLegacy();
        if ($identity === null) { fy_json_out(['success' => false, 'status' => 'unauthorized'], 401); }

        $body = fy_json_body();
        $sessionId = isset($body['session_id']) && is_string($body['session_id']) ? $body['session_id'] : '';
        $mode = isset($body['mode']) && is_string($body['mode']) ? $body['mode'] : 'confirm';
        if (!preg_match('/^[0-9a-f]{64}$/', $sessionId) || !in_array($mode, ['scan', 'confirm', 'cancel'], true)) {
            fy_json_out(['success' => false, 'status' => 'invalid_params'], 400);
        }

        $pdo = fy_db();
        $st = $pdo->prepare(
            "SELECT status, (expires_at <= NOW()) AS expired, requester_ip, requester_platform
             FROM fy_qr_login_sessions WHERE session_id = ?");
        $st->execute([$sessionId]);
        $row = $st->fetch();
        if ($row === false) { fy_json_out(['success' => false, 'status' => 'session_not_found'], 400); }
        if ($row['status'] !== 'pending' || (int)$row['expired'] === 1) {
            fy_json_out(['success' => false, 'status' => 'session_' . ($row['status'] === 'pending' ? 'expired' : $row['status'])], 400);
        }

        if ($mode === 'scan') {
            $st = $pdo->prepare(
                "UPDATE fy_qr_login_sessions SET scanned_at = NOW(), confirmer_ip = ?
                 WHERE session_id = ? AND status = 'pending' AND scanned_at IS NULL");
            $st->execute([fy_client_ip(), $sessionId]);
            fy_json_out(['success' => true, 'requester_platform' => $row['requester_platform'], 'requester_ip' => self::maskIp((string)$row['requester_ip'])]);
        }
        if ($mode === 'cancel') {
            $st = $pdo->prepare(
                "UPDATE fy_qr_login_sessions SET status = 'cancelled' WHERE session_id = ? AND status = 'pending'");
            $st->execute([$sessionId]);
            fy_json_out(['success' => true, 'status' => 'cancelled']);
        }

        // confirm：原子绑定；user_id 写主业务行（过渡期兼容旧 poll 通道）
        $primaryUserId = $identity['primary_user_id'] ?? null;
        if ($primaryUserId === null) {
            $st = $pdo->prepare("SELECT fy_user_id FROM fy_identity_links WHERE identity_id = ? AND is_primary = 1 LIMIT 1");
            $st->execute([$identity['id']]);
            $l = $st->fetch();
            $primaryUserId = $l === false ? null : $l['fy_user_id'];
        }
        if ($primaryUserId === null) { fy_json_out(['success' => false, 'status' => 'account_unavailable'], 400); }

        // 确认时顺延 expires_at 至确认后 5 分钟：双消费端（fy_qr grant / qr/verify）
        // 的窗口口径与"confirmed 后 5 分钟"严格一致
        $st = $pdo->prepare(
            "UPDATE fy_qr_login_sessions SET status = 'confirmed', user_id = ?, confirmer_ip = ?, confirmed_at = NOW(),
                expires_at = DATE_ADD(NOW(), INTERVAL 5 MINUTE)
             WHERE session_id = ? AND status = 'pending'");
        $st->execute([(int)$primaryUserId, fy_client_ip(), $sessionId]);
        if ($st->rowCount() !== 1) { fy_json_out(['success' => false, 'status' => 'session_used'], 400); }
        fy_json_out(['success' => true, 'status' => 'confirmed']);
    }

    /**
     * POST route=qr/verify —— Web 登录页专用：confirmed 会话 → 原子消费 → 种 OIDC 会话 cookie。
     * 与 token 端点 fy_qr grant 同一消费语义（confirmed + 5 分钟内），仅供本站 JS 调用；
     * App 仍走 fy_qr grant 换令牌，互不冲突。
     */
    public static function verifySession(): void {
        $body = fy_json_body();
        $pollToken = isset($body['poll_token']) && is_string($body['poll_token']) ? $body['poll_token'] : '';
        if (!preg_match('/^[0-9a-f]{64}$/', $pollToken)) { fy_json_out(['success' => false, 'status' => 'invalid_params'], 400); }

        $pdo = fy_db();
        $st = $pdo->prepare(
            "UPDATE fy_qr_login_sessions SET consumed_at = NOW(), status = 'consumed'
             WHERE poll_token_hash = ? AND status = 'confirmed'
               AND expires_at > NOW() AND confirmed_at > DATE_SUB(NOW(), INTERVAL 5 MINUTE)");
        $st->execute([fy_sha256($pollToken)]);
        if ($st->rowCount() !== 1) {
            fy_json_out(['success' => false, 'status' => 'expired'], 400);
        }
        $st = $pdo->prepare("SELECT user_id FROM fy_qr_login_sessions WHERE poll_token_hash = ?");
        $st->execute([fy_sha256($pollToken)]);
        $row = $st->fetch();
        if ($row === false || $row['user_id'] === null) { fy_json_out(['success' => false, 'status' => 'expired'], 400); }

        $st = $pdo->prepare("SELECT identity_id FROM fy_identity_links WHERE fy_user_id = ? LIMIT 1");
        $st->execute([(int)$row['user_id']]);
        $link = $st->fetch();
        if ($link === false) { fy_json_out(['success' => false, 'status' => 'account_unavailable'], 400); }
        $identity = Identity::findActive((int)$link['identity_id']);
        if ($identity === null) { fy_json_out(['success' => false, 'status' => 'account_unavailable'], 400); }

        Authorize::createSession($identity, 'qr');
        fy_json_out(['success' => true, 'status' => 'logged_in', 'sub' => (string)$identity['id']]);
    }

    /** POST route=qr/poll —— 免鉴权，凭 poll_token；confirmed 状态由出码方持 poll_token 去 token 端点消费 */
    public static function poll(): void {
        $body = fy_json_body();
        $pollToken = isset($body['poll_token']) && is_string($body['poll_token']) ? $body['poll_token'] : '';
        if (!preg_match('/^[0-9a-f]{64}$/', $pollToken)) { fy_json_out(['success' => false, 'status' => 'invalid_params'], 400); }
        $st = fy_db()->prepare(
            "SELECT IF(status='pending' AND expires_at<=NOW(),'expired',status) AS status
             FROM fy_qr_login_sessions WHERE poll_token_hash = ? LIMIT 1");
        $st->execute([fy_sha256($pollToken)]);
        $row = $st->fetch();
        if ($row === false) { fy_json_out(['success' => false, 'status' => 'session_not_found'], 400); }
        fy_json_out(['success' => true, 'status' => $row['status']]);
    }

    private static function maskIp(string $ip): string {
        $parts = explode('.', $ip);
        if (count($parts) === 4) { return $parts[0] . '.' . $parts[1] . '.*.*'; }
        return substr($ip, 0, 8) . '****';
    }
}
