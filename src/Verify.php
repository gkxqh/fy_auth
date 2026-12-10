<?php
// Verify.php — 资源侧验签助手。focapi utils/token.php 与 newrepair bootstrap.php
// 接入 IdP 验签时 include 本文件：
//   $identity = Verify::identityFromBearer();   // 从 Authorization: Bearer 解析并校验
//   $claims   = Verify::claimsFromToken($jwt);  // 已拿裸 token 时
// 校验链：RS256 签名 → exp → iss → 未吊销（查 fy_oauth_access_tokens.revoked，轻量主键查询）
// 注意：验签不查用户表；业务数据（如 fy_users 行）由调用方经 fy_identity_links 自行解析。

declare(strict_types=1);

final class Verify {

    /** @return array claims 失败返回 null */
    public static function claimsFromToken(string $jwt): ?array {
        try {
            $claims = Jwt::verify($jwt, null, fy_config()['issuer']);
        } catch (JwtException $e) {
            return null;
        }
        if (!isset($claims['sub'], $claims['jti'])) { return null; }
        // 吊销检查：登出/改角色/并号后旧 access token 立即失效
        $st = fy_db()->prepare(
            "SELECT revoked FROM fy_oauth_access_tokens WHERE jti = ? LIMIT 1");
        $st->execute([(string)$claims['jti']]);
        $row = $st->fetch();
        if ($row === false || (int)$row['revoked'] === 1) { return null; }
        return $claims;
    }

    /** @return array|null 身份行（含角色） */
    /**
     * @param string[]|null $allowedAud 非空时只接受这些客户端签发的 token（跨客户端能力收口）
     * @return array|null 身份行（含角色）
     */
    public static function identityFromBearer(?array $allowedAud = null): ?array {
        $hdr = $_SERVER['HTTP_AUTHORIZATION'] ?? ($_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '');
        if (!is_string($hdr) || stripos($hdr, 'bearer ') !== 0) { return null; }
        $jwt = trim(substr($hdr, 7));
        $claims = self::claimsFromToken($jwt);
        if ($claims === null) { return null; }
        if ($allowedAud !== null && !in_array((string)($claims['aud'] ?? ''), $allowedAud, true)) { return null; }
        $st = fy_db()->prepare(
            "SELECT i.*, r.role, r.department, r.is_dept_head
             FROM fy_identity i LEFT JOIN fy_identity_role r ON r.identity_id = i.id
             WHERE i.id = ? AND i.status = 'active' LIMIT 1");
        $st->execute([(int)$claims['sub']]);
        $row = $st->fetch();
        return $row === false ? null : $row;
    }

    /**
     * 过渡期兼容：先试 IdP JWT；失败则回退识别 focapi 存量 token
     * （fy_app_tokens 30 天 / fy_users.access_token 1 小时）。
     * 用途：扫码登录 confirm——App 尚未切 IdP 前，扫码方手里是旧 token。
     * 存量 token 只映射到身份（经 fy_identity_links），不获得超出旧语义的能力。
     */
    public static function identityFromBearerOrLegacy(): ?array {
        $id = self::identityFromBearer();
        if ($id !== null) { return $id; }

        $hdr = $_SERVER['HTTP_AUTHORIZATION'] ?? ($_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '');
        if (!is_string($hdr) || stripos($hdr, 'bearer ') !== 0) { return null; }
        $token = trim(substr($hdr, 7));
        if ($token === '' || strlen($token) > 100) { return null; }

        // 路径 1：fy_app_tokens（App 30 天 token）；与 focapi qrlogin_confirm 语义对齐，要求账号 verified
        $st = fy_db()->prepare(
            "SELECT t.user_id FROM fy_app_tokens t
             JOIN fy_users u ON u.id = t.user_id AND u.status = 'verified'
             WHERE t.token = ? AND t.expires_at > NOW() LIMIT 1");
        $st->execute([$token]);
        $row = $st->fetch();
        if ($row !== false) {
            return self::identityByFyUserId((int)$row['user_id']);
        }

        // 路径 2：fy_users.access_token（小程序 1 小时 token），同样要求 verified
        $st = fy_db()->prepare(
            "SELECT u.id FROM fy_users u
             WHERE u.access_token = ? AND u.token_expiry > NOW() AND u.status = 'verified' LIMIT 1");
        $st->execute([$token]);
        $row = $st->fetch();
        if ($row !== false) {
            return self::identityByFyUserId((int)$row['id']);
        }
        return null;
    }

    /** fy_users 行 → 所属活跃身份 */
    private static function identityByFyUserId(int $fyUserId): ?array {
        $st = fy_db()->prepare(
            "SELECT i.*, r.role, r.department, r.is_dept_head
             FROM fy_identity_links l
             JOIN fy_identity i ON i.id = l.identity_id AND i.status = 'active'
             LEFT JOIN fy_identity_role r ON r.identity_id = i.id
             WHERE l.fy_user_id = ? LIMIT 1");
        $st->execute([$fyUserId]);
        $row = $st->fetch();
        return $row === false ? null : $row;
    }
}
