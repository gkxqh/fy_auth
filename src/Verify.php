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
    public static function identityFromBearer(): ?array {
        $hdr = $_SERVER['HTTP_AUTHORIZATION'] ?? ($_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '');
        if (!is_string($hdr) || stripos($hdr, 'bearer ') !== 0) { return null; }
        $jwt = trim(substr($hdr, 7));
        $claims = self::claimsFromToken($jwt);
        if ($claims === null) { return null; }
        $st = fy_db()->prepare(
            "SELECT i.*, r.role, r.department, r.is_dept_head
             FROM fy_identity i LEFT JOIN fy_identity_role r ON r.identity_id = i.id
             WHERE i.id = ? AND i.status = 'active' LIMIT 1");
        $st->execute([(int)$claims['sub']]);
        $row = $st->fetch();
        return $row === false ? null : $row;
    }
}
