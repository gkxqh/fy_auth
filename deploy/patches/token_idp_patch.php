<?php
// token_idp_patch.php — focapi utils/fyauth_verify.php 的实现基准（P3 阶段随 token.php 补丁一起部署）
// 说明：focapi 与 auth 是两个站点，本文件按「复制部署」处理，不跨站点 include；
// JWT 公钥以静态 PEM 放 focapi utils/ 旁（部署脚本同步自 auth 站点 keys/jwt_public.pem）。
// 吊销检查直接查 foc 库的 fy_oauth_access_tokens（两站点同库，无需跨服务调用）。

declare(strict_types=1);

function fyauth_b64url_decode(string $str): string {
    $pad = strlen($str) % 4;
    if ($pad) { $str .= str_repeat('=', 4 - $pad); }
    return (string)base64_decode(strtr($str, '-_', '+/'), true);
}

/**
 * 验证 IdP JWT。返回 claims 数组；任何失败返回 null（调用方按 token_expired 处理）。
 * $kid 与公钥的对应关系：单密钥期直接用固定 PEM；轮换期改为 kid→PEM 表。
 */
function fyauth_verify(string $jwt, string $publicKeyPemPath, string $expectedKid, string $expectedIssuer): ?array {
    $parts = explode('.', $jwt);
    if (count($parts) !== 3) { return null; }
    [$h, $p, $s] = $parts;

    $header = json_decode(fyauth_b64url_decode($h) ?: '', true);
    if (!is_array($header) || ($header['alg'] ?? '') !== 'RS256' || ($header['kid'] ?? '') !== $expectedKid) {
        return null;
    }
    $key = openssl_pkey_get_public('file://' . $publicKeyPemPath);
    if ($key === false) { return null; }
    $sig = fyauth_b64url_decode($s);
    if ($sig === '' || openssl_verify("$h.$p", $sig, $key, OPENSSL_ALGO_SHA256) !== 1) { return null; }

    $claims = json_decode(fyauth_b64url_decode($p) ?: '', true);
    if (!is_array($claims) || !isset($claims['sub'], $claims['jti'])) { return null; }
    if (!is_int($claims['exp'] ?? null) || $claims['exp'] < time()) { return null; }
    if (($claims['iss'] ?? null) !== $expectedIssuer) { return null; }

    global $pdo;
    try {
        $st = $pdo->prepare("SELECT revoked FROM fy_oauth_access_tokens WHERE jti = ? LIMIT 1");
        $st->execute([(string)$claims['jti']]);
        $row = $st->fetch(PDO::FETCH_ASSOC);
    } catch (Throwable $e) {
        return null;
    }
    if ($row === false || (int)$row['revoked'] === 1) { return null; }
    return $claims;
}

/** identity → 主业务行；无则按绑定/手机号建行（等价旧 login/phoneregister 语义），并写 links */
function fyauth_resolve_fy_users_row(int $identityId): ?array {
    global $pdo;
    $st = $pdo->prepare(
        "SELECT l.fy_user_id FROM fy_identity_links l
         WHERE l.identity_id = ? AND l.is_primary = 1 LIMIT 1");
    $st->execute([$identityId]);
    $link = $st->fetch(PDO::FETCH_ASSOC);
    if ($link === false) { return null; }
    $st = $pdo->prepare("SELECT * FROM fy_users WHERE id = ? LIMIT 1");
    $st->execute([(int)$link['fy_user_id']]);
    return $st->fetch(PDO::FETCH_ASSOC) ?: null;
}

function fyauth_create_fy_users_row(int $identityId): array {
    global $pdo;
    $st = $pdo->prepare("SELECT * FROM fy_identity WHERE id = ? LIMIT 1");
    $st->execute([$identityId]);
    $identity = $st->fetch(PDO::FETCH_ASSOC);
    if ($identity === false) { throw new RuntimeException('identity missing'); }

    // 微信绑定优先（老用户 openid 保真）；否则合成 app_ 前缀
    $st = $pdo->prepare(
        "SELECT provider_uid FROM fy_identity_bindings
         WHERE identity_id = ? AND provider = 'wechat_mp' LIMIT 1");
    $st->execute([$identityId]);
    $b = $st->fetch(PDO::FETCH_ASSOC);
    $openid = $b !== false ? (string)$b['provider_uid'] : ('app_' . bin2hex(random_bytes(16)));

    $st = $pdo->prepare(
        "INSERT INTO fy_users (openid, role, status, phone, nickname, campus, avatar, email, email_status, immed, regtime)
         VALUES (?, 'user', 'verified', ?, ?, ?, ?, ?, ?, 1, NOW())");
    $st->execute([
        $openid,
        $identity['phone'] ?? null,
        $identity['nickname'] ?? null,
        $identity['campus'] ?? null,
        $identity['avatar'] ?? null,
        $identity['email'] ?? null,
        $identity['email_status'] ?? null,
    ]);
    $userId = (int)$pdo->lastInsertId();

    // 角色对齐（admin/technician 身份登录时业务行同步，保证 plaza/give 立即可用）
    $st = $pdo->prepare("SELECT role FROM fy_identity_role WHERE identity_id = ? LIMIT 1");
    $st->execute([$identityId]);
    $r = $st->fetch(PDO::FETCH_ASSOC);
    if ($r !== false && in_array($r['role'], ['technician', 'admin'], true)) {
        $st = $pdo->prepare("UPDATE fy_users SET role = ? WHERE id = ?");
        $st->execute([$r['role'], $userId]);
    }
    $st = $pdo->prepare(
        "INSERT IGNORE INTO fy_identity_links (fy_user_id, identity_id, is_primary, source)
         VALUES (?, ?, 1, 'login_merge')");
    $st->execute([$userId, $identityId]);
    $st = $pdo->prepare("UPDATE fy_identity SET primary_user_id = ? WHERE id = ? AND primary_user_id IS NULL");
    $st->execute([$userId, $identityId]);

    $st = $pdo->prepare("SELECT * FROM fy_users WHERE id = ? LIMIT 1");
    $st->execute([$userId]);
    return $st->fetch(PDO::FETCH_ASSOC) ?: throw new RuntimeException('fy_users row missing');
}
