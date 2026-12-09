<?php
// Identity.php — 统一身份仓储：查找/创建/绑定/并号/角色
// 并号锚点 = 手机号。所有写入保持与存量表的因果一致：
//   - 永远不修改 fy_users 存量行；links 表记录行→身份归属
//   - merge 时保留一方 identity，另一方置 disabled 并把 bindings/links/role 迁走

declare(strict_types=1);

final class Identity {

    /** 按手机号取身份（含角色行），无则 null */
    public static function findByPhone(string $phone): ?array {
        $st = fy_db()->prepare(
            "SELECT i.*, r.role, r.department, r.is_dept_head
             FROM fy_identity i LEFT JOIN fy_identity_role r ON r.identity_id = i.id
             WHERE i.phone = ? AND i.status = 'active' LIMIT 1");
        $st->execute([$phone]);
        $row = $st->fetch();
        return $row === false ? null : $row;
    }

    /** 按 id 取身份 */
    public static function find(int $id): ?array {
        $st = fy_db()->prepare(
            "SELECT i.*, r.role, r.department, r.is_dept_head
             FROM fy_identity i LEFT JOIN fy_identity_role r ON r.identity_id = i.id
             WHERE i.id = ? LIMIT 1");
        $st->execute([$id]);
        $row = $st->fetch();
        return $row === false ? null : $row;
    }

    /** 按外部身份绑定取（provider + uid） */
    public static function findByBinding(string $provider, string $uid): ?array {
        $st = fy_db()->prepare(
            "SELECT i.*, r.role, r.department, r.is_dept_head, b.provider_uid
             FROM fy_identity_bindings b
             JOIN fy_identity i ON i.id = b.identity_id AND i.status = 'active'
             LEFT JOIN fy_identity_role r ON r.identity_id = i.id
             WHERE b.provider = ? AND b.provider_uid = ? LIMIT 1");
        $st->execute([$provider, $uid]);
        $row = $st->fetch();
        return $row === false ? null : $row;
    }

    /**
     * 建 identity。$profile 键：phone/nickname/campus/avatar/email/email_status
     * 返回 identity_id。
     */
    public static function create(array $profile): int {
        $st = fy_db()->prepare(
            "INSERT INTO fy_identity (phone, nickname, campus, avatar, email, email_status)
             VALUES (?, ?, ?, ?, ?, ?)");
        $st->execute([
            $profile['phone'] ?? null,
            $profile['nickname'] ?? null,
            $profile['campus'] ?? null,
            $profile['avatar'] ?? null,
            $profile['email'] ?? null,
            $profile['email_status'] ?? null,
        ]);
        $id = (int)fy_db()->lastInsertId();
        $st2 = fy_db()->prepare(
            "INSERT IGNORE INTO fy_identity_role (identity_id, role, department, is_dept_head)
             VALUES (?, 'user', '无', 0)");
        $st2->execute([$id]);
        return $id;
    }

    public static function bind(int $identityId, string $provider, string $uid): bool {
        $st = fy_db()->prepare(
            "INSERT IGNORE INTO fy_identity_bindings (identity_id, provider, provider_uid)
             VALUES (?, ?, ?)");
        $st->execute([$identityId, $provider, $uid]);
        return $st->rowCount() > 0;
    }

    /** 补齐/更新资料字段（仅白名单键） */
    public static function updateProfile(int $id, array $fields): void {
        $allowed = ['nickname', 'campus', 'avatar', 'email', 'email_status'];
        $sets = [];
        $vals = [];
        foreach ($allowed as $key) {
            if (array_key_exists($key, $fields)) { $sets[] = "$key = ?"; $vals[] = $fields[$key]; }
        }
        if (!$sets) { return; }
        $vals[] = $id;
        $st = fy_db()->prepare("UPDATE fy_identity SET " . implode(', ', $sets) . " WHERE id = ?");
        $st->execute($vals);
    }

    /**
     * 给 identity 设手机号（绑手机号/注册）。若手机号已被其他 identity 占用 → 并号。
     * 返回存活的 identity_id（可能是原 identity，也可能是吸收方）。
     */
    public static function setPhoneMerge(int $identityId, string $phone): int {
        $other = self::findByPhone($phone);
        if ($other === null) {
            $st = fy_db()->prepare("UPDATE fy_identity SET phone = ? WHERE id = ?");
            $st->execute([$phone, $identityId]);
            return $identityId;
        }
        if ((int)$other['id'] === $identityId) {
            return $identityId;
        }
        return self::merge($identityId, (int)$other['id']);
    }

    /**
     * 并号：把 $from 并入 $to（$to 为手机号持有者，信息通常更完整）。
     * 策略：bindings 全部迁到 $to；links 迁移并把 $to 的 primary 行保持不变；
     * 角色取两方中更高权限（admin > technician > user），部长/部门以非空为准；
     * $from 置 disabled、phone 清空。
     */
    public static function merge(int $fromId, int $toId): int {
        $pdo = fy_db();
        $from = self::find($fromId);
        $to = self::find($toId);
        if ($from === null || $to === null) { throw new RuntimeException('identity missing'); }

        $st = $pdo->prepare("UPDATE fy_identity_bindings SET identity_id = ? WHERE identity_id = ?");
        $st->execute([$toId, $fromId]);

        $st = $pdo->prepare(
            "UPDATE fy_identity_links SET identity_id = ?, is_primary = 0
             WHERE identity_id = ? AND is_primary = 0");
        $st->execute([$toId, $fromId]);
        // from 的主业务行若比 to 的更可用（verified/immed），交换 primary —— 由调用方在业务侧校验后决定，
        // IdP 层保守起见仅当 to 无主行时才接管：
        $st = $pdo->prepare(
            "UPDATE fy_identity_links l JOIN fy_identity i ON i.id = l.identity_id
             SET l.is_primary = 1, i.primary_user_id = l.fy_user_id
             WHERE l.identity_id = ? AND l.fy_user_id = (
                 SELECT fy_user_id FROM fy_identity_links WHERE identity_id = ? AND is_primary = 1 LIMIT 1
             ) AND (SELECT primary_user_id FROM fy_identity WHERE id = ?) IS NULL");
        $st->execute([$toId, $fromId, $toId]);

        // 角色合并：高权限优先
        $rank = ['user' => 0, 'technician' => 1, 'admin' => 2];
        $newRole = ($rank[$from['role'] ?? 'user'] >= $rank[$to['role'] ?? 'user'])
            ? ($from['role'] ?? 'user') : ($to['role'] ?? 'user');
        $newDept = (($to['department'] ?? '无') !== '无') ? $to['department'] : ($from['department'] ?? '无');
        $newHead = ((int)($to['is_dept_head'] ?? 0) === 1) || ((int)($from['is_dept_head'] ?? 0) === 1) ? 1 : 0;
        $st = $pdo->prepare(
            "INSERT INTO fy_identity_role (identity_id, role, department, is_dept_head)
             VALUES (?, ?, ?, ?)
             ON DUPLICATE KEY UPDATE role = VALUES(role), department = VALUES(department), is_dept_head = VALUES(is_dept_head)");
        $st->execute([$toId, $newRole, $newDept, $newHead]);

        // 资料补齐：to 缺的字段用 from 的
        $patch = [];
        foreach (['nickname', 'campus', 'avatar', 'email'] as $f) {
            if (empty($to[$f]) && !empty($from[$f])) { $patch[$f] = $from[$f]; }
        }
        self::updateProfile($toId, $patch);

        // from 退役
        $st = $pdo->prepare("UPDATE fy_identity SET status = 'disabled', phone = NULL WHERE id = ?");
        $st->execute([$fromId]);
        return $toId;
    }

    /** 身份吊销全部会话/令牌（改角色、并号、登出全部设备时用） */
    public static function revokeAll(int $identityId): void {
        $st = fy_db()->prepare(
            "UPDATE fy_oauth_access_tokens SET revoked = 1 WHERE identity_id = ? AND revoked = 0");
        $st->execute([$identityId]);
        $st = fy_db()->prepare(
            "UPDATE fy_oauth_refresh_tokens SET revoked = 1 WHERE identity_id = ? AND revoked = 0");
        $st->execute([$identityId]);
        $st = fy_db()->prepare("DELETE FROM fy_oidc_sessions WHERE identity_id = ?");
        $st->execute([$identityId]);
    }
}
