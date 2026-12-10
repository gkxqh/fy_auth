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

    /** 按手机号取任意状态身份（管理页审计用：并号退役后仍可追溯） */
    public static function findByPhoneAny(string $phone): ?array {
        $st = fy_db()->prepare(
            "SELECT i.*, r.role, r.department, r.is_dept_head
             FROM fy_identity i LEFT JOIN fy_identity_role r ON r.identity_id = i.id
             WHERE i.phone = ? ORDER BY (i.status='active') DESC, i.id DESC LIMIT 1");
        $st->execute([$phone]);
        $row = $st->fetch();
        return $row === false ? null : $row;
    }

    /** 按 id 取身份（不过滤状态；令牌签发前必须再查 status） */
    public static function find(int $id): ?array {
        $st = fy_db()->prepare(
            "SELECT i.*, r.role, r.department, r.is_dept_head
             FROM fy_identity i LEFT JOIN fy_identity_role r ON r.identity_id = i.id
             WHERE i.id = ? LIMIT 1");
        $st->execute([$id]);
        $row = $st->fetch();
        return $row === false ? null : $row;
    }

    /** 按 id 取活跃身份（令牌签发/授权统一走这里，杜绝 disabled 身份续期） */
    public static function findActive(int $id): ?array {
        $row = self::find($id);
        if ($row === null || ($row['status'] ?? '') !== 'active') { return null; }
        return $row;
    }

    /**
     * 邮箱可绑定预检（emailBind 在消费验证码前调用，避免占用场景烧码）。
     * 返回 true / 'email_taken' / 'invalid'。
     */
    public static function emailAvailable(string $email, int $selfId): bool|string {
        $email = strtolower(trim($email));
        if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($email) > 128) {
            return 'invalid';
        }
        $st = fy_db()->prepare(
            "SELECT b.identity_id, i.status FROM fy_identity_bindings b
             JOIN fy_identity i ON i.id = b.identity_id
             WHERE b.provider = 'email' AND b.provider_uid = ? LIMIT 1");
        $st->execute([$email]);
        $row = $st->fetch();
        if ($row !== false && (int)$row['identity_id'] !== $selfId && ($row['status'] ?? '') === 'active') {
            return 'email_taken';
        }
        return true;
    }

    /**
     * 绑定邮箱（唯一性走 fy_identity_bindings(provider='email') 约束）。
     * $verified=true 时置 email_status='verified'（验证码绑定成功后调用）。
     * 返回 ['ok'=>true] 或 ['ok'=>false,'reason'=>'email_taken'|'invalid']。
     * 成功时同步 identity.email 资料字段。
     */
    public static function setEmail(int $identityId, string $email, bool $verified = false): array {
        $email = strtolower(trim($email));
        if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($email) > 128) {
            return ['ok' => false, 'reason' => 'invalid'];
        }
        $pdo = fy_db();
        $st = $pdo->prepare(
            "SELECT b.identity_id, i.status FROM fy_identity_bindings b
             JOIN fy_identity i ON i.id = b.identity_id
             WHERE b.provider = 'email' AND b.provider_uid = ? LIMIT 1");
        $st->execute([$email]);
        $row = $st->fetch();
        if ($row !== false && (int)$row['identity_id'] !== $identityId) {
            // 已被占用：仅当占用方是 disabled 的残留绑定时允许回收迁移
            if (($row['status'] ?? '') === 'active') { return ['ok' => false, 'reason' => 'email_taken']; }
            $st = $pdo->prepare(
                "UPDATE fy_identity_bindings SET identity_id = ? WHERE provider='email' AND provider_uid = ?");
            $st->execute([$identityId, $email]);
        } elseif ($row === false) {
            $st = $pdo->prepare(
                "INSERT IGNORE INTO fy_identity_bindings (identity_id, provider, provider_uid) VALUES (?, 'email', ?)");
            $st->execute([$identityId, $email]);
            if ($st->rowCount() === 0) { return ['ok' => false, 'reason' => 'email_taken']; }
        }
        $st = $pdo->prepare(
            "UPDATE fy_identity SET email = ?, email_status = IF(?, 'verified', email_status) WHERE id = ?");
        $st->execute([$email, $verified ? 1 : 0, $identityId]);
        return ['ok' => true];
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

    /**
     * 登记学号（全局唯一）。返回 true / 'student_no_taken' / 'invalid'。
     * 学号同时作为门户认领锚点与远期找回密码验证因子，仅本人可在账号中心设置。
     */
    public static function setStudentNo(int $identityId, string $studentNo): bool|string {
        $studentNo = trim($studentNo);
        if (!preg_match('/^[0-9]{10,13}$/', $studentNo)) { return 'invalid'; }
        $pdo = fy_db();
        $st = $pdo->prepare("SELECT identity_id FROM fy_identity WHERE student_no = ? LIMIT 1");
        $st->execute([$studentNo]);
        $row = $st->fetch(PDO::FETCH_ASSOC);
        if ($row !== false && (int)$row['identity_id'] !== $identityId) { return 'student_no_taken'; }
        try {
            $st = $pdo->prepare("UPDATE fy_identity SET student_no = ? WHERE id = ?");
            $st->execute([$studentNo, $identityId]);
        } catch (PDOException $e) {
            // check-then-update 竞态兜底：并发抢号撞 uk_student_no（SQLSTATE 23000）
            if (($e->getCode() ?? '') === '23000') { return 'student_no_taken'; }
            throw $e;
        }
        return true;
    }

    /** 清空学号（改为空即清除） */
    public static function clearStudentNo(int $identityId): true {
        $st = fy_db()->prepare("UPDATE fy_identity SET student_no = NULL WHERE id = ?");
        $st->execute([$identityId]);
        return true;
    }

    /** 补齐/更新资料字段（仅白名单键；email/student_no 有各自的唯一入口） */
    public static function updateProfile(int $id, array $fields): void {
        $allowed = ['nickname', 'campus', 'avatar'];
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
     * 技术员接单设置：与云上飞扬 App/小程序共用 fy_users 字段。
     * 只写主业务行的白名单字段；调用方必须先校验 identity.role ∈ {technician,admin}。
     */
    public static function updateTechSettings(int $identityId, array $fields): bool {
        $st = fy_db()->prepare(
            "SELECT fy_user_id FROM fy_identity_links WHERE identity_id = ? AND is_primary = 1 LIMIT 1");
        $st->execute([$identityId]);
        $userId = (int)$st->fetchColumn();
        if ($userId <= 0) { return false; }

        $sets = [];
        $vals = [];
        if (array_key_exists('wants', $fields)) {
            $wants = strtolower(trim((string)$fields['wants']));
            if (!in_array($wants, ['a', 'b', 'c', 'd', 'e'], true)) { return false; }
            $sets[] = 'wants = ?'; $vals[] = $wants;
        }
        if (array_key_exists('canDuo', $fields)) {
            $sets[] = 'canDuo = ?'; $vals[] = !empty($fields['canDuo']) ? 1 : 0;
        }
        if (array_key_exists('max_concurrent', $fields)) {
            $max = (int)$fields['max_concurrent'];
            if ($max < 1 || $max > 10) { return false; }
            $sets[] = 'max_concurrent = ?'; $vals[] = $max;
        }
        if (!$sets) { return true; }
        $vals[] = $userId;
        $st = fy_db()->prepare("UPDATE fy_users SET " . implode(', ', $sets) . " WHERE id = ?");
        return $st->execute($vals);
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
     * 并号：把 $from 并入 $to（$to 为手机号持有者）。
     * 步骤：①bindings 全迁；②links 全迁（保留 is_primary 标记）；
     * ③主行归一：to 已有主行→全部降为非主；to 无主行且 from 有→from 的主行升级为 to 的主行；
     * ④角色取高权限、部门/部长以非空为准；⑤资料补齐；⑥吊销双方全部令牌并退役 from。
     * 注意：吊销必须覆盖双方——to 的旧令牌里 claims 可能低于合并后的角色，重登以刷新。
     */
    public static function merge(int $fromId, int $toId): int {
        if ($fromId === $toId) { return $toId; }   // 防御纵深：自并无操作
        $pdo = fy_db();
        $from = self::find($fromId);
        $to = self::find($toId);
        if ($from === null || $to === null) { throw new RuntimeException('identity missing'); }
        if (($from['status'] ?? '') === 'disabled') { return $toId; }   // 已退役身份并入=无操作

        // 全程事务：中断/异常回滚，杜绝"bindings 已迁而 links 未迁"的半迁移态
        $pdo->beginTransaction();
        try {
            // ① bindings 全迁（uk(provider,uid) 下 from 的绑定键不会与 to 重复：同一 uid 只可能属于一个身份）
            $st = $pdo->prepare("UPDATE fy_identity_bindings SET identity_id = ? WHERE identity_id = ?");
            $st->execute([$toId, $fromId]);

            // ② links 全迁（fy_user_id 为 PK，from/to 的链接行天然不重叠）
            $st = $pdo->prepare("UPDATE fy_identity_links SET identity_id = ? WHERE identity_id = ?");
            $st->execute([$toId, $fromId]);

            // ③ 主行归一
            if (!empty($to['primary_user_id'])) {
                // to 已有主行：把迁移过来的所有链接降为非主，并保证主行标记与 primary_user_id 一致
                $st = $pdo->prepare(
                    "UPDATE fy_identity_links SET is_primary = 0
                     WHERE identity_id = ? AND fy_user_id <> ?");
                $st->execute([$toId, (int)$to['primary_user_id']]);
                $st = $pdo->prepare(
                    "UPDATE fy_identity_links SET is_primary = 1
                     WHERE identity_id = ? AND fy_user_id = ?");
                $st->execute([$toId, (int)$to['primary_user_id']]);
            } else {
                // to 无主行：优先接管 from 的主链接行（已迁到 to 名下且保留 is_primary=1）
                $st = $pdo->prepare(
                    "SELECT fy_user_id FROM fy_identity_links
                     WHERE identity_id = ? AND is_primary = 1 LIMIT 1");
                $st->execute([$toId]);
                $row = $st->fetch();
                $primary = $row === false ? null : $row['fy_user_id'];
                // 兜底：from 声称有主行但无主链接（理论不可达）——仅当该行确实链接在 to 名下才接管
                if ($primary === null && !empty($from['primary_user_id'])) {
                    $st = $pdo->prepare(
                        "SELECT 1 FROM fy_identity_links
                         WHERE identity_id = ? AND fy_user_id = ? LIMIT 1");
                    $st->execute([$toId, (int)$from['primary_user_id']]);
                    if ($st->fetch() !== false) { $primary = (int)$from['primary_user_id']; }
                }
                if ($primary !== null) {
                    $st = $pdo->prepare(
                        "UPDATE fy_identity SET primary_user_id = ? WHERE id = ? AND primary_user_id IS NULL");
                    $st->execute([(int)$primary, $toId]);
                }
            }

            // ④ 角色合并：高权限优先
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

            // ⑤ 资料补齐：to 缺的字段用 from 的
            $patch = [];
            foreach (['nickname', 'campus', 'avatar'] as $f) {
                if (empty($to[$f]) && !empty($from[$f])) { $patch[$f] = $from[$f]; }
            }
            self::updateProfile($toId, $patch);

            // ⑥ 吊销双方令牌/会话（角色与身份变更立即生效），退役 from
            self::revokeAll($fromId);
            self::revokeAll($toId);
            $st = $pdo->prepare("UPDATE fy_identity SET status = 'disabled', phone = NULL WHERE id = ?");
            $st->execute([$fromId]);

            $pdo->commit();
        } catch (Throwable $e) {
            if ($pdo->inTransaction()) { $pdo->rollBack(); }
            throw $e;
        }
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
