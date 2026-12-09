SET NAMES utf8mb4;
-- fy_auth 002：从 fy_users 种子迁移到 fy_identity（只读 fy_users，写入新表）
-- 前置：001 已执行；全库已备份（/opt/feiyang-auth-backups/）。
-- 执行：docker exec -i mysql mysql -ufoc -p'<密码>' foc < 002_seed_from_fy_users.sql
-- 幂等性：可重复执行。已迁移的行（fy_identity_links 已存在）自动跳过。
-- 重复手机号（审计基线：19 组）：每组取一行为主行（verified+immed 优先，其次最近活跃），
--   其余行链接到同一 identity；旧行 token 在过渡期经 links 表解析到主行，业务数据不受影响。

-- 主行选择 + 建身份（有手机号的行）
INSERT INTO fy_identity (phone, nickname, campus, avatar, email, email_status, primary_user_id)
SELECT u.phone, u.nickname, u.campus, u.avatar, u.email, u.email_status, u.id
FROM fy_users u
JOIN (
    SELECT id FROM (
        SELECT id, phone,
               ROW_NUMBER() OVER (PARTITION BY phone ORDER BY
                   (status = 'verified' AND immed = 1) DESC,
                   last_time DESC, regtime DESC, id DESC) AS rn
        FROM fy_users
        WHERE phone IS NOT NULL AND phone <> ''
    ) ranked WHERE rn = 1
) pick ON pick.id = u.id
WHERE u.phone IS NOT NULL AND u.phone <> ''
  AND u.id NOT IN (SELECT fy_user_id FROM fy_identity_links);

-- 角色（与 fy_users.role 对齐；管理员 11 人 / 技术员 287 人按此继承）
INSERT INTO fy_identity_role (identity_id, role, department, is_dept_head)
SELECT i.id, u.role, '无', 0
FROM fy_identity i
JOIN fy_users u ON u.id = i.primary_user_id
LEFT JOIN fy_identity_role r ON r.identity_id = i.id
WHERE r.identity_id IS NULL;

-- 全部同号行（含非主行）链接到 identity
INSERT IGNORE INTO fy_identity_links (fy_user_id, identity_id, is_primary, source)
SELECT u.id, i.id, (u.id = i.primary_user_id), 'seed_phone'
FROM fy_users u
JOIN fy_identity i ON i.phone = u.phone
WHERE u.phone IS NOT NULL AND u.phone <> '';

-- 主行的微信 openid 绑定（app_ 前缀为 App 合成号，不是微信身份）
INSERT IGNORE INTO fy_identity_bindings (identity_id, provider, provider_uid)
SELECT i.id, 'wechat_mp', u.openid
FROM fy_identity i
JOIN fy_users u ON u.id = i.primary_user_id
WHERE u.openid IS NOT NULL AND u.openid <> '' AND u.openid NOT LIKE 'app\\_%';

-- 无手机号但有微信 openid 的行（小程序老用户，约 1400+ 行）：建无手机号身份
INSERT INTO fy_identity (nickname, campus, avatar, email, email_status, primary_user_id)
SELECT u.nickname, u.campus, u.avatar, u.email, u.email_status, u.id
FROM fy_users u
WHERE (u.phone IS NULL OR u.phone = '')
  AND u.openid IS NOT NULL AND u.openid <> '' AND u.openid NOT LIKE 'app\\_%'
  AND u.id NOT IN (SELECT fy_user_id FROM fy_identity_links)
  AND u.id IN (
      SELECT MIN(id) FROM fy_users
      WHERE (phone IS NULL OR phone = '')
        AND openid IS NOT NULL AND openid <> '' AND openid NOT LIKE 'app\\_%'
      GROUP BY openid
  );

INSERT IGNORE INTO fy_identity_bindings (identity_id, provider, provider_uid)
SELECT i.id, 'wechat_mp', u.openid
FROM fy_identity i
JOIN fy_users u ON u.id = i.primary_user_id
WHERE (u.phone IS NULL OR u.phone = '')
  AND u.openid IS NOT NULL AND u.openid <> '' AND u.openid NOT LIKE 'app\\_%';

INSERT IGNORE INTO fy_identity_links (fy_user_id, identity_id, is_primary, source)
SELECT u.id, i.id, (u.id = i.primary_user_id), 'seed_wechat'
FROM fy_users u
JOIN fy_identity_bindings b ON b.provider = 'wechat_mp' AND b.provider_uid = u.openid
JOIN fy_identity i ON i.id = b.identity_id
WHERE (u.phone IS NULL OR u.phone = '')
  AND u.openid IS NOT NULL AND u.openid <> '' AND u.openid NOT LIKE 'app\\_%';

-- 无角色记录的补默认 user
INSERT IGNORE INTO fy_identity_role (identity_id, role, department, is_dept_head)
SELECT i.id, 'user', '无', 0
FROM fy_identity i
LEFT JOIN fy_identity_role r ON r.identity_id = i.id
WHERE r.identity_id IS NULL;

-- 校验输出（人工核对）：
--   SELECT COUNT(*) FROM fy_identity;                       -- 期望 ≈ 去重手机号数 + 微信独立行
--   SELECT COUNT(*) FROM fy_identity_links;                 -- 期望 = 11115（全量行都有归属）
--   SELECT COUNT(*) FROM fy_identity WHERE phone IS NULL;   -- 仅微信无号身份
--   SELECT COUNT(*) FROM fy_identity_bindings WHERE provider='wechat_mp'; -- ≈ 11074 去重后
-- 未链接残留检查（应为 0）：
--   SELECT COUNT(*) FROM fy_users u LEFT JOIN fy_identity_links l ON l.fy_user_id=u.id WHERE l.fy_user_id IS NULL;
