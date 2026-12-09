-- fy_auth 006：存量已验证邮箱 → email 绑定迁移（邮箱登录的前置数据）
-- 范围：fy_users 里 email_status='verified' 且账号 verified 的行，经 is_primary 链接落到对应身份。
-- 规则：INSERT IGNORE + uk(provider,provider_uid) 兜底；同邮箱多身份时先到先得（评审已记录该取舍）。
-- 执行方式：
--   docker exec -i mysql mysql --default-character-set=utf8mb4 -ufoc -p'<密码>' foc < 006_email_bindings.sql
SET NAMES utf8mb4;

INSERT IGNORE INTO fy_identity_bindings (identity_id, provider, provider_uid)
SELECT l.identity_id, 'email', LOWER(TRIM(u.email))
FROM fy_users u
JOIN fy_identity_links l ON l.fy_user_id = u.id AND l.is_primary = 1
JOIN fy_identity i ON i.id = l.identity_id AND i.status = 'active'
WHERE u.email IS NOT NULL AND u.email <> ''
  AND u.email_status = 'verified' AND u.status = 'verified';

-- 身份 email 列为空的，用绑定值回填并标记 verified
UPDATE fy_identity i
JOIN fy_identity_bindings b ON b.identity_id = i.id AND b.provider = 'email'
SET i.email = b.provider_uid, i.email_status = 'verified'
WHERE (i.email IS NULL OR i.email = '');

-- 校验（人工核对）：
-- SELECT COUNT(*) FROM fy_identity_bindings WHERE provider='email';   -- 期望 ≈ 已验证邮箱数（去重后）
-- SELECT COUNT(*) FROM fy_identity WHERE email_status='verified';     -- 同步过的身份数
