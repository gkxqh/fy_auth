-- fy_auth 006：存量已验证邮箱 → email 绑定迁移（v2，按评审意见重写）
-- 语义对齐 focapi emailAuthLoginUser：email_status='verified' AND status='verified' AND immed=1，
-- 排除 admin（fy_users.role='admin' 或 openid 已在 fy_admins）——不为邮箱开管理员通道。
-- 另过滤：邮箱格式非法（线上 82% 存量 email 是垃圾值如 '0'、纯QQ号）；同邮箱对应多个 active 身份的
-- 歧义行（先到先得会把技师邮箱绑错人，focapi 对此直接拒绝）。
-- 执行方式：
--   docker exec -i mysql mysql --default-character-set=utf8mb4 -ufoc -p'<密码>' foc < 006_email_bindings.sql
SET NAMES utf8mb4;

-- ── 审计输出 1：因 admin 身份被排除的行（均不迁移，人工确认） ──
SELECT l.identity_id, u.id AS fy_user_id, LOWER(TRIM(u.email)) AS mail, u.role
FROM fy_users u
JOIN fy_identity_links l ON l.fy_user_id = u.id AND l.is_primary = 1
JOIN fy_identity i ON i.id = l.identity_id AND i.status = 'active'
WHERE u.email IS NOT NULL AND u.email <> ''
  AND u.email REGEXP '^[^@[:space:]]+@[^@[:space:]]+\\.[^@[:space:]]+$'
  AND u.email_status = 'verified' AND u.status = 'verified' AND u.immed = 1
  AND (u.role = 'admin' OR u.openid IN (SELECT openid COLLATE utf8mb4_0900_ai_ci FROM fy_admins));

-- ── 审计输出 2：歧义邮箱（同邮箱对应 ≥2 个 active 身份，不迁移，人工确认归属） ──
SELECT mail, GROUP_CONCAT(identity_id) AS identity_ids, COUNT(*) AS n
FROM (
  SELECT LOWER(TRIM(u.email)) AS mail, l.identity_id
  FROM fy_users u
  JOIN fy_identity_links l ON l.fy_user_id = u.id AND l.is_primary = 1
  JOIN fy_identity i ON i.id = l.identity_id AND i.status = 'active'
  WHERE u.email IS NOT NULL AND u.email <> ''
    AND u.email REGEXP '^[^@[:space:]]+@[^@[:space:]]+\\.[^@[:space:]]+$'
    AND u.email_status = 'verified' AND u.status = 'verified' AND u.immed = 1
    AND u.role <> 'admin'
    AND (u.openid IS NULL OR u.openid NOT IN (SELECT openid COLLATE utf8mb4_0900_ai_ci FROM fy_admins))
) s
GROUP BY mail HAVING n > 1;

-- ── 迁移：仅"过滤后同邮箱恰好对应 1 个 active 身份"的行 ──
INSERT IGNORE INTO fy_identity_bindings (identity_id, provider, provider_uid)
SELECT src.identity_id, 'email', src.mail
FROM (
  SELECT l.identity_id, LOWER(TRIM(u.email)) AS mail
  FROM fy_users u
  JOIN fy_identity_links l ON l.fy_user_id = u.id AND l.is_primary = 1
  JOIN fy_identity i ON i.id = l.identity_id AND i.status = 'active'
  WHERE u.email IS NOT NULL AND u.email <> ''
    AND u.email REGEXP '^[^@[:space:]]+@[^@[:space:]]+\\.[^@[:space:]]+$'
    AND u.email_status = 'verified' AND u.status = 'verified' AND u.immed = 1
    AND u.role <> 'admin'
    AND (u.openid IS NULL OR u.openid NOT IN (SELECT openid COLLATE utf8mb4_0900_ai_ci FROM fy_admins))
) src
JOIN (
  SELECT mail, COUNT(DISTINCT identity_id) AS n
  FROM (
    SELECT LOWER(TRIM(u.email)) AS mail, l.identity_id
    FROM fy_users u
    JOIN fy_identity_links l ON l.fy_user_id = u.id AND l.is_primary = 1
    JOIN fy_identity i ON i.id = l.identity_id AND i.status = 'active'
    WHERE u.email IS NOT NULL AND u.email <> ''
      AND u.email REGEXP '^[^@[:space:]]+@[^@[:space:]]+\\.[^@[:space:]]+$'
      AND u.email_status = 'verified' AND u.status = 'verified' AND u.immed = 1
      AND u.role <> 'admin'
      AND (u.openid IS NULL OR u.openid NOT IN (SELECT openid COLLATE utf8mb4_0900_ai_ci FROM fy_admins))
  ) s2
  GROUP BY mail HAVING n = 1
) uniq ON uniq.mail = src.mail;

-- 身份 email 列为空的，用绑定值回填并标记 verified
UPDATE fy_identity i
JOIN fy_identity_bindings b ON b.identity_id = i.id AND b.provider = 'email'
SET i.email = b.provider_uid, i.email_status = 'verified'
WHERE (i.email IS NULL OR i.email = '');

-- ── 校验（可证伪）：源行数 = 去重邮箱数 = 迁移绑定数，三者应相等 ──
SELECT
  (SELECT COUNT(*) FROM (
      SELECT l.identity_id, LOWER(TRIM(u.email)) AS mail
      FROM fy_users u
      JOIN fy_identity_links l ON l.fy_user_id = u.id AND l.is_primary = 1
      JOIN fy_identity i ON i.id = l.identity_id AND i.status = 'active'
      WHERE u.email IS NOT NULL AND u.email <> ''
        AND u.email REGEXP '^[^@[:space:]]+@[^@[:space:]]+\\.[^@[:space:]]+$'
        AND u.email_status = 'verified' AND u.status = 'verified' AND u.immed = 1
        AND u.role <> 'admin'
        AND (u.openid IS NULL OR u.openid NOT IN (SELECT openid COLLATE utf8mb4_0900_ai_ci FROM fy_admins))
  ) x) AS src_rows,
  (SELECT COUNT(*) FROM (
      SELECT mail, COUNT(DISTINCT identity_id) AS n
      FROM (
        SELECT LOWER(TRIM(u.email)) AS mail, l.identity_id
        FROM fy_users u
        JOIN fy_identity_links l ON l.fy_user_id = u.id AND l.is_primary = 1
        JOIN fy_identity i ON i.id = l.identity_id AND i.status = 'active'
        WHERE u.email IS NOT NULL AND u.email <> ''
          AND u.email REGEXP '^[^@[:space:]]+@[^@[:space:]]+\\.[^@[:space:]]+$'
          AND u.email_status = 'verified' AND u.status = 'verified' AND u.immed = 1
          AND u.role <> 'admin'
          AND (u.openid IS NULL OR u.openid NOT IN (SELECT openid COLLATE utf8mb4_0900_ai_ci FROM fy_admins))
      ) s
      GROUP BY mail HAVING n = 1
  ) x) AS uniq_mails,
  (SELECT COUNT(*) FROM fy_identity_bindings WHERE provider = 'email') AS bound_rows;
