SET NAMES utf8mb4;
-- fy_auth 003：种子修复（002 之后跑一次）
-- 问题 1：角色只从主行继承，同号组内非主行的 technician/admin 丢失（审计：admin 11→2）。
--         修复：身份角色 = 其全部链接行中的最高权限（admin > technician > user），
--         与存量状态严格一致（不新增权限，也不丢权限）；陈旧管理员的清理是届间交接人工事务，不在种子范围。
-- 问题 2：app_ 合成号且无手机号的弃单行未被任一分支覆盖（审计：1 行未链接）。
--         修复：建孤儿身份并链接（source='seed_orphan'），后续该用户登录时走绑手机号/并号流程。

-- ── 修复 1：角色按链接行最高权限回填 ──
UPDATE fy_identity_role r
JOIN (
    SELECT l.identity_id,
           MAX(CASE u.role WHEN 'admin' THEN 2 WHEN 'technician' THEN 1 ELSE 0 END) AS rank_max
    FROM fy_identity_links l
    JOIN fy_users u ON u.id = l.fy_user_id
    GROUP BY l.identity_id
) agg ON agg.identity_id = r.identity_id
SET r.role = CASE agg.rank_max WHEN 2 THEN 'admin' WHEN 1 THEN 'technician' ELSE 'user' END
WHERE r.role <> CASE agg.rank_max WHEN 2 THEN 'admin' WHEN 1 THEN 'technician' ELSE 'user' END;

-- ── 修复 2：残留未链接行 → 孤儿身份 ──
INSERT INTO fy_identity (nickname, campus, avatar, email, email_status, primary_user_id)
SELECT u.nickname, u.campus, u.avatar, u.email, u.email_status, u.id
FROM fy_users u
LEFT JOIN fy_identity_links l ON l.fy_user_id = u.id
WHERE l.fy_user_id IS NULL
  AND u.id NOT IN (SELECT primary_user_id FROM fy_identity WHERE primary_user_id IS NOT NULL);

INSERT IGNORE INTO fy_identity_links (fy_user_id, identity_id, is_primary, source)
SELECT u.id,
       (SELECT i.id FROM fy_identity i WHERE i.primary_user_id = u.id LIMIT 1),
       1, 'seed_orphan'
FROM fy_users u
LEFT JOIN fy_identity_links l ON l.fy_user_id = u.id
WHERE l.fy_user_id IS NULL;

-- 孤儿身份补默认角色行
INSERT IGNORE INTO fy_identity_role (identity_id, role, department, is_dept_head)
SELECT i.id, 'user', '无', 0 FROM fy_identity i
LEFT JOIN fy_identity_role r ON r.identity_id = i.id
WHERE r.identity_id IS NULL;

-- ── 校验（人工核对，期望值标注） ──
-- SELECT COUNT(*) FROM fy_identity;                                    -- ≈ 11084（+孤儿）
-- SELECT COUNT(*) FROM fy_identity_links;                              -- 11115（全量）
-- SELECT COUNT(*) FROM fy_identity_role WHERE role='admin';            -- 11（与 fy_users 一致）
-- SELECT COUNT(*) FROM fy_identity_role WHERE role='technician';       -- 287
-- SELECT COUNT(*) FROM fy_users u LEFT JOIN fy_identity_links l ON l.fy_user_id=u.id WHERE l.fy_user_id IS NULL;  -- 0
