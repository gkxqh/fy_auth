-- fy_auth 008：邮箱强绑闸门（会话级状态）
-- 执行方式（写入前先全库备份）：
--   docker exec -i mysql mysql --default-character-set=utf8mb4 -uroot -p'<密码>' foc < 008_email_gate.sql
-- 语义：
--   email_skipped     —— 当前会话是否已使用「暂不绑定邮箱」放行；新会话默认 0，下次登录重新强制
--   email_bind_sends  —— 当前会话在强绑页成功发送绑定验证码次数（首次 + 重发）
--   email_skipped_at  —— 放行时间，仅用于审计
SET NAMES utf8mb4;

SET @ddl = (
  SELECT IF(COUNT(*) = 0,
    'ALTER TABLE fy_oidc_sessions ADD COLUMN email_skipped TINYINT(1) NOT NULL DEFAULT 0 COMMENT ''本次会话是否已暂不绑定放行'' AFTER auth_method',
    'SELECT 1')
  FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'fy_oidc_sessions' AND COLUMN_NAME = 'email_skipped'
);
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @ddl = (
  SELECT IF(COUNT(*) = 0,
    'ALTER TABLE fy_oidc_sessions ADD COLUMN email_bind_sends INT UNSIGNED NOT NULL DEFAULT 0 COMMENT ''强绑页成功发送绑定验证码次数'' AFTER email_skipped',
    'SELECT 1')
  FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'fy_oidc_sessions' AND COLUMN_NAME = 'email_bind_sends'
);
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @ddl = (
  SELECT IF(COUNT(*) = 0,
    'ALTER TABLE fy_oidc_sessions ADD COLUMN email_skipped_at DATETIME NULL COMMENT ''暂不绑定放行时间'' AFTER email_bind_sends',
    'SELECT 1')
  FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'fy_oidc_sessions' AND COLUMN_NAME = 'email_skipped_at'
);
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SHOW COLUMNS FROM fy_oidc_sessions LIKE 'email_%';
