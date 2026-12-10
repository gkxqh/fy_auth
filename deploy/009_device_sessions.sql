-- fy_auth 009：登录会话设备信息（已登录设备面板）
-- 执行方式（写入前先全库备份）：
--   docker exec -i mysql mysql --default-character-set=utf8mb4 -uroot -p'<密码>' foc < 009_device_sessions.sql
SET NAMES utf8mb4;

SET @ddl = (
  SELECT IF(COUNT(*) = 0,
    'ALTER TABLE fy_oidc_sessions ADD COLUMN user_agent VARCHAR(255) NULL COMMENT ''最近请求携带的 User-Agent'' AFTER ip',
    'SELECT 1')
  FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'fy_oidc_sessions' AND COLUMN_NAME = 'user_agent'
);
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @ddl = (
  SELECT IF(COUNT(*) = 0,
    'ALTER TABLE fy_oidc_sessions ADD COLUMN last_used_at DATETIME NULL COMMENT ''最近一次请求时间'' AFTER created_at',
    'SELECT 1')
  FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'fy_oidc_sessions' AND COLUMN_NAME = 'last_used_at'
);
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;

UPDATE fy_oidc_sessions SET last_used_at = created_at WHERE last_used_at IS NULL;

SHOW COLUMNS FROM fy_oidc_sessions LIKE '%used%';
