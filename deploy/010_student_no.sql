-- fy_auth 010：统一身份加学号字段（门户认领 / 远期找回密码验证因子）
-- 执行方式（写入前先全库备份；密码走 MYSQL_PWD 环境变量，避免出现在 ps 里）：
--   MYSQL_PWD='<密码>' docker exec -i -e MYSQL_PWD mysql mysql --default-character-set=utf8mb4 -uroot foc < 010_student_no.sql
-- 语义：
--   学号格式：川大标准 13 位纯数字（实测门户 66/67 账号、学园 10-13 位）；校验在应用层做
--   UNIQUE 允许多个 NULL（未填写学号的用户互不冲突）；先填先得，撞号由管理员仲裁
SET NAMES utf8mb4;

SET @ddl = (
  SELECT IF(COUNT(*) = 0,
    'ALTER TABLE fy_identity ADD COLUMN student_no VARCHAR(16) NULL COMMENT ''学号（川大 13 位纯数字；门户认领/找回密码验证因子）'' AFTER campus',
    'SELECT 1')
  FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'fy_identity' AND COLUMN_NAME = 'student_no'
);
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @ddl = (
  SELECT IF(COUNT(*) = 0,
    'ALTER TABLE fy_identity ADD UNIQUE KEY uk_student_no (student_no)',
    'SELECT 1')
  FROM information_schema.STATISTICS
  WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'fy_identity' AND INDEX_NAME = 'uk_student_no'
);
PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
