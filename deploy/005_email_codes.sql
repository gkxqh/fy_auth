-- fy_auth 005：邮箱验证码表（邮箱登录/绑定）
-- 执行方式：
--   docker exec -i mysql mysql --default-character-set=utf8mb4 -ufoc -p'<密码>' foc < 005_email_codes.sql
SET NAMES utf8mb4;

CREATE TABLE IF NOT EXISTS fy_oauth_email_codes (
  email      VARCHAR(254) NOT NULL,
  code_hash  CHAR(64)     NOT NULL,
  purpose    VARCHAR(32)  NOT NULL DEFAULT 'login' COMMENT 'login / bind',
  attempts   TINYINT      NOT NULL DEFAULT 0,
  used_at    DATETIME NULL,
  expires_at DATETIME NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (email, purpose),
  KEY idx_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
