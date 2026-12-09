-- fy_auth 007：通行密钥（WebAuthn）——凭据表 + 挑战表
-- RP ID = feiyang.ac.cn（注册域，account.feiyang.ac.cn 及未来 *.feiyang.ac.cn 页面共用同一批密钥）
-- 执行方式：
--   docker exec -i mysql mysql --default-character-set=utf8mb4 -ufoc -p'<密码>' foc < 007_passkeys.sql
SET NAMES utf8mb4;

-- 凭据表：credential_id 原始字节唯一；public_key 存 PEM（lib 返回 OpenSSL PEM）
CREATE TABLE IF NOT EXISTS fy_identity_passkeys (
  id               BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  identity_id      BIGINT UNSIGNED NOT NULL,
  credential_id    VARBINARY(255)  NOT NULL COMMENT 'WebAuthn raw credential id（常见 16-64 字节）',
  public_key       TEXT            NOT NULL COMMENT 'PEM 公钥（ES256/RS256）',
  name             VARCHAR(64)     NULL COMMENT '用户命名，如「MacBook 触控 ID」',
  aaguid           CHAR(36)        NULL,
  sign_count       BIGINT UNSIGNED NOT NULL DEFAULT 0,
  transports       VARCHAR(128)    NULL COMMENT 'internal/hybrid/usb/nfc/ble 逗号分隔',
  backup_eligible  TINYINT(1)      NOT NULL DEFAULT 0,
  last_used_at     DATETIME        NULL,
  created_at       TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uk_credential_id (credential_id),
  KEY idx_identity (identity_id),
  CONSTRAINT fk_passkey_identity FOREIGN KEY (identity_id) REFERENCES fy_identity(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- 挑战表：register（需已登录会话，identity_id 必填）/ login（匿名，identity_id 为空）
-- 一次性消费；5 分钟过期；只存 challenge 的 sha256
CREATE TABLE IF NOT EXISTS fy_oauth_webauthn_challenges (
  challenge_hash CHAR(64)     NOT NULL,
  kind           ENUM('register','login') NOT NULL,
  identity_id    BIGINT UNSIGNED NULL,
  expires_at     DATETIME    NOT NULL,
  created_at     TIMESTAMP   NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (challenge_hash, kind),
  KEY idx_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
