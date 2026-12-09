SET NAMES utf8mb4;
-- fy_auth 001：统一身份核心表
-- 执行方式（ECS 宿主机，写入前先全库备份，见 README）：
--   docker exec -i mysql mysql -ufoc -p'<密码>' foc < 001_identity_tables.sql
-- 约定：所有新表带 fy_identity / fy_oauth 前缀，不修改任何存量表。
-- 幂等：CREATE TABLE IF NOT EXISTS，重复执行无副作用。

-- ────────────────────────── 统一身份主表 ──────────────────────────
-- sub = 本表 id（OIDC 令牌中的 sub，十进制字符串）
-- 手机号为并号锚点（同号多源合并）；openid/飞书/GitHub 等外部身份一律进 bindings
CREATE TABLE IF NOT EXISTS fy_identity (
  id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  phone         VARCHAR(20)  NULL,
  nickname      VARCHAR(255) NULL,
  campus        VARCHAR(10)  NULL,
  avatar        VARCHAR(255) NULL,
  email         VARCHAR(255) NULL,
  email_status  VARCHAR(64)  NULL COMMENT '沿用 fy_users.email_status 语义：verified / NULL',
  status        ENUM('active','disabled') NOT NULL DEFAULT 'active',
  primary_user_id BIGINT UNSIGNED NULL COMMENT '过渡期主业务行：fy_users.id，业务接口仍按它解析',
  created_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uk_phone (phone)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- ────────────────────────── 外部身份绑定 ──────────────────────────
-- provider: wechat_mp(小程序openid) / wechat_mp_union / feishu / qq / github / email / passkey_cred
-- 一个 identity 可绑多个 provider；同 provider_uid 只能归属一个 identity（唯一键兜底并号竞争）
CREATE TABLE IF NOT EXISTS fy_identity_bindings (
  id           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  identity_id  BIGINT UNSIGNED NOT NULL,
  provider     VARCHAR(32)  NOT NULL,
  provider_uid VARCHAR(128) NOT NULL,
  bound_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uk_provider_uid (provider, provider_uid),
  KEY idx_identity (identity_id),
  CONSTRAINT fk_binding_identity FOREIGN KEY (identity_id) REFERENCES fy_identity(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- ────────────────────────── 全局角色与部门 ──────────────────────────
-- 角色授予仍为人工：管理页按手机号设置（维修部长加技术员、届间交接管理员）
CREATE TABLE IF NOT EXISTS fy_identity_role (
  identity_id  BIGINT UNSIGNED NOT NULL,
  role         ENUM('user','technician','admin') NOT NULL DEFAULT 'user',
  department   ENUM('维修部','研发部','设计部','运营部','无') NOT NULL DEFAULT '无',
  is_dept_head TINYINT(1) NOT NULL DEFAULT 0,
  updated_by   VARCHAR(64) NULL COMMENT '操作的管理员用户名（写 fy_admin_logs 之外在此留痕）',
  updated_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (identity_id),
  CONSTRAINT fk_role_identity FOREIGN KEY (identity_id) REFERENCES fy_identity(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- ────────────────────────── OIDC 客户端登记 ──────────────────────────
-- 公共客户端（App/小程序）：is_confidential=0，必须 PKCE；机密客户端（后台/服务端）：bcrypt(secret)
CREATE TABLE IF NOT EXISTS fy_oauth_clients (
  client_id        VARCHAR(64)  NOT NULL,
  name             VARCHAR(128) NOT NULL,
  secret_hash      VARCHAR(255) NULL COMMENT 'bcrypt；公共客户端为 NULL',
  redirect_uris    TEXT NOT NULL COMMENT '每行一个，精确匹配',
  is_confidential  TINYINT(1) NOT NULL DEFAULT 0,
  scopes           VARCHAR(255) NOT NULL DEFAULT 'openid profile fy_role',
  rotate_refresh   TINYINT(1) NOT NULL DEFAULT 1,
  created_at       TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (client_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- ────────────────────────── 授权码（短时一次性） ──────────────────────────
CREATE TABLE IF NOT EXISTS fy_oauth_auth_codes (
  code_hash             CHAR(64)     NOT NULL COMMENT 'sha256(明文code)',
  client_id             VARCHAR(64)  NOT NULL,
  identity_id           BIGINT UNSIGNED NOT NULL,
  redirect_uri          TEXT NOT NULL,
  scopes                VARCHAR(255) NOT NULL,
  code_challenge        VARCHAR(128) NULL,
  code_challenge_method VARCHAR(10)  NULL COMMENT '仅允许 S256',
  nonce                 VARCHAR(128) NULL,
  auth_method           VARCHAR(32)  NOT NULL COMMENT 'sms/qr/wechat_mp/passkey/email/totp…留痕',
  expires_at            DATETIME NOT NULL,
  used_at               DATETIME NULL,
  created_at            TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (code_hash),
  KEY idx_identity (identity_id),
  KEY idx_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- ────────────────────────── 访问令牌（JWT 黑名单/吊销） ──────────────────────────
-- JWT 自包含；本表用于吊销、登出与统计，验签时不查库（性能），敏感操作前查此表
CREATE TABLE IF NOT EXISTS fy_oauth_access_tokens (
  jti         CHAR(64)     NOT NULL,
  identity_id BIGINT UNSIGNED NOT NULL,
  client_id   VARCHAR(64)  NOT NULL,
  scopes      VARCHAR(255) NOT NULL,
  revoked     TINYINT(1) NOT NULL DEFAULT 0,
  ip          VARCHAR(64) NULL,
  user_agent  VARCHAR(255) NULL,
  expires_at  DATETIME NOT NULL,
  created_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (jti),
  KEY idx_identity (identity_id),
  KEY idx_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- ────────────────────────── 刷新令牌（轮换） ──────────────────────────
CREATE TABLE IF NOT EXISTS fy_oauth_refresh_tokens (
  token_hash      CHAR(64)     NOT NULL COMMENT 'sha256(明文refresh)',
  identity_id     BIGINT UNSIGNED NOT NULL,
  client_id       VARCHAR(64)  NOT NULL,
  scopes          VARCHAR(255) NOT NULL,
  rotated_to      CHAR(64) NULL COMMENT '轮换后的新 refresh hash；检测重放用',
  revoked         TINYINT(1) NOT NULL DEFAULT 0,
  expires_at      DATETIME NOT NULL,
  created_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (token_hash),
  KEY idx_identity (identity_id),
  KEY idx_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- ────────────────────────── 登录态会话（authorize 页免重复验证） ──────────────────────────
-- 授权端点登录后种 cookie（HttpOnly+Secure），30 天内同浏览器免二次验证
CREATE TABLE IF NOT EXISTS fy_oidc_sessions (
  session_id   CHAR(64)     NOT NULL COMMENT 'sha256(cookie值)',
  identity_id  BIGINT UNSIGNED NOT NULL,
  auth_method  VARCHAR(32)  NOT NULL,
  ip           VARCHAR(64) NULL,
  expires_at   DATETIME NOT NULL,
  created_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (session_id),
  KEY idx_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- ────────────────────────── 存量行→身份 链接表（种子迁移审计用） ──────────────────────────
-- 每个 fy_users 行（含同号重复行）指向其归属 identity；种子迁移与后续对照都用它
CREATE TABLE IF NOT EXISTS fy_identity_links (
  fy_user_id  BIGINT UNSIGNED NOT NULL,
  identity_id BIGINT UNSIGNED NOT NULL,
  is_primary  TINYINT(1) NOT NULL DEFAULT 0,
  source      VARCHAR(32) NOT NULL DEFAULT 'seed' COMMENT 'seed_phone/seed_wechat/seed_orphan/login_merge',
  linked_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (fy_user_id),
  KEY idx_identity (identity_id),
  CONSTRAINT fk_link_identity FOREIGN KEY (identity_id) REFERENCES fy_identity(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- ────────────────────────── IdP 短信验证码 ──────────────────────────
-- 频控沿用 fy_sms_log（type='fyauth_sms'/'fyauth_fail'，60s 冷却+每小时 5 条）；
-- 验证码本体不落明文，只存 sha256；一次性消费。
CREATE TABLE IF NOT EXISTS fy_oauth_sms_codes (
  phone      VARCHAR(20) NOT NULL,
  code_hash  CHAR(64)    NOT NULL,
  purpose    VARCHAR(32) NOT NULL DEFAULT 'login' COMMENT 'login/bind/merge/register',
  attempts   TINYINT     NOT NULL DEFAULT 0,
  used_at    DATETIME NULL,
  expires_at DATETIME NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (phone, purpose),
  KEY idx_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- ────────────────────────── 短信验证码沿用 fy_sms_log 频控，不新建频控表 ──────────────────────────
-- 扫码登录复用 fy_qr_login_sessions（qrlogin_create 建立），确认侧由 IdP 换发授权码或令牌
