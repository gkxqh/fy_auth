-- fy_auth 004：频控守卫表（缺陷⑤⑥：短信防换号轰炸、管理页防爆破）
-- 执行方式（务必带 utf8mb4，见 README 红线）：
--   docker exec -i mysql mysql --default-character-set=utf8mb4 -ufoc -p'<密码>' foc < 004_rate_guard.sql
-- 桶标识由 SQL 端 DATE_FORMAT 生成（与 fy_sms_log 的 NOW() 同口径）；过期桶由 cleanup.php 清理。
SET NAMES utf8mb4;

CREATE TABLE IF NOT EXISTS fy_oauth_rate_guard (
  guard_key VARCHAR(80)     NOT NULL COMMENT '守卫键：ip:1.2.3.4 / user:xxx',
  kind      VARCHAR(32)     NOT NULL COMMENT 'sms_hour / manage_fail / manage_fail_ip',
  bucket    VARCHAR(16)     NOT NULL COMMENT '桶标识（YmdH 或 YmdH+十分位）',
  count     INT UNSIGNED NOT NULL DEFAULT 0,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (guard_key, kind, bucket),
  KEY idx_bucket (bucket)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
