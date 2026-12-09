<?php
// RateGuard.php — 轻量频控守卫（短信防轰炸、管理页防爆破等）
// 存储于 fy_oauth_rate_guard(guard_key, kind, bucket, count)，桶由 SQL 按 MySQL 时区计算，
// 与 fy_sms_log 的 NOW() 口径一致。增量写入失败安全：表缺失/异常时放行并记 error_log（不阻断登录）。

declare(strict_types=1);

final class RateGuard {

    /** 每小时桶标识（MySQL 侧生成，避免 PHP/MySQL 时区错位） */
    private const BUCKET_HOUR = "DATE_FORMAT(NOW(), '%Y%m%d%H')";
    /** 10 分钟桶标识 */
    private const BUCKET_10MIN = "CONCAT(DATE_FORMAT(NOW(),'%Y%m%d%H'), FLOOR(MINUTE(NOW())/10))";

    /** 记一次命中并返回当前桶内计数；守卫不可用（异常）返回 -1，调用方应放行 */
    public static function hit(string $key, string $kind, string $window = '10min'): int {
        $bucketSql = $window === 'hour' ? self::BUCKET_HOUR : self::BUCKET_10MIN;
        try {
            $st = fy_db()->prepare(
                "INSERT INTO fy_oauth_rate_guard (guard_key, kind, bucket, count)
                 VALUES (?, ?, $bucketSql, 1)
                 ON DUPLICATE KEY UPDATE count = count + 1");
            $st->execute([substr($key, 0, 80), substr($kind, 0, 32)]);
            $st = fy_db()->prepare(
                "SELECT count FROM fy_oauth_rate_guard
                 WHERE guard_key = ? AND kind = ? AND bucket = $bucketSql LIMIT 1");
            $st->execute([substr($key, 0, 80), substr($kind, 0, 32)]);
            $row = $st->fetch();
            return $row === false ? 1 : (int)$row['count'];
        } catch (Throwable $e) {
            error_log('[RateGuard] ' . $e->getMessage());
            return -1;
        }
    }

    /** 只读查询当前桶计数（不命中） */
    public static function count(string $key, string $kind, string $window = '10min'): int {
        $bucketSql = $window === 'hour' ? self::BUCKET_HOUR : self::BUCKET_10MIN;
        try {
            $st = fy_db()->prepare(
                "SELECT count FROM fy_oauth_rate_guard
                 WHERE guard_key = ? AND kind = ? AND bucket = $bucketSql LIMIT 1");
            $st->execute([substr($key, 0, 80), substr($kind, 0, 32)]);
            $row = $st->fetch();
            return $row === false ? 0 : (int)$row['count'];
        } catch (Throwable $e) {
            error_log('[RateGuard] ' . $e->getMessage());
            return 0;
        }
    }

    /** 清零（验证成功后调用，避免锁定误伤） */
    public static function reset(string $key, string $kind): void {
        try {
            $st = fy_db()->prepare("DELETE FROM fy_oauth_rate_guard WHERE guard_key = ? AND kind = ?");
            $st->execute([substr($key, 0, 80), substr($kind, 0, 32)]);
        } catch (Throwable $e) {
            error_log('[RateGuard] ' . $e->getMessage());
        }
    }
}
