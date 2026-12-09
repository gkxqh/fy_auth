<?php
// Qiniu.php — 七牛签名/私有链接/直传（算法逐行对照 focapi 生产 SDK Auth.php 实现，
// 不搬 SDK 本体）。avatar 专用链接 TTL 放宽到 7 天（与 focapi generateAvatarLink 口径一致）。

declare(strict_types=1);

final class Qiniu {

    private static function urlsafeB64(string $bin): string {
        // 七牛 base64_urlSafeEncode：仅替换 +/，保留 = 填充
        return strtr(base64_encode($bin), '+/', '-_');
    }

    private static function sign(string $data): string {
        // 与 SDK Auth::sign 一致：AK:base64_urlsafe(hmac_sha1)
        $c = fy_config()['qiniu'];
        return (string)$c['accessKey'] . ':' . self::urlsafeB64(hash_hmac('sha1', $data, (string)$c['secretKey'], true));
    }

    private static function baseUrl(): string {
        return rtrim((string)fy_config()['qiniu']['domain'], '/');
    }

    /** 私有下载链接（对象 key 或完整存储 URL；外链原样返回） */
    public static function privateDownloadUrl(string $object, int $ttl = 604800): string {
        if (trim($object) === '') { return ''; }
        $parsed = parse_url($object);
        $host = strtolower((string)($parsed['host'] ?? ''));
        $configuredHost = strtolower((string)parse_url(self::baseUrl(), PHP_URL_HOST));
        $legacy = array_map('strtolower', (array)(fy_config()['qiniu']['legacyDomains'] ?? []));
        $storageHosts = array_values(array_unique(array_filter(array_merge([$configuredHost], $legacy))));

        if ($host !== '') {
            if (!in_array($host, $storageHosts, true)) {
                return $object;   // 外链原样
            }
            $object = ltrim((string)($parsed['path'] ?? ''), '/');
        }
        $object = ltrim($object, '/');
        if ($object === '') { return ''; }

        $baseUrl = self::baseUrl() . '/' . $object;
        $deadline = time() + $ttl;
        $baseUrl .= (strpos($baseUrl, '?') !== false ? '&e=' : '?e=') . $deadline;
        $token = self::sign($baseUrl);
        return "$baseUrl&token=$token";
    }

    /** 头像链接：7 天签名 + 坏输入回落 avatar/old/0.png（与 focapi generateAvatarLink 口径一致） */
    public static function avatarLink(?string $object, int $ttl = 604800): string {
        $key = '';
        if (is_string($object) && trim($object) !== '') {
            $parsed = parse_url($object);
            $host = strtolower((string)($parsed['host'] ?? ''));
            if ($host !== '') {
                $configuredHost = strtolower((string)parse_url(self::baseUrl(), PHP_URL_HOST));
                $legacy = array_map('strtolower', (array)(fy_config()['qiniu']['legacyDomains'] ?? []));
                if (in_array($host, array_values(array_unique(array_merge([$configuredHost], $legacy))), true)) {
                    $key = ltrim((string)($parsed['path'] ?? ''), '/');
                }
            } else {
                $key = ltrim(trim($object), '/');
            }
        }
        if ($key === '' || substr($key, -1) === '/') { $key = 'avatar/old/0.png'; }
        return self::privateDownloadUrl($key, $ttl);
    }

    /**
     * 上传头像（内容级校验，key = avatar/fy/<identityId>.<ext>，同 key 覆盖）
     * 返回对象 key；失败抛 RuntimeException。
     */
    public static function putAvatar(array $file, int $identityId): string {
        if (($file['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
            throw new RuntimeException('upload error');
        }
        if (($file['size'] ?? 0) <= 0 || $file['size'] > 5 * 1024 * 1024) {
            throw new RuntimeException('file too large');
        }
        $info = @getimagesize($file['tmp_name']);
        $map = ['image/jpeg' => 'jpg', 'image/png' => 'png', 'image/webp' => 'webp'];
        if ($info === false || !isset($map[$info['mime']])) {
            throw new RuntimeException('not an image');
        }
        return self::putFile($file, 'avatar/fy/' . $identityId . '.' . $map[$info['mime']]);
    }

    /** 上传令牌（scope 精确到 key，1 小时） */
    public static function uploadToken(string $bucket, string $key, int $expires = 3600): string {
        $c = fy_config()['qiniu'];
        $policy = [
            'scope' => $bucket . ':' . $key,
            'deadline' => time() + $expires,
        ];
        $encodedPolicy = self::urlsafeB64((string)json_encode($policy));
        $encodedSign = self::urlsafeB64(hash_hmac('sha1', $encodedPolicy, (string)$c['secretKey'], true));
        return (string)$c['accessKey'] . ':' . $encodedSign . ':' . $encodedPolicy;
    }

    /**
     * 上传文件到七牛（表单直传）。$file = $_FILES['xxx'] 形态。
     * 返回对象 key；失败抛 RuntimeException。
     */
    public static function putFile(array $file, string $key): string {
        if (($file['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
            throw new RuntimeException('upload error');
        }
        if (($file['size'] ?? 0) <= 0 || $file['size'] > 5 * 1024 * 1024) {
            throw new RuntimeException('file too large');
        }
        // 图片类型校验（内容级，不信扩展名）
        $info = @getimagesize($file['tmp_name']);
        $map = ['image/jpeg' => 'jpg', 'image/png' => 'png', 'image/webp' => 'webp'];
        if ($info === false || !isset($map[$info['mime']])) {
            throw new RuntimeException('not an image');
        }
        $c = fy_config()['qiniu'];
        $token = self::uploadToken((string)$c['bucket'], $key, 3600);

        $ch = curl_init();
        $post = [
            'token' => $token,
            'key' => $key,
            'file' => new CURLFile($file['tmp_name'], $info['mime'], 'avatar.' . $map[$info['mime']]),
        ];
        curl_setopt_array($ch, [
            CURLOPT_URL => (string)$c['uploadUrl'],
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => $post,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 20,
        ]);
        $body = curl_exec($ch);
        $http = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        $ret = is_string($body) ? json_decode($body, true) : null;
        if ($http !== 200 || !is_array($ret) || ($ret['key'] ?? '') !== $key) {
            error_log('[Qiniu] putFile failed http=' . $http);
            throw new RuntimeException('qiniu upload failed');
        }
        return $key;
    }
}
