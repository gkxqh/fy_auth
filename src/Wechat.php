<?php
// Wechat.php — 小程序 code2session 封装（与 focapi v1/user/login.php 同源逻辑）
// code 换 openid；session_key 不落库（IdP 不需要解密用户数据）。

declare(strict_types=1);

final class Wechat {

    /** 成功返回 openid，失败返回 null */
    public static function code2session(string $code): ?string {
        $cfg = fy_config()['wechat'];
        $url = $cfg['api_url'] . '?' . http_build_query([
            'appid' => $cfg['app_id'],
            'secret' => $cfg['app_secret'],
            'js_code' => $code,
            'grant_type' => 'authorization_code',
        ]);
        $ch = curl_init($url);
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 8]);
        $body = curl_exec($ch);
        curl_close($ch);
        if (!is_string($body) || $body === '') { return null; }
        $data = json_decode($body, true);
        if (!is_array($data) || empty($data['openid']) || !is_string($data['openid'])) { return null; }
        if (isset($data['errcode']) && (int)$data['errcode'] !== 0) { return null; }
        return $data['openid'];
    }
}
