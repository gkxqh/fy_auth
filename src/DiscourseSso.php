<?php
// DiscourseSso.php — DiscourseConnect（原 Discourse SSO）IdP 端点
// 协议：https://meta.discourse.org/t/implementing-discourseconnect-single-sign-on-for-discourse/32987
// 流程：论坛 → GET /?route=discourse/sso&sso=<b64url payload>&sig=<hex hmac>
//       校验 sig == hex(hmac_sha256(secret, sso字符串)) → 当前会话已登录且邮箱已验证
//       → 回传 b64url(nonce&email&external_id&...) + sig → 论坛按 email 匹配/建号
// 前置：config['discourse']['secret'] 与论坛后台 discourse_connect_secret 一致；
//       未配置时返回 503。需要已验证邮箱：无邮箱绑定 → 引导回账号中心绑定。

declare(strict_types=1);

final class DiscourseSso {

    public static function handle(): void {
        $cfg = fy_config()['discourse'] ?? null;
        if (!is_array($cfg) || empty($cfg['secret']) || empty($cfg['enabled'])) {
            fy_json_out(['error' => 'discourse_connect_disabled'], 503);
        }

        $sso = isset($_GET['sso']) && is_string($_GET['sso']) ? $_GET['sso'] : '';
        $sig = isset($_GET['sig']) && is_string($_GET['sig']) ? $_GET['sig'] : '';
        if ($sso === '' || $sig === '') {
            http_response_code(400);
            exit('missing sso/sig');
        }

        // Discourse 规范：sig = hex(hmac_sha256(secret, urldecode(sso)))
        $payload = (string)rawurldecode($sso);
        $expected = hash_hmac('sha256', $payload, (string)$cfg['secret']);
        if (!hash_equals($expected, strtolower($sig))) {
            http_response_code(403);
            exit('invalid signature');
        }

        $identity = Authorize::currentIdentity();
        if ($identity === null) {
            // 未登录：回登录页（登录后从「我的服务」重进论坛即可完成 SSO）
            header('Location: /');
            exit;
        }

        $data = [];
        parse_str(fy_b64url_decode($payload), $data);
        $nonce = isset($data['nonce']) && is_string($data['nonce']) ? $data['nonce'] : '';
        $returnUrl = isset($data['return_sso_url']) && is_string($data['return_sso_url']) ? $data['return_sso_url'] : '';
        if ($nonce === '' || $returnUrl === '') {
            http_response_code(400);
            exit('invalid payload');
        }

        // 邮箱必须已验证：SSO 登录后论坛按邮箱匹配账号，未验证邮箱会造成账号混淆
        if (empty($identity['email']) || ($identity['email_status'] ?? '') !== 'verified') {
            // 无绑定/未验证 → 引导回账号中心绑定
            header('Location: /account');
            exit;
        }

        // DiscourseConnect 回传载荷
        $out = [
            'nonce' => $nonce,
            'email' => (string)$identity['email'],
            'external_id' => 'fy-' . $identity['id'],
            'name' => (string)($identity['nickname'] ?? ''),
            'username' => (string)($identity['nickname'] ?? ''),
            'require_activation' => 'false',
            'about_me' => '',
        ];
        if (!empty($identity['avatar'])) {
            // 头像签名链接 7 天有效，论坛会抓取转存
            $out['avatar_url'] = Qiniu::avatarLink((string)$identity['avatar'], 3600);
            $out['avatar_force_update'] = 'true';
        }
        $out['admin'] = ($identity['role'] ?? 'user') === 'admin' ? 'true' : 'false';
        $out['moderator'] = 'false';

        $b64 = fy_b64url_encode((string)http_build_query($out));
        $redirectSig = hash_hmac('sha256', $b64, (string)$cfg['secret']);

        $sep = str_contains($returnUrl, '?') ? '&' : '?';
        header('Location: ' . $returnUrl . $sep . 'sso=' . rawurlencode($b64) . '&sig=' . rawurlencode($redirectSig));
        exit;
    }
}
