<?php
// Authorize.php — OIDC 授权端点 + 短信登录页 + 登录态会话
// 流程：GET authorize 校验 client/redirect/PKCE → 有登录态直接发码跳转，无则渲染短信登录页
//       POST sms/send 发验证码（频控沿 fy_sms_log）→ POST sms/verify 验码种会话 → 重放 authorize 发码
// 安全：redirect_uri 与登记表逐字匹配；公共客户端强制 S256 PKCE；会话 cookie HttpOnly+Secure+SameSite=Lax

declare(strict_types=1);

final class Authorize {

    private const COOKIE = 'fyauth_sess';

    // ───────────────────── 会话 ─────────────────────

    public static function createSession(array $identity, string $authMethod): void {
        $cfg = fy_config();
        $raw = bin2hex(random_bytes(32));
        $st = fy_db()->prepare(
            "INSERT INTO fy_oidc_sessions (session_id, identity_id, auth_method, ip, expires_at)
             VALUES (?, ?, ?, ?, DATE_ADD(NOW(), INTERVAL ? SECOND))");
        $st->execute([fy_sha256($raw), $identity['id'], $authMethod, fy_client_ip(), $cfg['session_ttl']]);
        setcookie(self::COOKIE, $raw, [
            'expires' => time() + $cfg['session_ttl'],
            'path' => '/',
            'secure' => true,
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
    }

    public static function currentIdentity(): ?array {
        $raw = $_COOKIE[self::COOKIE] ?? '';
        if (!is_string($raw) || !preg_match('/^[0-9a-f]{64}$/', $raw)) { return null; }
        $st = fy_db()->prepare(
            "SELECT s.auth_method FROM fy_oidc_sessions s
             WHERE s.session_id = ? AND s.expires_at > NOW() LIMIT 1");
        $st->execute([fy_sha256($raw)]);
        $row = $st->fetch();
        if ($row === false) { return null; }
        $st = fy_db()->prepare(
            "SELECT i.*, r.role, r.department, r.is_dept_head
             FROM fy_oidc_sessions s JOIN fy_identity i ON i.id = s.identity_id AND i.status='active'
             LEFT JOIN fy_identity_role r ON r.identity_id = i.id
             WHERE s.session_id = ? LIMIT 1");
        $st->execute([fy_sha256($raw)]);
        $identity = $st->fetch();
        return $identity === false ? null : $identity;
    }

    public static function clearSession(): void {
        $raw = $_COOKIE[self::COOKIE] ?? '';
        if (is_string($raw) && preg_match('/^[0-9a-f]{64}$/', $raw)) {
            $st = fy_db()->prepare("DELETE FROM fy_oidc_sessions WHERE session_id = ?");
            $st->execute([fy_sha256($raw)]);
        }
        setcookie(self::COOKIE, '', ['expires' => time() - 3600, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
    }

    // ───────────────────── authorize ─────────────────────

    public static function handle(): void {
        $params = $_SERVER['REQUEST_METHOD'] === 'POST' ? fy_json_body() : $_GET;
        $clientId = isset($params['client_id']) && is_string($params['client_id']) ? $params['client_id'] : '';
        $redirect = isset($params['redirect_uri']) && is_string($params['redirect_uri']) ? $params['redirect_uri'] : '';
        $responseType = isset($params['response_type']) && is_string($params['response_type']) ? $params['response_type'] : '';
        $state = isset($params['state']) && is_string($params['state']) ? $params['state'] : '';
        $nonce = isset($params['nonce']) && is_string($params['nonce']) ? $params['nonce'] : '';
        $challenge = isset($params['code_challenge']) && is_string($params['code_challenge']) ? $params['code_challenge'] : '';
        $challengeMethod = isset($params['code_challenge_method']) && is_string($params['code_challenge_method']) ? $params['code_challenge_method'] : '';

        if ($clientId === '' || $redirect === '') { fy_json_out(['error' => 'invalid_request'], 400); }
        $client = TokenService::loadClient($clientId);
        if ($client === null) { fy_json_out(['error' => 'invalid_client'], 400); }

        // redirect_uri 必须与登记逐字匹配（每行一个）
        $registered = array_values(array_filter(array_map('trim', explode("\n", (string)$client['redirect_uris']))));
        if (!in_array($redirect, $registered, true)) { fy_json_out(['error' => 'invalid_grant', 'error_description' => 'redirect_uri not registered'], 400); }
        if ($responseType !== 'code') { self::errorRedirect($redirect, $state, 'unsupported_response_type'); }

        // 公共客户端强制 S256 PKCE；机密客户端带 challenge 时同样只认 S256
        if ($challenge !== '' && $challengeMethod !== 'S256') {
            self::errorRedirect($redirect, $state, 'invalid_request');
        }
        if ((int)$client['is_confidential'] !== 1 && $challenge === '') {
            self::errorRedirect($redirect, $state, 'invalid_request');
        }

        $identity = self::currentIdentity();
        if ($identity === null) { self::renderLogin($params); exit; }
        self::issueCodeAndRedirect($identity, $client, $redirect, $state, $nonce, $challenge, $challengeMethod);
    }

    private static function issueCodeAndRedirect(array $identity, array $client, string $redirect, string $state, string $nonce, string $challenge, string $challengeMethod): void {
        $code = bin2hex(random_bytes(32));
        $authMethod = 'session';
        // 记录最近一次会话认证方式留痕
        $raw = $_COOKIE['fyauth_sess'] ?? '';
        if (is_string($raw) && preg_match('/^[0-9a-f]{64}$/', $raw)) {
            $st = fy_db()->prepare("SELECT auth_method FROM fy_oidc_sessions WHERE session_id = ? LIMIT 1");
            $st->execute([fy_sha256($raw)]);
            $r = $st->fetch();
            if ($r !== false) { $authMethod = (string)$r['auth_method']; }
        }
        $st = fy_db()->prepare(
            "INSERT INTO fy_oauth_auth_codes (code_hash, client_id, identity_id, redirect_uri, scopes,
                code_challenge, code_challenge_method, nonce, auth_method, expires_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, DATE_ADD(NOW(), INTERVAL ? SECOND))");
        $st->execute([
            fy_sha256($code), $client['client_id'], $identity['id'], $redirect,
            TokenService::SCOPE_DEFAULT,
            $challenge !== '' ? $challenge : null,
            $challenge !== '' ? $challengeMethod : null,
            $nonce !== '' ? $nonce : null,
            $authMethod,
            fy_config()['auth_code_ttl'],
        ]);
        $sep = str_contains($redirect, '?') ? '&' : '?';
        header('Location: ' . $redirect . $sep . http_build_query(['code' => $code, 'state' => $state]));
        exit;
    }

    private static function errorRedirect(string $redirect, string $state, string $error): void {
        $sep = str_contains($redirect, '?') ? '&' : '?';
        header('Location: ' . $redirect . $sep . http_build_query(['error' => $error, 'state' => $state]));
        exit;
    }

    // ───────────────────── 短信发码 / 验码 ─────────────────────

    public static function smsSend(): void {
        $body = fy_json_body();
        $phone = isset($body['phone']) && is_string($body['phone']) ? trim($body['phone']) : '';
        fy_json_out(SmsAuth::send($phone));
    }

    /**
     * 验码即登录；未注册则自动建号（authorize 页面专用语义，注册政策=全校师生开放）。
     * 注意：验证码在此一次性消费，登录与注册共用一次校验，避免两段式消费矛盾。
     * （App 端 token 直连 grant fy_sms 仍保持「登录不建号」，语义不变。）
     */
    public static function smsVerify(): void {
        $body = fy_json_body();
        $phone = isset($body['phone']) && is_string($body['phone']) ? trim($body['phone']) : '';
        $code = isset($body['code']) && is_string($body['code']) ? trim($body['code']) : '';
        if (!preg_match('/^1\d{10}$/', $phone) || !preg_match('/^\d{6}$/', $code)) {
            fy_json_out(['success' => false, 'status' => 'invalid_params'], 400);
        }
        // 防爆破：与 token 端点同款锁定
        $st = fy_db()->prepare(
            "SELECT COUNT(*) FROM fy_sms_log WHERE phone = ? AND type = 'fyauth_fail'
             AND created_at > DATE_SUB(NOW(), INTERVAL 10 MINUTE)");
        $st->execute([$phone]);
        if ((int)$st->fetchColumn() >= 5) { fy_json_out(['success' => false, 'status' => 'locked'], 429); }

        if (!SmsAuth::verifyCode($phone, 'login', $code)) {
            $st = fy_db()->prepare(
                "INSERT INTO fy_sms_log (openid, created_at, phone, type) VALUES ('fyauth', NOW(), ?, 'fyauth_fail')");
            $st->execute([$phone]);
            fy_json_out(['success' => false, 'status' => 'invalid_code'], 400);
        }

        $identity = Identity::findByPhone($phone);
        $registered = true;
        if ($identity === null) {
            $id = Identity::create(['phone' => $phone]);
            $identity = Identity::find($id);
            $registered = false;
            if ($identity === null) { fy_json_out(['success' => false, 'status' => 'server_error'], 500); }
        }
        self::createSession($identity, 'sms');
        fy_json_out(['success' => true, 'status' => $registered ? 'logged_in' : 'registered_new', 'sub' => (string)$identity['id']]);
    }

    public static function logout(): void {
        self::clearSession();
        fy_json_out(['success' => true]);
    }

    // ───────────────────── 登录页 ─────────────────────

    private static function renderLogin(array $authorizeParams): void {
        $hidden = '';
        foreach (['client_id', 'redirect_uri', 'response_type', 'state', 'nonce', 'code_challenge', 'code_challenge_method', 'scope'] as $k) {
            if (isset($authorizeParams[$k]) && is_scalar($authorizeParams[$k])) {
                $hidden .= '<input type="hidden" name="' . htmlspecialchars($k, ENT_QUOTES) . '" value="'
                    . htmlspecialchars((string)$authorizeParams[$k], ENT_QUOTES) . '">';
            }
        }
        header('Content-Type: text/html; charset=UTF-8');
        header('Cache-Control: no-store');
        echo <<<'HTML'
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>飞扬账号登录</title>
<style>
  :root { color-scheme: light dark; }
  * { box-sizing: border-box; margin: 0; }
  body { font-family: system-ui, -apple-system, "PingFang SC", "Microsoft YaHei", sans-serif;
         background: #f7f8fa; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 24px; }
  .card { background: #fff; border-radius: 16px; padding: 36px 32px; width: 360px; max-width: 100%;
          box-shadow: 0 6px 24px rgba(0,0,0,.06); }
  h1 { font-size: 20px; color: #242632; margin-bottom: 4px; }
  .sub { font-size: 13px; color: #8a9099; margin-bottom: 24px; }
  input { width: 100%; height: 44px; border: 1px solid #d8dde3; border-radius: 10px; padding: 0 12px;
          font-size: 15px; outline: none; margin-bottom: 12px; }
  input:focus { border-color: #4187f2; }
  .row { display: flex; gap: 8px; }
  .row input { flex: 1; margin-bottom: 12px; }
  button { height: 44px; border: 0; border-radius: 10px; background: #4187f2; color: #fff;
           font-size: 15px; font-weight: 600; cursor: pointer; }
  button:disabled { opacity: .5; cursor: default; }
  .ghost { background: #eef4ff; color: #2c6fd6; width: 112px; flex: none; }
  .main { width: 100%; margin-top: 8px; }
  .msg { font-size: 13px; margin-top: 12px; min-height: 18px; color: #d64545; }
  .foot { margin-top: 18px; font-size: 12px; color: #9aa1a9; text-align: center; }
  @media (prefers-color-scheme: dark) {
    body { background: #121212; }
    .card { background: #1f1f1f; box-shadow: 0 0 0 1px #333; }
    h1 { color: #e8eaed; } .sub, .foot { color: #9aa1a9; }
    input { background: #171717; border-color: #3a3f45; color: #e8eaed; }
    .ghost { background: #223047; color: #7db2f8; }
  }
</style>
</head>
<body>
<div class="card">
  <h1>飞扬账号登录</h1>
  <div class="sub">登录后将继续跳转到申请访问的应用</div>
  <form id="f" onsubmit="return submitLogin(event)">
    HIDDEN_FIELDS
    <input id="phone" type="tel" maxlength="11" placeholder="手机号" autocomplete="tel" inputmode="numeric">
    <div class="row">
      <input id="code" type="text" maxlength="6" placeholder="短信验证码" inputmode="numeric">
      <button type="button" class="ghost" id="sendBtn" onclick="sendCode()">发送验证码</button>
    </div>
    <button type="submit" class="main" id="loginBtn">登录</button>
    <div class="msg" id="msg"></div>
  </form>
  <div class="foot">四川大学飞扬俱乐部 · 统一身份认证</div>
</div>
<script>
const $ = id => document.getElementById(id);
const msg = t => { $('msg').textContent = t || ''; };
async function post(url, data) {
  const r = await fetch(url, { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(data) });
  return { status: r.status, body: await r.json().catch(() => ({})) };
}
async function sendCode() {
  const phone = $('phone').value.trim();
  if (!/^1\d{10}$/.test(phone)) { msg('请输入正确的 11 位手机号'); return; }
  const btn = $('sendBtn'); btn.disabled = true;
  const { body } = await post('?route=sms/send', { phone });
  if (body.success) {
    msg('验证码已发送');
    let left = 60;
    const t = setInterval(() => { btn.textContent = left + 's'; if (--left < 0) { clearInterval(t); btn.disabled = false; btn.textContent = '重新发送'; } }, 1000);
  } else {
    msg({ too_frequent:'发送太频繁，请稍后再试', hourly_limit:'今日发送次数已达上限', sms_failed:'短信发送失败，请稍后重试', invalid_phone:'手机号格式不正确' }[body.status] || '发送失败');
    btn.disabled = false;
  }
}
async function submitLogin(e) {
  e.preventDefault();
  const phone = $('phone').value.trim(), code = $('code').value.trim();
  if (!/^1\d{10}$/.test(phone)) { msg('请输入正确的手机号'); return false; }
  if (!/^\d{6}$/.test(code)) { msg('请输入 6 位验证码'); return false; }
  $('loginBtn').disabled = true; msg('');
  const { body } = await post('?route=sms/verify', { phone, code });
  if (body.success) { location.reload(); return false; }
  msg({ invalid_code:'验证码错误或已过期', locked:'尝试次数过多，请 10 分钟后再试', invalid_params:'参数有误' }[body.status] || '登录失败');
  $('loginBtn').disabled = false;
  return false;
}
</script>
</body>
</html>
HTML;
    }
}
