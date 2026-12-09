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
        if ($identity === null) { self::renderLoginForAuthorize($params); exit; }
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

    // ───────────────────── 邮箱发码 / 验码 / 绑定 ─────────────────────

    public static function emailSend(): void {
        $body = fy_json_body();
        $email = isset($body['email']) && is_string($body['email']) ? $body['email'] : '';
        $purpose = isset($body['purpose']) && is_string($body['purpose']) ? $body['purpose'] : 'login';
        // bind 用途要求已登录（防未认证者对他人邮箱滥发）
        if ($purpose === 'bind' && self::currentIdentity() === null) {
            fy_json_out(['success' => false, 'status' => 'unauthorized'], 401);
        }
        fy_json_out(EmailAuth::send($email, $purpose));
    }

    /** 邮箱验证码登录：只认已绑定身份（邮箱不建号，绑定走 bind 流程） */
    public static function emailVerify(): void {
        $body = fy_json_body();
        $email = EmailAuth::normalize(isset($body['email']) && is_string($body['email']) ? $body['email'] : '');
        $code = isset($body['code']) && is_string($body['code']) ? trim($body['code']) : '';
        if ($email === null || !preg_match('/^\d{6}$/', $code)) {
            fy_json_out(['success' => false, 'status' => 'invalid_params'], 400);
        }
        if (RateGuard::count('ip:' . fy_client_ip(), 'email_fail_ip') >= 10) {
            fy_json_out(['success' => false, 'status' => 'locked'], 429);
        }
        if (!EmailAuth::verifyCode($email, 'login', $code)) {
            RateGuard::hit('rcpt:' . $email, 'email_fail');
            RateGuard::hit('ip:' . fy_client_ip(), 'email_fail_ip');
            fy_json_out(['success' => false, 'status' => 'invalid_code'], 400);
        }
        $identity = Identity::findByBinding('email', $email);
        if ($identity === null) {
            fy_json_out(['success' => false, 'status' => 'email_not_bound']);
        }
        self::createSession($identity, 'email');
        fy_json_out(['success' => true, 'status' => 'logged_in', 'sub' => (string)$identity['id']]);
    }

    /** 绑定邮箱到当前登录会话（强制绑定状态机的落点）；验证码 purpose=bind */
    public static function emailBind(): void {
        $identity = self::currentIdentity();
        if ($identity === null) { fy_json_out(['success' => false, 'status' => 'unauthorized'], 401); }
        $body = fy_json_body();
        $email = EmailAuth::normalize(isset($body['email']) && is_string($body['email']) ? $body['email'] : '');
        $code = isset($body['code']) && is_string($body['code']) ? trim($body['code']) : '';
        if ($email === null || !preg_match('/^\d{6}$/', $code)) {
            fy_json_out(['success' => false, 'status' => 'invalid_params'], 400);
        }
        // 外围频控：与 emailVerify 同款键位（同邮箱 10 分钟失败 ≥5 锁定），防烧码干扰
        if (RateGuard::count('rcpt:' . $email, 'email_fail') >= 5) {
            fy_json_out(['success' => false, 'status' => 'locked'], 429);
        }
        // 占用预检在消费验证码之前：目标邮箱已被占 → 直接 409，码不烧（换绑另一邮箱无需重发）
        $pre = Identity::emailAvailable($email, (int)$identity['id']);
        if ($pre !== true) {
            fy_json_out(['success' => false, 'status' => $pre], 409);
        }
        if (!EmailAuth::verifyCode($email, 'bind', $code)) {
            RateGuard::hit('rcpt:' . $email, 'email_fail');
            RateGuard::hit('ip:' . fy_client_ip(), 'email_fail_ip');
            fy_json_out(['success' => false, 'status' => 'invalid_code'], 400);
        }
        $r = Identity::setEmail((int)$identity['id'], $email, true);
        if (!$r['ok']) {
            fy_json_out(['success' => false, 'status' => $r['reason']], 409);
        }
        fy_json_out(['success' => true, 'status' => 'bound', 'sub' => (string)$identity['id']]);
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

    /** authorize 授权页入口：登录成功后 location.reload()，会话生效后自动发码跳回应用 */
    public static function renderLoginForAuthorize(array $authorizeParams): void {
        self::renderLogin(null, $authorizeParams);
    }

    /**
     * 统一登录页（四通道：通行密钥/扫码/邮箱/手机号）。
     * $postLogin 非空：登录成功后跳转该 URL（账号中心分流用）；
     * $authorizeParams 非空：authorize 授权上下文，登录成功后 reload 复用当前 URL 自动发码。
     */
    public static function renderLogin(?string $postLogin, ?array $authorizeParams): void {
        header('Content-Type: text/html; charset=UTF-8');
        header('X-Frame-Options: DENY');
        header('Cache-Control: no-store');
        $html = <<<'HTML'
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>飞扬账号 · 登录</title>
<script src="/assets/qrcode.min.js"></script>
<style>
  :root { color-scheme: light dark; }
  * { box-sizing: border-box; margin: 0; }
  body { font-family: system-ui, -apple-system, "PingFang SC", "Microsoft YaHei", sans-serif;
         background: #f7f8fa; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 24px; }
  .card { background: #fff; border-radius: 16px; padding: 32px 30px; width: 380px; max-width: 100%;
          box-shadow: 0 6px 24px rgba(0,0,0,.06); }
  h1 { font-size: 20px; color: #242632; margin-bottom: 4px; text-align: center; }
  .sub { font-size: 13px; color: #8a9099; margin-bottom: 18px; text-align: center; }
  .pk { width: 100%; height: 44px; border: 0; border-radius: 10px; background: #9c252b; color: #fff;
        font-size: 15px; font-weight: 600; cursor: pointer; }
  .pk:disabled { opacity: .5; }
  .divider { display: flex; align-items: center; gap: 10px; margin: 16px 0 12px; color: #9aa1a9; font-size: 12px; }
  .divider::before, .divider::after { content: ''; flex: 1; height: 1px; background: #e3e6ea; }
  .tabs { display: flex; gap: 6px; margin-bottom: 16px; background: #eef1f5; border-radius: 10px; padding: 4px; }
  .tab { flex: 1; height: 34px; border: 0; border-radius: 8px; background: transparent; color: #5c6470; font-size: 13px; cursor: pointer; }
  .tab.on { background: #fff; color: #242632; font-weight: 600; box-shadow: 0 1px 3px rgba(0,0,0,.08); }
  .pane { display: none; } .pane.on { display: block; }
  input { width: 100%; height: 44px; border: 1px solid #d8dde3; border-radius: 10px; padding: 0 12px;
          font-size: 15px; outline: none; margin-bottom: 12px; }
  input:focus { border-color: #4187f2; }
  .row { display: flex; gap: 8px; }
  .row input { flex: 1; margin-bottom: 12px; }
  button.act { height: 44px; border: 0; border-radius: 10px; background: #4187f2; color: #fff;
               font-size: 15px; font-weight: 600; cursor: pointer; }
  button.act:disabled { opacity: .5; }
  .ghost { background: #eef4ff; color: #2c6fd6; width: 112px; flex: none; }
  .main { width: 100%; margin-top: 8px; }
  .qrbox { display: flex; flex-direction: column; align-items: center; padding: 8px 0 4px; }
  #qr { width: 180px; height: 180px; padding: 10px; border: 1px solid #e3e6ea; border-radius: 12px; background: #fff; }
  .qrstate { font-size: 13px; color: #5c6470; margin-top: 10px; min-height: 18px; }
  .qrhint { font-size: 12px; color: #9aa1a9; margin-top: 4px; text-align: center; }
  .msg { font-size: 13px; margin-top: 12px; min-height: 18px; color: #d64545; }
  .foot { margin-top: 18px; font-size: 12px; color: #9aa1a9; text-align: center; }
  @media (prefers-color-scheme: dark) {
    body { background: #121212; }
    .card { background: #1f1f1f; box-shadow: 0 0 0 1px #333; }
    h1 { color: #e8eaed; } .sub, .qrhint, .foot { color: #9aa1a9; }
    .tabs { background: #171717; }
    .tab { color: #9aa1a9; } .tab.on { background: #2a2d31; color: #e8eaed; }
    input { background: #171717; border-color: #3a3f45; color: #e8eaed; }
    .ghost { background: #223047; color: #7db2f8; }
    .divider::before, .divider::after { background: #3a3f45; }
    #qr { border-color: #3a3f45; }
  }
</style>
</head>
<body>
<div class="card">
  <h1>飞扬账号</h1>
  <div class="sub">一个账号，登录飞扬全部服务</div>
  <button type="button" class="pk" id="pkBtn" onclick="passkeyLogin()">使用通行密钥登录</button>
  <div class="divider"><span>或使用以下方式</span></div>
  <div class="tabs">
    <button type="button" class="tab" id="tabQr" onclick="switchTab('qr')">扫码</button>
    <button type="button" class="tab on" id="tabEmail" onclick="switchTab('email')">邮箱</button>
    <button type="button" class="tab" id="tabPhone" onclick="switchTab('phone')">手机号</button>
  </div>
  <form id="f" onsubmit="return submitLogin(event)">
    <div class="pane" id="paneQr">
      <div class="qrbox">
        <div id="qr">二维码加载中</div>
        <div class="qrstate" id="qrstate">正在生成二维码…</div>
        <div class="qrhint">用已登录「云上飞扬」App 的扫一扫，确认后本页自动登录</div>
      </div>
    </div>
    <div class="pane on" id="paneEmail">
      <input id="email" type="email" maxlength="254" placeholder="已绑定的邮箱" autocomplete="email">
      <div class="row">
        <input id="ecode" type="text" maxlength="6" placeholder="邮箱验证码" inputmode="numeric">
        <button type="button" class="ghost" id="esendBtn" onclick="sendEmailCode()">发送验证码</button>
      </div>
    </div>
    <div class="pane" id="panePhone">
      <input id="phone" type="tel" maxlength="11" placeholder="手机号（未注册将自动创建账号）" autocomplete="tel" inputmode="numeric">
      <div class="row">
        <input id="code" type="text" maxlength="6" placeholder="短信验证码" inputmode="numeric">
        <button type="button" class="ghost" id="sendBtn" onclick="sendCode()">发送验证码</button>
      </div>
    </div>
    <button type="submit" class="main act" id="loginBtn" style="display:none">登录</button>
    <div class="msg" id="msg"></div>
  </form>
  <div class="foot">四川大学飞扬俱乐部 · 统一身份认证</div>
</div>
<script>
const $ = id => document.getElementById(id);
const msg = t => { $('msg').textContent = t || ''; };
let mode = 'email';
let qrTimer = null, qrToken = null;
const POST_LOGIN = POST_LOGIN_JSON;
async function post(url, data) {
  const r = await fetch(url, { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(data) });
  return { status: r.status, body: await r.json().catch(() => ({})) };
}
function done() {
  if (POST_LOGIN) location.href = POST_LOGIN; else location.reload();
}
function switchTab(m) {
  mode = m; msg('');
  for (const t of ['qr','email','phone']) {
    $('tab' + t.charAt(0).toUpperCase() + t.slice(1)).classList.toggle('on', m === t);
    $('pane' + t.charAt(0).toUpperCase() + t.slice(1)).classList.toggle('on', m === t);
  }
  $('loginBtn').style.display = (m === 'qr') ? 'none' : '';
  if (m === 'qr') startQr(); else stopQr();
}
function stopQr() { if (qrTimer) { clearInterval(qrTimer); qrTimer = null; } }
async function startQr() {
  stopQr();
  $('qr').innerHTML = '二维码加载中'; $('qrstate').textContent = '正在生成二维码…';
  const { body } = await post('?route=qr/create', { platform: 'web-login' });
  if (!body.success) { $('qr').textContent = '×'; $('qrstate').textContent = '二维码生成失败，请稍后重试'; return; }
  qrToken = body.poll_token;
  const el = $('qr'); el.innerHTML = '';
  new QRCode(el, { text: '[fylogin];' + body.session_id, width: 160, height: 160, correctLevel: QRCode.CorrectLevel.M });
  $('qrstate').textContent = '等待扫描…';
  qrTimer = setInterval(async () => {
    const { body: p } = await post('?route=qr/poll', { poll_token: qrToken });
    if (!p.success) { return; }
    if (p.status === 'scanned') $('qrstate').textContent = '已扫描，请在 App 上确认';
    else if (p.status === 'confirmed') {
      stopQr(); $('qrstate').textContent = '已确认，正在登录…';
      const { body: v } = await post('?route=qr/verify', { poll_token: qrToken });
      if (v.success) done();
      else { $('qrstate').textContent = v.status === 'expired' ? '已超时，请刷新二维码' : '登录失败：' + (v.status || ''); }
    } else if (p.status === 'cancelled' || p.status === 'expired' || p.status === 'consumed') {
      stopQr(); $('qrstate').textContent = p.status === 'cancelled' ? '已在 App 上拒绝' : '二维码已过期';
      const b = document.createElement('button'); b.type='button'; b.className='ghost'; b.textContent='刷新二维码';
      b.style.marginTop='8px'; b.onclick = () => startQr(); $('qrstate').appendChild(document.createElement('br')); $('qrstate').appendChild(b);
    }
  }, 2500);
}
function b64uToBuf(b64) {
  const bin = atob(b64.replace(/-/g, '+').replace(/_/g, '/'));
  const buf = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
  return buf.buffer;
}
function bufToB64u(buf) {
  const b = new Uint8Array(buf); let s = '';
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
async function passkeyLogin() {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    msg('此浏览器不支持通行密钥，请用扫码、邮箱或手机号登录'); return;
  }
  $('pkBtn').disabled = true; msg('');
  try {
    const { body } = await post('?route=passkey/login_options', {});
    if (!body.success) throw new Error(body.status || 'options');
    const opts = body.options.publicKey;
    opts.challenge = b64uToBuf(opts.challenge);
    opts.userVerification = 'required';
    const cred = await navigator.credentials.get({ publicKey: opts });
    const r = await post('?route=passkey/login_verify', { credential: {
      id: cred.id,
      credentialId: bufToB64u(cred.rawId),
      rawId: bufToB64u(cred.rawId),
      clientDataJSON: bufToB64u(cred.response.clientDataJSON),
      authenticatorData: bufToB64u(cred.response.authenticatorData),
      signature: bufToB64u(cred.response.signature),
    }});
    if (r.body.success) { done(); return; }
    msg({
      credential_not_found: '通行密钥未注册或已删除：请先用扫码/邮箱/手机号登录，到账号中心注册',
      challenge_invalid: '登录已过期，请重试',
      cloned_authenticator: '检测到异常凭据，已拒绝'
    }[r.body.status] || '通行密钥验证失败');
  } catch (err) {
    msg(err && err.name === 'NotAllowedError'
      ? '未找到可用的通行密钥：请先用扫码/邮箱/手机号登录，到账号中心注册'
      : '通行密钥登录失败：' + (err && (err.message || err.name)));
  }
  $('pkBtn').disabled = false;
}
function countdown(btn) {
  btn.disabled = true; let left = 60;
  const t = setInterval(() => { btn.textContent = left + 's'; if (--left < 0) { clearInterval(t); btn.disabled = false; btn.textContent = '重新发送'; } }, 1000);
}
const SEND_ERR = {
  too_frequent: '发送太频繁，请稍后再试',
  hourly_limit: '发送次数已达上限，请 1 小时后再试',
  ip_hourly_limit: '发送次数已达上限，请稍后再试',
  mail_failed: '邮件发送失败，请稍后重试',
  sms_failed: '短信发送失败，请稍后重试',
  invalid_email: '邮箱格式不正确',
  invalid_phone: '手机号格式不正确'
};
async function sendEmailCode() {
  const email = $('email').value.trim();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) { msg('请输入正确的邮箱地址'); return; }
  const btn = $('esendBtn'); btn.disabled = true;
  const { body } = await post('?route=email/send', { email, purpose: 'login' });
  if (body.success) { msg('验证码已发送，请查收邮件'); countdown(btn); }
  else { msg(SEND_ERR[body.status] || '发送失败'); btn.disabled = false; }
}
async function sendCode() {
  const phone = $('phone').value.trim();
  if (!/^1\d{10}$/.test(phone)) { msg('请输入正确的 11 位手机号'); return; }
  const btn = $('sendBtn'); btn.disabled = true;
  const { body } = await post('?route=sms/send', { phone });
  if (body.success) { msg('验证码已发送'); countdown(btn); }
  else { msg(SEND_ERR[body.status] || '发送失败'); btn.disabled = false; }
}
async function submitLogin(e) {
  e.preventDefault();
  const code = (mode === 'email' ? $('ecode') : $('code')).value.trim();
  if (!/^\d{6}$/.test(code)) { msg('请输入 6 位验证码'); return false; }
  $('loginBtn').disabled = true; msg('');
  let resp;
  if (mode === 'email') {
    const email = $('email').value.trim();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) { msg('请输入正确的邮箱地址'); $('loginBtn').disabled = false; return false; }
    resp = await post('?route=email/verify', { email, code });
    if (resp.body.status === 'email_not_bound') {
      msg('该邮箱未绑定飞扬账号：请先用手机号登录，再到账号中心绑定');
      $('loginBtn').disabled = false; return false;
    }
  } else {
    const phone = $('phone').value.trim();
    if (!/^1\d{10}$/.test(phone)) { msg('请输入正确的手机号'); $('loginBtn').disabled = false; return false; }
    resp = await post('?route=sms/verify', { phone, code });
  }
  if (resp.body.success) { done(); return false; }
  msg({ invalid_code: '验证码错误或已过期', locked: '尝试次数过多，请 10 分钟后再试', invalid_params: '参数有误' }[resp.body.status] || '登录失败');
  $('loginBtn').disabled = false;
  return false;
}
</script>
</body>
</html>
HTML;
        $html = str_replace('POST_LOGIN_JSON', json_encode($postLogin ?? null), $html);
        echo $html;
    }
}
