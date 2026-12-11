<?php
// Authorize.php — OIDC 授权端点 + 统一登录页 + 登录态会话 + 邮箱强绑闸门
// 流程：GET authorize 校验 client/redirect/PKCE → 有登录态先过邮箱闸门再发码，无则渲染登录页
//       POST sms/send 发验证码（频控沿 fy_sms_log）→ POST sms/verify 验码种会话 → 重放 authorize 发码
// 邮箱闸门：未绑定邮箱的会话不得进入 /account 或取得 authorization code；绑定页连续两次重发后
//           才开放隐藏的「暂不绑定邮箱」，且只放行当前 session，下次登录重新强制。
// 安全：redirect_uri 与登记表逐字匹配；公共客户端强制 S256 PKCE；会话 cookie HttpOnly+Secure+SameSite=Lax

declare(strict_types=1);

final class Authorize {

    private const COOKIE = 'fyauth_sess';

    /** 强制绑定页：首次发送不计入重发；完成第 2 次重发（共 3 次成功发送）才允许跳过 */
    private const EMAIL_BIND_RESENDS_BEFORE_SKIP = 2;

    // ───────────────────── 会话 ─────────────────────

    public static function createSession(array $identity, string $authMethod): void {
        $cfg = fy_config();
        $raw = bin2hex(random_bytes(32));
        $st = fy_db()->prepare(
            "INSERT INTO fy_oidc_sessions (session_id, identity_id, auth_method, ip, user_agent, expires_at)
             VALUES (?, ?, ?, ?, ?, DATE_ADD(NOW(), INTERVAL ? SECOND))");
        $st->execute([fy_sha256($raw), $identity['id'], $authMethod, fy_client_ip(), fy_user_agent(), $cfg['session_ttl']]);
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
        $hash = fy_sha256($raw);
        $st = fy_db()->prepare(
            "SELECT s.auth_method FROM fy_oidc_sessions s
             WHERE s.session_id = ? AND s.expires_at > NOW() LIMIT 1");
        $st->execute([$hash]);
        $row = $st->fetch();
        if ($row === false) { return null; }
        // 会话活跃度：每次带登录态的请求刷新设备信息与最近使用时间
        $st = fy_db()->prepare(
            "UPDATE fy_oidc_sessions SET last_used_at = NOW(), user_agent = ? WHERE session_id = ?");
        $st->execute([fy_user_agent(), $hash]);
        $st = fy_db()->prepare(
            "SELECT i.*, r.role, r.department, r.is_dept_head, u.regtime AS member_since,
                    u.wants AS tech_wants, u.canDuo AS tech_can_duo, u.max_concurrent AS tech_max_concurrent,
                    s.session_id AS session_hash, s.email_skipped, s.email_bind_sends, s.email_skipped_at
             FROM fy_oidc_sessions s
             JOIN fy_identity i ON i.id = s.identity_id AND i.status='active'
             LEFT JOIN fy_identity_role r ON r.identity_id = i.id
             LEFT JOIN fy_identity_links lp ON lp.identity_id = i.id AND lp.is_primary = 1
             LEFT JOIN fy_users u ON u.id = lp.fy_user_id
             WHERE s.session_id = ? LIMIT 1");
        $st->execute([$hash]);
        $identity = $st->fetch();
        return $identity === false ? null : $identity;
    }

    /** AJAX/JSON 通道身份：网页会话 Cookie 优先，回退 Bearer（IdP JWT / App 30 天 token）。
     *  仅供 ?route=account/*、email 绑定等 JSON 端点使用；页面渲染与登出仍走会话。
     *  Bearer 通道把 App 存量 token 经 fy_identity_links 映射到飞扬身份，
     *  使「云上飞扬」App 可以原生调用账号中心接口（原生全内嵌，见 App account_page）。 */
    public static function currentIdentityApi(): ?array {
        $identity = self::currentIdentity();
        if ($identity !== null) { return $identity; }
        $id = Verify::identityFromBearerOrLegacy();
        if ($id === null) { return null; }
        return self::hydrateIdentity((int)$id['id']);
    }

    /** 按身份 id 取带展示字段的完整行（与 currentIdentity 的 JOIN 同构，缺会话字段）。 */
    public static function hydrateIdentity(int $identityId): ?array {
        $st = fy_db()->prepare(
            "SELECT i.*, r.role, r.department, r.is_dept_head,
                    u.regtime AS member_since,
                    u.wants AS tech_wants, u.canDuo AS tech_can_duo, u.max_concurrent AS tech_max_concurrent
             FROM fy_identity i
             LEFT JOIN fy_identity_role r ON r.identity_id = i.id
             LEFT JOIN fy_identity_links lp ON lp.identity_id = i.id AND lp.is_primary = 1
             LEFT JOIN fy_users u ON u.id = lp.fy_user_id
             WHERE i.id = ? AND i.status='active' LIMIT 1");
        $st->execute([$identityId]);
        $row = $st->fetch();
        return $row === false ? null : $row;
    }

    public static function clearSession(): void {
        $raw = $_COOKIE[self::COOKIE] ?? '';
        if (is_string($raw) && preg_match('/^[0-9a-f]{64}$/', $raw)) {
            $st = fy_db()->prepare("DELETE FROM fy_oidc_sessions WHERE session_id = ?");
            $st->execute([fy_sha256($raw)]);
        }
        setcookie(self::COOKIE, '', ['expires' => time() - 3600, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
    }

    /** 当前会话的 sha256(cookie)；用于只改本次会话的闸门状态 */
    private static function currentSessionHash(): string {
        $raw = $_COOKIE[self::COOKIE] ?? '';
        return is_string($raw) && preg_match('/^[0-9a-f]{64}$/', $raw) ? fy_sha256($raw) : '';
    }

    /** 邮箱已绑定（以 identity.email 为准，setEmail 是唯一入口） */
    private static function emailBound(array $identity): bool {
        return trim((string)($identity['email'] ?? '')) !== '';
    }

    /** 本次会话是否仍被强制邮箱闸门拦截 */
    public static function emailGateRequired(array $identity): bool {
        return !self::emailBound($identity) && (int)($identity['email_skipped'] ?? 0) !== 1;
    }

    /** 首次发送不计入重发：完成第 2 次重发后才允许展示跳过按钮 */
    private static function canSkipEmail(int $bindSends): bool {
        return max(0, $bindSends - 1) >= self::EMAIL_BIND_RESENDS_BEFORE_SKIP;
    }

    /** 统一入口：未绑定且未跳过当前会话时，渲染强制绑定页并终止请求 */
    public static function enforceEmailGate(array $identity, ?string $postLogin, ?array $authorizeParams): void {
        if (self::emailGateRequired($identity)) {
            self::renderEmailGate($postLogin, $authorizeParams, $identity);
        }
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
        self::enforceEmailGate($identity, null, $params);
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
        $identity = $purpose === 'bind' ? self::currentIdentityApi() : null;
        if ($purpose === 'bind' && $identity === null) {
            fy_json_out(['success' => false, 'status' => 'unauthorized'], 401);
        }
        $result = EmailAuth::send($email, $purpose);

        // 强绑闸门：只对「未绑定且未跳过」的当前会话计发送次数，服务端决定隐藏按钮能否出现
        $gateActive = $identity !== null && self::emailGateRequired($identity);
        if ($gateActive) {
            $sends = (int)($identity['email_bind_sends'] ?? 0);
            if (!empty($result['success'])) {
                $hash = self::currentSessionHash();
                if ($hash !== '') {
                    $st = fy_db()->prepare(
                        "UPDATE fy_oidc_sessions SET email_bind_sends = email_bind_sends + 1 WHERE session_id = ?");
                    $st->execute([$hash]);
                    $sends++;
                }
            }
            $result['email_bind_sends'] = $sends;
            $result['can_skip_email'] = self::canSkipEmail($sends);
        }
        fy_json_out($result);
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
        $identity = self::currentIdentityApi();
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

    /** 已重发两次后才可用：只跳过当前会话，下次登录重新强制绑定 */
    public static function emailSkip(): void {
        $identity = self::currentIdentity();
        if ($identity === null) { fy_json_out(['success' => false, 'status' => 'unauthorized'], 401); }
        if (self::emailBound($identity)) { fy_json_out(['success' => false, 'status' => 'already_bound'], 409); }
        if ((int)($identity['email_skipped'] ?? 0) === 1) {
            fy_json_out(['success' => true, 'status' => 'already_skipped']);
        }
        if (!self::canSkipEmail((int)($identity['email_bind_sends'] ?? 0))) {
            fy_json_out(['success' => false, 'status' => 'too_early'], 403);
        }
        $hash = self::currentSessionHash();
        if ($hash === '') { fy_json_out(['success' => false, 'status' => 'unauthorized'], 401); }
        $st = fy_db()->prepare(
            "UPDATE fy_oidc_sessions SET email_skipped = 1, email_skipped_at = NOW()
             WHERE session_id = ? AND email_skipped = 0");
        $st->execute([$hash]);
        fy_json_out(['success' => true, 'status' => 'skipped']);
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

    /** 强制邮箱绑定页：服务端拦截 authorize/账号中心后渲染，状态全部以当前会话为准 */
    private static function renderEmailGate(?string $postLogin, ?array $authorizeParams, array $identity): void {
        header('Content-Type: text/html; charset=UTF-8');
        header('X-Frame-Options: DENY');
        header('Cache-Control: no-store');
        // $authorizeParams 仅用于说明来源；authorize 场景直接 reload 当前 URL 复用原参数
        $canSkip = self::canSkipEmail((int)($identity['email_bind_sends'] ?? 0));
        $html = <<<'HTML'
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>飞扬账号 · 绑定邮箱</title>
<script>(function(){var t=null;try{t=localStorage.getItem("fy-theme")}catch(e){}if(!t){t=window.matchMedia&&window.matchMedia("(prefers-color-scheme: light)").matches?"light":"dark"}document.documentElement.setAttribute("data-theme",t)})();</script>
<link rel="stylesheet" href="/assets/fy-ui.css">
</head>
<body class="center-screen">
<button type="button" class="ef-theme" id="themeBtn" aria-label="切换深浅主题" title="切换深浅主题">THEME</button>
<div class="wrap ef-in">
  <div class="eyebrow"><b>// FEIYANG</b> EMAIL REQUIRED · 安全校验</div>
  <div class="brand"><span class="brand-en">VERIFY EMAIL</span><span class="brand-cn">请先绑定邮箱</span></div>
  <div class="sub">为保障账号找回与通知送达，使用飞扬账号前需验证并绑定邮箱。</div>
  <form id="gf" onsubmit="return submitBind(event)">
    <input class="ef-input" id="gemail" type="email" maxlength="254" placeholder="邮箱地址" autocomplete="email">
    <div class="row">
      <input class="ef-input" id="gcode" type="text" maxlength="6" placeholder="邮件验证码" inputmode="numeric">
      <button type="button" class="ef-btn ghost" id="gsend" onclick="sendGateCode()">发送验证码</button>
    </div>
    <button type="submit" class="ef-btn block" id="gbind">确认绑定并继续</button>
    <button type="button" class="ef-btn ghost block" id="gskip" style="display:none;margin-top:10px" onclick="skipBind()">暂不绑定邮箱</button>
    <div class="ef-msg" id="gmsg"></div>
  </form>
  <div class="foot ef-eyebrow"><b>// SCU</b> FEIYANG CLUB · 统一身份认证</div>
</div>
<script>
const $ = id => document.getElementById(id);
const POST_LOGIN = POST_LOGIN_JSON;
const CAN_SKIP_INITIAL = CAN_SKIP_JSON;
/* 深浅主题：默认跟随系统；切换时从按钮位置扩散圆形揭开新主题（View Transitions） */
(function () {
  var html = document.documentElement;
  var btn = document.getElementById('themeBtn');
  if (!btn) return;
  var still = window.matchMedia('(prefers-reduced-motion: reduce)');
  var MECH = 'cubic-bezier(0.7, 0, 0.2, 1)';
  var seq = 0;
  function label() { btn.textContent = html.getAttribute('data-theme') === 'light' ? 'DARK' : 'LIGHT'; }
  function flip() {
    var next = html.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
    html.setAttribute('data-theme', next);
    try { localStorage.setItem('fy-theme', next); } catch (e) {}
    label();
  }
  btn.addEventListener('click', function (e) {
    if (still.matches || !document.startViewTransition) return flip();
    var box = btn.getBoundingClientRect();
    var x = e.clientX || box.left + box.width / 2;
    var y = e.clientY || box.top + box.height / 2;
    var r = Math.hypot(Math.max(x, window.innerWidth - x), Math.max(y, window.innerHeight - y));
    var mine = ++seq;
    html.classList.add('ef-theming');
    var t = document.startViewTransition(flip);
    t.ready.then(function () {
      html.animate(
        { clipPath: ['circle(0px at ' + x + 'px ' + y + 'px)', 'circle(' + r + 'px at ' + x + 'px ' + y + 'px)'] },
        { duration: Math.max(240, Math.min(600, r / 3)), easing: MECH, pseudoElement: '::view-transition-new(root)' }
      );
    }).catch(function () {});
    t.finished.finally(function () { if (mine === seq) html.classList.remove('ef-theming'); });
  });
  label();
})();
const gmsg = t => { $('gmsg').textContent = t || ''; };
async function post(url, data) {
  const r = await fetch(url, { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(data) });
  return { status: r.status, body: await r.json().catch(() => ({})) };
}
function done() { if (POST_LOGIN) location.href = POST_LOGIN; else location.reload(); }
function showSkip() {
  $('gskip').style.display = 'block';
  gmsg('邮件投递可能有延迟；你可以重试、换一个邮箱，或本次暂不绑定（下次登录仍需绑定）。');
}
function countdown(btn) {
  btn.disabled = true; let left = 60;
  const t = setInterval(() => { btn.textContent = left + 's'; if (--left < 0) { clearInterval(t); btn.disabled = false; btn.textContent = '重新发送'; } }, 1000);
}
async function sendGateCode() {
  const email = $('gemail').value.trim();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) { gmsg('请输入正确的邮箱地址'); return; }
  const btn = $('gsend'); btn.disabled = true;
  const { body } = await post('?route=email/send', { email, purpose: 'bind' });
  if (body.can_skip_email) showSkip();
  if (body.success) { if (!body.can_skip_email) gmsg('验证码已发送，请查收邮件'); countdown(btn); }
  else { if (!body.can_skip_email) gmsg({ too_frequent:'发送太频繁，请稍后再试', hourly_limit:'发送次数已达上限，请 1 小时后再试', mail_failed:'邮件发送失败，请稍后重试' }[body.status] || '发送失败'); btn.disabled = false; }
}
async function submitBind(e) {
  e.preventDefault();
  const email = $('gemail').value.trim(), code = $('gcode').value.trim();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !/^\d{6}$/.test(code)) { gmsg('请填写邮箱和 6 位验证码'); return false; }
  $('gbind').disabled = true; gmsg('');
  const { body } = await post('?route=email/bind', { email, code });
  if (body.success) { done(); return false; }
  gmsg({ email_taken:'该邮箱已被其他账号绑定', invalid_code:'验证码错误或已过期', locked:'尝试次数过多，请稍后再试' }[body.status] || '绑定失败');
  $('gbind').disabled = false;
  return false;
}
async function skipBind() {
  if (!confirm('本次跳过邮箱绑定；下次登录仍会要求绑定。确认继续？')) return;
  const { body } = await post('?route=email/skip', {});
  if (body.success) { done(); return; }
  gmsg({ too_early:'请稍后再试', unauthorized:'登录已失效，请重新登录' }[body.status] || '操作失败');
}
if (CAN_SKIP_INITIAL) showSkip();
</script>
</body>
</html>
HTML;
        $html = strtr($html, [
            'POST_LOGIN_JSON' => json_encode($postLogin ?? null),
            'CAN_SKIP_JSON'   => $canSkip ? 'true' : 'false',
        ]);
        echo $html;
        exit;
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
<script>(function(){var t=null;try{t=localStorage.getItem("fy-theme")}catch(e){}if(!t){t=window.matchMedia&&window.matchMedia("(prefers-color-scheme: light)").matches?"light":"dark"}document.documentElement.setAttribute("data-theme",t)})();</script>
<link rel="stylesheet" href="/assets/fy-ui.css">
<script src="/assets/qrcode.min.js"></script>
</head>
<body class="center-screen">
<button type="button" class="ef-theme" id="themeBtn" aria-label="切换深浅主题" title="切换深浅主题">THEME</button>
<div class="wrap ef-in">
  <div class="eyebrow"><b>// FEIYANG</b> UNIFIED ACCOUNT</div>
  <div class="brand"><span class="brand-en">SIGN IN</span><span class="brand-cn">登录飞扬账号</span></div>
  <div class="sub">使用统一身份认证，登录飞扬全部服务</div>

  <button type="button" class="ef-btn block pkbig" id="pkBtn" onclick="passkeyLogin()">使用通行密钥登录</button>

  <div class="divider"><span>OR / 或使用</span></div>

  <div class="tabs">
    <button type="button" class="tab" id="tabQr" onclick="switchTab('qr')">扫码</button>
    <button type="button" class="tab on" id="tabEmail" onclick="switchTab('email')">邮箱</button>
    <button type="button" class="tab" id="tabPhone" onclick="switchTab('phone')">手机号</button>
  </div>

  <form id="f" onsubmit="return submitLogin(event)">
    <div class="pane" id="paneQr">
      <div class="qrwrap">
        <div class="ef-qrframe"><i></i><i></i><i></i><i></i><div id="qr">…</div></div>
        <div class="qrstate" id="qrstate">正在生成二维码…</div>
        <div class="qrhint">用已登录「云上飞扬」App 扫一扫 · 确认后本页自动登录</div>
      </div>
    </div>
    <div class="pane on" id="paneEmail">
      <input class="ef-input" id="email" type="email" maxlength="254" placeholder="已绑定的邮箱" autocomplete="email">
      <div class="row">
        <input class="ef-input" id="ecode" type="text" maxlength="6" placeholder="邮箱验证码" inputmode="numeric">
        <button type="button" class="ef-btn ghost" id="esendBtn" onclick="sendEmailCode()">发送验证码</button>
      </div>
    </div>
    <div class="pane" id="panePhone">
      <input class="ef-input" id="phone" type="tel" maxlength="11" placeholder="手机号 · 未注册将自动创建账号" autocomplete="tel" inputmode="numeric">
      <div class="row">
        <input class="ef-input" id="code" type="text" maxlength="6" placeholder="短信验证码" inputmode="numeric">
        <button type="button" class="ef-btn ghost" id="sendBtn" onclick="sendCode()">发送验证码</button>
      </div>
    </div>
    <button type="submit" class="ef-btn block" id="loginBtn" style="display:none">登录</button>
    <div class="ef-msg" id="msg"></div>
  </form>

  <div class="foot ef-eyebrow"><b>// SCU</b> FEIYANG CLUB · 统一身份认证</div>
</div>
<script>
const $ = id => document.getElementById(id);
/* 深浅主题：默认跟随系统；切换时从按钮位置扩散圆形揭开新主题（View Transitions） */
(function () {
  var html = document.documentElement;
  var btn = document.getElementById('themeBtn');
  if (!btn) return;
  var still = window.matchMedia('(prefers-reduced-motion: reduce)');
  var MECH = 'cubic-bezier(0.7, 0, 0.2, 1)';
  var seq = 0;
  function label() { btn.textContent = html.getAttribute('data-theme') === 'light' ? 'DARK' : 'LIGHT'; }
  function flip() {
    var next = html.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
    html.setAttribute('data-theme', next);
    try { localStorage.setItem('fy-theme', next); } catch (e) {}
    label();
  }
  btn.addEventListener('click', function (e) {
    if (still.matches || !document.startViewTransition) return flip();
    var box = btn.getBoundingClientRect();
    var x = e.clientX || box.left + box.width / 2;
    var y = e.clientY || box.top + box.height / 2;
    var r = Math.hypot(Math.max(x, window.innerWidth - x), Math.max(y, window.innerHeight - y));
    var mine = ++seq;
    html.classList.add('ef-theming');
    var t = document.startViewTransition(flip);
    t.ready.then(function () {
      html.animate(
        { clipPath: ['circle(0px at ' + x + 'px ' + y + 'px)', 'circle(' + r + 'px at ' + x + 'px ' + y + 'px)'] },
        { duration: Math.max(240, Math.min(600, r / 3)), easing: MECH, pseudoElement: '::view-transition-new(root)' }
      );
    }).catch(function () {});
    t.finished.finally(function () { if (mine === seq) html.classList.remove('ef-theming'); });
  });
  label();
})();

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
        exit;
    }
}
