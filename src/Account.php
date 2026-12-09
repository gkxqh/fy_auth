<?php
// Account.php — 账号中心（v1）：资料 / 安全（通行密钥+邮箱绑定+会话撤销）/ 我的服务。
// 分流（Google 风格）：根路径未登录 → 统一登录页（登录后回 /account）；已登录 → 本页。
// 授权应用列表、强制邮箱绑定状态机、微信小程序码扫码 = 后续批次。

declare(strict_types=1);

final class Account {

    /** 根路径（智能分流）与 /account 共用入口 */
    public static function entry(bool $isRoot): void {
        $identity = Authorize::currentIdentity();
        if ($identity === null) {
            Authorize::renderLogin('/account', null);
            return;   // renderLogin 自身 echo+exit 兜底，此处再 return 防落 renderPage(null)
        }
        if ($isRoot) {
            header('Location: /account');
            exit;
        }
        self::renderPage($identity);
    }

    /** POST ?route=account/profile {nickname, campus} —— 资料修改（白名单键走 updateProfile） */
    public static function updateProfile(): void {
        $identity = Authorize::currentIdentity();
        if ($identity === null) { fy_json_out(['success' => false, 'status' => 'unauthorized'], 401); }
        $body = fy_json_body();
        $fields = [];
        if (isset($body['nickname'])) {
            $nick = is_string($body['nickname']) ? trim($body['nickname']) : '';
            if ($nick === '' || mb_strlen($nick) > 64) { fy_json_out(['success' => false, 'message' => '昵称需 1-64 字'], 400); }
            $fields['nickname'] = $nick;
        }
        if (isset($body['campus'])) {
            $campus = is_string($body['campus']) ? trim($body['campus']) : '';
            if (mb_strlen($campus) > 10) { fy_json_out(['success' => false, 'message' => '校区过长'], 400); }
            $fields['campus'] = $campus;
        }
        Identity::updateProfile((int)$identity['id'], $fields);
        fy_json_out(['success' => true]);
    }

    /** POST ?route=account/sessions_revoke —— 退出所有设备（含本会话） */
    public static function sessionsRevoke(): void {
        $identity = Authorize::currentIdentity();
        if ($identity === null) { fy_json_out(['success' => false, 'status' => 'unauthorized'], 401); }
        Authorize::clearSession();
        Identity::revokeAll((int)$identity['id']);
        fy_json_out(['success' => true]);
    }

    // ───────────────────── 页面 ─────────────────────

    private static function renderPage(array $identity): void {
        header('Content-Type: text/html; charset=UTF-8');
        header('Cache-Control: no-store');
        header('X-Frame-Options: DENY');

        $nick = (string)($identity['nickname'] ?? '');
        $roleCn = ['user' => '普通用户', 'technician' => '技术员', 'admin' => '管理员'][($identity['role'] ?? 'user')] ?? '普通用户';
        $campus = (string)($identity['campus'] ?? '');
        $phone = (string)($identity['phone'] ?? '');
        $phoneMasked = $phone !== '' ? substr($phone, 0, 3) . '****' . substr($phone, -4) : '未绑定';
        $email = (string)($identity['email'] ?? '');
        $emailBound = $email !== '';
        $avatarChar = mb_substr($nick !== '' ? $nick : '飞', 0, 1);
        $created = substr((string)($identity['created_at'] ?? ''), 0, 10);

        $html = <<<HTML
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>飞扬账号 · 账号中心</title>
<style>
  :root { color-scheme: light dark; }
  * { box-sizing: border-box; margin: 0; }
  body { font-family: system-ui, -apple-system, "PingFang SC", "Microsoft YaHei", sans-serif;
         background: #f7f8fa; min-height: 100vh; padding: 24px 16px 48px; color: #242632; }
  .wrap { max-width: 720px; margin: 0 auto; }
  .head { display: flex; align-items: center; gap: 14px; margin-bottom: 20px; }
  .avatar { width: 56px; height: 56px; border-radius: 50%; background: #9c252b; color: #fff;
            display: flex; align-items: center; justify-content: center; font-size: 26px; font-weight: 600; flex: none; }
  .who h1 { font-size: 19px; margin: 0 0 2px; }
  .who small { color: #8a9099; font-size: 13px; }
  .chip { display: inline-block; background: #f3f4f6; color: #5c6470; border-radius: 999px;
          padding: 2px 10px; font-size: 12px; margin-left: 6px; vertical-align: 2px; }
  .card { background: #fff; border-radius: 14px; padding: 20px; margin-bottom: 14px; box-shadow: 0 2px 10px rgba(0,0,0,.04); }
  .card h2 { font-size: 15px; margin: 0 0 14px; color: #242632; }
  .kv { display: flex; justify-content: space-between; align-items: center; padding: 8px 0; font-size: 14px;
        border-bottom: 1px solid #f2f4f7; gap: 10px; flex-wrap: wrap; }
  .kv:last-child { border-bottom: 0; }
  .kv .k { color: #5c6470; flex: none; }
  .kv .v { color: #242632; word-break: break-all; text-align: right; }
  input { height: 38px; border: 1px solid #d8dde3; border-radius: 8px; padding: 0 10px; font-size: 14px; width: 180px; }
  button { height: 36px; border: 0; border-radius: 8px; background: #4187f2; color: #fff; font-size: 13px;
           font-weight: 600; cursor: pointer; padding: 0 14px; }
  button.red { background: #9c252b; }
  button.ghost { background: #eef4ff; color: #2c6fd6; }
  button.danger { background: #fdf0f0; color: #d64545; }
  .pk { border: 1px solid #e3e6ea; border-radius: 10px; padding: 10px 12px; margin-bottom: 8px; font-size: 14px;
        display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; }
  .pk small { color: #8a9099; display: block; }
  .bindbox { display: none; margin-top: 8px; padding: 10px; background: #f7f9fc; border-radius: 10px; }
  .bindbox .row { display: flex; gap: 8px; margin-bottom: 8px; }
  .bindbox input { flex: 1; width: auto; }
  .services { display: grid; grid-template-columns: repeat(auto-fill, minmax(150px, 1fr)); gap: 10px; }
  .svc { border: 1px solid #e3e6ea; border-radius: 10px; padding: 12px; font-size: 14px; color: #242632;
         text-decoration: none; display: block; }
  .svc:hover { border-color: #4187f2; }
  .svc small { color: #8a9099; display: block; margin-top: 2px; }
  .m { font-size: 13px; margin-top: 8px; min-height: 16px; color: #d64545; }
  .ok { color: #2e9e5b; }
  @media (prefers-color-scheme: dark) {
    body { background: #121212; }
    .card { background: #1f1f1f; box-shadow: 0 0 0 1px #333; }
    .who h1, .card h2, .kv .v { color: #e8eaed; }
    .who small, .kv .k, .svc small { color: #9aa1a9; }
    .chip { background: #2a2d31; color: #9aa1a9; }
    .pk, .svc { border-color: #3a3f45; }
    input { background: #171717; border-color: #3a3f45; color: #e8eaed; }
    .bindbox { background: #171717; }
    button.danger { background: #3a2426; }
  }
</style>
</head>
<body>
<div class="wrap">
  <div class="head">
    <div class="avatar">AVATAR_CHAR</div>
    <div class="who">
      <h1>NICK <span class="chip">ROLE_CN</span></h1>
      <small>加入于 CREATED · 加入日期为账号创建时间</small>
    </div>
  </div>

  <div class="card">
    <h2>个人资料</h2>
    <div class="kv"><span class="k">昵称</span><span class="v"><input id="nick" value="NICK_ATTR" maxlength="64"></span></div>
    <div class="kv"><span class="k">校区</span><span class="v"><input id="campus" value="CAMPUS_ATTR" maxlength="10" placeholder="江安/望江/华西"></span></div>
    <div class="kv"><span class="k">手机号</span><span class="v">PHONE_MASKED</span></div>
    <div class="kv"><span class="k">保存</span><span class="v"><button onclick="saveProfile()">保存修改</button></span></div>
    <div class="m" id="pm"></div>
  </div>

  <div class="card">
    <h2>邮箱</h2>
    <div class="kv"><span class="k">绑定邮箱</span><span class="v" id="emailView">EMAIL_VIEW</span></div>
    <div class="bindbox" id="bindBox">
      <div class="row"><input id="bindEmail" type="email" maxlength="254" placeholder="邮箱地址"></div>
      <div class="row"><input id="bindCode" maxlength="6" placeholder="邮件验证码" inputmode="numeric">
        <button class="ghost" id="bindSend" onclick="sendBindCode()">发送验证码</button></div>
      <button onclick="doBind()">确认绑定</button>
    </div>
    <div class="m" id="bm"></div>
  </div>

  <div class="card">
    <h2>通行密钥</h2>
    <div id="pkList"><div class="pk"><small>加载中…</small></div></div>
    <div style="display:flex;gap:8px;margin-top:10px;align-items:center">
      <input id="pkname" placeholder="密钥名称（如：我的 MacBook）">
      <button class="red" onclick="registerPk()">注册通行密钥</button>
    </div>
    <div class="m" id="pkm"></div>
  </div>

  <div class="card">
    <h2>我的服务</h2>
    <div class="services">
      <a class="svc" href="https://app.feiyang.ac.cn/" target="_blank" rel="noopener">云上飞扬<small>报修 · 活动 · 网页版</small></a>
      <a class="svc" href="https://forum.feiyang.ac.cn/" target="_blank" rel="noopener">飞扬论坛<small>问答社区</small></a>
      <a class="svc" href="https://wiki.feiyang.ac.cn/" target="_blank" rel="noopener">飞扬 Wiki<small>维修知识库</small></a>
      <a class="svc" href="https://pan.feiyang.ac.cn/" target="_blank" rel="noopener">飞扬云盘<small>文件存储</small></a>
    </div>
  </div>

  <div class="card">
    <h2>会话</h2>
    <div class="kv"><span class="k">退出所有设备</span><span class="v"><button class="danger" onclick="revokeAll()">全部退出</button></span></div>
    <div class="m" id="sm"></div>
  </div>
</div>
<script>
const \$ = id => document.getElementById(id);
const P = (url, data) => fetch(url, { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(data || {}) })
  .then(r => r.json().catch(() => ({})));
function b64uToBuf(b64) {
  const bin = atob(b64.replace(/-/g, '+').replace(/_/g, '/'));
  const buf = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
  return buf.buffer;
}
function bufToB64u(buf) {
  const b = new Uint8Array(buf); let s = '';
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
}
async function saveProfile() {
  const { body } = await P('?route=account/profile', { nickname: \$('nick').value.trim(), campus: \$('campus').value.trim() });
  \$('pm').textContent = body.success ? '已保存' : (body.message || '保存失败');
  \$('pm').className = 'm' + (body.success ? ' ok' : '');
  if (body.success) setTimeout(() => location.reload(), 600);
}
let bindShown = false;
function toggleBind() {
  bindShown = !bindShown;
  \$('bindBox').style.display = bindShown ? 'block' : 'none';
}
async function sendBindCode() {
  const email = \$('bindEmail').value.trim();
  if (!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email)) { \$('bm').textContent = '邮箱格式不正确'; return; }
  const btn = \$('bindSend'); btn.disabled = true;
  const { body } = await P('?route=email/send', { email, purpose: 'bind' });
  if (body.success) { \$('bm').textContent = '验证码已发送'; let l = 60; const t = setInterval(() => { btn.textContent = l + 's'; if (--l < 0) { clearInterval(t); btn.disabled = false; btn.textContent = '重新发送'; } }, 1000); }
  else { \$('bm').textContent = { too_frequent: '发送太频繁', hourly_limit: '次数已达上限', mail_failed: '发送失败，请稍后重试' }[body.status] || '发送失败'; btn.disabled = false; }
}
async function doBind() {
  const email = \$('bindEmail').value.trim(), code = \$('bindCode').value.trim();
  if (!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email) || !/^\\d{6}$/.test(code)) { \$('bm').textContent = '请填写完整'; return; }
  const { body } = await P('?route=email/bind', { email, code });
  if (body.success) { \$('bm').textContent = '绑定成功'; setTimeout(() => location.reload(), 600); }
  else \$('bm').textContent = { email_taken: '该邮箱已被其他账号绑定', invalid_code: '验证码错误或已过期' }[body.status] || '绑定失败';
}
async function loadPk() {
  const { body } = await P('?route=passkey/list', {});
  const el = \$('pkList'); el.innerHTML = '';
  if (!body.success || !body.passkeys.length) { el.innerHTML = '<div class="pk"><small>尚未注册通行密钥——注册后可在任意设备免密登录</small></div>'; return; }
  for (const k of body.passkeys) {
    const row = document.createElement('div'); row.className = 'pk';
    const info = document.createElement('div');
    const nm = document.createElement('b');
    nm.textContent = k.name || ('密钥 #' + k.id);
    const sm = document.createElement('small');
    sm.textContent = k.last_used_at ? ('最近使用 ' + k.last_used_at) : '从未使用';
    info.appendChild(nm); info.appendChild(sm);
    const del = document.createElement('button'); del.className = 'ghost'; del.textContent = '删除';
    del.onclick = async () => {
      if (!confirm('删除后对应设备将无法免密登录，确认？')) return;
      const { body: rb } = await P('?route=passkey/delete', { id: k.id });
      if (rb.success) loadPk(); else \$('pkm').textContent = '删除失败';
    };
    row.appendChild(info); row.appendChild(del); el.appendChild(row);
  }
}
async function registerPk() {
  \$('pkm').textContent = '';
  try {
    const { body } = await P('?route=passkey/register_options', {});
    if (!body.success) throw new Error(body.status || 'options');
    const opts = body.options.publicKey;
    opts.challenge = b64uToBuf(opts.challenge);
    opts.user.id = b64uToBuf(opts.user.id);
    opts.excludeCredentials = (opts.excludeCredentials || []).map(c => ({ id: b64uToBuf(c.id), type: c.type }));
    const cred = await navigator.credentials.create({ publicKey: opts });
    const r = await P('?route=passkey/register_verify', {
      name: \$('pkname').value.trim() || '通行密钥',
      credential: {
        id: cred.id, credentialId: bufToB64u(cred.rawId), rawId: bufToB64u(cred.rawId),
        clientDataJSON: bufToB64u(cred.response.clientDataJSON),
        attestationObject: bufToB64u(cred.response.attestationObject),
      }
    });
    if (r.body.success) { \$('pkm').textContent = '注册成功'; \$('pkm').className = 'm ok'; loadPk(); }
    else \$('pkm').textContent = { credential_taken: '该密钥已被其他账号注册', attestation_failed: '校验失败' }[r.body.status] || '注册失败';
  } catch (err) {
    \$('pkm').textContent = err && err.name === 'NotAllowedError' ? '已取消' : '注册失败：' + (err && (err.message || err.name));
  }
}
async function revokeAll() {
  if (!confirm('退出所有设备（包括本机）？通行密钥不受影响，可重新登录。')) return;
  const { body } = await P('?route=account/sessions_revoke', {});
  if (body.success) location.href = '/';
}
loadPk();
</script>
</body>
</html>
HTML;

        // 占位符替换（昵称/校区/邮箱均过 htmlspecialchars，防 self-XSS）
        $emailView = $emailBound
            ? htmlspecialchars($email, ENT_QUOTES)
                . ' <button class="ghost" onclick="toggleBind()">换绑</button>'
            : '<span style="color:#8a9099">未绑定</span> '
                . '<button class="ghost" onclick="toggleBind()">绑定邮箱</button>';
        $repl = [
            'AVATAR_CHAR'  => htmlspecialchars($avatarChar, ENT_QUOTES),
            'NICK_ATTR'    => htmlspecialchars($nick, ENT_QUOTES),
            'NICK'         => htmlspecialchars($nick !== '' ? $nick : '飞扬用户', ENT_QUOTES),
            'ROLE_CN'      => htmlspecialchars($roleCn, ENT_QUOTES),
            'CREATED'      => htmlspecialchars($created, ENT_QUOTES),
            'CAMPUS_ATTR'  => htmlspecialchars($campus, ENT_QUOTES),
            'PHONE_MASKED' => htmlspecialchars($phoneMasked, ENT_QUOTES),
            'EMAIL_VIEW'   => $emailView,
        ];
        $html = strtr($html, $repl);   // strtr 单遍替换：用户值不会被再次扫描（NICK/NICK_ATTR 前缀竞态已消除）
        echo $html;
        exit;
    }
}
