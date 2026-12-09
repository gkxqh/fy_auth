<?php
// Account.php — 账号中心（v1）：资料 / 安全（通行密钥+邮箱绑定+会话撤销）/ 我的服务。
// 分流（Google 风格）：根路径未登录 → 统一登录页（登录后回 /account）；已登录 → 本页。
// 邮箱强绑闸门由 Authorize::enforceEmailGate() 统一拦截；本次已跳过者仍可进入本页补绑。
// 授权应用列表、微信小程序码扫码 = 后续批次。

declare(strict_types=1);

final class Account {

    /** 根路径（智能分流）与 /account 共用入口 */
    public static function entry(bool $isRoot): void {
        $identity = Authorize::currentIdentity();
        if ($identity === null) {
            Authorize::renderLogin('/account', null);
            return;   // renderLogin 自身 echo+exit 兜底，此处再 return 防落 renderPage(null)
        }
        Authorize::enforceEmailGate($identity, '/account', null);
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

    /** POST ?route=account/logout —— 退出登录（仅本设备：清 cookie + 删本会话行，不动其他设备） */
    public static function logout(): void {
        $identity = Authorize::currentIdentity();
        $raw = $_COOKIE['fyauth_sess'] ?? '';
        if (is_string($raw) && preg_match('/^[0-9a-f]{64}$/', $raw)) {
            $st = fy_db()->prepare("DELETE FROM fy_oidc_sessions WHERE session_id = ? AND identity_id = ?");
            $st->execute([fy_sha256($raw), $identity === null ? 0 : (int)$identity['id']]);
        }
        Authorize::clearSession();
        fy_json_out(['success' => true]);
    }

    /** POST ?route=account/avatar —— 头像上传（multipart file 字段名 file） */
    public static function avatarUpload(): void {
        $identity = Authorize::currentIdentity();
        if ($identity === null) { fy_json_out(['success' => false, 'status' => 'unauthorized'], 401); }
        if (!isset($_FILES['file'])) { fy_json_out(['success' => false, 'message' => '未收到文件'], 400); }
        try {
            $key = Qiniu::putAvatar($_FILES['file'], (int)$identity['id']);
            Identity::setAvatar((int)$identity['id'], $key);
            fy_json_out(['success' => true, 'key' => $key]);
        } catch (RuntimeException $e) {
            fy_json_out(['success' => false, 'message' => $e->getMessage()], 400);
        }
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
        $memberSince = substr((string)($identity['member_since'] ?? $identity['created_at'] ?? ''), 0, 10);
        $avatarChar = mb_substr($nick !== '' ? $nick : '飞', 0, 1);
        $created = substr((string)($identity['created_at'] ?? ''), 0, 10);
        $memberDays = $memberSince !== '' ? max(1, (int)ceil((time() - strtotime($memberSince)) / 86400)) : 1;

        $html = <<<HTML
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>飞扬账号 · 账号中心</title>
<script>(function(){var t=null;try{t=localStorage.getItem("fy-theme")}catch(e){}if(!t){t=window.matchMedia&&window.matchMedia("(prefers-color-scheme: light)").matches?"light":"dark"}document.documentElement.setAttribute("data-theme",t)})();</script>
<link rel="stylesheet" href="/assets/fy-ui.css">
<script src="/assets/qrcode.min.js"></script>
</head>
<body>
<button type="button" class="ef-theme" id="themeBtn" onclick="toggleTheme()">THEME</button>
<div class="wrap ef-in">
  <div class="eyebrow"><b>// FEIYANG</b> ACCOUNT CENTER &nbsp;·&nbsp; NO.SUB_ID</div>
  <div class="headrow">
    <div class="avatar-wrap">
AVATAR_HTML
      <button type="button" class="avatar-edit" onclick="document.getElementById('avfile').click()">修改</button>
      <input type="file" id="avfile" accept="image/jpeg,image/png,image/webp" style="display:none" onchange="uploadAvatar(this)">
    </div>
    <div class="brand"><span class="brand-cn">NICK</span><span class="brand-en">MEMBER SINCE CREATED</span></div>
    <span class="ef-tag accent" style="align-self:center">ROLE_CN</span>
  </div>
  <div class="ef-stats">
    <div class="ef-stat"><div class="num" id="statPk">0</div><div class="lab">PASSKEYS · 通行密钥</div></div>
    <div class="ef-stat"><div class="num"><em>EMAIL_STAT</em></div><div class="lab">EMAIL · 绑定邮箱</div></div>
    <div class="ef-stat"><div class="num">MEMBER_DAYS</div><div class="lab">DAYS · 加入天数</div></div>
  </div>

      <div class="ac">
        <div class="ac-nav">
        <button type="button" class="ac-item on" data-cat="profile" onclick="switchCat('profile')"><span class="en">// PROFILE</span>个人资料</button>
        <button type="button" class="ac-item" data-cat="security" onclick="switchCat('security')"><span class="en">// SECURITY</span>安全与登录</button>
        <button type="button" class="ac-item" data-cat="services" onclick="switchCat('services')"><span class="en">// SERVICES</span>我的服务</button>
        </div>
        <div class="ac-panels">
        <div class="ac-panel on" id="panel-profile">
  <div class="ef-sec">
    <div class="ef-sec-title"><span class="en">// PROFILE</span><span class="cn">个人资料</span></div>
    <div class="ef-kv"><span class="k">昵称</span><span class="v"><input class="ef-input" id="nick" value="NICK_ATTR" maxlength="64"></span></div>
    <div class="ef-kv"><span class="k">校区</span><span class="v"><input class="ef-input" id="campus" value="CAMPUS_ATTR" maxlength="10" placeholder="江安/望江/华西"></span></div>
    <div class="ef-kv"><span class="k">手机号</span><span class="v">PHONE_MASKED</span></div>
    <div class="ef-kv"><span class="k">保存</span><span class="v"><button class="ef-btn" onclick="saveProfile()">保存修改</button></span></div>
    <div class="ef-msg" id="pm"></div>
  </div>
        </div>
        <div class="ac-panel" id="panel-security">
  <div class="ef-sec">
    <div class="ef-sec-title"><span class="en">// EMAIL</span><span class="cn">邮箱</span></div>
    <div class="ef-kv"><span class="k">绑定邮箱</span><span class="v" id="emailView">EMAIL_VIEW</span></div>
    <div class="bindbox" id="bindBox">
      <div class="row"><input class="ef-input" id="bindEmail" type="email" maxlength="254" placeholder="邮箱地址"></div>
      <div class="row"><input class="ef-input" id="bindCode" maxlength="6" placeholder="邮件验证码" inputmode="numeric">
        <button class="ef-btn ghost" id="bindSend" onclick="sendBindCode()">发送验证码</button></div>
      <button class="ef-btn" onclick="doBind()">确认绑定</button>
    </div>
    <div class="ef-msg" id="bm"></div>
  </div>
  <div class="ef-sec">
    <div class="ef-sec-title"><span class="en">// PASSKEYS</span><span class="cn">通行密钥</span></div>
    <div id="pkList"><div class="ef-row"><span class="body"><small>加载中…</small></span></div></div>
    <div class="row" style="gap:8px;margin-top:12px">
      <input class="ef-input" id="pkname" placeholder="密钥名称（如：我的 MacBook）">
      <button class="ef-btn" onclick="registerPk()">注册</button>
    </div>
    <div class="ef-msg" id="pkm"></div>
  </div>
  <div class="ef-sec">
    <div class="ef-sec-title"><span class="en">// SESSION</span><span class="cn">会话</span></div>
    <div class="ef-kv"><span class="k">退出登录（本设备）</span><span class="v"><button class="ef-btn ghost" onclick="logoutThis()">退出登录</button></span></div>
    <div class="ef-kv"><span class="k">退出所有设备</span><span class="v"><button class="ef-btn danger" onclick="revokeAll()">全部退出</button></span></div>
    <div class="ef-msg" id="sm"></div>
  </div>
        </div>
        <div class="ac-panel" id="panel-services">
  <div class="ef-sec">
    <div class="ef-sec-title"><span class="en">// SERVICES</span><span class="cn">我的服务</span></div>
    <div class="ef-row"><span class="no">01</span><span class="body"><b>云上飞扬</b><small>报修 · 活动 · 网页版</small></span><a class="ef-btn ghost" href="https://app.feiyang.ac.cn/" target="_blank" rel="noopener">前往</a></div>
    <div class="ef-row"><span class="no">02</span><span class="body"><b>飞扬大修</b><small>线下集中维修活动</small></span><a class="ef-btn ghost" href="https://focapp.feiyang.ac.cn/public/newrepair/" target="_blank" rel="noopener">前往</a></div>
    <div class="ef-row"><span class="no">03</span><span class="body"><b>志愿积分门户</b><small>志愿时长申请与审批</small></span><a class="ef-btn ghost" href="https://app.feiyang.ac.cn/approval/" target="_blank" rel="noopener">前往</a></div>
    <div class="ef-row"><span class="no">04</span><span class="body"><b>飞扬论坛</b><small>问答社区</small></span><a class="ef-btn ghost" href="https://forum.feiyang.ac.cn/" target="_blank" rel="noopener">前往</a></div>
    <div class="ef-row"><span class="no">05</span><span class="body"><b>飞扬 Wiki</b><small>维修知识库</small></span><a class="ef-btn ghost" href="https://wiki.feiyang.ac.cn/" target="_blank" rel="noopener">前往</a></div>
    <div class="ef-row"><span class="no">06</span><span class="body"><b>飞扬云盘</b><small>文件存储</small></span><a class="ef-btn ghost" href="https://pan.feiyang.ac.cn/" target="_blank" rel="noopener">前往</a></div>
  </div>
        </div>
        </div>
      </div>

  <div class="foot ef-eyebrow"><b>// SCU</b> FEIYANG CLUB · 统一身份认证</div>
</div>
    <script>
    const \$ = id => document.getElementById(id);
function themeLabel(){ \$('themeBtn').textContent = (document.documentElement.getAttribute('data-theme')==='light')?'DARK':'LIGHT'; }
function toggleTheme(){ var t = document.documentElement.getAttribute('data-theme')==='light'?'dark':'light'; document.documentElement.setAttribute('data-theme',t); try{localStorage.setItem('fy-theme',t)}catch(e){} themeLabel(); }
function switchCat(cat) {
      document.querySelectorAll('.ac-item').forEach(b => b.classList.toggle('on', b.dataset.cat === cat));
      document.querySelectorAll('.ac-panel').forEach(pp => pp.classList.toggle('on', pp.id === 'panel-' + cat));
    }

    const P = (url, data) => fetch(url, { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(data || {}) })
      .then(async r => ({ status: r.status, body: await r.json().catch(() => ({})) }));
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
      if (!body.success || !body.passkeys.length) { $('statPk').textContent = '0'; el.innerHTML = '<div class="pk"><small>尚未注册通行密钥——注册后可在任意设备免密登录</small></div>'; return; }
  $('statPk').textContent = String(body.passkeys.length);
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
    async function uploadAvatar(input) {
      if (!input.files || !input.files[0]) return;
      $('pkm').textContent = '上传中…';
      const fd = new FormData(); fd.append('file', input.files[0]);
      const r = await fetch('?route=account/avatar', { method: 'POST', body: fd });
      const rb = await r.json().catch(() => ({}));
      if (rb.success) { $('pkm').textContent = '头像已更新'; setTimeout(() => location.reload(), 600); }
      else $('pkm').textContent = rb.message || '上传失败';
    }
    async function logoutThis() {
      const { body } = await P('?route=account/logout', {});
      if (body.success) location.href = '/';
    }
    loadPk();
    </script>
</body>
</html>
HTML;

        // 占位符替换（strtr 单遍无回扫；输出值均过 htmlspecialchars 防 self-XSS）
        $emailView = $emailBound
            ? htmlspecialchars($email, ENT_QUOTES)
                . ' <button class="ef-btn ghost" onclick="toggleBind()">换绑</button>'
            : '<span style="color:var(--dim)">未绑定</span> '
                . '<button class="ef-btn ghost" onclick="toggleBind()">绑定邮箱</button>';
        $avatarUrl = trim((string)($identity['avatar'] ?? '')) !== '' ? Qiniu::avatarLink((string)$identity['avatar']) : '';
        $avatarHtml = $avatarUrl !== ''
            ? '<img class="avatar-img" src="' . htmlspecialchars($avatarUrl, ENT_QUOTES) . '" alt="">'
            : htmlspecialchars($avatarChar, ENT_QUOTES);
        $repl = [
            'AVATAR_HTML'  => $avatarHtml,
            'NICK_ATTR'    => htmlspecialchars($nick, ENT_QUOTES),
            'NICK'         => htmlspecialchars($nick !== '' ? $nick : '飞扬用户', ENT_QUOTES),
            'ROLE_CN'      => htmlspecialchars($roleCn, ENT_QUOTES),
            'CREATED'      => htmlspecialchars($memberSince, ENT_QUOTES),
            'CAMPUS_ATTR'  => htmlspecialchars($campus, ENT_QUOTES),
            'PHONE_MASKED' => htmlspecialchars($phoneMasked, ENT_QUOTES),
            'EMAIL_VIEW'   => $emailView,
            'EMAIL_STAT'   => $emailBound ? '1' : '0',
                        'MEMBERSINCE'  => htmlspecialchars($memberSince, ENT_QUOTES),
            'MEMBER_DAYS'  => (string)$memberDays,
            'SUB_ID'       => (string)$identity['id'],
        ];
        $html = strtr($html, $repl);
        echo $html;
        exit;
    }
}

