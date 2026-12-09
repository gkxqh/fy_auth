<?php
// Passkey.php — 通行密钥（WebAuthn）端点。RP ID = feiyang.ac.cn（注册域），
// account.feiyang.ac.cn 及未来 *.feiyang.ac.cn 页面共用同一批密钥（库内 origin 校验为注册域后缀匹配）。
// 全新实现（focapi 旧 passkey 端点为废案，不复用、不迁移其表）。
// 安全要点：
//   - 挑战只存 sha256，一次性消费（行级删除原子取走），5 分钟过期，register 挑战校验归属
//   - 注册要求已登录会话 + UV（用户在场校验：Face/Touch/PIN）
//   - 登录验签 + sign_count 单调（lib processGet 内部校验：prev>0 且 prev>=new 即抛异常拒绝）
//   - attestation 仅作记录不作信任锚（formats 白名单含 tpm——Windows Hello 可用性；
//     不做 MDS/根证书校验，本系统不依赖硬件供应链）
// 契约（前端）：
//   - register/login options 响应即 PublicKeyCredential*Options（challenge 已内含，双源已消除）
//   - login_verify 接收 credentialId 或 rawId（base64url，二者等价）

declare(strict_types=1);

use lbuchs\WebAuthn\WebAuthn;

final class Passkey {

    private const RP_ID = 'feiyang.ac.cn';
    private const RP_NAME = '飞扬账号';
    private const CHALLENGE_TTL = 300;

    private static function webauthn(): WebAuthn {
        return new WebAuthn(self::RP_NAME, self::RP_ID,
            ['none', 'packed', 'apple', 'fido-u2f', 'android-key', 'tpm'], true);
    }

    // ───────────────────── 挑战存取 ─────────────────────

    /**
     * 保存当前实例刚生成的挑战（getCreateArgs/getGetArgs 懒生成——
     * 必须传同一实例，否则 getChallenge() 为 null 且与 options 不同源）。
     */
    private static function challengeSave(WebAuthn $webauthn, string $kind, ?int $identityId): void {
        $raw = (string)$webauthn->getChallenge()->getBinaryString();
        $st = fy_db()->prepare(
            "INSERT INTO fy_oauth_webauthn_challenges (challenge_hash, kind, identity_id, expires_at)
             VALUES (?, ?, ?, DATE_ADD(NOW(), INTERVAL ? SECOND))");
        $st->execute([fy_sha256($raw), $kind, $identityId, self::CHALLENGE_TTL]);
    }

    /** 一次性原子取走挑战（返回原始字节或 null；行级删除防并发/重放） */
    private static function challengeTake(string $kind, string $rawChallenge, ?int $identityId): ?string {
        $st = fy_db()->prepare(
            "DELETE FROM fy_oauth_webauthn_challenges
             WHERE challenge_hash = ? AND kind = ? AND expires_at > NOW()
               AND (identity_id IS NULL OR identity_id = ?)");
        $st->execute([fy_sha256($rawChallenge), $kind, $identityId]);
        if ($st->rowCount() !== 1) { return null; }
        return $rawChallenge;
    }

    /** @return array clientDataJSON 解码（challenge 字段为 base64url 字符串） */
    private static function clientData(string $clientDataJSON): array {
        $json = fy_b64url_decode($clientDataJSON);
        $data = json_decode($json, true);
        if (!is_array($data)) { throw new RuntimeException('clientDataJSON invalid'); }
        return $data;
    }

    // ───────────────────── 注册（需登录会话） ─────────────────────

    /** GET/POST ?route=passkey/register_options → {options: PublicKeyCredentialCreationOptions} */
    public static function registerOptions(): void {
        $identity = Authorize::currentIdentity();
        if ($identity === null) { fy_json_out(['success' => false, 'status' => 'unauthorized'], 401); }

        $webauthn = self::webauthn();
        // 排除该身份已注册的凭据（原始字节串，lib 内部自行包 ByteBuffer）
        $st = fy_db()->prepare("SELECT credential_id FROM fy_identity_passkeys WHERE identity_id = ?");
        $st->execute([$identity['id']]);
        $exclude = array_column($st->fetchAll(PDO::FETCH_ASSOC), 'credential_id');

        $userName = (string)($identity['nickname'] ?? '') ?: ('fy-' . $identity['id']);
        $args = $webauthn->getCreateArgs(
            (string)$identity['id'], $userName, $userName,
            60, true, true, null, $exclude);

        self::challengeSave($webauthn, 'register', (int)$identity['id']);
        header('Content-Type: application/json; charset=UTF-8');
        header('Cache-Control: no-store');
        echo json_encode(['success' => true, 'options' => json_decode((string)$args)], JSON_UNESCAPED_UNICODE);
        exit;
    }

    /** POST ?route=passkey/register_verify {name, credential:{clientDataJSON, attestationObject}} */
    public static function registerVerify(): void {
        $identity = Authorize::currentIdentity();
        if ($identity === null) { fy_json_out(['success' => false, 'status' => 'unauthorized'], 401); }
        $body = fy_json_body();
        $cred = isset($body['credential']) && is_array($body['credential']) ? $body['credential'] : [];
        $clientDataJSON = isset($cred['clientDataJSON']) && is_string($cred['clientDataJSON']) ? $cred['clientDataJSON'] : '';
        $attestationObject = isset($cred['attestationObject']) && is_string($cred['attestationObject']) ? $cred['attestationObject'] : '';
        $name = isset($body['name']) && is_string($body['name']) ? mb_substr(trim($body['name']), 0, 64) : null;
        if ($clientDataJSON === '' || $attestationObject === '') {
            fy_json_out(['success' => false, 'status' => 'invalid_params'], 400);
        }
        try {
            $clientData = self::clientData($clientDataJSON);
        } catch (RuntimeException $e) {
            fy_json_out(['success' => false, 'status' => 'invalid_params'], 400);
        }
        $rawChallenge = isset($clientData['challenge']) && is_string($clientData['challenge'])
            ? self::challengeTake('register', (string)fy_b64url_decode($clientData['challenge']), (int)$identity['id'])
            : null;
        if ($rawChallenge === null) {
            fy_json_out(['success' => false, 'status' => 'challenge_invalid'], 400);
        }

        try {
            $webauthn = self::webauthn();
            // processCreate 返回 stdClass：credentialId(ByteBuffer)/credentialPublicKey(PEM)/
            // signatureCounter/AAGUID/isBackupEligible（无方法可调，全走属性）
            $att = $webauthn->processCreate($clientDataJSON, $attestationObject, $rawChallenge, true, true, false, false);
        } catch (Throwable $e) {
            error_log('[Passkey] register failed: ' . $e->getMessage());
            fy_json_out(['success' => false, 'status' => 'attestation_failed'], 400);
        }
        $credentialId = (string)$att->credentialId;   // lib 返回 string（非 ByteBuffer），评审实证
        $pubKeyPem = (string)$att->credentialPublicKey;
        if ($pubKeyPem === '') { fy_json_out(['success' => false, 'status' => 'no_public_key'], 400); }

        // 凭据全局唯一：他人持有同 credential_id 伪造注册 → 幂等回查会拿到他人行，明确拒绝
        $st = fy_db()->prepare("SELECT identity_id FROM fy_identity_passkeys WHERE credential_id = ? LIMIT 1");
        $st->execute([$credentialId]);
        $existing = $st->fetch();
        if ($existing !== false) {
            if ((int)$existing['identity_id'] === (int)$identity['id']) {
                // 同一身份重复注册（同密钥）：幂等成功
                $st2 = fy_db()->prepare("SELECT id FROM fy_identity_passkeys WHERE credential_id = ? LIMIT 1");
                $st2->execute([$credentialId]);
                $r2 = $st2->fetch();
                fy_json_out(['success' => true, 'status' => 'registered',
                    'passkey_id' => $r2 === false ? null : (string)$r2['id']]);
            }
            fy_json_out(['success' => false, 'status' => 'credential_taken'], 409);
        }

        $st = fy_db()->prepare(
            "INSERT INTO fy_identity_passkeys
             (identity_id, credential_id, public_key, name, aaguid, sign_count, backup_eligible)
             VALUES (?, ?, ?, ?, ?, ?, ?)");
        // AAGUID 是 16 字节原始二进制（多数非 ASCII）→ bin2hex 成 32 hex 字符入库，避免 utf8mb4 1366
        $aaguidHex = ($att->AAGUID ?? null) !== null ? bin2hex((string)$att->AAGUID) : null;
        $st->execute([
            $identity['id'], $credentialId, $pubKeyPem, $name,
            $aaguidHex, (int)($att->signatureCounter ?? 0), (int)($att->isBackupEligible ?? 0) === 1 ? 1 : 0,
        ]);
        $st = fy_db()->prepare("SELECT id FROM fy_identity_passkeys WHERE credential_id = ? LIMIT 1");
        $st->execute([$credentialId]);
        $row = $st->fetch();
        fy_json_out(['success' => true, 'status' => 'registered', 'passkey_id' => $row === false ? null : (string)$row['id']]);
    }

    // ───────────────────── 登录（匿名） ─────────────────────

    /** GET ?route=passkey/login_options → {options: PublicKeyCredentialRequestOptions} */
    public static function loginOptions(): void {
        // 防滥发挑战：同 IP 每小时 60 次
        $ipCount = RateGuard::hit('ip:' . fy_client_ip(), 'pk_options_hour', 'hour');
        if ($ipCount >= 0 && $ipCount > 60) {
            fy_json_out(['success' => false, 'status' => 'rate_limited'], 429);
        }
        $webauthn = self::webauthn();
        // 空凭据列表 = discoverable credential（无用户名登录）
        $args = $webauthn->getGetArgs([], 60, true, true, true, true, true, true);
        self::challengeSave($webauthn, 'login', null);
        header('Content-Type: application/json; charset=UTF-8');
        header('Cache-Control: no-store');
        echo json_encode(['success' => true, 'options' => json_decode((string)$args)], JSON_UNESCAPED_UNICODE);
        exit;
    }

    /** POST ?route=passkey/login_verify {credential:{clientDataJSON, authenticatorData, signature, credentialId|rawId}} → 种会话 */
    public static function loginVerify(): void {
        $body = fy_json_body();
        $cred = isset($body['credential']) && is_array($body['credential']) ? $body['credential'] : [];
        // credentialId / rawId 二者等价（前端任一均可）
        $credIdB64 = isset($cred['credentialId']) && is_string($cred['credentialId']) && $cred['credentialId'] !== ''
            ? $cred['credentialId']
            : (isset($cred['rawId']) && is_string($cred['rawId']) ? $cred['rawId'] : '');
        foreach (['clientDataJSON', 'authenticatorData', 'signature'] as $k) {
            if (!isset($cred[$k]) || !is_string($cred[$k]) || $cred[$k] === '' || $credIdB64 === '') {
                fy_json_out(['success' => false, 'status' => 'invalid_params'], 400);
            }
        }
        try {
            $clientData = self::clientData($cred['clientDataJSON']);
        } catch (RuntimeException $e) {
            fy_json_out(['success' => false, 'status' => 'invalid_params'], 400);
        }
        $rawChallenge = isset($clientData['challenge']) && is_string($clientData['challenge'])
            ? self::challengeTake('login', (string)fy_b64url_decode($clientData['challenge']), null)
            : null;
        if ($rawChallenge === null) {
            fy_json_out(['success' => false, 'status' => 'challenge_invalid'], 400);
        }

        $credentialId = (string)fy_b64url_decode($credIdB64);
        $st = fy_db()->prepare(
            "SELECT p.*, i.status FROM fy_identity_passkeys p
             JOIN fy_identity i ON i.id = p.identity_id
             WHERE p.credential_id = ? LIMIT 1");
        $st->execute([$credentialId]);
        $row = $st->fetch();
        if ($row === false || ($row['status'] ?? '') !== 'active') {
            fy_json_out(['success' => false, 'status' => 'credential_not_found'], 400);
        }

        try {
            $webauthn = self::webauthn();
            // lib 内部校验 sign_count 单调（prev>0 且 prev>=new 抛异常）；返回 bool
            $ok = $webauthn->processGet(
                $cred['clientDataJSON'], $cred['authenticatorData'], $cred['signature'],
                (string)$row['public_key'], $rawChallenge, (int)$row['sign_count'], true, true);
            if ($ok !== true) { throw new RuntimeException('processGet returned false'); }
        } catch (Throwable $e) {
            error_log('[Passkey] login failed: ' . $e->getMessage());
            fy_json_out(['success' => false, 'status' => 'assertion_failed'], 400);
        }

        // 新 counter 从 authenticatorData 二进制解析（rpIdHash 32 + flags 1 + counter 4B 大端）
        $authBin = (string)fy_b64url_decode($cred['authenticatorData']);
        $newCounter = strlen($authBin) >= 37 ? (int)unpack('N', substr($authBin, 33, 4))[1] : 0;
        $st = fy_db()->prepare(
            "UPDATE fy_identity_passkeys SET sign_count = ?, last_used_at = NOW() WHERE id = ?");
        $st->execute([$newCounter, $row['id']]);

        $identity = Identity::findActive((int)$row['identity_id']);
        if ($identity === null) { fy_json_out(['success' => false, 'status' => 'account_unavailable'], 400); }

        Authorize::createSession($identity, 'passkey');
        fy_json_out(['success' => true, 'status' => 'logged_in', 'sub' => (string)$identity['id']]);
    }

    // ───────────────────── 管理（需登录会话） ─────────────────────

    /** GET ?route=passkey/setup —— 最小注册/管理页（账号中心上线前的落点；未登录给合法登录链接） */
    public static function setupPage(): void {
        $identity = Authorize::currentIdentity();
        header('Content-Type: text/html; charset=UTF-8');
        header('Cache-Control: no-store');

        $html = <<<'HTML'
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>通行密钥设置</title>
<style>
  body { font-family: system-ui, -apple-system, "PingFang SC", "Microsoft YaHei", sans-serif; background: #f7f8fa; margin: 0; padding: 40px 16px; }
  .wrap { max-width: 640px; margin: 0 auto; background: #fff; border-radius: 16px; padding: 28px; box-shadow: 0 6px 24px rgba(0,0,0,.06); }
  h1 { font-size: 18px; margin: 0 0 4px; color: #242632; }
  .sub { font-size: 13px; color: #8a9099; margin-bottom: 20px; }
  button { height: 40px; border: 0; border-radius: 10px; background: #9c252b; color: #fff; font-size: 14px; font-weight: 600; cursor: pointer; padding: 0 18px; }
  button.ghost { background: #eef4ff; color: #2c6fd6; }
  .pk { border: 1px solid #e3e6ea; border-radius: 10px; padding: 12px; margin-bottom: 8px; font-size: 14px; display: flex; justify-content: space-between; align-items: center; gap: 8px; }
  .pk small { color: #8a9099; display: block; }
  .m { font-size: 13px; min-height: 16px; margin-top: 10px; color: #d64545; }
  input { height: 38px; border: 1px solid #d8dde3; border-radius: 10px; padding: 0 10px; font-size: 14px; width: 240px; }
  a { color: #2c6fd6; }
</style>
</head>
<body>
<div class="wrap">
  <h1>通行密钥</h1>
  <div class="sub">NICKNAME · 注册后可在本页任一设备免密登录飞扬账号（RP ID=feiyang.ac.cn）</div>
  <div id="list"></div>
  <div style="display:flex;gap:8px;margin-top:16px;align-items:center">
    <input id="pkname" placeholder="密钥名称（如：我的 MacBook）">
    <button onclick="register()">注册通行密钥</button>
  </div>
  <div class="m" id="m"></div>
</div>
<script>
const $ = id => document.getElementById(id);
const msg = t => { $('m').textContent = t || ''; };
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
async function post(url, data) {
  const r = await fetch(url, { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(data) });
  return { status: r.status, body: await r.json().catch(() => ({})) };
}
async function loadList() {
  const { body } = await post('?route=passkey/list', {});
  const el = $('list'); el.innerHTML = '';
  if (!body.success || !body.passkeys.length) { el.innerHTML = '<div class="pk"><small>还没有注册任何通行密钥</small></div>'; return; }
  for (const k of body.passkeys) {
    const row = document.createElement('div'); row.className = 'pk';
    row.innerHTML = '<div><b>' + (k.name || ('密钥 #' + k.id)) + '</b><small>' + (k.last_used_at ? '最近使用 ' + k.last_used_at : '从未使用') + '</small></div>'
      + '<button class="ghost" onclick="delKey(' + k.id + ')">删除</button>';
    el.appendChild(row);
  }
}
async function register() {
  msg('');
  try {
    const { body } = await post('?route=passkey/register_options', {});
    if (!body.success) throw new Error(body.status || 'options');
    const opts = body.options.publicKey;
    opts.challenge = b64uToBuf(opts.challenge);
    opts.user = { id: b64uToBuf(opts.user.id), name: opts.user.name, displayName: opts.user.displayName };
    opts.excludeCredentials = (opts.excludeCredentials || []).map(c => ({ id: b64uToBuf(c.id), type: c.type, transports: c.transports }));
    const cred = await navigator.credentials.create({ publicKey: opts });
    const r = await post('?route=passkey/register_verify', {
      name: $('pkname').value.trim() || '通行密钥',
      credential: {
        id: cred.id,
        credentialId: bufToB64u(cred.rawId),
        rawId: bufToB64u(cred.rawId),
        clientDataJSON: bufToB64u(cred.response.clientDataJSON),
        attestationObject: bufToB64u(cred.response.attestationObject),
      }
    });
    if (r.body.success) { msg('注册成功'); loadList(); }
    else msg({ credential_taken: '该密钥已被其他账号注册', challenge_invalid: '已过期，请重试', attestation_failed: '注册校验失败：' + (r.body.message || '') }[r.body.status] || '注册失败');
  } catch (err) {
    msg(err && err.name === 'NotAllowedError' ? '已取消' : '注册失败：' + (err && (err.message || err.name)));
  }
}
async function delKey(id) {
  if (!confirm('确认删除该通行密钥？删除后对应设备将无法免密登录。')) return;
  const { body } = await post('?route=passkey/delete', { id });
  if (body.success) loadList(); else msg('删除失败');
}
loadList();
</script>
</body>
</html>
HTML;

        if ($identity === null) {
            // 未登录：给一条真实可走的登录链接（focapp 客户端 + 服务端生成的合法 PKCE 对）。
            // authorize 页验证码登录成功即种 OIDC 会话 cookie；跳回本页（code 参数忽略）即已登录。
            $verifier = fy_b64url_encode(random_bytes(48));
            $challenge = fy_b64url_encode(hash('sha256', $verifier, true));
            $loginUrl = '/authorize?' . http_build_query([
                'client_id' => 'focapp', 'response_type' => 'code',
                'redirect_uri' => 'https://account.feiyang.ac.cn/?route=passkey/setup',
                'state' => 'setup', 'code_challenge' => $challenge, 'code_challenge_method' => 'S256',
            ]);
            $html = str_replace(
                'NICKNAME · 注册后可在本页任一设备免密登录飞扬账号（RP ID=feiyang.ac.cn）',
                '本页需要登录。请先<a href="' . htmlspecialchars($loginUrl, ENT_QUOTES) . '">前往登录</a>，'
                . '验证码登录成功后会自动回到本页。',
                $html);
            echo $html;
            exit;
        }

        $nick = htmlspecialchars((string)($identity['nickname'] ?? ''), ENT_QUOTES);
        $html = str_replace('NICKNAME', $nick, $html);
        echo $html;
        exit;
    }
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>通行密钥设置</title>
<style>
  body { font-family: system-ui, -apple-system, "PingFang SC", "Microsoft YaHei", sans-serif; background: #f7f8fa; margin: 0; padding: 40px 16px; }
  .wrap { max-width: 640px; margin: 0 auto; background: #fff; border-radius: 16px; padding: 28px; box-shadow: 0 6px 24px rgba(0,0,0,.06); }
  h1 { font-size: 18px; margin: 0 0 4px; color: #242632; }
  .sub { font-size: 13px; color: #8a9099; margin-bottom: 20px; }
  button { height: 40px; border: 0; border-radius: 10px; background: #9c252b; color: #fff; font-size: 14px; font-weight: 600; cursor: pointer; padding: 0 18px; }
  button.ghost { background: #eef4ff; color: #2c6fd6; }
  .pk { border: 1px solid #e3e6ea; border-radius: 10px; padding: 12px; margin-bottom: 8px; font-size: 14px; display: flex; justify-content: space-between; align-items: center; gap: 8px; }
  .pk small { color: #8a9099; display: block; }
  .m { font-size: 13px; min-height: 16px; margin-top: 10px; color: #d64545; }
  input { height: 38px; border: 1px solid #d8dde3; border-radius: 10px; padding: 0 10px; font-size: 14px; width: 240px; }
</style>
</head>
<body>
<div class="wrap">
  <h1>通行密钥</h1>
  <div class="sub">NICKNAME · 注册后可在本页任一设备免密登录飞扬账号（RP ID=feiyang.ac.cn）</div>
  <div id="list"></div>
  <div style="display:flex;gap:8px;margin-top:16px;align-items:center">
    <input id="pkname" placeholder="密钥名称（如：我的 MacBook）">
    <button onclick="register()">注册通行密钥</button>
  </div>
  <div class="m" id="m"></div>
</div>
<script>
const $ = id => document.getElementById(id);
const msg = t => { $('m').textContent = t || ''; };
const NICK = NICKNAME_JSON;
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
async function post(url, data) {
  const r = await fetch(url, { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(data) });
  return { status: r.status, body: await r.json().catch(() => ({})) };
}
async function loadList() {
  const { body } = await post('?route=passkey/list', {});
  const el = $('list'); el.innerHTML = '';
  if (!body.success || !body.passkeys.length) { el.innerHTML = '<div class="pk"><small>还没有注册任何通行密钥</small></div>'; return; }
  for (const k of body.passkeys) {
    const row = document.createElement('div'); row.className = 'pk';
    row.innerHTML = '<div><b>' + (k.name || ('密钥 #' + k.id)) + '</b><small>' + (k.last_used_at ? '最近使用 ' + k.last_used_at : '从未使用') + '</small></div>'
      + '<button class="ghost" onclick="delKey(' + k.id + ')">删除</button>';
    el.appendChild(row);
  }
}
async function register() {
  msg('');
  try {
    const { body } = await post('?route=passkey/register_options', {});
    if (!body.success) throw new Error(body.status || 'options');
    const opts = body.options.publicKey;
    opts.challenge = b64uToBuf(opts.challenge);
    opts.user = { id: b64uToBuf(opts.user.id), name: opts.user.name, displayName: opts.user.displayName };
    opts.excludeCredentials = (opts.excludeCredentials || []).map(c => ({ id: b64uToBuf(c.id), type: c.type, transports: c.transports }));
    const cred = await navigator.credentials.create({ publicKey: opts });
    const r = await post('?route=passkey/register_verify', {
      name: $('pkname').value.trim() || '通行密钥',
      credential: {
        id: cred.id,
        credentialId: bufToB64u(cred.rawId),
        rawId: bufToB64u(cred.rawId),
        clientDataJSON: bufToB64u(cred.response.clientDataJSON),
        attestationObject: bufToB64u(cred.response.attestationObject),
      }
    });
    if (r.body.success) { msg('注册成功'); loadList(); }
    else msg({ credential_taken: '该密钥已被其他账号注册', challenge_invalid: '已过期，请重试', attestation_failed: '注册校验失败：' + (r.body.message || '') }[r.body.status] || '注册失败');
  } catch (err) {
    msg(err && err.name === 'NotAllowedError' ? '已取消' : '注册失败：' + (err && (err.message || err.name)));
  }
}
async function delKey(id) {
  if (!confirm('确认删除该通行密钥？删除后对应设备将无法免密登录。')) return;
  const { body } = await post('?route=passkey/delete', { id });
  if (body.success) loadList(); else msg('删除失败');
}
loadList();
</script>
</body>
</html>
HTML;
    }
    public static function list(): void {
        $identity = Authorize::currentIdentity();
        if ($identity === null) { fy_json_out(['success' => false, 'status' => 'unauthorized'], 401); }
        $st = fy_db()->prepare(
            "SELECT id, name, aaguid, backup_eligible, last_used_at, created_at
             FROM fy_identity_passkeys WHERE identity_id = ? ORDER BY id");
        $st->execute([$identity['id']]);
        fy_json_out(['success' => true, 'passkeys' => $st->fetchAll()]);
    }

    /** POST ?route=passkey/delete {id} —— 仅自己的凭据 */
    public static function delete(): void {
        $identity = Authorize::currentIdentity();
        if ($identity === null) { fy_json_out(['success' => false, 'status' => 'unauthorized'], 401); }
        $body = fy_json_body();
        $id = isset($body['id']) && is_numeric($body['id']) ? (int)$body['id'] : 0;
        if ($id <= 0) { fy_json_out(['success' => false, 'status' => 'invalid_params'], 400); }
        $st = fy_db()->prepare("DELETE FROM fy_identity_passkeys WHERE id = ? AND identity_id = ?");
        $st->execute([$id, $identity['id']]);
        fy_json_out(['success' => $st->rowCount() === 1, 'status' => $st->rowCount() === 1 ? 'deleted' : 'not_found']);
    }
}
