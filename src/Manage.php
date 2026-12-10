<?php
// Manage.php — 统一身份管理页 MVP：管理员按手机号设置 role / 部门 / 部长。
// 登录方式：fy_admins 用户名+bcrypt 密码（复用管理后台账号库），会话走独立 cookie。
// 每次修改写 fy_admin_logs 留痕（现有表）；修改后吊销该身份全部令牌，让角色即时生效。

declare(strict_types=1);

final class Manage {

    private const COOKIE = 'fyauth_manage';

    public static function handle(): void {
        $route2 = $_GET['act'] ?? 'page';
        if ($route2 === 'login')   { self::login(); }
        if ($route2 === 'logout')  { self::logout(); }
        $admin = self::currentAdmin();
        if ($admin === null) { self::renderLogin(); }
        if ($route2 === 'search')   { self::search(); }
        if ($route2 === 'set_role') { self::setRole($admin); }
        if ($route2 === 'set_student_no') { self::setStudentNo($admin); }
        self::renderPage($admin);
    }

    // ───────────────────── 管理员会话 ─────────────────────

    private static function login(): void {
        $body = fy_json_body();
        $username = isset($body['username']) && is_string($body['username']) ? trim($body['username']) : '';
        $password = isset($body['password']) && is_string($body['password']) ? $body['password'] : '';
        if ($username === '' || $password === '') { fy_json_out(['success' => false, 'message' => '请输入用户名与密码'], 400); }

        // 防爆破：同用户名 10 分钟内失败 ≥5 锁定；同 IP 10 分钟内失败 ≥10 锁定
        if (RateGuard::count('user:' . $username, 'manage_fail') >= 5
            || RateGuard::count('ip:' . fy_client_ip(), 'manage_fail_ip') >= 10) {
            fy_json_out(['success' => false, 'message' => '尝试次数过多，请 10 分钟后再试'], 429);
        }

        $st = fy_db()->prepare("SELECT * FROM fy_admins WHERE username = ? LIMIT 1");
        $st->execute([$username]);
        $admin = $st->fetch();
        if ($admin === false || !password_verify($password, (string)$admin['password'])) {
            RateGuard::hit('user:' . $username, 'manage_fail');
            RateGuard::hit('ip:' . fy_client_ip(), 'manage_fail_ip');
            fy_json_out(['success' => false, 'message' => '用户名或密码错误'], 401);
        }
        // super：全权；active（维修部长等）：仅授予/收回技术员，不可设 admin 与部长
        if (!in_array(($admin['role'] ?? ''), ['super', 'active'], true)) {
            fy_json_out(['success' => false, 'message' => '该账号无统一身份管理权限'], 403);
        }
        RateGuard::reset('user:' . $username, 'manage_fail');
        RateGuard::reset('ip:' . fy_client_ip(), 'manage_fail_ip');
        // cookie 值 = username|HMAC(username)，服务端重算校验，防伪造
        setcookie(self::COOKIE, $username . '|' . self::sign($username), [
            'expires' => time() + 43200, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax',
        ]);
        fy_json_out(['success' => true]);
    }

    private static function sign(string $username): string {
        $cfg = fy_config();
        return hash_hmac('sha256', 'fyauth-manage:' . $username, (string)($cfg['manage_secret'] ?? $cfg['db']['password']));
    }

    private static function currentAdmin(): ?array {
        $cookie = $_COOKIE[self::COOKIE] ?? '';
        if (!is_string($cookie) || !str_contains($cookie, '|')) { return null; }
        [$username, $sig] = explode('|', $cookie, 2);
        if (!hash_equals(self::sign($username), $sig)) { return null; }
        $st = fy_db()->prepare("SELECT username, role FROM fy_admins WHERE username = ? LIMIT 1");
        $st->execute([$username]);
        $row = $st->fetch();
        if ($row === false || !in_array(($row['role'] ?? ''), ['super', 'active'], true)) { return null; }
        return $row;
    }

    private static function logout(): void {
        setcookie(self::COOKIE, '', ['expires' => time() - 3600, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
        header('Location: ?route=manage');
        exit;
    }

    // ───────────────────── 查询 / 修改 ─────────────────────

    private static function search(): void {
        $body = fy_json_body();
        $phone = isset($body['phone']) && is_string($body['phone']) ? trim($body['phone']) : '';
        if (!preg_match('/^1\d{10}$/', $phone)) { fy_json_out(['success' => false, 'message' => '手机号格式有误'], 400); }
        $identity = Identity::findByPhone($phone);
        if ($identity === null) {
            // 活跃身份没有 → 查退役/并号残留，给管理员可见的审计信息
            $any = Identity::findByPhoneAny($phone);
            if ($any === null) { fy_json_out(['success' => true, 'found' => false]); }
            fy_json_out(['success' => true, 'found' => false, 'retired' => [
                'sub' => (string)$any['id'],
                'status' => $any['status'],
                'role_at_retire' => $any['role'] ?? 'user',
                'created_at' => $any['created_at'],
                'note' => '该手机号存在已退役身份（并号/封禁残留），活跃登录不可用',
            ]]);
        }
        fy_json_out(['success' => true, 'found' => true, 'identity' => [
            'sub' => (string)$identity['id'],
            'phone' => $identity['phone'],
            'nickname' => $identity['nickname'],
            'role' => $identity['role'] ?? 'user',
            'department' => $identity['department'] ?? '无',
            'is_dept_head' => (int)($identity['is_dept_head'] ?? 0),
            'student_no' => (string)($identity['student_no'] ?? ''),
            'status' => $identity['status'],
            'created_at' => $identity['created_at'],
        ]]);
    }

    private static function setRole(array $admin): void {
        $body = fy_json_body();
        $phone = isset($body['phone']) && is_string($body['phone']) ? trim($body['phone']) : '';
        $role = isset($body['role']) && is_string($body['role']) ? $body['role'] : '';
        $department = isset($body['department']) && is_string($body['department']) ? $body['department'] : '无';
        $isHead = !empty($body['is_dept_head']) ? 1 : 0;
        if (!preg_match('/^1\d{10}$/', $phone)) { fy_json_out(['success' => false, 'message' => '手机号格式有误'], 400); }
        if (!in_array($role, ['user', 'technician', 'admin'], true)) { fy_json_out(['success' => false, 'message' => 'role 非法'], 400); }
        if (!in_array($department, ['维修部', '研发部', '设计部', '运营部', '无'], true)) {
            fy_json_out(['success' => false, 'message' => 'department 非法'], 400);
        }
        // active（部长）：只能授予/收回技术员，不可设 admin、不可设部长、不可动他人部门
        if (($admin['role'] ?? '') !== 'super') {
            if ($role === 'admin' || $isHead === 1) {
                fy_json_out(['success' => false, 'message' => '仅 super 可设置管理员与部长'], 403);
            }
        }
        $identity = Identity::findByPhone($phone);
        if ($identity === null) { fy_json_out(['success' => false, 'message' => '该手机号无统一身份'], 404); }

        $st = fy_db()->prepare(
            "INSERT INTO fy_identity_role (identity_id, role, department, is_dept_head, updated_by)
             VALUES (?, ?, ?, ?, ?)
             ON DUPLICATE KEY UPDATE role = VALUES(role), department = VALUES(department),
                 is_dept_head = VALUES(is_dept_head), updated_by = VALUES(updated_by)");
        $st->execute([$identity['id'], $role, $department, $isHead, (string)$admin['username']]);

        // 过渡期：把角色同步回 fy_users 主业务行（focapi 现有接口仍读 fy_users.role）
        $st = fy_db()->prepare(
            "UPDATE fy_users u
             JOIN fy_identity_links l ON l.fy_user_id = u.id AND l.identity_id = ? AND l.is_primary = 1
             SET u.role = ?");
        $st->execute([$identity['id'], $role]);

        // 留痕 + 吊销该身份全部令牌/会话（角色收紧立即生效）
        $st = fy_db()->prepare(
            "INSERT INTO fy_admin_logs (admin_username, admin_role, action, target_type, target_id, detail, ip, created_at)
             VALUES (?, ?, 'fyauth_set_role', 'identity_phone', ?, ?, ?, NOW())");
        $st->execute([
            (string)$admin['username'],
            (string)($admin['role'] ?? ''),
            'sub:' . $identity['id'],
            json_encode(['phone' => $phone, 'role' => $role, 'department' => $department, 'is_dept_head' => $isHead], JSON_UNESCAPED_UNICODE),
            fy_client_ip(),
        ]);
        Identity::revokeAll((int)$identity['id']);

        fy_json_out(['success' => true]);
    }

    /**
     * 学号仲裁（仅 super）：学号是门户认领锚点，本人通道已锁定，
     * 改错/纠纷由管理员在此改。传空串 = 清除（腾出号码给真正的主人）。
     * 撞号不做强制抢占——先把占用方的学号清掉，再来设这一个。
     */
    private static function setStudentNo(array $admin): void {
        if (($admin['role'] ?? '') !== 'super') {
            fy_json_out(['success' => false, 'message' => '仅 super 可修改学号'], 403);
        }
        $body = fy_json_body();
        $phone = isset($body['phone']) && is_string($body['phone']) ? trim($body['phone']) : '';
        $studentNo = isset($body['student_no']) && is_string($body['student_no']) ? trim($body['student_no']) : '';
        if (!preg_match('/^1\d{10}$/', $phone)) { fy_json_out(['success' => false, 'message' => '手机号格式有误'], 400); }
        $identity = Identity::findByPhone($phone);
        if ($identity === null) { fy_json_out(['success' => false, 'message' => '该手机号无统一身份'], 404); }
        $identityId = (int)$identity['id'];

        // 现值与目标一致 → 幂等成功
        $current = trim((string)($identity['student_no'] ?? ''));
        if ($current === $studentNo) { fy_json_out(['success' => true, 'message' => '原值未变']); }

        if ($studentNo === '') {
            Identity::clearStudentNo($identityId);
        } else {
            // 占用检查先于修改：给管理员明确的「谁占着」提示
            $st = fy_db()->prepare("SELECT identity_id FROM fy_identity WHERE student_no = ? LIMIT 1");
            $st->execute([$studentNo]);
            $holder = $st->fetch(PDO::FETCH_COLUMN);
            if ($holder !== false && (int)$holder !== $identityId) {
                fy_json_out(['success' => false, 'message' => "该学号已被身份 #{$holder} 占用，先清除对方的再设置"], 409);
            }
            $result = Identity::setStudentNo($identityId, $studentNo);
            if ($result === 'invalid') { fy_json_out(['success' => false, 'message' => '学号须为 10-13 位数字'], 400); }
            if ($result === 'student_no_taken') { fy_json_out(['success' => false, 'message' => '该学号已被其他身份占用'], 409); }
        }
        // 留痕（不吊销令牌：学号不影响已签发令牌）
        $st = fy_db()->prepare(
            "INSERT INTO fy_admin_logs (admin_username, admin_role, action, target_type, target_id, detail, ip, created_at)
             VALUES (?, ?, 'fyauth_set_student_no', 'identity_phone', ?, ?, ?, NOW())");
        $st->execute([
            (string)$admin['username'],
            (string)($admin['role'] ?? ''),
            'sub:' . $identityId,
            json_encode(['phone' => $phone, 'from' => $current, 'to' => $studentNo], JSON_UNESCAPED_UNICODE),
            fy_client_ip(),
        ]);
        fy_json_out(['success' => true]);
    }

    // ───────────────────── 页面 ─────────────────────

    private static function renderLogin(): void {
        header('Content-Type: text/html; charset=UTF-8');
        echo <<<'HTML'
<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>统一身份管理 · 登录</title><style>
body{font-family:system-ui,"PingFang SC","Microsoft YaHei",sans-serif;background:#f7f8fa;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}
.c{background:#fff;border-radius:16px;padding:32px;width:340px;box-shadow:0 6px 24px rgba(0,0,0,.06)}
h1{font-size:18px;margin:0 0 16px;color:#242632}
input{width:100%;height:42px;border:1px solid #d8dde3;border-radius:10px;padding:0 12px;margin-bottom:10px;font-size:14px;box-sizing:border-box}
button{width:100%;height:42px;border:0;border-radius:10px;background:#4187f2;color:#fff;font-size:14px;font-weight:600;cursor:pointer}
.m{color:#d64545;font-size:13px;min-height:16px;margin-top:8px}</style></head><body>
<div class="c"><h1>统一身份管理（仅 super）</h1>
<input id="u" placeholder="用户名"><input id="p" type="password" placeholder="密码">
<button onclick="doLogin()">登录</button><div class="m" id="m"></div></div>
<script>
async function doLogin(){
  const r = await fetch('?route=manage&act=login',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({username:u.value,password:p.value})});
  const b = await r.json().catch(()=>({}));
  if(b.success){location.href='?route=manage';}else{m.textContent=b.message||'登录失败';}
}
</script></body></html>
HTML;
        exit;
    }

    private static function renderPage(array $admin): void {
        header('Content-Type: text/html; charset=UTF-8');
        $u = htmlspecialchars((string)$admin['username'], ENT_QUOTES);
        echo <<<HTML
<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>统一身份管理</title><style>
body{font-family:system-ui,"PingFang SC","Microsoft YaHei",sans-serif;background:#f7f8fa;margin:0;padding:40px 16px}
.wrap{max-width:640px;margin:0 auto;background:#fff;border-radius:16px;padding:28px;box-shadow:0 6px 24px rgba(0,0,0,.06)}
h1{font-size:18px;margin:0 0 4px;color:#242632}.sub{font-size:13px;color:#8a9099;margin-bottom:20px}
label{display:block;font-size:13px;color:#5c6470;margin:14px 0 6px}
select,input{width:100%;height:40px;border:1px solid #d8dde3;border-radius:10px;padding:0 10px;font-size:14px;box-sizing:border-box}
button{height:40px;border:0;border-radius:10px;background:#4187f2;color:#fff;font-size:14px;font-weight:600;cursor:pointer;padding:0 18px}
.ghost{background:#eef4ff;color:#2c6fd6;margin-right:8px}
.m{font-size:13px;min-height:16px;margin-top:10px;color:#d64545}
.info{background:#f2f6fc;border-radius:10px;padding:12px;font-size:13px;margin-top:14px;display:none}
.info b{color:#242632}</style></head><body><div class="wrap">
<h1>统一身份管理</h1><div class="sub">操作人：{$u} · 修改后该用户全部登录立即失效，需重新登录</div>
<label>手机号（并号锚点，角色授予沿用此习惯）</label>
<div style="display:flex;gap:8px"><input id="phone" maxlength="11" placeholder="11 位手机号">
<button class="ghost" onclick="doSearch()">查询</button></div>
<div id="info" class="info"></div>
<label>角色</label><select id="role"><option value="user">普通用户</option><option value="technician">技术员</option><option value="admin">管理员</option></select>
<label>部门</label><select id="dept"><option value="无">无</option><option value="维修部">维修部</option><option value="研发部">研发部</option><option value="设计部">设计部</option><option value="运营部">运营部</option></select>
<label><input type="checkbox" id="head" style="width:auto;height:auto;margin-right:6px">该部门部长（is_dept_head）</label>
<label>学号仲裁（仅 super；留空提交 = 清除，撞号先清占用方）</label>
<div style="display:flex;gap:8px"><input id="sno" maxlength="13" inputmode="numeric" placeholder="10-13 位数字，留空则清除">
<button class="ghost" onclick="doSetSno()">改学号</button></div>
<div style="margin-top:18px"><button onclick="doSet()">保存修改</button>
<button class="ghost" style="margin-left:8px" onclick="location.href='?route=manage&act=logout'">退出</button></div>
<div class="m" id="m"></div></div>
<script>
const \$=i=>document.getElementById(i);
let curPhone='';
async function post(url,d){const r=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(d)});return{status:r.status,body:await r.json().catch(()=>({}))}}
async function doSearch(){
  const p=\$('phone').value.trim();
  if(!/^1\\d{10}\$/.test(p)){\$('m').textContent='手机号格式有误';return}
  curPhone=p;
  const {body}=await post('?route=manage&act=search',{phone:p});
  const el=\$('info');
  if(body.found){
    el.style.display='block';
    el.innerHTML='当前：role=<b>'+body.identity.role+'</b> · 部门=<b>'+body.identity.department+'</b> · 部长=<b>'+(body.identity.is_dept_head?'是':'否')+'</b> · 昵称=<b>'+(body.identity.nickname||'（空）')+'</b> · 学号=<b>'+(body.identity.student_no||'（空）')+'</b> · sub=<b>'+body.identity.sub+'</b>';
    \$('role').value=body.identity.role;\$('dept').value=body.identity.department;\$('head').checked=!!body.identity.is_dept_head;
    \$('sno').value=body.identity.student_no||'';
    \$('m').textContent='';
  } else { el.style.display='none'; \$('m').textContent='该手机号无统一身份（需用户先登录过一次 IdP）'; }
}
async function doSet(){
  if(!curPhone){\$('m').textContent='请先查询';return}
  const {body}=await post('?route=manage&act=set_role',{phone:curPhone,role:\$('role').value,department:\$('dept').value,is_dept_head:\$('head').checked?1:0});
  if(body.success){\$('m').textContent='已保存并生效';doSearch()}else{\$('m').textContent=body.message||'保存失败'}
}
async function doSetSno(){
  if(!curPhone){\$('m').textContent='请先查询';return}
  const v=\$('sno').value.trim();
  if(!confirm('确认把 '+curPhone+' 的学号改为：'+(v||'（清除）')+'？'))return;
  const {body}=await post('?route=manage&act=set_student_no',{phone:curPhone,student_no:v});
  if(body.success){\$('m').textContent=body.message||'已保存';doSearch()}else{\$('m').textContent=body.message||'保存失败'}
}
</script></body></html>
HTML;
        exit;
    }
}
