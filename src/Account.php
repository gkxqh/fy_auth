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
        $identity = Authorize::currentIdentityApi();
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
        if (array_key_exists('student_no', $body)) {
            $err = self::applyStudentNo((int)$identity['id'], $body['student_no']);
            if ($err !== null) { fy_json_out(['success' => $err[0], 'message' => $err[2]], $err[1]); }
        }
        Identity::updateProfile((int)$identity['id'], $fields);
        fy_json_out(['success' => true]);
    }

    /**
     * 志愿积分门户数据：账号中心渲染时经 OPERATOR_KEY 通道实时查询（雷达+热力+摘要一次拉全）。
     * 静态缓存只是单次请求内的备忘（FPM 每请求重建，不跨请求）；门户宕机时每次渲染
     * 最多付出 2.5s 超时代价，个人访问频率下可接受。失败一律返回 null 静默降级。
     */
    private static ?array $portalCache = null;   // [expires_ts, identityId, data|null]

    private static function fetchPortalSummary(int $identityId): ?array {
        $now = time();
        $c = self::$portalCache;
        if ($c !== null && $c[0] > $now && $c[1] === $identityId) { return $c[2]; }
        $cfg = fy_config()['portal_summary'] ?? null;
        $data = null;
        if (is_array($cfg) && !empty($cfg['url']) && !empty($cfg['key']) && strpos((string)$cfg['url'], '?') === false) {
            $ch = curl_init((string)$cfg['url'] . '?sub=' . urlencode((string)$identityId));
            curl_setopt_array($ch, [
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_TIMEOUT        => 2.5,
                CURLOPT_CONNECTTIMEOUT => 1,
                CURLOPT_HTTPHEADER     => ['Authorization: Bearer ' . (string)$cfg['key']],
            ]);
            $body = curl_exec($ch);
            $http = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            curl_close($ch);
            if ($http === 200 && is_string($body)) {
                $decoded = json_decode($body, true);
                if (is_array($decoded)) { $data = $decoded; }
            }
        }
        self::$portalCache = [$now + 60, $identityId, $data];
        return $data;
    }

    /** 积分显示格式：去尾零、-0 归 0 */
    private static function fmtPts(float $v): string {
        $s = rtrim(rtrim(number_format($v, 2, '.', ''), '0'), '.');
        if ($s === '' || $s === '-0') { $s = '0'; }
        return $s;
    }

    /** 雷达图 SVG（7 轴分类分布；全零时只画轴网，无多边形） */
    private static function radarSvg(array $categories): string {
        $n = count($categories);
        if ($n < 3) { return ''; }
        $cx = 150; $cy = 118; $r = 80;
        $max = 0.0;
        foreach ($categories as $c) { $max = max($max, (float)($c['points'] ?? 0)); }
        $svg = '<svg class="fp-radar" viewBox="0 0 300 236" role="img" aria-label="分类积分雷达图">';
        for ($ring = 1; $ring <= 4; $ring++) {
            $pts = [];
            for ($i = 0; $i < $n; $i++) {
                $a = -M_PI / 2 + $i * 2 * M_PI / $n;
                $pts[] = round($cx + cos($a) * $r * $ring / 4, 1) . ',' . round($cy + sin($a) * $r * $ring / 4, 1);
            }
            $svg .= '<polygon class="fp-grid" points="' . implode(' ', $pts) . '"/>';
        }
        foreach ($categories as $i => $c) {
            $a = -M_PI / 2 + $i * 2 * M_PI / $n;
            $svg .= '<line class="fp-axis" x1="' . $cx . '" y1="' . $cy
                . '" x2="' . round($cx + cos($a) * $r, 1) . '" y2="' . round($cy + sin($a) * $r, 1) . '"/>';
            $lx = $cx + cos($a) * ($r + 18);
            $ly = $cy + sin($a) * ($r + 14);
            $anchor = abs(cos($a)) < 0.35 ? 'middle' : (cos($a) > 0 ? 'start' : 'end');
            $svg .= '<text class="fp-lab" x="' . round($lx, 1) . '" y="' . round($ly, 1) . '" text-anchor="' . $anchor . '">'
                . htmlspecialchars((string)($c['name'] ?? ''), ENT_QUOTES) . '</text>';
            $v = (float)($c['points'] ?? 0);
            if ($v != 0.0) {
                $svg .= '<text class="fp-val" x="' . round($lx, 1) . '" y="' . round($ly + 13, 1) . '" text-anchor="' . $anchor . '">'
                    . htmlspecialchars(self::fmtPts($v), ENT_QUOTES) . '</text>';
            }
        }
        if ($max > 0.0) {
            $pts = [];
            foreach ($categories as $i => $c) {
                $a = -M_PI / 2 + $i * 2 * M_PI / $n;
                $v = max(0.0, (float)($c['points'] ?? 0)) / $max;
                $pts[] = round($cx + cos($a) * $r * $v, 1) . ',' . round($cy + sin($a) * $r * $v, 1);
            }
            $svg .= '<polygon class="fp-data" points="' . implode(' ', $pts) . '"><title>各分类积分分布</title></polygon>';
        }
        return $svg . '</svg>';
    }

    /** 热力图 SVG（近 364 天逐日积分方格，周一起列；含原生 title 悬停提示） */
    private static function heatmapSvg(array $daily): string {
        $byDate = [];
        $max = 0.0;
        foreach ($daily as $d) {
            $amt = (float)($d['amount'] ?? 0);
            $byDate[(string)($d['date'] ?? '')] = $amt;
            $max = max($max, abs($amt));
        }
        // 空数据也渲染完整空格子（GitHub 空日历风格），「暂无记录」不再单独占位
        $cell = 12; $gap = 3; $top = 4; $left = 4;
        // 「今天」显式取 UTC，与 SQLite date('now') 同基准（PHP 默认时区不保证是 UTC）
        $end = strtotime('today UTC');
        $start = strtotime('-363 days', $end);
        $start -= (int)date('N', $start) - 1;
        $days = (int)floor(($end - $start) / 86400) + 1;
        $cols = (int)ceil($days / 7);
        $q = $max / 4;
        $svg = '<svg class="fp-heat" viewBox="0 0 ' . ($left + $cols * ($cell + $gap)) . ' ' . ($top + 7 * ($cell + $gap))
            . '" role="img" aria-label="近一年逐日积分热力图">';
        for ($i = 0; $i < $days; $i++) {
            $ts = $start + $i * 86400;
            if ($ts > $end) { break; }
            $d = date('Y-m-d', $ts);
            $col = intdiv($i, 7);
            $row = $i % 7;
            $v = $byDate[$d] ?? null;
            $cls = 'fp-c0';
            if ($v !== null && $v != 0.0) {
                $cls = $v < 0 ? 'fp-cn' : ($v > $q * 3 ? 'fp-c4' : ($v > $q * 2 ? 'fp-c3' : ($v > $q ? 'fp-c2' : 'fp-c1')));
            }
            $label = $d . ' · ' . ($v === null ? '无记录' : self::fmtPts($v) . ' 分');
            $svg .= '<rect class="' . $cls . '" x="' . ($left + $col * ($cell + $gap)) . '" y="' . ($top + $row * ($cell + $gap))
                . '" width="' . $cell . '" height="' . $cell . '" rx="2"><title>' . htmlspecialchars($label, ENT_QUOTES) . '</title></rect>';
        }
        return $svg . '</svg>';
    }

    /**
     * 学号写入公共逻辑（账号中心会话 / 门户 Bearer 双通道共用）。
     * 返回 [success, status, message] 或 null=成功；空串 = 清除学号。
     * $allowOverwrite=false（本人会话通道）：学号已登记时锁定——不可改、不可清空，
     *   原值重复提交幂等成功；首次自填后即锁，改错联系管理员。
     * $allowOverwrite=true（门户回写/管理员通道）：门户是已验证权威，可覆盖本人值。
     */
    private static function applyStudentNo(int $identityId, $value, bool $allowOverwrite = false): ?array {
        $studentNo = is_string($value) ? trim($value) : '';
        $st = fy_db()->prepare("SELECT student_no FROM fy_identity WHERE id = ?");
        $st->execute([$identityId]);
        $current = trim((string)($st->fetchColumn() ?: ''));
        return self::applyStudentNoChecked($identityId, $studentNo, $current, $allowOverwrite);
    }

    /** 学号策略核心（current 由调用方取好；Manage 管理通道复用） */
    private static function applyStudentNoChecked(int $identityId, string $studentNo, string $current, bool $allowOverwrite): ?array {
        if (!$allowOverwrite && $current !== '') {
            if ($studentNo === $current) { return null; }
            return [false, 403, $studentNo === ''
                ? '学号已登记，不可清空；如需修改请联系管理员'
                : '学号已登记，不可自行修改；如需修改请联系管理员'];
        }
        if ($studentNo === '') {
            Identity::clearStudentNo($identityId);
            return null;
        }
        $result = Identity::setStudentNo($identityId, $studentNo);
        if ($result === 'invalid') { return [false, 400, '学号须为 10-13 位数字']; }
        if ($result === 'student_no_taken') { return [false, 409, '该学号已绑定其他飞扬账号']; }
        return null;
    }

    /** POST ?route=account/student_no {student_no} —— Bearer 通道写学号（门户等客户端服务端回写用） */
    public static function setStudentNoBearer(): void {
        // 只允许受信任客户端（默认仅志愿积分门户）凭自己的 access_token 回写学号
        $identity = Verify::identityFromBearer(fy_config()['student_no_clients'] ?? ['approval']);
        if ($identity === null) { fy_json_out(['success' => false, 'message' => 'invalid_token'], 401); }
        $body = fy_json_body();
        if (!array_key_exists('student_no', $body) || !is_string($body['student_no'])) {
            fy_json_out(['success' => false, 'message' => '缺少 student_no'], 400);
        }
        $identityId = (int)$identity['id'];
        $st = fy_db()->prepare("SELECT student_no FROM fy_identity WHERE id = ?");
        $st->execute([$identityId]);
        $from = trim((string)($st->fetchColumn() ?: ''));
        // 门户回写走覆盖通道：认领绑定是已验证权威（凭门户账号密码 + 学号一致性校验）
        $err = self::applyStudentNo($identityId, $body['student_no'], true);
        if ($err !== null) { fy_json_out(['success' => $err[0], 'message' => $err[2]], $err[1]); }
        // 实际变更（含清空）写审计：回写是用户不可见的后台动作，必须可追溯
        $to = trim((string)$body['student_no']);
        if ($from !== $to) {
            $st = fy_db()->prepare(
                "INSERT INTO fy_admin_logs (admin_username, admin_role, action, target_type, target_id, detail, ip, created_at)
                 VALUES (?, ?, 'fyauth_student_no_writeback', 'identity_sub', ?, ?, ?, NOW())");
            $st->execute([
                'client:' . implode(',', (array)(fy_config()['student_no_clients'] ?? ['approval'])),
                'bearer',
                'sub:' . $identityId,
                json_encode(['from' => $from, 'to' => $to], JSON_UNESCAPED_UNICODE),
                fy_client_ip(),
            ]);
        }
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
        $identity = Authorize::currentIdentityApi();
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
        $identity = Authorize::currentIdentityApi();
        if ($identity === null) { fy_json_out(['success' => false, 'status' => 'unauthorized'], 401); }
        Authorize::clearSession();
        Identity::revokeAll((int)$identity['id']);
        fy_json_out(['success' => true]);
    }

    /** POST ?route=account/tech_settings —— 技术员接单设置（与 App/小程序同一批 fy_users 字段） */
    public static function updateTechSettings(): void {
        $identity = Authorize::currentIdentityApi();
        if ($identity === null) { fy_json_out(['success' => false, 'status' => 'unauthorized'], 401); }
        if (!in_array((string)($identity['role'] ?? 'user'), ['technician', 'admin'], true)) {
            fy_json_out(['success' => false, 'status' => 'forbidden'], 403);
        }
        $body = fy_json_body();
        $fields = [];
        if (array_key_exists('wants', $body)) { $fields['wants'] = (string)$body['wants']; }
        if (array_key_exists('canDuo', $body)) { $fields['canDuo'] = (int)$body['canDuo']; }
        if (array_key_exists('max_concurrent', $body)) { $fields['max_concurrent'] = (int)$body['max_concurrent']; }
        if (!$fields || !Identity::updateTechSettings((int)$identity['id'], $fields)) {
            fy_json_out(['success' => false, 'status' => 'invalid_params'], 400);
        }
        fy_json_out(['success' => true]);
    }

    /** POST ?route=account/sessions —— 已登录设备列表 */
    public static function sessions(): void {
        $identity = Authorize::currentIdentityApi();
        if ($identity === null) { fy_json_out(['success' => false, 'status' => 'unauthorized'], 401); }
        $st = fy_db()->prepare(
            "SELECT session_id, ip, user_agent, auth_method, created_at, last_used_at
             FROM fy_oidc_sessions WHERE identity_id = ? AND expires_at > NOW()
             ORDER BY last_used_at DESC, created_at DESC");
        $st->execute([(int)$identity['id']]);
        $current = (string)($identity['session_hash'] ?? '');
        $list = [];
        foreach ($st->fetchAll() as $row) {
            $list[] = [
                'id'         => substr((string)$row['session_id'], 0, 12),
                'current'    => (string)$row['session_id'] === $current,
                'device'     => self::deviceLabel((string)($row['user_agent'] ?? '')),
                'auth'       => (string)($row['auth_method'] ?? ''),
                'ip'         => (string)($row['ip'] ?? ''),
                'login_at'   => (string)($row['created_at'] ?? ''),
                'last_used'  => (string)($row['last_used_at'] ?? $row['created_at'] ?? ''),
            ];
        }
        fy_json_out(['success' => true, 'sessions' => $list]);
    }

    /** POST ?route=account/sessions_revoke_one —— 下线指定设备（会话 id 前 12 位） */
    public static function sessionRevoke(): void {
        $identity = Authorize::currentIdentityApi();
        if ($identity === null) { fy_json_out(['success' => false, 'status' => 'unauthorized'], 401); }
        $body = fy_json_body();
        $id = isset($body['id']) && is_string($body['id']) ? strtolower(trim($body['id'])) : '';
        if (!preg_match('/^[0-9a-f]{12}$/', $id)) { fy_json_out(['success' => false, 'status' => 'invalid_params'], 400); }
        $st = fy_db()->prepare(
            "DELETE FROM fy_oidc_sessions WHERE identity_id = ? AND session_id LIKE ?");
        $st->execute([(int)$identity['id'], $id . '%']);
        if ($st->rowCount() === 0) { fy_json_out(['success' => false, 'status' => 'not_found'], 404); }
        fy_json_out(['success' => true]);
    }

    /** POST ?route=account/summary —— App 账号信息聚合（会话/Bearer 双通道）。
     *  云上飞扬 App「我的」原生内嵌账号中心用：一次拿到资料、邮箱、头像、
     *  技术员接单设置与通行密钥数量，省去多次往返。 */
    public static function summary(): void {
        $identity = Authorize::currentIdentityApi();
        if ($identity === null) { fy_json_out(['success' => false, 'status' => 'unauthorized'], 401); }
        $id = (int)$identity['id'];
        $email = (string)($identity['email'] ?? '');
        $st = fy_db()->prepare(
            "SELECT COUNT(*) AS c FROM fy_identity_passkeys WHERE identity_id = ?");
        $st->execute([$id]);
        $passkeyRow = $st->fetch();
        $wants = (string)($identity['tech_wants'] ?? 'c');
        if (!in_array($wants, ['a', 'b', 'c', 'd', 'e'], true)) { $wants = 'c'; }
        $avatarKey = trim((string)($identity['avatar'] ?? ''));
        fy_json_out([
            'success' => true,
            'identity' => [
                'id'            => $id,
                'nickname'      => (string)($identity['nickname'] ?? ''),
                'campus'        => (string)($identity['campus'] ?? ''),
                'phone_masked'  => (string)($identity['phone'] ?? '') !== ''
                    ? substr((string)$identity['phone'], 0, 3) . '****' . substr((string)$identity['phone'], -4)
                    : '',
                'email'         => $email !== '' ? $email : null,
                'student_no'    => (string)($identity['student_no'] ?? '') !== ''
                    ? (string)$identity['student_no'] : null,
                'avatar_url'    => $avatarKey !== '' ? Qiniu::avatarLink($avatarKey) : null,
                'role'          => (string)($identity['role'] ?? 'user'),
                'department'    => (string)($identity['department'] ?? '无'),
                'member_since'  => substr((string)($identity['member_since'] ?? $identity['created_at'] ?? ''), 0, 10),
            ],
            'passkey_count' => (int)($passkeyRow['c'] ?? 0),
            'tech' => [
                'wants'          => $wants,
                'can_duo'        => (int)($identity['tech_can_duo'] ?? 0) === 1,
                'max_concurrent' => max(1, min(10, (int)($identity['tech_max_concurrent'] ?? 1))),
            ],
        ]);
    }

    /** 把 User-Agent 归纳成设备类型 + 浏览器 */
    private static function deviceLabel(string $ua): string {
        if ($ua === '') { return '未知设备'; }
        $os = '其他设备';
        if (stripos($ua, 'Windows') !== false) { $os = 'Windows 电脑'; }
        elseif (stripos($ua, 'Android') !== false) { $os = 'Android 设备'; }
        elseif (stripos($ua, 'iPhone') !== false || stripos($ua, 'iPad') !== false) { $os = 'Apple 移动设备'; }
        elseif (stripos($ua, 'Macintosh') !== false || stripos($ua, 'Mac OS X') !== false) { $os = 'Mac 电脑'; }
        elseif (stripos($ua, 'Linux') !== false) { $os = 'Linux 设备'; }
        $browser = '';
        if (stripos($ua, 'Edg/') !== false) { $browser = 'Edge'; }
        elseif (stripos($ua, 'Chrome/') !== false) { $browser = 'Chrome'; }
        elseif (stripos($ua, 'Firefox/') !== false) { $browser = 'Firefox'; }
        elseif (stripos($ua, 'Safari/') !== false) { $browser = 'Safari'; }
        elseif (stripos($ua, 'MicroMessenger') !== false) { $browser = '微信'; }
        return $browser === '' ? $os : $os . ' · ' . $browser;
    }

    // ───────────────────── 页面 ─────────────────────

    private static function renderPage(array $identity): void {
        header('Content-Type: text/html; charset=UTF-8');
        header('Cache-Control: no-store');
        header('X-Frame-Options: DENY');

        $nick = (string)($identity['nickname'] ?? '');
        $role = (string)($identity['role'] ?? 'user');
        $roleCn = ['user' => '普通用户', 'technician' => '技术员', 'admin' => '管理员'][$role] ?? '普通用户';
        $isTech = in_array($role, ['technician', 'admin'], true);
        $campus = (string)($identity['campus'] ?? '');
        $phone = (string)($identity['phone'] ?? '');
        $phoneMasked = $phone !== '' ? substr($phone, 0, 3) . '****' . substr($phone, -4) : '未绑定';
        $email = (string)($identity['email'] ?? '');
        $emailBound = $email !== '';
        $memberSince = substr((string)($identity['member_since'] ?? $identity['created_at'] ?? ''), 0, 10);
        $avatarChar = mb_substr($nick !== '' ? $nick : '飞', 0, 1);
        $created = substr((string)($identity['created_at'] ?? ''), 0, 10);
        $memberDays = $memberSince !== '' ? max(1, (int)ceil((time() - strtotime($memberSince)) / 86400)) : 1;
        $wants = (string)($identity['tech_wants'] ?? 'c');
        if (!in_array($wants, ['a', 'b', 'c', 'd', 'e'], true)) { $wants = 'c'; }
        $wantsIndex = (int)array_search($wants, ['a', 'b', 'c', 'd', 'e'], true);
        $canDuo = (int)($identity['tech_can_duo'] ?? 0) === 1;
        $maxConcurrent = max(1, min(10, (int)($identity['tech_max_concurrent'] ?? 1)));

        $html = <<<HTML
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>飞扬账号 · 账号中心</title>
<script>(function(){var t=null;try{t=localStorage.getItem("fy-theme")}catch(e){}if(!t){t=window.matchMedia&&window.matchMedia("(prefers-color-scheme: light)").matches?"light":"dark"}document.documentElement.setAttribute("data-theme",t)})();</script>
<link rel="stylesheet" href="/assets/fy-ui.css">
<link rel="stylesheet" href="/assets/cropper/cropper.min.css">
<script src="/assets/cropper/cropper.min.js"></script>
<script src="/assets/qrcode.min.js"></script>
</head>
<body>
<button type="button" class="ef-theme" id="themeBtn" aria-label="切换深浅主题" title="切换深浅主题">THEME</button>
<div class="wrap ef-in">
  <div class="eyebrow"><b>// FEIYANG</b> ACCOUNT CENTER &nbsp;·&nbsp; NO.SUB_ID</div>
  <div class="headrow">
    <div class="brand"><span class="brand-cn">NICK</span><span class="brand-en">MEMBER SINCE CREATED</span></div>
    <span class="ef-tag accent" style="align-self:center">ROLE_CN</span>
  </div>
  <div class="ef-stats">
    <div class="ef-stat"><div class="num" id="statPk">0</div><div class="lab">PASSKEYS · 通行密钥</div></div>
    <div class="ef-stat"><div class="num"><em>EMAIL_STAT</em></div><div class="lab">EMAIL · 绑定邮箱</div></div>
    <div class="ef-stat"><div class="num">MEMBER_DAYS</div><div class="lab">DAYS · 加入天数</div></div>
PORTAL_STAT_HTML
  </div>

      <div class="ac">
        <div class="ac-nav">
        <button type="button" class="ac-item on" data-cat="profile" onclick="switchCat('profile')"><span class="en">// PROFILE</span>个人资料</button>
        <button type="button" class="ac-item" data-cat="security" onclick="switchCat('security')"><span class="en">// SECURITY</span>安全与登录</button>
        <button type="button" class="ac-item" data-cat="services" onclick="switchCat('services')"><span class="en">// SERVICES</span>我的服务</button>
FOOTPRINT_NAV_HTML
        </div>
        <div class="ac-panels">
        <div class="ac-panel on" id="panel-profile">
  <div class="ef-sec">
    <div class="ef-sec-title"><span class="en">// PROFILE</span><span class="cn">个人资料</span></div>
    <div class="profile-grid">
      <div class="profile-avatar">
        <div class="avatar-click" onclick="document.getElementById('avfile').click()">
AVATAR_HTML
        </div>
        <div class="avatar-hint">点击修改</div>
        <input type="file" id="avfile" accept="image/jpeg,image/png,image/webp" style="display:none" onchange="onAvatarFile(this)">
        <div class="crop-overlay" id="cropOverlay" style="display:none">
          <div class="crop-card">
            <div class="crop-title"><span class="en">// CROP</span><span class="cn">裁剪头像（1:1）</span></div>
        <div class="crop-stage"><img id="cropImg" alt=""></div>
        <div class="crop-actions">
              <button type="button" class="ef-btn ghost" onclick="closeCrop()">取消</button>
              <button type="button" class="ef-btn" onclick="doCropUpload()">裁剪并上传</button>
            </div>
            <div class="ef-msg" id="cm"></div>
          </div>
        </div>
      </div>
      <div class="profile-fields">
        <label class="field"><span>用户昵称</span><input class="ef-input" id="nick" value="NICK_ATTR" maxlength="64"></label>
        <label class="field"><span>所在校区</span><select class="ef-input" id="campus">CAMPUS_OPTIONS</select></label>
SN_FIELD_HTML
        <div class="field static"><span>手机号</span><b>PHONE_MASKED</b></div>
        <div class="field static"><span>邮箱</span><b>EMAIL_PLAIN</b></div>
      </div>
    </div>
  </div>
TECH_CARD_HTML
  <div class="profile-actions"><button class="ef-btn" onclick="saveProfile()">保存修改</button><div class="ef-msg" id="pm"></div></div>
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
    <div class="ef-sec-title"><span class="en">// DEVICES</span><span class="cn">已登录设备</span></div>
    <div id="sessionList"><div class="device-row"><span class="body"><small>加载中…</small></span></div></div>
    <div class="device-actions">
      <button class="ef-btn ghost" onclick="logoutThis()">退出本设备</button>
      <button class="ef-btn danger" onclick="revokeAll()">退出所有设备</button>
    </div>
    <div class="ef-msg" id="sm"></div>
  </div>
        </div>
        <div class="ac-panel" id="panel-services">
  <div class="ef-sec">
    <div class="ef-sec-title"><span class="en">// SERVICES</span><span class="cn">我的服务</span></div>
    <div class="ef-row"><span class="no">01</span><span class="body"><b>云上飞扬</b><small>报修 · 活动 · 网页版</small></span><a class="ef-btn ghost" href="https://app.feiyang.ac.cn/" target="_blank" rel="noopener">前往</a></div>
    <div class="ef-row"><span class="no">02</span><span class="body"><b>飞扬大修</b><small>线下集中维修活动</small></span><a class="ef-btn ghost" href="https://focapp.feiyang.ac.cn/public/newrepair/" target="_blank" rel="noopener">前往</a></div>
    <div class="ef-row"><span class="no">03</span><span class="body"><b>志愿积分门户</b><small>PORTAL_ROW_SUB</small></span><a class="ef-btn ghost" href="https://app.feiyang.ac.cn/approval/" target="_blank" rel="noopener">前往</a></div>
    <div class="ef-row"><span class="no">04</span><span class="body"><b>飞扬论坛</b><small>问答社区</small></span><a class="ef-btn ghost" href="https://forum.feiyang.ac.cn/" target="_blank" rel="noopener">前往</a></div>
    <div class="ef-row"><span class="no">05</span><span class="body"><b>飞扬 Wiki</b><small>维修知识库</small></span><a class="ef-btn ghost" href="https://wiki.feiyang.ac.cn/" target="_blank" rel="noopener">前往</a></div>
    <div class="ef-row"><span class="no">06</span><span class="body"><b>飞扬云盘</b><small>文件存储</small></span><a class="ef-btn ghost" href="https://pan.feiyang.ac.cn/" target="_blank" rel="noopener">前往</a></div>
  </div>
        </div>
FOOTPRINT_PANEL_HTML
        </div>
      </div>

  <div class="foot ef-eyebrow"><b>// SCU</b> FEIYANG CLUB · 统一身份认证</div>
</div>
    <script>
    const \$ = id => document.getElementById(id);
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
function switchCat(cat) {
      document.querySelectorAll('.ac-item').forEach(b => b.classList.toggle('on', b.dataset.cat === cat));
      document.querySelectorAll('.ac-panel').forEach(pp => pp.classList.toggle('on', pp.id === 'panel-' + cat));
    }

    const P = (url, data) => fetch(url, { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(data || {}) })
      .then(async r => ({ status: r.status, body: await r.json().catch(() => ({})) }));
    const TECH_SETTINGS = TECH_SETTINGS_JSON;
    const WANTS_LABELS = ['暂停接单','减少接单','正常接单','增加接单','全力接单'];
    function syncWantsLabel() { const el = \$('wantsLabel'); if (el) el.textContent = WANTS_LABELS[Number(\$('wants').value)] || ''; }
    function syncMaxLabel() { const el = \$('maxConcurrentLabel'); if (el) el.textContent = \$('maxConcurrent').value + ' 单'; }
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
      \$('pm').textContent = '';
      // 锁定态没有 studentNo 输入框 → 键整个不提交（服务端跳过学号逻辑）
      const snInput = document.getElementById('studentNo');
      const sn = snInput ? snInput.value.trim() : '';
      // 首次自填学号：弹窗核对（保存后锁定，改错需联系管理员）
      if (sn && !SN_LOCKED && sn !== 'SN_INITIAL' &&
          !confirm('将登记学号 ' + sn + '。\\n保存后不可自行修改或清空，改错需联系管理员。\\n请再次核对每一位数字，确认无误？')) { return; }
      const payload = { nickname: \$('nick').value.trim(), campus: \$('campus').value };
      if (snInput) payload.student_no = sn;
      const profile = await P('?route=account/profile', payload);
      if (!profile.body.success) { \$('pm').textContent = profile.body.message || '资料保存失败'; return; }
      if (TECH_SETTINGS) {
        const tech = await P('?route=account/tech_settings', {
          wants: 'abcde'[Number(\$('wants').value)] || 'c',
          canDuo: \$('canDuo').checked ? 1 : 0,
          max_concurrent: Number(\$('maxConcurrent').value)
        });
        if (!tech.body.success) { \$('pm').textContent = '技术员设置保存失败：' + (tech.body.status || '未知错误'); return; }
      }
      \$('pm').textContent = '已保存';
      \$('pm').className = 'm ok';
      setTimeout(() => location.reload(), 600);
    }
    async function loadSessions() {
      const { body } = await P('?route=account/sessions', {});
      const el = \$('sessionList'); if (!el) return; el.innerHTML = '';
      if (!body.success || !body.sessions.length) { el.innerHTML = '<div class="device-row"><span class="body"><small>暂无登录设备</small></span></div>'; return; }
      for (const s of body.sessions) {
        const row = document.createElement('div'); row.className = 'device-row' + (s.current ? ' current' : '');
        const info = document.createElement('span'); info.className = 'body';
        const title = document.createElement('b'); title.textContent = s.device + (s.current ? ' · 当前设备' : '');
        const sub = document.createElement('small');
        sub.textContent = '登录 ' + (s.login_at || '—') + ' · 最近使用 ' + (s.last_used || '—') + (s.ip ? ' · ' + s.ip : '');
        info.appendChild(title); info.appendChild(sub); row.appendChild(info);
        if (!s.current) {
          const btn = document.createElement('button'); btn.className = 'ghost'; btn.textContent = '下线';
          btn.onclick = async () => {
            if (!confirm('确认下线这台设备？')) return;
            const { body: rb } = await P('?route=account/sessions_revoke_one', { id: s.id });
            if (rb.success) loadSessions(); else \$('sm').textContent = '下线失败';
          };
          row.appendChild(btn);
        }
        el.appendChild(row);
      }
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
    let cropFile = null;
    function onAvatarFile(input) {
      if (!input.files || !input.files[0]) return;
      cropFile = input.files[0];
      const reader = new FileReader();
      reader.onload = (e) => openCrop(e.target.result);
      reader.readAsDataURL(cropFile);
      input.value = '';
    }
    async function uploadAvatarBlob(blob) {
      $('cm').textContent = '上传中…';
      const fd = new FormData(); fd.append('file', blob, 'avatar.png');
      const r = await fetch('?route=account/avatar', { method: 'POST', body: fd });
      return await r.json().catch(() => ({}));
    }
    let cropper = null;
    function openCrop(dataUrl) {
      $('cropOverlay').style.display = 'flex';
      $('cm').textContent = '';
      const img = $('cropImg');
      img.src = dataUrl;
      if (cropper) { cropper.destroy(); cropper = null; }
      img.addEventListener('load', () => {
        cropper = new Cropper(img, {
          aspectRatio: 1, viewMode: 1, dragMode: 'move',
          autoCropArea: 1, background: false, responsive: true,
        });
      }, { once: true });
    }
    function closeCrop() {
      $('cropOverlay').style.display = 'none';
      if (cropper) { cropper.destroy(); cropper = null; }
    }
    async function doCropUpload() {
      if (!cropper) return;
      $('cm').textContent = '上传中…';
      const canvas = cropper.getCroppedCanvas({ width: 512, height: 512, imageSmoothingQuality: 'high', fillColor: '#fff' });
      const blob = await new Promise(res => canvas.toBlob(res, 'image/png'));
      const rb = await uploadAvatarBlob(blob);
      if (rb.success) { $('cm').textContent = '头像已更新'; setTimeout(() => location.reload(), 600); }
      else { $('cm').textContent = rb.message || '上传失败'; }
    }
    async function logoutThis() {
      const { body } = await P('?route=account/logout', {});
      if (body.success) location.href = '/';
    }
    loadPk();
    loadSessions();
    syncWantsLabel();
    syncMaxLabel();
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
            : '<span class="avatar-fallback">' . htmlspecialchars($avatarChar, ENT_QUOTES) . '</span>';
        $campusOptions = '';
        foreach (['江安', '望江', '华西'] as $campusOption) {
            $campusOptions .= '<option value="' . $campusOption . '"' . ($campusOption === $campus ? ' selected' : '') . '>' . $campusOption . '</option>';
        }
        $techCardHtml = '';
        if ($isTech) {
            $checked = $canDuo ? ' checked' : '';
            $techCardHtml = <<<TECH
  <div class="ef-sec tech-card">
    <div class="ef-sec-title"><span class="en">// TECHNICIAN</span><span class="cn">技术员接单设置</span></div>
    <div class="tech-row">
      <label class="tech-label" for="wants">接单意愿 <b id="wantsLabel"></b></label>
      <input class="ef-range" type="range" id="wants" min="0" max="4" step="1" value="$wantsIndex" oninput="syncWantsLabel()">
    </div>
    <div class="tech-row">
      <label class="tech-label" for="maxConcurrent">同时接单上限 <b id="maxConcurrentLabel"></b></label>
      <input class="ef-range" type="range" id="maxConcurrent" min="1" max="10" step="1" value="$maxConcurrent" oninput="syncMaxLabel()">
      <small>同时维修中的工单达到上限后，系统将暂停自动派新单给您</small>
    </div>
    <label class="switch-row">
      <span><b>多校区接单意愿</b><small>开启后将支持接收来自其他校区同学的设备报修工单</small></span>
      <input type="checkbox" id="canDuo"$checked>
    </label>
  </div>
TECH;
        }
        // 学号必须先于 $repl 取值——曾把定义放在 $repl 之后，容器 log_errors=Off
        // 无 warning，STUDENT_NO_ATTR 恒为空串，页面永远显示「未填写」
        $studentNoRaw = trim((string)($identity['student_no'] ?? ''));
        $studentNoLocked = $studentNoRaw !== '';
        $studentNoAttr = htmlspecialchars($studentNoRaw, ENT_QUOTES);
        // 锁定态不用输入框：与手机号/邮箱一致的下划线静态样式（学号不可自行修改）
        $studentNoField = $studentNoLocked
            ? '<div class="field static"><span>学号</span><b>' . $studentNoAttr . '</b></div>'
            : '<label class="field"><span>学号</span><input class="ef-input" id="studentNo" maxlength="13" inputmode="numeric" placeholder="13 位数字（选填）">'
              . '<small class="field-hint">首次可自行填写，保存后锁定（门户认领也会自动登记）</small></label>';
        // 门户摘要（实时查、失败静默）：统计行第 4 格 + 服务 03 行副标题
        $portal = self::fetchPortalSummary((int)$identity['id']);
        $portalRowSub = '志愿时长申请与审批';
        $portalStatHtml = '';
        if (is_array($portal)) {
            if (!empty($portal['bound'])) {
                $ptsRaw = (float)($portal['points'] ?? 0);
                $pts = rtrim(rtrim(number_format($ptsRaw, 2, '.', ''), '0'), '.');
                if ($pts === '' || $pts === '-0') { $pts = '0'; }
                $since = htmlspecialchars(mb_substr((string)($portal['bound_at'] ?? ''), 0, 10), ENT_QUOTES);
                $portalRowSub = '已绑定 · 积分 ' . $pts . ($since !== '' ? ' · ' . $since . ' 起' : '');
                $portalStatHtml = '<div class="ef-stat"><div class="num">' . htmlspecialchars($pts, ENT_QUOTES) . '</div><div class="lab">POINTS · 志愿积分</div></div>';
            } else {
                $portalRowSub = '绑定飞扬账号后免密直达';
            }
        }
        // 志愿足迹面板（雷达 + 热力）：绑定且有结构化数据才渲染入口，降级哲学与摘要一致
        $portalNavHtml = '';
        $portalFootprintHtml = '';
        if (is_array($portal) && !empty($portal['bound'])
            && isset($portal['categories']) && is_array($portal['categories'])) {
            $radar = self::radarSvg($portal['categories']);
            $heat = self::heatmapSvg(is_array($portal['daily'] ?? null) ? $portal['daily'] : []);
            $portalNavHtml = '<button type="button" class="ac-item" data-cat="footprint" onclick="switchCat(\'footprint\')"><span class="en">// FOOTPRINT</span>志愿足迹</button>';
            $portalFootprintHtml = '
        <div class="ac-panel" id="panel-footprint">
  <div class="ef-sec">
    <div class="ef-sec-title"><span class="en">// FOOTPRINT</span><span class="cn">志愿足迹</span></div>
    <div class="fp-wrap">' . $radar . $heat . '</div>
    <div class="fp-legend"><span><i class="fp-c0"></i>无记录</span><span><i class="fp-c1"></i>少</span><span><i class="fp-c4"></i>多</span><span class="fp-cn-hint"><i class="fp-cn"></i>扣分</span></div>
    <div class="fp-note">数据来自志愿积分系统，仅展示近一年数据</div>
  </div>
        </div>';
        }
        $repl = [
            'AVATAR_HTML'  => $avatarHtml,
            'NICK_ATTR'    => htmlspecialchars($nick, ENT_QUOTES),
            'NICK'         => htmlspecialchars($nick !== '' ? $nick : '飞扬用户', ENT_QUOTES),
            'ROLE_CN'      => htmlspecialchars($roleCn, ENT_QUOTES),
            'CREATED'      => htmlspecialchars($memberSince, ENT_QUOTES),
            'CAMPUS_OPTIONS' => $campusOptions,
            'PHONE_MASKED' => htmlspecialchars($phoneMasked, ENT_QUOTES),
            'SN_FIELD_HTML' => $studentNoField,
            'PORTAL_STAT_HTML' => $portalStatHtml,
            'PORTAL_ROW_SUB' => htmlspecialchars($portalRowSub, ENT_QUOTES),
            'FOOTPRINT_NAV_HTML' => $portalNavHtml,
            'FOOTPRINT_PANEL_HTML' => $portalFootprintHtml,
            'SN_LOCKED'    => $studentNoLocked ? 'true' : 'false',
            'SN_INITIAL'   => $studentNoAttr,
            'EMAIL_PLAIN'  => htmlspecialchars($email !== '' ? $email : '未绑定', ENT_QUOTES),
            'EMAIL_VIEW'   => $emailView,
            'EMAIL_STAT'   => $emailBound ? '1' : '0',
            'TECH_CARD_HTML' => $techCardHtml,
            'TECH_SETTINGS_JSON' => $isTech ? 'true' : 'false',
            'MEMBER_DAYS'  => (string)$memberDays,
            'SUB_ID'       => (string)$identity['id'],
        ];
        $html = strtr($html, $repl);
        echo $html;
        exit;
    }
}

