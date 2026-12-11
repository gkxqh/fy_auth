<?php
// index.php — fy_auth 唯一入口。路由沿用本仓库 ?route= 约定（newrepair 同款），
// OIDC 端点 URL 经 discovery 发布，标准客户端不受路径风格影响。

declare(strict_types=1);

require __DIR__ . '/../src/bootstrap.php';
require __DIR__ . '/../src/Jwt.php';
require __DIR__ . '/../src/Identity.php';
require __DIR__ . '/../src/RateGuard.php';
require __DIR__ . '/../src/Mail.php';         // PHPMailer（收编自 focapi，smtp.feishu.cn 生产通道）
require __DIR__ . '/../src/Sms.php';          // 收编自 focapi utils/sms.php（生产验证过的阿里云适配器）
require __DIR__ . '/../src/SmsAuth.php';
require __DIR__ . '/../src/EmailAuth.php';
require __DIR__ . '/../src/Wechat.php';
require __DIR__ . '/../src/TokenService.php';
require __DIR__ . '/../src/Authorize.php';
require __DIR__ . '/../src/QrLogin.php';
require __DIR__ . '/../src/Verify.php';
require __DIR__ . '/../src/Manage.php';
require __DIR__ . '/../src/Qiniu.php';
require __DIR__ . '/../src/webauthn/WebAuthn.php';   // lbuchs/WebAuthn v2.x（MIT，__DIR__ 供应商补丁）
require __DIR__ . '/../src/Passkey.php';
require __DIR__ . '/../src/Account.php';

// CORS：资源端点允许跨域读取（App Web 版/积分门户等浏览器端需要）
header("Access-Control-Allow-Origin: *");
header("Access-Control-Allow-Headers: Content-Type, Authorization, X-Requested-With");
header("Access-Control-Allow-Methods: GET, POST, OPTIONS");
header("Cache-Control: no-store");
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') { exit(0); }

// 路由解析：优先 ?route=（与仓库其他后端一致），否则取 REQUEST_URI 路径（标准 OIDC 路径风格）
$route = isset($_GET['route']) && is_string($_GET['route']) ? $_GET['route'] : '';
if ($route === '') {
    $path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
    $route = is_string($path) ? trim($path, '/') : '';
    if ($route === 'index.php') { $route = ''; }
}

// 通行密钥端点：用前缀 if 分派（switch 是松散比较——case 布尔表达式在 route='' 时
// 会被 '' == false 误匹配，曾致根路径 404）
if (str_starts_with($route, 'passkey/')) {
    $pkMethod = [
        'passkey/register_options' => 'registerOptions',
        'passkey/login_options'    => 'loginOptions',
        'passkey/register_verify'  => 'registerVerify',
        'passkey/login_verify'     => 'loginVerify',
        'passkey/list'             => 'list',
        'passkey/delete'           => 'delete',
        'passkey/setup'            => 'setupPage',
    ][$route] ?? null;
    if ($pkMethod === null) { fy_json_out(['error' => 'not_found'], 404); }
    if (in_array($route, ['passkey/register_verify', 'passkey/login_verify', 'passkey/delete'], true)
        && $_SERVER['REQUEST_METHOD'] !== 'POST') {
        fy_json_out(['error' => 'method'], 405);
    }
    Passkey::$pkMethod();
}

switch ($route) {
    // ── OIDC 发现与端点 ──
    case '.well-known/openid-configuration':
        $cfg = fy_config();
        fy_json_out([
            'issuer' => $cfg['issuer'],
            'authorization_endpoint' => $cfg['base_url'] . '/?route=authorize',
            'token_endpoint' => $cfg['base_url'] . '/?route=token',
            'revocation_endpoint' => $cfg['base_url'] . '/?route=revoke',
            'userinfo_endpoint' => $cfg['base_url'] . '/?route=userinfo',
            'jwks_uri' => $cfg['base_url'] . '/?route=jwks',
            'end_session_endpoint' => $cfg['base_url'] . '/?route=logout',
            'response_types_supported' => ['code'],
            'grant_types_supported' => ['authorization_code', 'refresh_token', 'fy_sms', 'fy_email', 'fy_wechat_mp', 'fy_qr'],
            'code_challenge_methods_supported' => ['S256'],
            'scopes_supported' => ['openid', 'profile', 'fy_role'],
            'subject_types_supported' => ['public'],
            'id_token_signing_alg_values_supported' => ['RS256'],
            'token_endpoint_auth_methods_supported' => ['client_secret_post', 'client_secret_basic', 'none'],
            'claims_supported' => ['sub', 'iss', 'aud', 'exp', 'iat', 'nickname', 'campus', 'email',
                'fy_role', 'fy_department', 'fy_dept_head'],
        ]);
        break;

    case 'authorize':
        Authorize::handle();   // GET 渲染登录页或发码跳转；POST 同路径校验（body 参数）
        break;

    case 'token':
        if ($_SERVER['REQUEST_METHOD'] !== 'POST') { fy_json_out(['error' => 'invalid_request'], 405); }
        // OAuth 令牌端点同时接受 JSON 与 form 编码（RFC 6749 标准）：浏览器端以
        // x-www-form-urlencoded 发简单请求可免 CORS 预检（nginx 对 OPTIONS 返回 405）
        $body = fy_json_body();
        if ($body === []) { $body = $_POST; }
        TokenService::handleToken($body);
        break;

    case 'revoke':
        if ($_SERVER['REQUEST_METHOD'] !== 'POST') { fy_json_out(['error' => 'invalid_request'], 405); }
        $body = fy_json_body();
        if ($body === []) { $body = $_POST; }
        TokenService::handleRevoke($body);
        break;

    case 'userinfo':
        $identity = Verify::identityFromBearer();
        if ($identity === null) { fy_json_out(['error' => 'invalid_token'], 401); }
        fy_json_out([
            'sub' => (string)$identity['id'],
            'nickname' => $identity['nickname'],
            'campus' => $identity['campus'],
            'fy_role' => $identity['role'] ?? 'user',
            'student_no' => $identity['student_no'] ?? null,
            'fy_department' => $identity['department'] ?? '无',
            'fy_dept_head' => (int)($identity['is_dept_head'] ?? 0),
        ]);
        break;

    case 'jwks':
        fy_json_out(Jwt::jwks());
        break;

    // ── 登录页辅助 ──
    case 'sms/send':
        if ($_SERVER['REQUEST_METHOD'] !== 'POST') { fy_json_out(['error' => 'method'], 405); }
        Authorize::smsSend();
        break;

    case 'sms/verify':
        if ($_SERVER['REQUEST_METHOD'] !== 'POST') { fy_json_out(['error' => 'method'], 405); }
        Authorize::smsVerify();
        break;

    // ── 邮箱通道（登录 + 会话内绑定） ──
    case 'email/send':
        if ($_SERVER['REQUEST_METHOD'] !== 'POST') { fy_json_out(['error' => 'method'], 405); }
        Authorize::emailSend();
        break;

    case 'email/verify':
        if ($_SERVER['REQUEST_METHOD'] !== 'POST') { fy_json_out(['error' => 'method'], 405); }
        Authorize::emailVerify();
        break;

    case 'email/bind':
        if ($_SERVER['REQUEST_METHOD'] !== 'POST') { fy_json_out(['error' => 'method'], 405); }
        Authorize::emailBind();
        break;

    case 'email/skip':
        if ($_SERVER['REQUEST_METHOD'] !== 'POST') { fy_json_out(['error' => 'method'], 405); }
        Authorize::emailSkip();
        break;

    case 'logout':
        Authorize::logout();
        break;

    // ── 扫码登录（二维码格式与存量 App 一致：[fylogin];session_id） ──
    case 'qr/create':
        if ($_SERVER['REQUEST_METHOD'] !== 'POST') { fy_json_out(['error' => 'method'], 405); }
        QrLogin::create();
        break;

    case 'qr/confirm':
        if ($_SERVER['REQUEST_METHOD'] !== 'POST') { fy_json_out(['error' => 'method'], 405); }
        QrLogin::confirm();
        break;

    case 'qr/poll':
        if ($_SERVER['REQUEST_METHOD'] !== 'POST') { fy_json_out(['error' => 'method'], 405); }
        QrLogin::poll();
        break;

    // ── 账号中心与根路径智能分流（未登录 → 统一登录页；已登录根路径 302 → /account）──
    case '':
    case 'account':
        Account::entry($route === '');
        break;

    case 'account/logout':
    case 'account/profile':
    case 'account/tech_settings':
    case 'account/sessions':
    case 'account/sessions_revoke':
    case 'account/sessions_revoke_one':
    case 'account/summary':
        if ($_SERVER['REQUEST_METHOD'] !== 'POST') { fy_json_out(['error' => 'method'], 405); }
        $map = [
            'account/profile' => 'updateProfile',
            'account/tech_settings' => 'updateTechSettings',
            'account/sessions' => 'sessions',
            'account/sessions_revoke' => 'sessionsRevoke',
            'account/sessions_revoke_one' => 'sessionRevoke',
            'account/logout' => 'logout',
            'account/summary' => 'summary',
        ];
        Account::{$map[$route]}();
        break;

    // ── 学号写入（门户等客户端凭 access_token 服务端回写；与 userinfo 同一 Bearer 通道）──
    case 'account/student_no':
        if ($_SERVER['REQUEST_METHOD'] !== 'POST') { fy_json_out(['error' => 'method'], 405); }
        Account::setStudentNoBearer();
        break;

    // ── 头像上传（multipart，会话必填）──
    case 'account/avatar':
        if ($_SERVER['REQUEST_METHOD'] !== 'POST') { fy_json_out(['error' => 'method'], 405); }
        Account::avatarUpload();
        break;

    // ── 扫码登录（Web 登录页会话落点；App 仍走 token 端点 fy_qr grant）──
    case 'qr/verify':
        if ($_SERVER['REQUEST_METHOD'] !== 'POST') { fy_json_out(['error' => 'method'], 405); }
        QrLogin::verifySession();
        break;

    // ── 管理页 ──
    case 'manage':
        Manage::handle();
        break;

    default:
        fy_json_out([
            'service' => 'fy-auth 飞扬统一身份认证',
            'discovery' => fy_config()['base_url'] . '/?route=.well-known/openid-configuration',
        ]);
}
