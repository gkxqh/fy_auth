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
require __DIR__ . '/../src/webauthn/WebAuthn.php';   // lbuchs/WebAuthn v2.x（MIT，__DIR__ 供应商补丁）
require __DIR__ . '/../src/Passkey.php';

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
            'userinfo_endpoint' => $cfg['base_url'] . '/?route=userinfo',
            'jwks_uri' => $cfg['base_url'] . '/?route=jwks',
            'end_session_endpoint' => $cfg['base_url'] . '/?route=logout',
            'response_types_supported' => ['code'],
            'grant_types_supported' => ['authorization_code', 'refresh_token', 'fy_sms', 'fy_email', 'fy_wechat_mp', 'fy_qr'],
            'code_challenge_methods_supported' => ['S256'],
            'scopes_supported' => ['openid', 'profile', 'fy_role'],
            'subject_types_supported' => ['public'],
            'id_token_signing_alg_values_supported' => ['RS256'],
            'token_endpoint_auth_methods_supported' => ['client_secret_post', 'client_secret_basic'],
            'claims_supported' => ['sub', 'iss', 'aud', 'exp', 'iat', 'nickname', 'campus', 'email',
                'fy_role', 'fy_department', 'fy_dept_head'],
        ]);
        break;

    case 'authorize':
        Authorize::handle();   // GET 渲染登录页或发码跳转；POST 同路径校验（body 参数）
        break;

    case 'token':
        if ($_SERVER['REQUEST_METHOD'] !== 'POST') { fy_json_out(['error' => 'invalid_request'], 405); }
        TokenService::handleToken(fy_json_body());
        break;

    case 'userinfo':
        $identity = Verify::identityFromBearer();
        if ($identity === null) { fy_json_out(['error' => 'invalid_token'], 401); }
        fy_json_out([
            'sub' => (string)$identity['id'],
            'nickname' => $identity['nickname'],
            'campus' => $identity['campus'],
            'fy_role' => $identity['role'] ?? 'user',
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

    // ── 管理页 ──
    case 'manage':
        Manage::handle();
        break;

    default:
        // 根路径：浏览器给落地页（链接到登录/通行密钥设置），API 给服务信息 JSON
        if (str_contains($_SERVER['HTTP_ACCEPT'] ?? '', 'text/html')) {
            // 登录链接：每次渲染生成一次性 PKCE 对（会话在 authorize 页验证码登录时种下；
            // code 无人兑换会自然过期，不影响登录态）
            $verifier = fy_b64url_encode(random_bytes(48));
            $challenge = fy_b64url_encode(hash('sha256', $verifier, true));
            $base = fy_config()['base_url'];
            $loginUrl = $base . '/authorize?' . http_build_query([
                'client_id' => 'focapp', 'response_type' => 'code',
                'redirect_uri' => 'https://account.feiyang.ac.cn/?route=passkey/setup',
                'state' => 'landing', 'code_challenge' => $challenge, 'code_challenge_method' => 'S256',
            ]);
            header('Content-Type: text/html; charset=UTF-8');
            echo '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">'
                . '<meta name="viewport" content="width=device-width,initial-scale=1"><title>飞扬账号</title></head>'
                . '<body style="font-family:system-ui,sans-serif;background:#f7f8fa;display:flex;min-height:100vh;'
                . 'align-items:center;justify-content:center;margin:0">'
                . '<div style="text-align:center">'
                . '<p style="font-size:18px;font-weight:600;color:#242632">飞扬统一身份认证</p>'
                . '<p><a href="' . htmlspecialchars($loginUrl, ENT_QUOTES) . '">登录飞扬账号</a>　|　'
                . '<a href="' . htmlspecialchars($base . '/?route=passkey/setup', ENT_QUOTES) . '">通行密钥设置</a></p>'
                . '</div></body></html>';
            exit;
        }
        fy_json_out([
            'service' => 'fy-auth 飞扬统一身份认证',
            'discovery' => fy_config()['base_url'] . '/?route=.well-known/openid-configuration',
        ]);
}
