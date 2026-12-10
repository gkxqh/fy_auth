<?php
// smoke.php — fy_auth 生产全链路自测（临时身份，不发真实短信）
//
// 用法（ECS 宿主机，需 root；脚本通过 php8-0 容器执行）：
//   docker cp /opt/feiyang-auth-backups/clients-secrets.txt php8-0:/tmp/clients-secrets.txt
//   scp tests/smoke.php root@<host>:/www/sites/auth.feiyang.ac.cn/log/_smoke.php
//   docker exec php8-0 php /www/sites/auth.feiyang.ac.cn/log/_smoke.php
//
// 覆盖：discovery/jwks → fy_sms 发 token → userinfo → refresh 轮换+重放吊销
//       → authorize 短信登录种会话 → 授权码+PKCE 换 token → 授权码重放拒绝
//
// 安全红线：
//   - 只操作 FYAUTH_PHONE 指定的测试号，强制 199 号段（199xxxxxxxx），且要求该身份没有业务链接行；
//   - 验证码直接写库（sha256('123456')），不走阿里云；
//   - 结束（含失败）自动清理测试身份、令牌、验证码与频控日志。
//
// 环境变量：FYAUTH_BASE / FYAUTH_RESOLVE（容器内指向宿主公网 IP）/ FYAUTH_PHONE / FYAUTH_APP_DIR / FYAUTH_SECRET_FILE

declare(strict_types=1);

$_SERVER['HTTPS'] = 'on';
$_SERVER['HTTP_HOST'] = parse_url(getenv('FYAUTH_BASE') ?: 'https://account.feiyang.ac.cn', PHP_URL_HOST) ?: 'account.feiyang.ac.cn';

$appDir = getenv('FYAUTH_APP_DIR') ?: '/www/sites/auth.feiyang.ac.cn/app';
require $appDir . '/src/bootstrap.php';
require $appDir . '/src/Identity.php';

$base = rtrim(getenv('FYAUTH_BASE') ?: 'https://account.feiyang.ac.cn', '/');
$resolve = getenv('FYAUTH_RESOLVE') ?: '47.102.111.132';
$phone = getenv('FYAUTH_PHONE') ?: '19900000001';
$code = '123456';
$redirect = 'https://app.feiyang.ac.cn/auth/callback';

if (!preg_match('/^199\d{8}$/', $phone)) {
    fwrite(STDERR, "refuse: FYAUTH_PHONE must be a 199 test number\n");
    exit(2);
}

$pass = 0; $fail = 0;
function ok(string $m): void { global $pass; $pass++; echo "  OK  $m\n"; }
function bad(string $m, string $d = ''): void { global $fail; $fail++; echo "  FAIL $m" . ($d !== '' ? " :: $d" : '') . "\n"; }
function check(bool $c, string $m, string $d = ''): void { $c ? ok($m) : bad($m, $d); }

// 客户端密钥：环境变量优先，其次读取已拷入容器的 root-only 文件
$secret = (string)getenv('FOCAPP_SECRET');
$secretFile = getenv('FYAUTH_SECRET_FILE') ?: '/tmp/clients-secrets.txt';
if ($secret === '' && is_readable($secretFile)) {
    foreach (file($secretFile, FILE_IGNORE_NEW_LINES) as $line) {
        if (preg_match('/^focapp\s*=\s*(\S+)/', $line, $m)) { $secret = $m[1]; }
    }
}
if ($secret === '') { fwrite(STDERR, "secret not found (set FOCAPP_SECRET or copy clients-secrets.txt)\n"); exit(2); }

function http(string $route, ?array $json = null, string $bearer = '', string $cookieJar = '') {
    global $base, $resolve;
    $ch = curl_init($base . '/?route=' . $route);
    $hdr = ['Accept: application/json'];
    if ($bearer !== '') { $hdr[] = 'Authorization: Bearer ' . $bearer; }
    if ($json !== null) { $hdr[] = 'Content-Type: application/json'; }
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_HEADER => true,
        CURLOPT_RESOLVE => [parse_url($base, PHP_URL_HOST) . ':443:' . $resolve],
        CURLOPT_SSL_VERIFYPEER => false,
        CURLOPT_SSL_VERIFYHOST => 0,
        CURLOPT_TIMEOUT => 20,
        CURLOPT_HTTPHEADER => $hdr,
    ]);
    if ($cookieJar !== '') { curl_setopt($ch, CURLOPT_COOKIEJAR, $cookieJar); curl_setopt($ch, CURLOPT_COOKIEFILE, $cookieJar); }
    if ($json !== null) { curl_setopt($ch, CURLOPT_POST, true); curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($json)); }
    $raw = (string)curl_exec($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $hsize = (int)curl_getinfo($ch, CURLINFO_HEADER_SIZE);
    $location = '';
    if (preg_match('/^Location:\s*(.+)$/mi', substr($raw, 0, $hsize), $m)) { $location = trim($m[1]); }
    curl_close($ch);
    return ['status' => $code, 'body' => json_decode(substr($raw, $hsize), true), 'raw' => substr($raw, $hsize), 'location' => $location];
}

function authorizeUrl(array $params): string {
    global $base;
    return $base . '/?' . http_build_query(['route' => 'authorize'] + $params);
}

function cleanup(PDO $pdo): void {
    global $phone;
    $st = $pdo->prepare('SELECT id FROM fy_identity WHERE phone = ?');
    $st->execute([$phone]);
    $id = (int)$st->fetchColumn();
    if ($id > 0) {
        $st = $pdo->prepare('SELECT COUNT(*) FROM fy_identity_links WHERE identity_id = ?');
        $st->execute([$id]);
        if ((int)$st->fetchColumn() > 0) {
            fwrite(STDERR, "refuse: identity {$id} has business links, not a smoke-test row\n");
            exit(3);
        }
        foreach (['fy_oauth_access_tokens', 'fy_oauth_refresh_tokens', 'fy_identity_bindings',
                  'fy_identity_links', 'fy_identity_role'] as $t) {
            $pdo->prepare("DELETE FROM $t WHERE identity_id = ?")->execute([$id]);
        }
        $pdo->prepare('DELETE FROM fy_oidc_sessions WHERE identity_id = ?')->execute([$id]);
        $pdo->prepare('DELETE FROM fy_identity WHERE id = ?')->execute([$id]);
    }
    $pdo->prepare('DELETE FROM fy_oauth_sms_codes WHERE phone = ?')->execute([$phone]);
    $pdo->prepare("DELETE FROM fy_sms_log WHERE phone = ? AND type LIKE 'fyauth%'")->execute([$phone]);
}

$pdo = fy_db();
cleanup($pdo);

$id = Identity::create(['phone' => $phone, 'nickname' => 'smoke-test']);
$seed = $pdo->prepare("INSERT INTO fy_oauth_sms_codes (phone, code_hash, purpose, expires_at)
                       VALUES (?, ?, 'login', DATE_ADD(NOW(), INTERVAL 300 SECOND))
                       ON DUPLICATE KEY UPDATE code_hash = VALUES(code_hash), attempts = 0, used_at = NULL, expires_at = VALUES(expires_at)");

echo "== discovery / jwks\n";
$d = http('.well-known/openid-configuration');
check(($d['body']['issuer'] ?? '') === $base, 'discovery issuer', (string)($d['body']['issuer'] ?? ''));
check(str_contains((string)($d['body']['jwks_uri'] ?? ''), 'jwks'), 'discovery jwks_uri');

echo "== fy_sms grant + userinfo\n";
$seed->execute([$phone, hash('sha256', $code)]);
$t = http('token', ['grant_type' => 'fy_sms', 'client_id' => 'focapp', 'client_secret' => $secret, 'phone' => $phone, 'code' => $code]);
$at = (string)($t['body']['access_token'] ?? '');
$rt = (string)($t['body']['refresh_token'] ?? '');
check($t['status'] === 200 && $at !== '', 'fy_sms access_token', (string)$t['raw']);
check($rt !== '', 'refresh_token issued');

$u = http('userinfo', null, $at);
check($u['status'] === 200 && ($u['body']['sub'] ?? '') === (string)$id, 'userinfo sub matches');
check(($u['body']['fy_role'] ?? '') === 'user', 'userinfo fy_role=user', (string)($u['body']['fy_role'] ?? ''));

echo "== refresh rotation / replay\n";
$t2 = http('token', ['grant_type' => 'refresh_token', 'client_id' => 'focapp', 'client_secret' => $secret, 'refresh_token' => $rt]);
$rt2 = (string)($t2['body']['refresh_token'] ?? '');
check($t2['status'] === 200 && $rt2 !== '' && $rt2 !== $rt, 'refresh rotated');
$rep = http('token', ['grant_type' => 'refresh_token', 'client_id' => 'focapp', 'client_secret' => $secret, 'refresh_token' => $rt]);
check($rep['status'] === 400, 'old refresh rejected', (string)$rep['status']);
$fam = http('token', ['grant_type' => 'refresh_token', 'client_id' => 'focapp', 'client_secret' => $secret, 'refresh_token' => $rt2]);
check($fam['status'] === 400, 'token family revoked', (string)$fam['status']);

echo "== authorize + PKCE\n";
$verifier = rtrim(strtr(base64_encode(random_bytes(48)), '+/', '-_'), '=');
$challenge = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
$jar = '/tmp/fyauth_smoke_cookies.txt';
@unlink($jar);

$seed->execute([$phone, hash('sha256', $code)]);
$v = http('sms/verify', ['phone' => $phone, 'code' => $code], '', $jar);
check($v['status'] === 200 && ($v['body']['success'] ?? false) === true, 'sms/verify session', (string)$v['raw']);
// 测试身份无邮箱，authorize 会被邮箱强绑闸门拦下（93534a8）——smoke 直接置跳过位
$pdo->prepare('UPDATE fy_oidc_sessions SET email_skipped = 1 WHERE identity_id = ?')->execute([$id]);

$url = authorizeUrl([
    'client_id' => 'focapp', 'response_type' => 'code', 'redirect_uri' => $redirect,
    'state' => 'smoke', 'nonce' => 'n1', 'code_challenge' => $challenge, 'code_challenge_method' => 'S256',
]);
$ch = curl_init($url);
curl_setopt_array($ch, [
    CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true,
    CURLOPT_RESOLVE => [parse_url($base, PHP_URL_HOST) . ':443:' . $resolve],
    CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0,
    CURLOPT_COOKIEJAR => $jar, CURLOPT_COOKIEFILE => $jar, CURLOPT_TIMEOUT => 20,
]);
$raw = (string)curl_exec($ch);
$st = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
$hs = (int)curl_getinfo($ch, CURLINFO_HEADER_SIZE);
$loc = preg_match('/^Location:\s*(.+)$/mi', substr($raw, 0, $hs), $m) ? trim($m[1]) : '';
curl_close($ch);

$authCode = '';
if ($loc !== '' && preg_match('/[?&]code=([^&]+)/', $loc, $m)) { $authCode = $m[1]; }
check($st === 302 && $authCode !== '' && str_contains($loc, 'state=smoke'), 'authorize redirects with code', "status=$st loc=$loc");
if ($authCode !== '') {
    $ex = http('token', ['grant_type' => 'authorization_code', 'client_id' => 'focapp', 'client_secret' => $secret,
        'code' => $authCode, 'redirect_uri' => $redirect, 'code_verifier' => $verifier]);
    check($ex['status'] === 200 && (string)($ex['body']['access_token'] ?? '') !== '', 'authorization_code + PKCE exchange', (string)$ex['raw']);
    check((string)($ex['body']['id_token'] ?? '') !== '', 'id_token issued');
    $replay = http('token', ['grant_type' => 'authorization_code', 'client_id' => 'focapp', 'client_secret' => $secret,
        'code' => $authCode, 'redirect_uri' => $redirect, 'code_verifier' => $verifier]);
    check($replay['status'] === 400, 'code replay rejected', (string)$replay['status']);
}

/** authorize GET（带会话 cookie），返回 [status, Location]——公共客户端用例复用 */
function authorizeGet(string $url, string $jar): array {
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true,
        CURLOPT_RESOLVE => [parse_url($GLOBALS['base'], PHP_URL_HOST) . ':443:' . $GLOBALS['resolve']],
        CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0,
        CURLOPT_COOKIEJAR => $jar, CURLOPT_COOKIEFILE => $jar, CURLOPT_TIMEOUT => 20,
    ]);
    $raw = (string)curl_exec($ch);
    $st = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $hs = (int)curl_getinfo($ch, CURLINFO_HEADER_SIZE);
    $loc = preg_match('/^Location:\s*(.+)$/mi', substr($raw, 0, $hs), $m) ? trim($m[1]) : '';
    curl_close($ch);
    return [$st, $loc];
}

echo "== public client (focapp_native) + revoke\n";
// 公共客户端模拟 App：无 secret，authorize 强制 PKCE，redirect_uri 为自定义 scheme 深链
$natRedirect = 'fyappauth://callback';
$verifierN = rtrim(strtr(base64_encode(random_bytes(48)), '+/', '-_'), '=');
$challengeN = rtrim(strtr(base64_encode(hash('sha256', $verifierN, true)), '+/', '-_'), '=');

$seed->execute([$phone, hash('sha256', $code)]);
$vN = http('sms/verify', ['phone' => $phone, 'code' => $code], '', $jar);
check($vN['status'] === 200 && ($vN['body']['success'] ?? false) === true, 'sms/verify session (native)', (string)$vN['raw']);
// 同上：新会话 email_skipped 归零，先置跳过位否则 authorize 拿不到 code
$pdo->prepare('UPDATE fy_oidc_sessions SET email_skipped = 1 WHERE identity_id = ?')->execute([$id]);

[$stN, $locN] = authorizeGet(authorizeUrl([
    'client_id' => 'focapp_native', 'response_type' => 'code', 'redirect_uri' => $natRedirect,
    'state' => 'smoke2', 'code_challenge' => $challengeN, 'code_challenge_method' => 'S256',
]), $jar);
$authCodeN = '';
if ($locN !== '' && preg_match('/[?&]code=([^&]+)/', $locN, $m)) { $authCodeN = $m[1]; }
check($stN === 302 && $authCodeN !== '' && str_starts_with($locN, 'fyappauth://callback'), 'native authorize redirects with code', "status=$stN loc=$locN");

$atN = ''; $rtN = '';
if ($authCodeN !== '') {
    // 公共客户端换 token：不带 client_secret
    $exN = http('token', ['grant_type' => 'authorization_code', 'client_id' => 'focapp_native',
        'code' => $authCodeN, 'redirect_uri' => $natRedirect, 'code_verifier' => $verifierN]);
    $atN = (string)($exN['body']['access_token'] ?? '');
    $rtN = (string)($exN['body']['refresh_token'] ?? '');
    check($exN['status'] === 200 && $atN !== '' && $rtN !== '', 'public client exchange (no secret)', (string)$exN['raw']);
    $uN = http('userinfo', null, $atN);
    check($uN['status'] === 200 && ($uN['body']['sub'] ?? '') === (string)$id, 'native access token works', (string)$uN['status']);
}

if ($rtN !== '') {
    // revoke refresh → 整族吊销；后续 refresh 拒绝、同族 access 401
    $rv = http('revoke', ['token' => $rtN, 'client_id' => 'focapp_native']);
    check($rv['status'] === 200 && ($rv['body']['revoked'] ?? false) === true, 'revoke returns 200', (string)$rv['raw']);
    $rN = http('token', ['grant_type' => 'refresh_token', 'client_id' => 'focapp_native', 'refresh_token' => $rtN]);
    check($rN['status'] === 400, 'revoked refresh rejected', (string)$rN['status']);
    $uN2 = http('userinfo', null, $atN);
    check($uN2['status'] === 401, 'family access revoked', (string)$uN2['status']);
    // access token 自身吊销路径 + 未知 token 恒 200
    $seed->execute([$phone, hash('sha256', $code)]);
    $tA = http('token', ['grant_type' => 'fy_sms', 'client_id' => 'focapp_native', 'phone' => $phone, 'code' => $code]);
    $atA = (string)($tA['body']['access_token'] ?? '');
    if ($atA !== '') {
        $rvA = http('revoke', ['token' => $atA, 'client_id' => 'focapp_native']);
        check($rvA['status'] === 200, 'revoke access_token 200');
        $uA = http('userinfo', null, $atA);
        check($uA['status'] === 401, 'revoked access token rejected', (string)$uA['status']);
    } else {
        bad('fy_sms on public client', (string)$tA['raw']);
    }
    $rvX = http('revoke', ['token' => 'not-a-token', 'client_id' => 'focapp_native']);
    check($rvX['status'] === 200, 'revoke unknown token still 200', (string)$rvX['status']);
}

cleanup($pdo);
@unlink($jar);
echo "\n== PASS=$pass FAIL=$fail\n";
exit($fail === 0 ? 0 : 1);
