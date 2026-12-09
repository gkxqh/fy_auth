<?php
// Passkey.php — 通行密钥（WebAuthn）端点。RP ID = feiyang.ac.cn（注册域），
// account.feiyang.ac.cn 及未来 *.feiyang.ac.cn 页面共用同一批密钥（库内 origin 校验为后缀匹配）。
// 全新实现（focapi 旧 passkey 端点为废案，不复用、不迁移其表）。
// 安全要点：
//   - 挑战只存 sha256，一次性消费（行级删除），5 分钟过期
//   - 注册要求已登录会话 + UV（用户在场校验：Face/Touch/PIN）
//   - 登录时验签 + sign_count 单调（回退视为克隆嫌疑，拒绝）
//   - attestation 仅作记录不做信任锚（formats 限 none/packed/apple/fido-u2f/android-key，
//     不做 MDS/根证书校验——本系统不依赖硬件供应链）

declare(strict_types=1);

use lbuchs\WebAuthn\WebAuthn;
use lbuchs\WebAuthn\Binary\ByteBuffer;

final class Passkey {

    private const RP_ID = 'feiyang.ac.cn';
    private const RP_NAME = '飞扬账号';
    private const CHALLENGE_TTL = 300;

    private static function webauthn(): WebAuthn {
        // attestation 格式白名单：不依赖硬件供应链信任（见文件头）
        return new WebAuthn(self::RP_NAME, self::RP_ID, ['none', 'packed', 'apple', 'fido-u2f', 'android-key'], true);
    }

    // ───────────────────── 挑战存取 ─────────────────────

    private static function challengeSave(string $kind, ?int $identityId): string {
        $webauthn = self::webauthn();
        $raw = (string)$webauthn->getChallenge()->getBinaryString();
        $st = fy_db()->prepare(
            "INSERT INTO fy_oauth_webauthn_challenges (challenge_hash, kind, identity_id, expires_at)
             VALUES (?, ?, ?, DATE_ADD(NOW(), INTERVAL ? SECOND))");
        $st->execute([fy_sha256($raw), $kind, $identityId, self::CHALLENGE_TTL]);
        return $raw;
    }

    /** 一次性取出挑战（返回原始字节或 null；同时删除该行防重放） */
    private static function challengeTake(string $kind, string $rawChallenge, ?int $identityId): ?string {
        $st = fy_db()->prepare(
            "DELETE FROM fy_oauth_webauthn_challenges
             WHERE challenge_hash = ? AND kind = ? AND expires_at > NOW()");
        $st->execute([fy_sha256($rawChallenge), $kind]);
        if ($st->rowCount() !== 1) { return null; }
        return $rawChallenge;
    }

    private static function b64url_decode_client(string $clientDataJSON): array {
        $json = fy_b64url_decode($clientDataJSON);
        $data = json_decode($json, true);
        if (!is_array($data)) { throw new RuntimeException('clientDataJSON invalid'); }
        return $data;
    }

    // ───────────────────── 注册（需登录会话） ─────────────────────

    /** GET/POST ?route=passkey/register_options → PublicKeyCredentialCreationOptions JSON */
    public static function registerOptions(): void {
        $identity = Authorize::currentIdentity();
        if ($identity === null) { fy_json_out(['success' => false, 'status' => 'unauthorized'], 401); }

        $webauthn = self::webauthn();
        // 排除该身份已注册的凭据，避免同密钥重复注册
        $st = fy_db()->prepare("SELECT credential_id FROM fy_identity_passkeys WHERE identity_id = ?");
        $st->execute([$identity['id']]);
        $exclude = [];
        foreach ($st->fetchAll(PDO::FETCH_ASSOC) as $row) {
            $exclude[] = ByteBuffer::fromBinary((string)$row['credential_id']);
        }

        $userName = (string)($identity['nickname'] ?? '') ?: ('fy-' . $identity['id']);
        $args = $webauthn->getCreateArgs(
            (string)$identity['id'],
            $userName,
            $userName,
            60,        // timeout 秒
            true,      // requireResidentKey → discoverable，支持无用户名登录
            true       // requireUserVerification
        , null, array_map(fn($b) => $b->getBinaryString(), $exclude));

        $raw = self::challengeSave('register', (int)$identity['id']);
        // 覆盖 challenge 为本次存储的原始值（getCreateArgs 内部自生成，两者同源：args.challenge 即 getChallenge()）
        header('Content-Type: application/json; charset=UTF-8');
        header('Cache-Control: no-store');
        echo json_encode(['success' => true, 'options' => json_decode((string)$args), 'challenge' => fy_b64url_encode($raw)], JSON_UNESCAPED_UNICODE);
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
            $clientData = self::b64url_decode_client($clientDataJSON);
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
            $att = $webauthn->processCreate($clientDataJSON, $attestationObject, $rawChallenge, true, true, false, false);
        } catch (Throwable $e) {
            error_log('[Passkey] register failed: ' . $e->getMessage());
            fy_json_out(['success' => false, 'status' => 'attestation_failed', 'message' => $e->getMessage()], 400);
        }
        $credentialId = (string)$att->getCredentialId()->getBinaryString();
        $pubKeyPem = (string)$att->getCertificateKey();
        if ($pubKeyPem === '') { fy_json_out(['success' => false, 'status' => 'no_public_key'], 400); }

        $authData = $att->getAuthenticatorData();
        $counter = (int)$authData->getSignCounter();
        $backup = method_exists($authData, 'getIsBackupEligible') && $authData->getIsBackupEligible() ? 1 : 0;

        // 凭据重复注册：视为成功幂等（同密钥属同一身份）
        $st = fy_db()->prepare(
            "INSERT IGNORE INTO fy_identity_passkeys
             (identity_id, credential_id, public_key, name, aaguid, sign_count, backup_eligible)
             VALUES (?, ?, ?, ?, ?, ?, ?)");
        $st->execute([
            $identity['id'], $credentialId, $pubKeyPem, $name,
            method_exists($authData, 'getAAGUID') ? (string)$authData->getAAGUID() : null,
            $counter, $backup,
        ]);
        $st = fy_db()->prepare("SELECT id FROM fy_identity_passkeys WHERE credential_id = ? LIMIT 1");
        $st->execute([$credentialId]);
        $row = $st->fetch();
        fy_json_out(['success' => true, 'status' => 'registered', 'passkey_id' => (string)$row['id']]);
    }

    // ───────────────────── 登录（匿名） ─────────────────────

    /** GET ?route=passkey/login_options → PublicKeyCredentialRequestOptions JSON */
    public static function loginOptions(): void {
        $webauthn = self::webauthn();
        // 空凭据列表 = discoverable credential（无用户名登录）
        $args = $webauthn->getGetArgs([], 60, true, true, true, true, true, true);
        $raw = self::challengeSave('login', null);
        header('Content-Type: application/json; charset=UTF-8');
        header('Cache-Control: no-store');
        echo json_encode(['success' => true, 'options' => json_decode((string)$args), 'challenge' => fy_b64url_encode($raw)], JSON_UNESCAPED_UNICODE);
        exit;
    }

    /** POST ?route=passkey/login_verify {credential:{clientDataJSON, authenticatorData, signature, credentialId}} → 种会话 */
    public static function loginVerify(): void {
        $body = fy_json_body();
        $cred = isset($body['credential']) && is_array($body['credential']) ? $body['credential'] : [];
        foreach (['clientDataJSON', 'authenticatorData', 'signature', 'credentialId'] as $k) {
            if (!isset($cred[$k]) || !is_string($cred[$k]) || $cred[$k] === '') {
                fy_json_out(['success' => false, 'status' => 'invalid_params'], 400);
            }
        }
        try {
            $clientData = self::b64url_decode_client($cred['clientDataJSON']);
        } catch (RuntimeException $e) {
            fy_json_out(['success' => false, 'status' => 'invalid_params'], 400);
        }
        $rawChallenge = isset($clientData['challenge']) && is_string($clientData['challenge'])
            ? self::challengeTake('login', (string)fy_b64url_decode($clientData['challenge']), null)
            : null;
        if ($rawChallenge === null) {
            fy_json_out(['success' => false, 'status' => 'challenge_invalid'], 400);
        }

        $credentialId = (string)fy_b64url_decode($cred['credentialId']);
        $st = fy_db()->prepare(
            "SELECT p.*, i.status FROM fy_identity_passkeys p
             JOIN fy_identity i ON i.id = p.identity_id
             WHERE p.credential_id = ? LIMIT 1");
        $st->execute([$credentialId]);
        $row = $st->fetch();
        if ($row === false || ($row['status'] ?? '') !== 'active') {
            fy_json_out(['success' => false, 'status' => 'credential_not_found'], 400);
        }

        // sign_count 单调校验：新值 < 旧值且旧值 > 0 → 克隆嫌疑
        $prev = (int)$row['sign_count'];
        try {
            $webauthn = self::webauthn();
            $authData = $webauthn->processGet(
                $cred['clientDataJSON'], $cred['authenticatorData'], $cred['signature'],
                (string)$row['public_key'], $rawChallenge, $prev, true, true);
        } catch (Throwable $e) {
            error_log('[Passkey] login failed: ' . $e->getMessage());
            fy_json_out(['success' => false, 'status' => 'assertion_failed'], 400);
        }
        $newCounter = (int)$authData->getSignCounter();
        if ($prev > 0 && $newCounter <= $prev) {
            fy_json_out(['success' => false, 'status' => 'cloned_authenticator'], 400);
        }

        $identity = Identity::findActive((int)$row['identity_id']);
        if ($identity === null) { fy_json_out(['success' => false, 'status' => 'account_unavailable'], 400); }

        $st = fy_db()->prepare(
            "UPDATE fy_identity_passkeys SET sign_count = ?, last_used_at = NOW() WHERE id = ?");
        $st->execute([$newCounter, $row['id']]);

        Authorize::createSession($identity, 'passkey');
        fy_json_out(['success' => true, 'status' => 'logged_in', 'sub' => (string)$identity['id']]);
    }

    // ───────────────────── 管理（需登录会话） ─────────────────────

    /** GET ?route=passkey/list */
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
