<?php
// Jwt.php — RS256 JWT 签发/验证 + JWKS。零外部依赖（openssl 原生）。
// 仅实现本 IdP 需要的子集：HS 不支持、alg 头强制 RS256、无嵌套 JWT。

declare(strict_types=1);

class JwtException extends Exception {}

final class Jwt {

    /** 签发 RS256 JWT。$claims 需自带 iat/exp/iss/aud/sub */
    public static function sign(array $claims): string {
        $cfg = fy_config();
        $keyFile = $cfg['jwt_private_key'];
        if (!is_readable($keyFile)) { throw new JwtException('private key unreadable'); }
        $key = openssl_pkey_get_private('file://' . $keyFile);
        if ($key === false) { throw new JwtException('private key invalid'); }

        $header = ['alg' => 'RS256', 'typ' => 'JWT', 'kid' => $cfg['jwt_kid']];
        $h = fy_b64url_encode((string)json_encode($header, JSON_UNESCAPED_SLASHES));
        $p = fy_b64url_encode((string)json_encode($claims, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
        $sig = '';
        if (!openssl_sign("$h.$p", $sig, $key, OPENSSL_ALGO_SHA256)) {
            throw new JwtException('sign failed');
        }
        return "$h.$p." . fy_b64url_encode($sig);
    }

    /** 验证并解码；失败抛 JwtException。返回 claims 数组。 */
    public static function verify(string $jwt, ?string $expectedAud = null, ?string $expectedIss = null): array {
        $parts = explode('.', $jwt);
        if (count($parts) !== 3) { throw new JwtException('malformed'); }
        [$h, $p, $s] = $parts;

        $header = json_decode(fy_b64url_decode($h) ?: '', true);
        if (!is_array($header) || ($header['alg'] ?? '') !== 'RS256') { throw new JwtException('alg'); }
        $cfg = fy_config();
        if (($header['kid'] ?? '') !== $cfg['jwt_kid']) { throw new JwtException('kid'); }

        $pubFile = $cfg['jwt_public_key'];
        if (!is_readable($pubFile)) { throw new JwtException('public key unreadable'); }
        $key = openssl_pkey_get_public('file://' . $pubFile);
        if ($key === false) { throw new JwtException('public key invalid'); }

        $sig = fy_b64url_decode($s);
        if ($sig === '' || openssl_verify("$h.$p", $sig, $key, OPENSSL_ALGO_SHA256) !== 1) {
            throw new JwtException('signature');
        }
        $claims = json_decode(fy_b64url_decode($p) ?: '', true);
        if (!is_array($claims)) { throw new JwtException('payload'); }

        $now = time();
        if (!is_int($claims['exp'] ?? null) || $claims['exp'] < $now) { throw new JwtException('expired'); }
        if (isset($claims['nbf']) && is_int($claims['nbf']) && $claims['nbf'] > $now) { throw new JwtException('nbf'); }
        if ($expectedIss !== null && ($claims['iss'] ?? null) !== $expectedIss) { throw new JwtException('iss'); }
        if ($expectedAud !== null && ($claims['aud'] ?? null) !== $expectedAud && $claims['aud'] !== [$expectedAud]) {
            throw new JwtException('aud');
        }
        return $claims;
    }

    /** JWKS（发布公钥给各系统验签） */
    public static function jwks(): array {
        $cfg = fy_config();
        $key = openssl_pkey_get_public('file://' . $cfg['jwt_public_key']);
        if ($key === false) { throw new JwtException('public key invalid'); }
        $details = openssl_pkey_get_details($key);
        if ($details === false || !isset($details['rsa']['n'], $details['rsa']['e'])) {
            throw new JwtException('key details');
        }
        return ['keys' => [[
            'kty' => 'RSA',
            'use' => 'sig',
            'alg' => 'RS256',
            'kid' => $cfg['jwt_kid'],
            'n'   => fy_b64url_encode($details['rsa']['n']),
            'e'   => fy_b64url_encode($details['rsa']['e']),
        ]]];
    }
}
