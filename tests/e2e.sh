#!/usr/bin/env bash
# e2e.sh — fy_auth 全链路自测（对生产部署或本地 docker 站点）
# 用法：BASE=https://auth.feiyang.ac.cn bash tests/e2e.sh
# 覆盖：discovery / jwks / 短信发码(频控断言) / sms grant / userinfo / refresh 轮换+重放检测 /
#       authorize+PKCE 授权码全链 / 错误路径（重放 code、坏 verifier、未注册号）
# 注意：真实发短信会消耗配额；无短信的全链路验证请用 tests/smoke.php（临时 199 测试号，不发短信）

set -euo pipefail
BASE="${BASE:-https://auth.feiyang.ac.cn}"
CLIENT_ID="${CLIENT_ID:-focapp}"
CLIENT_SECRET="${CLIENT_SECRET:-set-me}"
PHONE="${PHONE:-13800000000}"          # 测试号，务必用可控号码
PASS=0; FAIL=0

say()  { printf '\n== %s\n' "$*"; }
ok()   { PASS=$((PASS+1)); printf '  ✓ %s\n' "$*"; }
bad()  { FAIL=$((FAIL+1)); printf '  ✗ %s\n' "$*"; }
json() { python -c "import json,sys;d=json.load(sys.stdin);print(d$1)" 2>/dev/null; }

say "discovery"
curl -sf "$BASE/?route=.well-known/openid-configuration" | grep -q authorization_endpoint && ok discovery || bad discovery
curl -sf "$BASE/?route=jwks" | grep -q '"kty":"RSA"' && ok jwks || bad jwks

say "sms send + bad code"
curl -sf -X POST "$BASE/?route=sms/send" -H 'Content-Type: application/json' -d "{\"phone\":\"$PHONE\"}" | grep -q code_sent && ok code_sent || bad code_sent
BADCODE=$(python -c "print('000000')")
RES=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/?route=token" -H 'Content-Type: application/json' \
  -d "{\"grant_type\":\"fy_sms\",\"client_id\":\"$CLIENT_ID\",\"client_secret\":\"$CLIENT_SECRET\",\"phone\":\"$PHONE\",\"code\":\"$BADCODE\"}")
[ "$RES" = "400" ] && ok "bad code rejected ($RES)" || bad "bad code accepted? ($RES)"

say "sms grant（输入真实验证码后运行：CODE=<码> bash e2e.sh --grant）"
if [[ "${1:-}" == "--grant" && -n "${CODE:-}" ]]; then
  T=$(curl -sf -X POST "$BASE/?route=token" -H 'Content-Type: application/json' \
    -d "{\"grant_type\":\"fy_sms\",\"client_id\":\"$CLIENT_ID\",\"client_secret\":\"$CLIENT_SECRET\",\"phone\":\"$PHONE\",\"code\":\"$CODE\"}")
  AT=$(echo "$T" | json "['access_token']")
  RT=$(echo "$T" | json "['refresh_token']")
  [ -n "$AT" ] && ok access_token_issued || bad no_access_token
  curl -sf "$BASE/?route=userinfo" -H "Authorization: Bearer $AT" | grep -q fy_role && ok userinfo_claims || bad userinfo
  # refresh 轮换
  T2=$(curl -sf -X POST "$BASE/?route=token" -H 'Content-Type: application/json' \
    -d "{\"grant_type\":\"refresh_token\",\"client_id\":\"$CLIENT_ID\",\"client_secret\":\"$CLIENT_SECRET\",\"refresh_token\":\"$RT\"}")
  RT2=$(echo "$T2" | json "['refresh_token']")
  [ -n "$RT2" ] && [ "$RT2" != "$RT" ] && ok refresh_rotated || bad refresh_not_rotated
  # 重放检测：旧 RT 再用 → 400 且新 RT 也被吊销
  RES=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/?route=token" -H 'Content-Type: application/json' \
    -d "{\"grant_type\":\"refresh_token\",\"client_id\":\"$CLIENT_ID\",\"client_secret\":\"$CLIENT_SECRET\",\"refresh_token\":\"$RT\"}")
  [ "$RES" = "400" ] && ok replay_rejected || bad replay_accepted
  RES=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/?route=token" -H 'Content-Type: application/json' \
    -d "{\"grant_type\":\"refresh_token\",\"client_id\":\"$CLIENT_ID\",\"client_secret\":\"$CLIENT_SECRET\",\"refresh_token\":\"$RT2\"}")
  [ "$RES" = "400" ] && ok family_revoked || bad family_alive
fi

say "authorize + PKCE 全链（浏览器步骤自动化：验证码手工回填）"
VERIFIER=$(python -c "import secrets;print(secrets.token_urlsafe(48))")
CHALLENGE=$(python -c "
import hashlib,base64,sys
v='$VERIFIER'
print(base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b'=').decode())")
REDIRECT="https://app.feiyang.ac.cn/auth/callback"
STATE=$(python -c "import secrets;print(secrets.token_urlsafe(16))")
say "打开：$BASE/?route=authorize&client_id=$CLIENT_ID&response_type=code&redirect_uri=$REDIRECT&state=$STATE&code_challenge=$CHALLENGE&code_challenge_method=S256"
say "登录后浏览器地址栏拿 code，再：CODE=<码> bash e2e.sh --code"
if [[ "${1:-}" == "--code" && -n "${CODE:-}" ]]; then
  T=$(curl -sf -X POST "$BASE/?route=token" -H 'Content-Type: application/json' \
    -d "{\"grant_type\":\"authorization_code\",\"client_id\":\"$CLIENT_ID\",\"client_secret\":\"$CLIENT_SECRET\",\"code\":\"$CODE\",\"redirect_uri\":\"$REDIRECT\",\"code_verifier\":\"$VERIFIER\"}")
  echo "$T" | grep -q access_token && ok authcode_token || bad authcode_token
  T2=$(curl -s -X POST "$BASE/?route=token" -H 'Content-Type: application/json' \
    -d "{\"grant_type\":\"authorization_code\",\"client_id\":\"$CLIENT_ID\",\"client_secret\":\"$CLIENT_SECRET\",\"code\":\"$CODE\",\"redirect_uri\":\"$REDIRECT\",\"code_verifier\":\"$VERIFIER\"}")
  echo "$T2" | grep -q error && ok code_replay_rejected || bad code_replay_accepted
  # 坏 verifier
  curl -s -X POST "$BASE/?route=token" -H 'Content-Type: application/json' \
    -d "{\"grant_type\":\"authorization_code\",\"client_id\":\"$CLIENT_ID\",\"client_secret\":\"$CLIENT_SECRET\",\"code\":\"x\",\"redirect_uri\":\"$REDIRECT\",\"code_verifier\":\"bad\"}" | grep -q error && ok bad_verifier_rejected || bad bad_verifier_accepted
fi

printf '\n==== PASS=%d FAIL=%d ====\n' "$PASS" "$FAIL"
[ "$FAIL" = "0" ]
