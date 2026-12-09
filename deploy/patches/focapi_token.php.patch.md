# focapi utils/token.php 接入补丁（P3 阶段执行，先审后上）

> 生产 focapi 运行在 10.66.66.2:8080（新机），ECS `/www/sites/focapi.feiyang.ac.cn/` 为部署基准。
> 部署通道与 `feiyang-backend-candidates/` 候选包机制一致；改前备份 `.bak-YYYYMMDD`。

## 原则

`verifyToken()` 现有三级回退（fy_users → fy_admin_tokens → fy_app_tokens）**保持不动**，
追加第零级：请求 token 是 IdP JWT → 验签 → 解析 identity → 返回等价的 fy_users 行。
返回行结构必须与现有分支完全一致（含 is_admin / is_lucky_admin 附加字段）。

## 补丁逻辑（伪代码，见 ../token_idp_patch.php）

```php
function verifyToken($token) {
    // [fyauth 2026-12 新增] 第零级：IdP JWT
    // 仅当 token 形似 JWT（两处 '.'）才走本分支，正常存量 token 零开销
    if (substr_count($token, '.') === 2) {
        $claims = fyauth_verify($token);            // RS256 验签 + exp + iss + 吊销检查
        if ($claims === null) return "token_expired"; // 与现有过期语义对齐
        $identityId = (int)$claims['sub'];

        // identity → 主业务行（links.is_primary=1）；无业务行则在此建行（等价旧 phoneregister 合成 openid 行）
        $row = fyauth_resolve_fy_users_row($identityId);   // 查 fy_identity_links
        if ($row === null) $row = fyauth_create_fy_users_row($identityId);

        // 管理员判定与存量分支一致（查 fy_admins by openid）
        attach_admin_flags($row);
        return $row;
    }
    // ……以下原三级回退逻辑一字不动……
}
```

## 关键点

1. **`fyauth_verify()` 即 `fy_auth/src/Verify.php` 的逻辑**，复制为 focapi `utils/fyauth_verify.php`
   （不跨站点 include； focapi 与 auth 两个站点，同容器不同 root）。JWKS 公钥复制为静态文件。
2. **建行规则**：identity 无 links 时——
   - 绑定里有 `wechat_mp` → 建 `fy_users(openid=该openid, status='verified', immed=1)`（等价旧 login.php 语义）
   - 无绑定但有手机号 → 建 `fy_users(openid='app_'.bin2hex(random_bytes(16)), phone=…, status='verified', immed=1)`
     （等价旧 phoneregister 语义）
   - 写 `fy_identity_links(source='login_merge')`
3. **role 同步**：`fy_users.role` 仍为业务真源；`fy_identity_role` 变更时管理页已同步写回主行（见 Manage::setRole）。
   反向（admin 后台老入口改 role）在 P4 接 IdP 前保持生效，P4 后统一只走管理页。
4. **回滚**：还原 token.php 的 .bak；IdP JWT 因第零级为纯追加，回滚零数据风险。
