# COORDINATION — 与在建 identity 工作的协调材料（2026-12-09）

## 0. 当前状态（2026-12-09 晚）

- IdP 已部署到 `auth.feiyang.ac.cn`（OpenResty → php8-0），`tests/smoke.php` 14 项全链路自测通过。
- 新表已建、种子完成：**11084 身份 / 11115 链接 / 11 admin / 287 technician**，与存量一致。
- 公网 DNS 尚未解析（NXDOMAIN），需加 A 记录后才能给各系统做真实跳转联调。
- 下文 §2 的三个协调问题仍待在建同学回复；不阻塞 P2 的论坛/云盘接入。

## 1. 服务器上已发现的在建工作（谁在做需与对应同学确认）

| 线索 | 位置 | 状态判断 |
|---|---|---|
| passkey/WebAuthn | focapi `v1/passkey/{login_verify,login_options,register_verify,register_options}.php`；表 `fy_user_passkeys`(0 行)/`fy_passkey_challenges`(2 行) | **端点已部署，用户数据为 0** ——功能上线但尚无用户注册 passkey，属早期 |
| 邮箱登录/注册 | focapi `v1/user/{emaillogin,emailregister,emailregsend,emailsend,newemail}.php`；表 `fy_email_auth_challenges`(16)/`fy_email_auth_limits`(28) | **有真实使用痕迹**，已上线 |
| TOTP 双因素 | focapi `v1/user/totp_{setup,enable,disable,verify,status}.php`；表 `fy_user_2fa_state`(20 行 enabled 未知)/`fy_user_recovery_codes`(0) | **有用户开启**，已上线 |
| identity 同步候选包 | ECS `/opt/feiyang-backend-candidates/20261112-identity-sync` | 11-12 的候选部署包，与 `.bak-20261106-identity` 备份时间线吻合 |
| identity 写库通道 | ECS systemd `feiyang-mysql-wg-forward.service`（10.66.66.1:3306→127.0.0.1:3306，「for identity writes」） | 新机上的 identity 代码经 WireGuard 回写 ECS 主库 |

## 2. 对齐要点（给在建同学的三句话）

1. **方向一致**：passkey/邮箱/TOTP 都是「同一 fy_users 账号的更多认证方式」，fy-auth 不推翻这个思路，
   而是把它们**收进 IdP 作为认证方式**——即这些端点将来从 focapi 迁/挂到 auth.feiyang.ac.cn，或由 IdP 调用。
2. **不变的部分**：验证码/频控沿 `fy_sms_log`、注册建行语义（verified/immed）、业务行 `fy_users` 不动；
   这些在 fy_auth 里逐一复刻（见 src/SmsAuth.php、deploy/patches/token_idp_patch.php）。
3. **需要协商的三件事**：
   a. `fy_identity` 与在建 identity-sync 的表是否有重叠/冲突命名（11-12 候选包内容需他确认）；
   b. 邮箱登录端点若已发 token，迁移期内新旧 token 双验（focapi token.php 第零级补丁已兼容）；
   c. passkey 的 credentialId 是否要作为 `fy_identity_bindings(provider='passkey_cred')` 统一收口——建议是，避免双处存凭据。

## 3. 其他系统事实速记（审计所得，供接入阶段用）

- 管理后台 super/active/lucky 角色由**飞书群组映射**（focapi config.php `feishu.groups`）+ `fy_admins.feishu_union_id`；
  飞书登录端点：`v1/admin/feishu{Login,Callback,JsapiLogin,SelectRole}.php`；邮件通知走 smtp.feishu.cn。
- 大修 newrepair（App v1.5.0 对接）：独立 `fdx_*` 表；技术员 295 人中 287 来自 `fy_users` 自动绑定
  （`fdx_technicians.source_table`），值班码 `fdx_shift_codes(role=intake/dispatcher/service/viewer)`。
- 积分门户（/opt/feiyang-approval，systemd 常驻）：SQLite `users(71)=student_no+department+roles_json{admin,operator,statistician[],reviewer[],minister[]}`，
  维修 38/研发 20/设计 7/运营 6；审批链=minister/reviewer 按部门。
- Wiki：`feiyang-wiki-editor`（Node24，wiki.feiyang.ac.cn/editor/）已提供**管理员在线编辑发布**（自动 commit GitHub 并构建）；
  普通用户提修改仍走 GitHub PR。本期 Wiki 不接入 IdP（角色映射点：编辑权限=fy_role=admin，后续再说）。
- 旧大修 repairticket（`fyd_*`+共享口令 `fy_confs.FydPassword`）已被 newrepair 取代，P4 下线归档。
- 学园 academy.feiyang.ac.cn：`fyacademy_users`(144) 自带 password/feishu_open_id 列，独立账号体系，**本期不接**。
- 云盘 pan.feiyang.ac.cn = Cloudreve v4，跑在**线下台式机**（10.66.66.2:5212，frp 穿透），后台配置 OIDC 需登台式机操作。
