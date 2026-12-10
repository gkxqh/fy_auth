# fy_auth — 飞扬统一身份认证（OIDC Provider）


四川大学飞扬俱乐部线上系统的统一账号层。自建 PHP OIDC Provider，与 focapi 共用 ECS 上的 php8-0 与 mysql 容器；App、网页、小程序及第三方系统通过标准 OIDC 或首方直连 grant 接入。

## 域名与拓扑

**规范域名是 `https://account.feiyang.ac.cn`**：生产配置里的 `base_url` 与 OIDC `issuer` 都指向它；`auth.feiyang.ac.cn` 目前 301 到规范域名。历史文件系统路径仍沿用 `/www/sites/auth.feiyang.ac.cn/`，这是部署目录名，不是对外域名。`id.feiyang.ac.cn` / `my.feiyang.ac.cn` 尚未解析，属于待办别名。

| 层 | 位置 |
|---|---|
| 边缘代理 | ECS `47.102.111.132` · 1Panel OpenResty · `*.feiyang.ac.cn` 泛域名证书 |
| **fy-auth（本仓库）** | ECS `/www/sites/auth.feiyang.ac.cn/` → php8-0（FastCGI `127.0.0.1:9000`） |
| MySQL | ECS mysql 容器，单库 `foc`；`fy_* / fdx_* / fyd_* / fyacademy_* / fyr_*` 同库 |
| 生产 focapi | **ECS 本机** `/www/sites/focapi.feiyang.ac.cn/index/` → php8-0（FastCGI `127.0.0.1:9000`）；focapp.feiyang.ac.cn 同站点别名（newrepair 在其下 `public/newrepair/`）。2026-12-10 P3 部署时实测核实——此前记录的"已迁新机 10.66.66.2"系误判（新机仅 `/iso/` 隔离联调入口与 canary） |
| 其他系统 | 论坛 Discourse / Wiki / 云盘 Cloudreve(`:5212`) / 积分门户等，见各系统接入章节 |

php-fpm 进程池 (`/usr/local/etc/php-fpm.d/www.conf`)：`pm = ondemand`，`pm.max_children = 20`（原为 2，2026-12-10 调整；备份 `www.conf.bak.20261210-000526`），语法检查和平滑重载均已通过。

## 功能现状

- 登录：目前实现了通行密钥（WebAuthn）、扫码、邮箱验证码、短信验证码四种方式；仅短信登录未注册时自动建号。
- 邮箱强绑闸门：为了让每个活跃用户都绑定邮箱，未绑定邮箱的会话在取得 authorization code 或进入 `/account` 前必须绑定；考虑到可能出现延迟或是拦截等问题，强绑页连续两次重发验证码后开放隐藏的“暂不绑定邮箱”，仅放行本次，下次登录重新强制。
- 账号中心 `/account`：资料修改、头像上传/签名展示、邮箱绑定、通行密钥注册/删除、本设备/全部设备退出、我的服务入口。
- OIDC：authorization code + PKCE(S256)、refresh token 轮换与重放检测、JWKS/RS256、userinfo、logout。
- 直连 grant：`fy_sms` / `fy_email` / `fy_wechat_mp` / `fy_qr`；邮箱登录只认已绑定身份，不为邮箱自动建号。
- 管理页：`?route=manage`，super 全权，active 部长仅授/收技术员；修改写回主行并留痕、吊销令牌。
- 邮箱验证码：`fy_oauth_email_codes` 只存 sha256；同邮箱 60s 冷却、每小时 6 条，同 IP 每小时 120 条。
- 通行密钥：RP ID `feiyang.ac.cn`，`account.feiyang.ac.cn` 及未来同主域页面共用凭据。
- 头像：七牛私有空间签名展示与上传令牌由服务端生成，私钥不进前端。
- 清理：`bin/cleanup.php` 每小时清理过期授权码、会话、验证码、令牌与频控桶。

claims：`sub`(identity id) / `nickname` / `campus` / `fy_role`(`user`·`technician`·`admin`) / `fy_department` / `fy_dept_head`；userinfo 当前不返回 `email`。

## 目录

```text
├── config.example.php               # 配置样例（部署时复制为 app/config.php，不入库）
├── src/
│   ├── bootstrap.php                # PDO/助手；时间一律用 MySQL NOW() 写入
│   ├── Jwt.php                      # RS256 签发/验签/JWKS（openssl 原生）
│   ├── Identity.php                 # 身份仓储：查找/建号/绑定/并号/吊销/资料
│   ├── TokenService.php             # token 端点五种 grant
│   ├── Authorize.php                # authorize + 四种登录页 + 会话/邮箱绑定
│   ├── Account.php                  # 账号中心（资料/安全/服务）
│   ├── Passkey.php                  # WebAuthn 注册与登录
│   ├── webauthn/                    # lbuchs/WebAuthn v2.x 供应商代码与本地补丁
│   ├── Qiniu.php                    # 七牛私有链接签名与上传令牌
│   ├── Mail.php / phpmailer/        # 飞书 SMTP 邮件通道
│   ├── Sms.php / SmsAuth.php        # 阿里云短信适配器与验证码逻辑
│   ├── EmailAuth.php                # 邮箱验证码发送/校验
│   ├── Wechat.php                   # 小程序 code2session
│   ├── QrLogin.php                  # 扫码登录（Web 会话 + App grant）
│   ├── RateGuard.php                # IP/邮箱频控
│   ├── Verify.php                   # 资源侧 Bearer 验签（含存量 token 过渡映射）
│   └── Manage.php                   # 管理页
├── public/index.php                 # 唯一入口；?route= 与路径双风格路由
├── public/assets/                   # 登录页/账号中心样式与二维码库
├── deploy/
│   ├── 001_identity_tables.sql      # 建表（全部新前缀，不动存量表）
│   ├── 002_seed_from_fy_users.sql   # 种子迁移（幂等；重号取主行，其余链接）
│   ├── 003_seed_repair.sql          # 大修系统身份种子
│   ├── 004_rate_guard.sql           # 频控守卫表
│   ├── 005_email_codes.sql          # 邮箱验证码表
│   ├── 006_email_bindings.sql       # 存量已验证邮箱迁移
│   ├── 007_passkeys.sql             # 通行密钥凭据/挑战表
│   ├── 008_email_gate.sql           # 会话级邮箱强绑闸门状态
│   ├── auth.feiyang.ac.cn.conf.example # OpenResty 站点样例（历史文件名）
│   └── patches/                     # 各接入方补丁（先审后上）
├── tests/e2e.sh                     # curl 全链路自测
├── tests/smoke.php                  # 生产全链路自测（临时身份，不发短信）
└── bin/cleanup.php                  # 过期数据清理（cron）
```

## 接入方

| 系统 | 接入方式 | 老账号策略 |
|---|---|---|
| App/网页（focapp 客户端） | token 直连 grant：`fy_sms` / `fy_qr` / `refresh_token` | verified 手机号种子已并入 |
| App 系统浏览器统一登录（focapp_native 公共客户端，P3） | 授权码+PKCE，redirect_uri `fyappauth://callback`；App 持 IdP JWT，focapi 靠第零级补丁验签；登出走 `revoke` 端点 | authorize 页手机号自动注册；存量用户经 `fy_identity_links` 解析 |
| 小程序（fymp 客户端） | grant `fy_wechat_mp`（code2session→绑定） | openid 绑定已种子 |
| 论坛 Discourse | DiscourseConnect（HMAC SSO，非 OIDC） | 邮箱匹配，少量历史账号手工合并 |
| 云盘 Cloudreve | 标准 OIDC（关自动注册，仅绑定已有账号） | 用户先老账号登录再关联 |
| 管理后台 | OIDC 授权码（机密客户端） | `fy_admins` 保留为后台业务角色 |
| 大修 newrepair | bootstrap 验 IdP JWT；值班码保留为会话发起 | `fdx_staff_users` 迁绑定；存量 token 过渡映射 |
| 积分门户 | OIDC 授权码 + SQLite 绑定表 | 首登用 student_no 绑定已有成员 |

## 部署步骤（每次服务器写入前请备份）

```bash
# 0. 全库备份
docker exec mysql sh -c 'mysqldump -ufoc -p*** --single-transaction --routines --triggers --no-tablespaces foc' \
  | gzip > /opt/feiyang-auth-backups/foc-$(date +%Y%m%d-%H%M).sql.gz

# 1. 建表/迁移：001–008 均需显式 utf8mb4（容器 mysql 客户端默认 latin1，中文枚举会被双重编码）
for f in deploy/00{1,2,3,4,5,6,7,8}_*.sql; do
  docker exec -i mysql mysql -uroot -p*** --default-character-set=utf8mb4 foc < "$f"
done

# 2. 代码 + 配置 + 密钥
# webroot /www/sites/auth.feiyang.ac.cn/index/，源码 /www/sites/auth.feiyang.ac.cn/app/src/
# config.php（真实值，严禁入库）放 app/；RSA 密钥放 keys/（webroot 之外）
chgrp -R 1000 /www/sites/auth.feiyang.ac.cn
chmod 644 app/src/*.php index/index.php
chmod 640 app/config.php keys/jwt_private.pem
chmod 750 keys

# 3. OpenResty 配置 + reload；规范域名 account.feiyang.ac.cn A 记录指向 ECS

# 4. 自测
BASE=https://account.feiyang.ac.cn CLIENT_SECRET=<focapp明文> bash tests/e2e.sh
docker cp tests/smoke.php php8-0:/www/sites/auth.feiyang.ac.cn/log/_smoke.php
docker exec php8-0 php /www/sites/auth.feiyang.ac.cn/log/_smoke.php
```

权限要点：

- php8-0 容器内 `www-data` = uid/gid `1000`，宿主机 gid 1000 的组名是 `admin`；整棵站点树属组必须是 `1000`。
- `config.php` 与 JWT 私钥用 `640 root:1000`，否则 fpm worker 读不到私钥，签发时报 `private key unreadable`。
- 站点根需有 `src -> app/src` 软链；入口按 `__DIR__/../src/*.php` 加载。
- 站点 access log 不含 query string，验证码/授权码不会落日志；`display_errors` 关闭，错误只进 php-fpm 日志。
- 中文 ENUM 坑：DDL 已首行 `SET NAMES utf8mb4`，命令行也必须带 `--default-character-set=utf8mb4`。

## 安全要点

- 授权码 10 分钟一次性；公共客户端强制 S256 PKCE；redirect_uri 逐字匹配。
- refresh 轮换 + 重放检测：重放吊销该身份该客户端全部令牌。
- 短信：按号 60s 冷却 + 每小时 5 条（`fy_sms_log`）+ 按 IP 每小时 20 条（`RateGuard`）；验证码只存 sha256。
- 邮箱：同邮箱 60s 冷却 + 每小时 6 条 + 同 IP 每小时 120 条；只存 sha256；唯一绑定走 `Identity::setEmail()` / `fy_identity_bindings(provider='email')` 约束。
- 邮箱登录不建号；邮箱占用预检在消费验证码之前，避免烧码。
- 强绑跳过由服务端会话状态控制：`email_bind_sends` 计数只在成功发送时递增，跳过按钮的可见性不信任前端；`email_skipped` 只影响当前 session。
- 管理页登录：同用户名 10 分钟失败 5 次锁定 + 同 IP 失败 10 次锁定。
- 令牌签发统一走 `Identity::findActive()`——disabled 身份（并号退役/封禁）不得续期任何令牌。
- 通行密钥凭据按 `credential_id` 唯一；RP ID `feiyang.ac.cn`；用户验证 required。
- 扫码 confirm 过渡期兼容 focapi 存量 token，存量 token 只映射身份、不扩权。
- 所有查询参数化；密钥/secret 全部在 `config.php`（不入库、不入 git）；管理操作写 `fy_admin_logs`。

## 待办

- 首方直连 grant（`fy_sms` / `fy_qr` / `fy_wechat_mp`）尚未纳入浏览器会话闸门；如需全端强制，需配合客户端绑定引导另行接入。
- `id.feiyang.ac.cn` / `my.feiyang.ac.cn` 别名解析与 301 配置。
- 新增邮箱/通行密钥/账号中心后整体重跑 `tests/smoke.php` 与 `tests/e2e.sh`。
- ~~focapi 第零级 token.php 补丁待部署~~ **已部署（2026-12-10）**：`utils/token.php` 第零级 JWT 分支 + `utils/fyauth_verify.php`（含并发建行事务锁、按 verified 手机号认领存量行）+ 站点 `keys/fyauth_jwt_public.pem`。E2E 全绿（JWT 业务链路/业务行兜底/newrepair auto_login 自动入册/认领路径/伪造拒绝/revoke 联动/存量回归）。部署与回滚脚本：`FOC/backend_addons/deploy_fyauth_p3.sh`；备份 `token.php.bak-20261210-fyauth` + 候选包 `20261210-fyauth-token/backup/`。评审留痕：两轮子代理评审（YES + 增量确认）。
- 跟踪项：focapi 验签未校验 aud（单 IdP 风险低，密钥轮换时一并加）；fy_oauth 授权码 client_id 白名单未做 per-route 收口；`fy_users` 同 phone 多 verified 行的监控对账（认领守卫已堵新增，存量 19 组重复号由 seed 链接兜住）。
- 已知历史问题：focapi ticket/set 服务端不校验状态机；`phonelogin.php` 硬编码审核凭据（P6 移入 config）。

## 回滚

- 建表/种子：新表前缀独立，`DROP TABLE fy_identity* fy_oauth* fy_oidc_sessions` 即完全回退（focapi 补丁同步还原 `.bak`）。
- 各系统接入均为开关式配置（DiscourseConnect enable、Cloudreve OIDC enable、客户端白名单），随时切回。
