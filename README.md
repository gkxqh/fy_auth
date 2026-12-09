# fy_auth — 飞扬统一身份认证（OIDC Provider）

四川大学飞扬俱乐部线上系统统一账号层。自建 PHP OIDC，挂在 ECS（与 focapi 同容器 php8-0、同 mysql 容器 foc 库），
各系统以标准 OIDC / 直连 grant 接入。规划与决策记录见批准的《飞扬统一身份认证实施计划》（2026-12-09）。

## 系统拓扑（2026-12-09 审计基线）

| 层 | 位置 |
|---|---|
| 边缘代理 | ECS 47.102.111.132 · 1Panel OpenResty（`*.feiyang.ac.cn` 泛域名证书） |
| **fy-auth（本仓库）** | ECS `/www/sites/auth.feiyang.ac.cn/` → php8-0 (127.0.0.1:9000) |
| MySQL 主库 | ECS mysql 容器，单库 `foc`（fy_* / fdx_* / fyd_* / fyacademy_* / fyr_* 全在其中） |
| 生产 focapi | **新机 10.66.66.2:8080**（线下台式机，frp/WireGuard 穿透，ECS 只做反代） |
| 论坛 Discourse / Wiki / 云盘 Cloudreve(:5212) / 积分门户(例外：ECS 本机 systemd+SQLite) | 见各系统章节 |

## 目录

```text
├── config.example.php          # 配置样例（部署时复制为 app/config.php，不入库）
├── src/
│   ├── bootstrap.php           # PDO/助手；时区红线：时间一律 MySQL NOW() 写入
│   ├── Jwt.php                 # RS256 签发/验签/JWKS（零依赖，openssl 原生）
│   ├── Identity.php            # 身份仓储：查找/建号/绑定/并号/吊销
│   ├── TokenService.php        # token 端点五种 grant
│   ├── SmsAuth.php             # 短信验证码（频控沿 fy_sms_log；阿里云 RPC 同 focapi）
│   ├── Wechat.php              # 小程序 code2session
│   ├── Authorize.php           # 授权端点 + 短信登录页（验码即登录，未注册自动建号）
│   ├── QrLogin.php             # 扫码登录（二维码格式 [fylogin];session_id 与存量 App 兼容）
│   ├── Verify.php              # 资源侧 Bearer 验签助手
│   └── Manage.php              # 管理页（super 全权；active 部长仅授/收技术员）
├── public/index.php            # 唯一入口；?route= 与路径双风格路由
├── deploy/
│   ├── 001_identity_tables.sql # 建表（全部新前缀，不动存量表）
│   ├── 002_seed_from_fy_users.sql  # 种子迁移（幂等；19 组重号取主行，其余链接）
│   ├── auth.feiyang.ac.cn.conf.example # OpenResty 站点样例
│   └── patches/                # P3 focapi token.php 接入补丁（先审后上）
├── tests/e2e.sh                # curl 全链路自测（含真实短信，--grant/--code 手工回填）
├── tests/smoke.php             # 生产全链路自测（临时 199 号身份，不发短信，自动清理）
└── COORDINATION.md             # 与 identity-sync/passkey 在建工作的协调材料（先读）
```

## 接入方官（本期五件套 + 首方客户端）

| 系统 | 接入方式 | 老账号策略 |
|---|---|---|
| App/网页（focapp 客户端） | token 直连 grant：`fy_sms` / `fy_qr` / `refresh_token` | verified 手机号种子已并入 |
| 小程序（fymp 客户端） | grant `fy_wechat_mp`（code2session→绑定） | openid 绑定已种子 |
| 论坛 Discourse | DiscourseConnect（HMAC SSO，非 OIDC） | 邮箱匹配；17 账号（2026-12-09 基线）少量手工合并 |
| 云盘 Cloudreve | 标准 OIDC（**关自动注册**，仅绑定已有账号） | 用户先老账号登录→设置里关联 |
| 管理后台 | OIDC 授权码（机密客户端） | fy_admins 保留为后台业务角色；飞书降为绑定身份源 |
| 大修 newrepair | bootstrap 验 IdP JWT；值班码保留为会话发起 | fdx_staff_users 迁绑定；technician.auto_login 直接验 JWT |
| 积分门户 | OIDC 授权码 + SQLite 绑定表 | 首登绑定已有成员（student_no） |

claims：`sub`(identity id) / `nickname` / `campus` / `fy_role`(user·technician·admin) / `fy_department`(维修部·研发部·设计部·运营部·无) / `fy_dept_head`(0/1)。

## 角色授予（沿用人工流程）

`https://auth.feiyang.ac.cn/?route=manage` — super 全权；active（维修部长）仅授/收技术员。
按手机号查询 → 设 role/部门/部长 → 保存即写回 `fy_users.role` 主行（过渡期）并吊销该身份全部令牌。
每次修改写 `fy_admin_logs(action='fyauth_set_role')` 留痕。

## 部署步骤（每次服务器写入前：备份 + 用户确认）

```bash
# 0. 全库备份（已完成 2026-12-09，滚动补一份）
docker exec mysql sh -c 'mysqldump -ufoc -p*** --single-transaction --routines --triggers --no-tablespaces foc' \
  | gzip > /opt/feiyang-auth-backups/foc-$(date +%Y%m%d-%H%M).sql.gz

# 1. 建表（001 幂等；执行后人工核对 002 文末四条校验 SQL 再跑种子）
#    必须显式指定 utf8mb4：容器 mysql 客户端默认 latin1，会把中文枚举/注释双重编码
docker exec -i mysql mysql -uroot -p*** --default-character-set=utf8mb4 foc < 001_identity_tables.sql
docker exec -i mysql mysql -uroot -p*** --default-character-set=utf8mb4 foc < 002_seed_from_fy_users.sql
docker exec -i mysql mysql -uroot -p*** --default-character-set=utf8mb4 foc < 003_seed_repair.sql

# 2. 代码 + 配置 + 密钥
mkdir -p /www/sites/auth.feiyang.ac.cn/{index,app,keys}   # webroot / 源码 / 密钥
# 上传 src/ 到 app/src/，public/index.php 到 index/，config.php（改真实值）到 app/
ln -sfn /www/sites/auth.feiyang.ac.cn/app/src /www/sites/auth.feiyang.ac.cn/src
openssl genrsa -out keys/jwt_private.pem 2048
openssl rsa -in keys/jwt_private.pem -pubout -out keys/jwt_public.pem
# 生成 fy_oauth_clients 三行（focapp/fymp/newrepair，secret=openssl rand -hex 24，bcrypt 入库）
# 权限：属组必须与容器内 www-data 对齐（gid 1000）
chgrp -R 1000 /www/sites/auth.feiyang.ac.cn
chmod 644 app/src/*.php index/index.php
chmod 640 app/config.php keys/jwt_private.pem
chmod 750 keys

# 3. OpenResty conf + reload；DNS：feiyang.ac.cn 加 A 47.102.111.132（auth 子域）
# 4. 自测
BASE=https://auth.feiyang.ac.cn CLIENT_SECRET=<focapp明文> bash tests/e2e.sh
# 无短信全链路（需 root，脚本只在 199 测试号上建临时身份并自动清理）：
#   docker cp /opt/feiyang-auth-backups/clients-secrets.txt php8-0:/tmp/clients-secrets.txt
#   docker cp tests/smoke.php php8-0:/www/sites/auth.feiyang.ac.cn/log/_smoke.php
#   docker exec php8-0 php /www/sites/auth.feiyang.ac.cn/log/_smoke.php
```

## 部署现状（2026-12-09 实测）

| 项 | 状态 |
|---|---|
| 站点 | `auth.feiyang.ac.cn` → `/www/sites/auth.feiyang.ac.cn/index/`；OpenResty `conf.d/auth.feiyang.ac.cn.conf`，证书软链 admin 站泛域名 |
| 数据库 | `foc` 库 10 张新表；**11084 身份 / 11115 链接 / 11 admin / 287 technician**（与存量严格一致） |
| 客户端 | `focapp` / `fymp` / `newrepair` 已登记，bcrypt 入库；明文在 `/opt/feiyang-auth-backups/clients-secrets.txt`（root 600） |
| 自测 | `tests/smoke.php` **14/14 通过**：discovery/jwks、fy_sms、userinfo、refresh 轮换+重放、authorize+PKCE、code 重放；管理页另做 5 项验证（临时 super 账号：登录/搜索/设角色/落库/审计）全通过 |
| DNS | **待办**：`auth.feiyang.ac.cn` 公网 NXDOMAIN，需在 `feiyang.ac.cn` 加 A 记录 `47.102.111.132`（或 CNAME `feiyang.ac.cn`） |
| focapi 补丁 | 未上线（P3；需在新机 10.66.66.2 部署，见 `deploy/patches/`） |

部署权限要点（容器内外 gid 映射坑，最容易踩）：

- php8-0 容器内 `www-data` = uid/gid **1000**，而宿主机上 gid 1000 的组名是 `admin`；整棵站点树属组必须是 `1000`（`chgrp -R 1000`）。
- `app/config.php` 640 root:1000；`keys/jwt_private.pem` **640 root:1000**（fpm worker 要读私钥才能签发 JWT，600 root:root 会导致 `private key unreadable`）；`keys/` 750。
- `public/index.php` 放在 `index/`，源码在 `app/src/`，站点根需 `src -> app/src` 软链（入口按 `__DIR__/../src/*.php` 加载）。
- 站点 access log 格式不含 query string，授权码/验证码不会落日志。
- `bootstrap.php` 已关闭 `display_errors`，错误只进 php-fpm 日志。
- **中文 ENUM 坑**：容器内 mysql 客户端默认 latin1，DDL 里的中文枚举会被双重编码（`维修部` → `ç»´ä¿®éƒ¨`），写入时全部截断为空串。SQL 文件已首行加 `SET NAMES utf8mb4;`，执行命令也带 `--default-character-set=utf8mb4`；线上 11084 行部门已修正为 `无`。

## 安全要点

- 授权码 10 分钟一次性（原子消费）；公共客户端强制 S256 PKCE；redirect_uri 逐字匹配
- refresh 轮换 + 重放检测（重放→吊销该身份该客户端全部令牌）
- 短信：按号 60s 冷却+每小时 5 条（fy_sms_log）+ 按IP 每小时 20 条（fy_oauth_rate_guard，防换号轰炸）；验证码只存 sha256
- 管理页登录：同用户名 10 分钟失败 5 次锁定 + 同 IP 失败 10 次锁定（RateGuard）
- 令牌签发统一走 `Identity::findActive()`——disabled 身份（并号退役/封禁）不得续期任何令牌
- 邮箱唯一绑定：写入唯一入口 `Identity::setEmail()`，走 `fy_identity_bindings(provider='email')` 约束
- 过期数据清理：`bin/cleanup.php`（cron 每小时）——授权码 1 天/会话即期/短信码 1 天/access 30 天/refresh 90 天/频控桶 2 天
- 扫码 confirm 过渡期兼容 focapi 存量 token（`Verify::identityFromBearerOrLegacy()`），存量 token 只映射身份、不扩权
- 所有查询参数化；注册/登录防爆破语义与存量 phonelogin 对齐
- 密钥/secret 全部在 config.php（不入库不入 git）；审计：fy_admin_logs
- 已知未修（沿 AGENT.md 记录）：focapi ticket/set 服务端不校验状态机；phonelogin.php 硬编码审核凭据（P6 移入 config）
- **待实测**：阿里云短信真实发送（已收编 focapi 生产 Sms 类并按其调用方式重写，但真实出短信需一次真机验证）

## 回滚

- 建表/种子：新表前缀独立，`DROP TABLE fy_identity* fy_oauth* fy_oidc_sessions` 即完全回退（focapi 第零级补丁同步还原 .bak）
- 各系统接入均为开关式配置（DiscourseConnect enable、Cloudreve OIDC enable、客户端白名单），随时切回
