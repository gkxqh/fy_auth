<?php
// fy_auth 配置基准样例 —— 部署时复制为 config.php 并填真实值。
// config.php 严禁入库；密钥文件（JWT RSA）放 webroot 之外。
// 时区注意：PHP 容器为 UTC、MySQL 为 +08:00，一切与 NOW() 比较的时间一律用 MySQL NOW() 写入，
// 不要用 date()/time() 拼过期时间进库（见 focapi phonesend.php 同款注释）。

return [
    'base_url'   => 'https://account.feiyang.ac.cn',
    'issuer'     => 'https://account.feiyang.ac.cn',

    'db' => [
        'host'     => 'mysql',       // ECS 上与 focapi 同一 mysql 容器；同一 foc 库
        'dbname'   => 'foc',
        'username' => 'foc',
        'password' => 'REPLACE_ME',
    ],

    // RS256 密钥对：openssl genrsa -out jwt_private.pem 2048 && openssl rsa -in jwt_private.pem -pubout -out jwt_public.pem
    // 放在 /www/sites/auth.feiyang.ac.cn/keys/（webroot 之外），属主只读
    'jwt_private_key' => '/www/sites/auth.feiyang.ac.cn/keys/jwt_private.pem',
    'jwt_public_key'  => '/www/sites/auth.feiyang.ac.cn/keys/jwt_public.pem',
    'jwt_kid'         => 'fyauth-2026-12',   // 轮换密钥时改 kid 并保留旧公钥于 JWKS

    // 令牌时效
    'access_ttl'    => 900,        // 15 分钟
    'id_token_ttl'  => 3600,
    'refresh_ttl'   => 2592000,    // 30 天
    'auth_code_ttl' => 600,        // 10 分钟
    'session_ttl'   => 2592000,    // authorize 页登录态 cookie 30 天
    'sms_code_ttl'  => 600,

    // 管理页会话签名密钥（随机 32 字节 hex）
    'manage_secret' => 'REPLACE_ME_RANDOM_HEX',

    // 短信：与 focapi 同一阿里云账号与模板集（数字 PNVS 模板由 src/Sms.php 自动路由
    // 到 SendSmsVerifyCode/dypnsapi；标准 SMS_xxx 走 SendSms/dysmsapi）
    'sms' => [
        'access_key_id'     => 'REPLACE_ME',
        'access_key_secret' => 'REPLACE_ME',
        'sign_name'         => 'REPLACE_ME',
        'template_ids'      => ['verification' => 'REPLACE_ME'],  // 与 focapi config.php sms.template_ids 同值
        'template_param_min'=> '10',
    ],

    // 七牛（与 focapi config.php qiniu 相同值：头像/图片存取与直传）
    'qiniu' => [
        'accessKey'     => 'REPLACE_ME',
        'secretKey'     => 'REPLACE_ME',
        'bucket'        => 'REPLACE_ME',
        'domain'        => 'https://assets.feiyang.ac.cn',
        'uploadUrl'     => 'https://up-z2.qiniup.com/',
        'legacyDomains' => ['qncdn.feiyang.ac.cn'],
    ],

    // 邮件（与 focapi config.php email 相同值：smtp.feishu.cn noreply@feiyang.ac.cn）
    'email' => [
        'smtp_host' => 'smtp.feishu.cn',
        'smtp_port' => 465,
        'username'  => 'REPLACE_ME',   // noreply@feiyang.ac.cn
        'password'  => 'REPLACE_ME',
    ],

    // 微信小程序（与 focapi config.php wechat 相同值）
    'wechat' => [
        'app_id'     => 'REPLACE_ME',
        'app_secret' => 'REPLACE_ME',
        'api_url'    => 'https://api.weixin.qq.com/sns/jscode2session',
    ],

    // 允许经 Bearer 通道回写学号的客户端（aud 白名单）；不在列表里的 token 一律 401
    'student_no_clients' => ['approval'],

    // 志愿积分门户（账号中心统计格/服务行/志愿足迹面板实时展示；留空则静默降级为不显示）
    // url 为门户 OPERATOR_KEY 区 API footprint（摘要+雷达+热力一次拉全；不能带查询串，sub 由代码追加）
    // key 即门户 approval.env 里的 OPERATOR_KEY
    'portal_summary' => [
        'url' => 'https://app.feiyang.ac.cn/approval/api/fy/footprint',
        'key' => 'REPLACE_ME_PORTAL_OPERATOR_KEY',
    ],

    // 首方客户端（App/小程序/网页后端）：机密客户端，secret 走 token 端点直连 grant
    // 标准授权码客户端（后台/积分门户/云盘跳转）：redirect_uris 每行一个，精确匹配
    // 公共客户端（无法保管 secret 的原生 App）：confidential=false，authorize 侧强制 PKCE
    // 注意：本段仅为登记台账（无代码自动建行），客户端必须手工 INSERT 进 fy_oauth_clients
    'default_clients' => [
        'focapp' => [
            'name' => '云上飞扬 App/网页',
            'confidential' => true,
        ],
        'fymp' => [
            'name' => '云上飞扬小程序',
            'confidential' => true,
        ],
        'newrepair' => [
            'name' => '飞扬大修 newrepair',
            'confidential' => true,
        ],
        'focapp_native' => [
            'name' => '云上飞扬 App（系统浏览器统一登录，P3）',
            'confidential' => false,
            // 移动端深链 + Web 各部署域名的 /auth.html helper（随 build/web 发布）；
            // Web 侧回调地址由应用按 Uri.base.origin 动态生成，新部署域名需在此追登记
            'redirect_uris' => "fyappauth://callback\n"
                . "https://app.feiyang.ac.cn/auth.html\n"
                . "https://beta.feiyang.ac.cn/auth.html\n"
                . "http://127.0.0.1:8091/auth.html",
        ],
    ],
];
