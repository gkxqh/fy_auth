#!/usr/bin/env python3
"""把「飞扬统一身份认证」皮肤的登录页写进 portal.mjs::fyLoginPage()

本脚本是门户登录页的唯一来源（portal.mjs 里的 fyLoginPage 由这里生成）；
手改 portal.mjs 后再跑本脚本会覆盖手改内容。改动登录页请改这里的 HTML 模板。

用法：
    python tools/build_login_page.py [portal.mjs 路径]
不传路径时默认写到 ..\\..\\.tmp\\portal-src\\app\\src\\portal.mjs（工作副本，
改完经部署脚本推上服务器；门户源码本身没有 git 仓库）。

- 字体（Chakra Petch 600/700、IBM Plex Mono 400）以 base64 data URI 内联，
  避免新增静态资源路由与部署文件；CSP 用 font-src data: 放行。
- 脚本用一次性 nonce，不用 'unsafe-inline'。
- 幂等：重复执行只会替换 fyLoginPage 方法体。
"""
import base64
import pathlib
import sys

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")  # Windows GBK 控制台防 ✓ 编码错

ROOT = pathlib.Path(__file__).resolve().parent      # fy_auth/tools/
FONTS = ROOT / "fonts"
DEFAULT_PORTAL = (ROOT / ".." / ".." / ".tmp" / "portal-src" / "app" / "src" / "portal.mjs").resolve()
PORTAL = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else DEFAULT_PORTAL

START = "  /** 门户登录页"
END = "  /** 限速页"


def b64(name: str) -> str:
    return base64.b64encode((FONTS / name).read_bytes()).decode("ascii")


HTML = r'''<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>登录 · 飞扬志愿积分</title>
<script nonce="${nonce}">(function(){var t=null;try{t=localStorage.getItem("fy-theme")}catch(e){}if(!t){t=window.matchMedia&&window.matchMedia("(prefers-color-scheme: light)").matches?"light":"dark"}document.documentElement.setAttribute("data-theme",t)})();</script>
<style>
@font-face{font-family:'Chakra Petch';src:url(data:font/woff2;base64,{{F_CHAKRA_600}}) format('woff2');font-weight:600;font-display:swap}
@font-face{font-family:'Chakra Petch';src:url(data:font/woff2;base64,{{F_CHAKRA_700}}) format('woff2');font-weight:700;font-display:swap}
@font-face{font-family:'IBM Plex Mono';src:url(data:font/woff2;base64,{{F_IBM_400}}) format('woff2');font-weight:400;font-display:swap}
:root{--bg:#0d0d0f;--grid-line:rgba(242,241,236,.022);--panel:#17181c;--line:#2a2c33;--dim:#7b7b84;
--tx:#f2f1ec;--tx-2:#e9e6dc;--accent:#ff5340;--accent-tx:#ff5340;--on-accent:#17181c;--cut:9px;--ui-scale:1;
--mono:'IBM Plex Mono',ui-monospace,Consolas,monospace;--disp:'Chakra Petch',system-ui,sans-serif;
--sans:system-ui,-apple-system,'PingFang SC','Microsoft YaHei',sans-serif;--motion:cubic-bezier(0.16,1,0.3,1)}
html[data-theme="light"]{--bg:#f4f4f2;--grid-line:rgba(23,24,28,.03);--panel:#fff;--line:#d9d9d6;
--dim:#5c5c5c;--tx:#17181c;--tx-2:#2a2c33;--accent:#ff5340;--accent-tx:#c0281a}
@media (min-width:1600px){:root{--ui-scale:1.08}}
@media (min-width:2400px){:root{--ui-scale:1.16}}
@media (min-width:3200px){:root{--ui-scale:1.24}}
*{box-sizing:border-box;margin:0}
html{background:var(--bg);color-scheme:dark}
html[data-theme="light"]{color-scheme:light}
body{font-family:var(--sans);color:var(--tx);min-height:100vh;min-height:100dvh;
background:repeating-linear-gradient(0deg,transparent 0 39px,var(--grid-line) 39px 40px),
repeating-linear-gradient(90deg,transparent 0 39px,var(--grid-line) 39px 40px),var(--bg)}
body.center-screen{display:flex;align-items:center;justify-content:center}
::selection{background:var(--accent);color:var(--on-accent)}
.wrap{width:calc(100% - 48px);max-width:460px}
.ef-theme{position:fixed;top:14px;right:14px;z-index:50;height:32px;padding:0 12px;background:var(--panel);
color:var(--tx-2);border:1px solid var(--line);cursor:pointer;font-family:var(--mono);font-size:11px;letter-spacing:.1em}
.ef-theme:hover{border-color:var(--accent);color:var(--accent-tx)}
.ef-theme:focus-visible{outline:2px solid var(--accent-tx);outline-offset:2px}
.eyebrow{font-family:var(--disp);font-size:12px;font-weight:600;letter-spacing:.18em;text-transform:uppercase;
color:var(--dim);margin-bottom:14px}
.eyebrow b{color:var(--accent-tx)}
.brand{display:flex;flex-direction:column;gap:2px;margin-bottom:6px}
.brand-en{font-family:var(--disp);font-size:calc(34px * var(--ui-scale));font-weight:700;letter-spacing:.1em;
color:var(--tx);text-transform:uppercase;line-height:1}
.brand-cn{font-size:calc(18px * var(--ui-scale));font-weight:700;color:var(--tx-2)}
.sub{font-size:13px;color:var(--dim);margin-bottom:20px}
.ef-btn{position:relative;display:inline-flex;align-items:center;justify-content:center;
min-height:calc(44px * var(--ui-scale));padding:0 calc(22px * var(--ui-scale));border:0;cursor:pointer;
font-family:var(--disp);font-size:14px;font-weight:600;letter-spacing:.08em;text-decoration:none;
color:var(--on-accent);background:var(--accent);
clip-path:polygon(0 0,calc(100% - var(--cut)) 0,100% var(--cut),100% 100%,var(--cut) 100%,0 calc(100% - var(--cut)));
transition:background 120ms linear,color 120ms linear,box-shadow 120ms linear}
.ef-btn:hover{background:#ff6a58}
.ef-btn:active{background:var(--tx);color:var(--bg)}
.ef-btn:focus-visible{outline:none;box-shadow:inset 0 0 0 2px var(--on-accent)}
.ef-btn.ghost{background:transparent;color:var(--tx-2);box-shadow:inset 0 0 0 1px var(--line)}
.ef-btn.ghost:hover{color:var(--accent-tx);box-shadow:inset 0 0 0 1px var(--dim)}
.ef-btn.ghost:active{background:var(--line);color:var(--tx)}
.ef-btn.ghost:focus-visible{box-shadow:inset 0 0 0 2px var(--accent-tx)}
.ef-btn.block{width:100%}
.ef-btn.disabled{opacity:.4;cursor:not-allowed}
.ef-btn.disabled:hover{background:var(--accent)}
.pkbig{letter-spacing:.12em}
.divider{display:flex;align-items:center;gap:10px;margin:16px 0 14px;color:var(--dim);font-size:12px;
font-family:var(--disp);letter-spacing:.14em}
.divider::before,.divider::after{content:'';flex:1;height:1px;background:var(--line)}
.hint{font-size:12px;line-height:1.7;color:var(--dim);text-align:center;margin:10px 0 0;padding:0 6px}
.foot{margin-top:24px;font-size:12px;font-family:var(--disp);font-weight:600;letter-spacing:.18em;
text-transform:uppercase;color:var(--dim)}
.foot b{color:var(--accent-tx)}
@keyframes ef-come{from{opacity:0;transform:translateX(-12px)}to{opacity:1;transform:none}}
.ef-in > *{animation:ef-come 160ms var(--motion) both}
.ef-in > *:nth-child(2){animation-delay:60ms}
.ef-in > *:nth-child(3){animation-delay:120ms}
.ef-in > *:nth-child(4){animation-delay:180ms}
.ef-in > *:nth-child(5){animation-delay:240ms}
.ef-in > *:nth-child(6){animation-delay:300ms}
@media (prefers-reduced-motion:reduce){.ef-in > *{animation:none}}
:root.ef-theming::view-transition-old(root),
:root.ef-theming::view-transition-new(root){animation:none;mix-blend-mode:normal}
@media (max-width:720px){.wrap{width:calc(100% - 40px)}.brand-en{font-size:26px}}
@media (max-width:420px){.eyebrow{font-size:11px;letter-spacing:.14em}}
</style>
</head>
<body class="center-screen">
<button type="button" class="ef-theme" id="themeBtn" aria-label="切换深浅主题" title="切换深浅主题">THEME</button>
<main class="wrap ef-in">
  <div class="eyebrow"><b>// FEIYANG</b> VOLUNTEER POINTS</div>
  <div class="brand"><span class="brand-en">SIGN IN</span><span class="brand-cn">登录志愿积分</span></div>
  <div class="sub">推荐使用飞扬统一身份认证登录</div>

  ${ssoBtn}
  <p class="hint">${hint}</p>

  <div class="divider"><span>OR / 或使用</span></div>

  <a class="ef-btn ghost block" href="${base}?legacy=1">使用学号密码登录</a>

  <div class="foot"><b>// SCU</b> FEIYANG CLUB · 志愿积分门户</div>
</main>
<script nonce="${nonce}">
/* 深浅主题：默认跟随系统；切换时从按钮位置扩散圆形揭开新主题（View Transitions） */
(function () {
  var html = document.documentElement;
  var btn = document.getElementById('themeBtn');
  if (!btn) return;
  var still = window.matchMedia('(prefers-reduced-motion: reduce)');
  var MECH = 'cubic-bezier(0.7, 0, 0.2, 1)';
  var seq = 0;
  function label() { btn.textContent = html.getAttribute('data-theme') === 'light' ? 'DARK' : 'LIGHT'; }
  function flip() {
    var next = html.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
    html.setAttribute('data-theme', next);
    try { localStorage.setItem('fy-theme', next); } catch (e) {}
    label();
  }
  btn.addEventListener('click', function (e) {
    if (still.matches || !document.startViewTransition) return flip();
    var box = btn.getBoundingClientRect();
    var x = e.clientX || box.left + box.width / 2;
    var y = e.clientY || box.top + box.height / 2;
    var r = Math.hypot(Math.max(x, window.innerWidth - x), Math.max(y, window.innerHeight - y));
    var mine = ++seq;
    html.classList.add('ef-theming');
    var t = document.startViewTransition(flip);
    t.ready.then(function () {
      html.animate(
        { clipPath: ['circle(0px at ' + x + 'px ' + y + 'px)', 'circle(' + r + 'px at ' + x + 'px ' + y + 'px)'] },
        { duration: Math.max(240, Math.min(600, r / 3)), easing: MECH, pseudoElement: '::view-transition-new(root)' }
      );
    }).catch(function () {});
    t.finished.finally(function () { if (mine === seq) html.classList.remove('ef-theming'); });
  });
  label();
})();
</script>
</body>
</html>'''

METHOD = '''  /** 门户登录页：与统一身份认证同一套皮肤（深/浅主题默认跟随系统，可切换） */
  fyLoginPage(res, mount) {
    // 从哪个挂载点进来就在哪个挂载点登录（/approval/ 或 /portal/），与会话 cookie 的 Path 保持一致
    const base = this.entryOf(
      mount,
      new URL(this.settings.publicBaseUrl).pathname.replace(/\\/$/, "") + "/",
    );
    const ssoOn = this.fyAuthConfigured();
    const ssoBtn = ssoOn
      ? `<a class="ef-btn block pkbig" href="${base}api/portal/auth/fy/start">使用飞扬账号登录</a>`
      : `<span class="ef-btn block pkbig disabled" aria-disabled="true">统一身份认证暂不可用</span>`;
    const hint = ssoOn
      ? "支持通行密钥、邮箱、短信验证码登录，初次使用需要绑定账户"
      : "请先用学号密码登录，稍后再试统一身份认证";
    // 内联脚本用一次性 nonce，避免为登录页放开 script-src 'unsafe-inline'
    const nonce = randomBytes(16).toString("base64url");
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Frame-Options": "DENY",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      "Content-Security-Policy":
        `default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}'; font-src data:; ` +
        "base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    });
    res.end(`__HTML__`);
  }'''


def main() -> int:
    html = (
        HTML.replace("{{F_CHAKRA_600}}", b64("chakra-petch-600.woff2"))
        .replace("{{F_CHAKRA_700}}", b64("chakra-petch-700.woff2"))
        .replace("{{F_IBM_400}}", b64("ibm-plex-mono-400.woff2"))
    )
    if "{{" in html:
        print("✗ 仍有未替换的占位符", file=sys.stderr)
        return 1
    method = METHOD.replace("__HTML__", html)

    src = PORTAL.read_text(encoding="utf-8")
    start = src.find(START)
    end = src.find(END)
    if start < 0 or end < 0 or end < start:
        print("✗ 未定位到 fyLoginPage 方法边界", file=sys.stderr)
        return 1
    out = src[:start] + method + "\n\n" + src[end:]
    if out.count("`") % 2:
        print("✗ 模板字面量反引号数量为奇数，拒绝写入", file=sys.stderr)
        return 1
    PORTAL.write_text(out, encoding="utf-8")
    print(f"✓ fyLoginPage 已更新：{len(src)} → {len(out)} 字节（HTML {len(html)} 字节）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
