# 真实网络探测：vpn.sdu.edu.cn

测试时间：2026-12-21（Asia/Shanghai）

目标：`https://vpn.sdu.edu.cn`

## 1. 连通性

```text
DNS: vpn.sdu.edu.cn -> 202.194.17.1
HTTPS: 可达，响应 Server: Sangine
TLS 校验：使用 --verify-tls（系统根证书）成功完成 authConfig 请求
```

`HEAD /` 返回 `405 Not Allowed`（Sangine 前端不允许 HEAD），不是连接失败。

## 2. 真实 authConfig

通过 SDK 的 `AtrustClient::auth_config(true)` 获取成功：

```text
isLogin=false
defaultDomain=local
csrfToken 存在
pubKey 存在，长度 512 hex chars（2048-bit RSA）
antiReplayRand 存在
```

服务端提供 3 种认证方式：

| authId | authType | authName | loginDomain | loginUrl |
|---|---|---|---|---|
| `56e8a470-95e1-11ec-bf5c-63123f47425a` | `auth/cas` | 信息服务平台认证 | `pass.sdu.edu.cn` | `/passport/v1/public/casLogin` |
| `1` | `auth/psw` | 其他认证 | `local` | |
| `2` | `auth/qrcode` | aTrust APP扫码 | | |

`authConfig` 同时证明：

- 公共查询参数 `clientType=SDPClient&platform=Android&lang=zh-CN` 被接受；
- Android 请求头（`x-sdp-env`、`x-csrf-token`、`x-sdp-rid`、`x-sdp-traceid`）没有触发拒绝；
- 参考实现的最小 `x-sdp-env` 形态可被真实门户接受；
- TLS 证书可由系统根证书验证。

## 3. CAS 登录入口

`GET /passport/v1/public/casLogin?...` 返回 302，Location 为：

```text
https://pass-sdu-edu-cn-s.atrust.sdu.edu.cn:81/cas/login?service=https%3A%2F%2Fvpn.sdu.edu.cn%3A443%2Fpassport%2Fv1%2Fauth%2Fcas
```

跟随重定向后返回 HTTP 200，`text/html;charset=UTF-8`，大小 15,882 bytes。CAS 登录页可达。

随后实现了 CAS 登录回调流程（见 `docs/CAS_LOGIN.md`）：

```text
cas_login_url() -> 浏览器 CAS 登录 -> 回调 URL
login_cas_callback() -> GET /passport/v1/auth/cas（不跟随重定向）
  -> 解析 Location /portal/shortcut.html?data={"ticket":"..."}
  -> reportEnv -> authCheck -> onlineInfo
```

使用无效 ticket `ST-invalid-probe-ticket` 测试真实回调，服务端返回 302，
Location 指向 `/portal/shortcut.html?err_info=...`；SDK 已把其中
`errorCode=75500000` / `errorMessage` 映射为 `Error::Portal`。这证明 CAS 回调
请求和错误解析路径已通真实服务端，但**尚未用有效 CAS 账号完成成功登录**。

## 3.1 WebView2 冒烟测试

已实现 `sdu-connect-webview`（wry 0.58 + tao 0.38）。在 Windows 上实际启动窗口
并打开：

```text
https://vpn.sdu.edu.cn/passport/v1/public/casLogin?clientType=SDPClient&platform=Android&lang=zh-CN
```

窗口成功加载学校 CAS 页面：

```text
title: 山东大学统一身份认证平台
url:   https://pass-sdu-edu-cn-s.atrust.sdu.edu.cn:81/cas/login?service=https%3A%2F%2Fvpn.sdu.edu.cn%3A443%2Fpassport%2Fv1%2Fauth%2Fcas
```

通过 WebView2 调试端口确认页面已加载。

真实登录尝试发现：CAS 回调 URL 中的 service ticket 是一次性的；WebView 导航到
`/passport/v1/auth/cas?ticket=...` 时已经向门户发出了回调请求，若再把这个 ticket
交给 CLI，会得到 `errorCode=75500000`（ticket 已消费/无效）。

因此现在的 WebView 会：

1. 允许 CAS 回调在 WebView 内完成，由服务端建立 portal 会话并设置 Cookie；
2. 捕获随后重定向到的 `/portal/shortcut.html?data={"ticket":"<portal-ticket>"}`；
3. 等待 800ms 后用 `webview.cookies()` 导出 portal Cookie；
4. 写出会话 JSON `{portalTicket, cookies}`；
5. CLI 通过 `--cas-webview-session <file>` 恢复 Cookie 和 portal ticket，继续
   `reportEnv` → `authCheck` → `onlineInfo`。

本地模拟门户已验证该流程：回调 → shortcut data → Cookie → session JSON → CLI
恢复会话 → `reportEnv` → `authCheck` → `onlineInfo` 全部通过。真实 CAS 成功后的
资源/隧道验证仍待下一次 WebView 登录完成。

## 4. 未登录端点响应

使用真实门户、不带 Cookie 调用 SDK 端点：

```text
onlineInfo:        code 75500002  会话无效
clientResource:    code 10000004  ERR_PERMISSION_DENIED: not logged in
spaConfig:         code 10000004  ERR_PERMISSION_DENIED: not logged in
policyInfo:        code 77200001  ERR_DATA_NOT_FOUND: no policy
appProcessRules:   code 10000004  ERR_PERMISSION_DENIED: not logged in
queryDevice:       HTTP 403 Forbidden（非 JSON HTML）
```

这些响应说明请求到达了真实的 aTrust 后端；`queryDevice` 的 403 非 JSON 页面
需要在有会话后再测试。

## 5. 密码端点探测

使用明显不存在的测试用户名 `sdu-connect-probe-does-not-exist` 和无效密码，向
`/passport/v1/auth/psw` 发送了**一次**登录探测（未提供验证码）。服务端返回：

```text
CaptchaRequired("图形验证码已超时，请重试")
```

说明：

- 请求格式/RSA 加密请求被真实服务端接受并进入登录流程；
- 服务端要求图形验证码（`graphCheckCodeEnable=1`）；
- SDK 正确将服务端响应映射为 `Error::CaptchaRequired`；
- 未完成登录，也没有继续重试/爆破。

## 6. 当前结论与缺口

已完成真实网络验证的部分：

- DNS、HTTPS、TLS 校验；
- 真实 `authConfig` 获取与认证方式解析；
- CAS 登录页可达；
- 未登录资源/策略/SPA 端点的错误响应解析；
- 密码端点真实请求（服务端要求图形验证码）。
- **真实 CAS + SMS 二次认证 + 设备绑定 + 登录成功**；
- **真实 `clientResource` 拉取成功**：`1925` 个应用、`1` 个节点组；
- WebView 导出 portal Cookie + portal ticket 会话，CLI 恢复后完成
  `reportEnv` → `authCheck` → `bindAuthDevice` → `onlineInfo`。
- **真实 TCP 隧道/SOCKS5 转发成功**：
  - `http://mail.sdu.edu.cn/` via SOCKS5 → `HTTP/1.1 200`
  - `https://www.sdu.edu.cn/` via SOCKS5 → `HTTP/1.1 200 OK`

真实登录结果（日志见 `analysis/logs/live-cas-success.log`，SID 已脱敏）：

- `online: user=2026****1024 cookies=8`
- `resources: 1925 apps, 1 node groups, major=None, dns=[]`

真实 CAS 成功后，门户在 `authCheck` 阶段又要求了：

- 短信验证码（发送到 `133****1927`，CLI 通过 `target/sdu-sms-code.txt` 接收）；
- `auth/bindAuthDevice`（`type=trustDevice`）设备绑定步骤；
- `authCheck` 的 `code=10000006` 会携带 `nextService=auth/bindAuthDevice`，SDK 已按步骤继续。

真实隧道测试还发现：部分资源（如 `10.0.6.1:443`、`10.1.2.95:8080`、
`icloud.qd.sdu.edu.cn`、`www.cie.sdu.edu.cn`）通过 SOCKS5 返回 SOCKS5 status 5
（connection refused），可能与目标服务状态或 L3 资源策略有关；已成功的
`mail.sdu.edu.cn`/`www.sdu.edu.cn` 证明 TCP 隧道转发链路可用。

**尚未完成**：

- 未获得 SPA seed，因此未向该门户发送真实 SPA UDP knock；
- 密码登录路径未完成（真实服务端要求图形验证码）；CAS 路径已打通。

探测日志：

- `analysis/logs/live-probe-sdu.log`
- `analysis/logs/live-authconfig-sdu.log`
- `analysis/logs/live-cas-success.log`
- `analysis/logs/live-tunnel-success.log`
