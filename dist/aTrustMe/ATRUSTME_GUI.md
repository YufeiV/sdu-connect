# aTrustMe 桌面 GUI

`aTrustMe` 是在 `sdu-connect` SDK 之上的 Windows 桌面程序（Rust + eframe/egui）。
它把 Android 端身份、登录方式、会话、SPA、终端策略和连接模式放到同一个界面中，
提供“一键连接”。

## 启动

已构建的 release 程序：

```text
target\release\aTrustMe.exe
```

同目录还需要：

```text
target\release\sdu-connect-webview.exe
target\release\wintun.dll
```

重新构建：

```powershell
cd C:\Users\jjcyf\Documents\REA\sdu-connect
powershell -ExecutionPolicy Bypass -File .\scripts\build-atrustme.ps1
```

构建 `tun2socks` 需要 GNU make、LLVM（clang/llvm-ar）以及 Git for Windows 的
`usr\bin\sh.exe`。本机通过以下命令安装过：

```powershell
winget install ezwinports.make
winget install LLVM.LLVM
```

如果只调试界面、不需要 TUN：

```powershell
cargo run --features gui --bin aTrustMe
```

## 登录方式

| 方式 | 实现 | 说明 |
| --- | --- | --- |
| 密码 | `login_password_with_captcha` | 支持图形验证码；SDU 真实门户要求验证码 |
| 短信主认证/二次认证 | `login_sms`、`submit_primary_sms`、`submit_sms` | 已用真实 SDU 短信流程验证过 SDK 链路 |
| TOTP / RADIUS | `submit_totp`、`submit_radius` | 在“继续认证”区域输入 |
| CAS | WebView 会话交接 | 真实 SDU CAS 登录、设备绑定、资源拉取已验证 |
| 非 CAS SSO / OAuth2 / HTTPS OAuth2 / SAML | 通用 WebView 登录 | 使用门户 authConfig 提供的 `loginUrl`；完成后导出 cookie + portal ticket，再走 `login_with_webview_session` |
| 扫码登录 | 打开门户网页（默认 `{server}/portal/`） | 用 aTrust 手机 App 扫码；WebView 捕获 `/portal/shortcut.html` 会话；门户页面/字段需按实际门户调整 |
| 钉钉 / 企业微信 / 飞书 / GovDingTalk / SangforId | 第三方授权码提交 | `login_third_party_code` 向对应 `/passport/v1/auth/*` 端点 POST `{code, authId}`；如果门户提供 loginUrl，也可用 WebView 登录 |
| 客户端证书 | PKCS#12 客户端身份（mTLS） | 选择 `.p12/.pfx` 并输入密码；证书用于 SDK 的 TLS 握手；`login_certificate` 检查门户是否已接受证书 |
| 绑定设备 | `submit_bind_device` | 界面可填写逗号分隔的解绑设备 ID |

### 未覆盖/门户相关部分

- 增强认证（`AuthChallenge::Enhanced`）会显示原始响应；没有硬编码门户特有的
  增强认证 UI。
- 旧版 SSL VPN `/por/login_cert.csp` 证书登录没有单独实现；当前证书支持是
  aTrust HTTP/TLS 客户端身份（mTLS）。
- 钉钉/企业微信/飞书/OAuth 的具体授权码获取需要对应第三方 App 或门户网页；
  SDU 当前 authConfig 只提供 CAS、密码和 aTrust APP 扫码，因此这些第三方方式
  未能在 SDU 真实验证。
- 扫码页面默认 `{server}/portal/`，如果门户使用不同路径，可在“扫码页面 URL”中修改。

## 保存的身份和配置

非敏感配置保存在：

```text
%APPDATA%\aTrustMe\config.json
```

包含：

- 服务器、用户名、登录域、语言、登录方式
- 完整 `DeviceProfile`（device_id、android_id、imei、wifi_mac、uuid、品牌/型号、
  OS/SDK、App 版本、MAC 列表等）
- 连接模式、SOCKS5/HTTP 端口、系统代理绕过列表
- 手动 SPA seed/目标
- 最近拉取的终端策略、进程规则、设备查询结果

敏感数据保存在 Windows Credential Manager（服务名 `aTrustMe`）：

- 登录密码
- 证书密码
- 登录后的 Cookie（用于“恢复上次会话”）

启动时会尝试用保存的 Cookie 恢复会话：`restore_cookies` + `online_info`。
“设置”页可清除保存的密码/Cookie。

## 三种连接模式

### 1. 系统代理

- 在 `127.0.0.1:18080`（可改）启动 HTTP 代理。
- 支持 HTTPS `CONNECT` 和普通 HTTP 绝对 URI 转发（`src/proxy.rs`）。
- 修改当前用户 WinINET 设置：
  - `ProxyEnable=1`
  - `ProxyServer=127.0.0.1:<http_port>`
  - `ProxyOverride` 使用界面中的绕过列表
- 断开连接或退出程序时恢复原来的 WinINET 值。
- 只影响遵循 WinINET 设置的应用（浏览器等），不是全局 TUN。

注意：从受限/沙箱终端启动时，进程可能拿到受限令牌，写
`HKCU\...\Internet Settings` 会返回“拒绝访问”。正常从桌面双击
`aTrustMe.exe` 启动时使用普通用户令牌；本机在沙箱子进程中验证到该限制，
但 PowerShell 普通进程可以读写该键。

### 2. TUN

- 使用 vendored `tun2socks`（hev-socks5-tunnel）+ `wintun.dll`。
- 创建 Wintun 适配器 `aTrustMe`，IPv4 `198.18.0.1`，MTU 1500。
- 本地 SOCKS5（默认 `127.0.0.1:1080`）作为上游。
- `mapdns` 把 DNS 映射到 `100.64.0.0/10`，TCP 目标通过 SOCKS5 CONNECT 域名访问。
- 自动添加默认路由，并为门户 IP、所有 aTrust 节点 IP 添加直连绕过路由，避免
  SDK 自身连接回环。
- 断开时删除默认路由/绕过路由并关闭适配器。
- 需要管理员权限；TUN 的 UDP 数据没有实现 SOCKS5 UDP ASSOCIATE，因此 UDP
  业务（除 DNS 映射外）不保证可用。

**验证状态**：TUN 代码和 `tun2socks` 编译已通过；本会话没有管理员权限，
未能实际创建 Wintun 适配器做真实流量测试。请用“以管理员身份运行”验证。

### 3. 仅 SOCKS5

- 只启动 `127.0.0.1:<socks_port>` 的 SOCKS5 代理。
- 不修改系统代理、不创建 TUN。
- 该模式的真实流量已在 CLI 测试中验证：`mail.sdu.edu.cn` 和
  `www.sdu.edu.cn` 经 SOCKS5 返回 HTTP 200。

## 安全提示

- 登录会话文件、Cookie、密码均视为敏感数据；GUI 只把 Cookie/密码写入
  Windows Credential Manager。
- `%APPDATA%\aTrustMe\webview-session.json` 是 WebView helper 的临时输出，
  读取后立即删除。
- SPA seed 不会自动从网络下载到界面；需要用户从门户获取后手动填写。

## 与 SDK/CLI 的关系

GUI 复用同一套 `AtrustClient`、`DeviceProfile`、资源匹配、TCP 隧道和 SPA 实现。
CLI 的 `sdu-connect` 仍然可用；CAS WebView helper 是独立的
`sdu-connect-webview.exe`，GUI 通过子进程调用它。
