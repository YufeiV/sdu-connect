# CAS 登录使用说明（vpn.sdu.edu.cn）

真实门户 `https://vpn.sdu.edu.cn` 的 `authConfig` 提供 `auth/cas` 方式
（`loginDomain=pass.sdu.edu.cn`、`loginUrl=/passport/v1/public/casLogin`）。
SDK 已实现 CAS 回调/票据流程：

```text
cas_login_url()
  -> 用户在浏览器打开登录 URL，完成学校 CAS 登录
  -> 浏览器重定向到：
     https://vpn.sdu.edu.cn/passport/v1/auth/cas?sfDomain=pass.sdu.edu.cn&ticket=ST-...
  -> 将完整回调 URL（或 ticket）交给 SDK
login_cas_callback(callback_url) 或 login_cas_ticket(ticket)
  -> GET /passport/v1/auth/cas（不跟随重定向）
  -> 解析 302 Location 中的 /portal/shortcut.html?data={"ticket":"..."}
  -> 保存 portal ticket
  -> GET /passport/v1/public/authConfig 刷新 CSRF/anti-MITM
  -> POST /controller/v1/public/reportEnv
  -> GET /passport/v1/auth/authCheck
  -> GET /passport/v1/user/onlineInfo
```

## 命令行（交互式）

```powershell
cd C:\Users\jjcyf\Documents\REA\sdu-connect
cargo run -- --server https://vpn.sdu.edu.cn --username cas --cas-login --verify-tls --list-resources
```

程序会打印：

```text
https://vpn.sdu.edu.cn/passport/v1/public/casLogin?clientType=SDPClient&platform=Android&lang=zh-CN
```

1. 复制该 URL 到浏览器打开；
2. 使用学校 CAS 登录；
3. 登录成功后浏览器地址栏会变成
   `https://vpn.sdu.edu.cn/passport/v1/auth/cas?...ticket=ST-...`；
4. 复制**完整地址栏 URL**，回到终端粘贴；
5. SDK 完成 CAS 回调、`reportEnv`、`authCheck`、`onlineInfo`，然后执行
   `--list-resources` 或启动 SOCKS5 代理。

## WebView 自动登录（推荐）

Windows 上使用内置 WebView2 窗口，不需要手动复制浏览器地址栏：

```powershell
cd C:\Users\jjcyf\Documents\REA\sdu-connect

# 先登录并列出资源，验证登录链路
powershell -ExecutionPolicy Bypass -File .\scripts\cas-webview-login.ps1 -ListResources

# 登录并启动本地 SOCKS5
powershell -ExecutionPolicy Bypass -File .\scripts\cas-webview-login.ps1
```

脚本会：

1. 编译并启动 `sdu-connect-webview`（wry + tao，Windows 使用 WebView2）；
2. 打开标题为 `sdu-connect CAS login` 的窗口，加载学校 CAS 登录页；
3. 你在窗口中完成 CAS 登录；
4. WebView 自己加载一次性的 CAS 回调
   `/passport/v1/auth/cas?ticket=...`，让服务端建立 portal 会话并设置 Cookie；
5. 门户随后重定向到
   `/portal/shortcut.html?data={"ticket":"<portal-ticket>"}`；
   `with_navigation_handler` 捕获这个 portal ticket；
6. 等待 800ms 后，通过 `webview.cookies()` 导出 portal Cookie，写出会话 JSON：

   ```json
   {
     "portalTicket": "...",
     "cookies": [
       {"name": "sid", "value": "...", "host": "vpn.sdu.edu.cn", "scheme": "https"}
     ]
   }
   ```

7. 脚本把该 JSON 文件交给：

   ```text
   sdu-connect --server https://vpn.sdu.edu.cn --username cas \
     --cas-webview-session <session.json> --verify-tls
   ```

   CLI 恢复 Cookie、写入 portal ticket，再执行
   `authConfig` → `reportEnv` → `authCheck` → `onlineInfo`，随后列出资源或启动
   SOCKS5（默认 `127.0.0.1:1080`）。

> 说明：CAS service ticket 是一次性的，不能在 WebView 已经访问过回调后再拿去用；
> 所以这里不是把回调 URL 交给 CLI，而是让 WebView 完成回调并导出会话
> Cookie + portal ticket。

单独运行 WebView 二进制：

```powershell
cargo run --features webview --bin sdu-connect-webview -- --server https://vpn.sdu.edu.cn --output .\target\cas-session.json
```

参数：

- `--server <url>`：门户地址；
- `--url <url>`：直接传入已构造的 CAS 登录 URL；
- `--lang <lang>`：默认 `zh-CN`；
- `--output <path>`：把 WebView 会话 JSON（portal ticket + cookies）写入文件；
- `--insecure`：关闭 TLS 证书校验；
- `--title <text>`：窗口标题。

说明：会话 JSON 包含 portal Cookie 和 portal ticket，属于敏感凭据；脚本生成的
临时文件会在 CLI 完成后删除，请不要把窗口输出或会话文件粘贴到公开位置。默认使用
系统根证书校验 TLS（SDU 门户证书有效）；只有遇到自签名门户时才需要 `-Insecure`。

如果已经有 CAS service ticket，可以跳过交互：

```powershell
cargo run -- --server https://vpn.sdu.edu.cn --username cas --cas-ticket "ST-..." --verify-tls --list-resources
```

如果已经拿到完整回调 URL，也可以非交互提交：

```powershell
cargo run -- --server https://vpn.sdu.edu.cn --username cas --cas-callback "https://vpn.sdu.edu.cn/passport/v1/auth/cas?...ticket=ST-..." --verify-tls --list-resources
```

## Rust API

```rust
use sdu_connect::{AtrustClient, AtrustConfig};

let client = AtrustClient::new(
    AtrustConfig::new("https://vpn.sdu.edu.cn", "cas-user")
        .insecure_tls(false),
)?;

// 1. 获取 CAS 登录地址
let url = client.cas_login_url().await?;
println!("open: {url}");

// 2. 浏览器登录后，粘贴回调 URL
let outcome = client.login_cas_callback("https://vpn.sdu.edu.cn/passport/v1/auth/cas?...ticket=ST-...").await?;

// 或者直接提交 ticket：
// let outcome = client.login_cas_ticket("ST-...").await?;

let resources = client.fetch_client_resource().await?;
let proxy = client.start_socks5_proxy("127.0.0.1:1080").await?;
```

## 已验证/未验证

已验证：

- 真实门户 `authConfig` 中的 `auth/cas` 方法；
- CAS 登录 URL 生成；
- CAS 登录页 302 跳转可达；
- WebView 回调加载 → portal ticket 捕获 → Cookie 导出会话 JSON（本地模拟门户验证）；
- 模拟门户的 CAS 回调 → portal ticket → `authCheck` → `onlineInfo` 单元测试；
- 无效 CAS ticket 的真实回调会返回 portal 错误（`errorCode=75500000`，已映射为 `Error::Portal`）。
- **真实 SDU 登录成功**：WebView CAS → SMS 验证码 → `auth/bindAuthDevice` → `onlineInfo` → `clientResource`（1925 个应用、1 个节点组）。
- **真实 TCP 隧道/SOCKS5 成功**：通过 `127.0.0.1:1080` 访问 `mail.sdu.edu.cn` 与 `www.sdu.edu.cn` 均返回 HTTP 200。

尚未验证：

- 真实 SPA seed/UDP knock；
- 真实 CAS 成功后的响应字段/额外认证步骤可能因门户配置不同而变化。

注意：CAS service ticket 是一次性、短时有效的敏感凭据；不要写入日志或提交到
版本库。SDK 不保存用户密码，也不会把 ticket 输出到调试日志；WebView 辅助程序
为了把会话交给 CLI，会把 portal Cookie 和 portal ticket 写入 `target` 下的临时
JSON 文件（脚本运行结束后删除）。
