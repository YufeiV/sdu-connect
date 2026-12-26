# 功能覆盖矩阵

“覆盖”表示 SDK 有直接 API 且经本地模拟/单元测试验证；“部分”表示有入口或数据结构但流程未完整实现；“未实现”表示当前纯 Rust SDK 不提供。

| Android 端功能 | 反编译证据 | SDK API / 模块 | 状态 |
|---|---|---|---|
| 设备标识采集（Android ID/IMEI/MAC/UUID/品牌/型号/系统版本） | `JniTool`、`DeviceIdCacheManager`、`native strings: endpoint.device_*` | `DeviceProfile`、`x_sdp_env()`、`report_env()` | ✅ 已实现 |
| 设备指纹/root/模拟器标记 | `JniTool.isDeviceRooted/isRunOnEmulator`、`DeviceProfile` 字段 | `DeviceProfile.rooted/emulator` | ✅ 数据建模；不上报伪造服务端检测 |
| `authConfig` 认证方式发现 | `/passport/v1/public/authConfig` | `AtrustClient::auth_config()` | ✅ |
| 账号密码登录 + RSA 反重放 | `/passport/v1/auth/psw`、`PasswordAuth` | `login_password()`、`crypto::rsa_encrypt_hex` | ✅ 模拟门户测试 |
| 短信验证码发送/验证 | `/passport/v1/auth/sms`、`SmsAuth` | `submit_sms()`、`AuthChallenge::Sms` | ✅ 流程实现（未真实短信测试） |
| 主认证短信登录 | `/passport/v1/public/sendSms`、`/passport/v1/auth/smsCheckCode` | `login_sms()`、`submit_primary_sms()` | ✅ 流程实现（未真实短信测试） |
| TOTP | `/passport/v1/auth/token`、`TokenTotpAuth` | `submit_totp()` | ✅ 流程实现（未真实 token 测试） |
| RADIUS / challenge | `/passport/v1/auth/challenge`、`RadiusChallengeAuth` | `submit_radius()` | ✅ 流程实现 |
| `authCheck` / `accessCheck` | `/passport/v1/auth/authCheck`、`accessCheck` | 认证链自动处理 | ✅ |
| 环境上报 `reportEnv` + `X-Request-Sig` | `/controller/v1/public/reportEnv`、`X-Request-Sig` | `report_env()`、`sangfor_signature_key` | ✅ 模拟门户测试 |
| 设备信任查询/信任/解绑 | `queryDevice/trustDevice/untrustDevice` | `query_device()`、`trust_device()`、`untrust_device()` | ✅ |
| `bindAuthDevice` 可信设备解绑 | `/passport/v1/auth/bindAuthDevice` | `submit_bind_device()`、`AuthChallenge::BindDevice` | ✅ 流程实现 |
| 图形验证码图片获取 | `/passport/v1/public/checkCode` | `captcha_image()`、`Error::CaptchaRequired` | ⚠️ 不自动识别，需人工处理 |
| 增强认证 `preEnhancedAuth`/`enhancedConfirm`/`enhancedDone` | `EnhanceAuthManager`、`EnhanceAuthService`、`preEnhancedAuth` | 认证链按 `authId` 顺序 GET 推进 | ✅ 已实现（未真实服务端验证） |
| 获取 SDP token | `/passport/v1/user/getSdpToken` | `get_sdp_token()` | ✅ |
| 在线信息/登出 | `/passport/v1/user/onlineInfo`、`logout` | `online_info()`、`logout()` | ✅ |
| `clientResource` 资源列表 | `/controller/v1/user/clientResource` | `fetch_client_resource()`、`ClientResources` | ✅ 模拟门户测试 |
| 节点组选择/主节点组 | `nodeGroupConf`、`majorNodeGroup` | `node_group_id`、`node_address()` | ✅ |
| TCP 隧道（SOCKS5 风格握手、签名、帧） | `TcpTunnelAuthRequest`、`TcpTunnelProcess`、`tcptunnel.go` 对照 | `connect_tcp()`、`TcpTunnelAuth`、`TunnelStream` | ✅ 真实网关测试通过（`mail.sdu.edu.cn`/`www.sdu.edu.cn` 经 SOCKS5 返回 HTTP 200） |
| 本地 SOCKS5 代理 | 非 Android 原生 UI；由 SDK 提供 | `start_socks5_proxy()`、CLI `--socks5` | ✅ |
| 本地 HTTP CONNECT 代理 | 非 Android 原生 UI；由 SDK 提供 | `start_http_proxy()`、CLI `--http-proxy` | ✅ |
| zero-RTT TCP 隧道 | `TcpTunnelAuthRequest` rsv / 公开参考 | `AtrustConfig::zero_rtt(true)` | ✅ 实现；真实网关未测试（默认 `zero_rtt=false` 的原始 TLS 流已验证） |
| 完整 L3 VPN / Android VpnService / TUN | `SdpVpnService`、`VpnServiceSession`、`L3Filter`、`Tun2Socks`、`SdpIPProxy` | Windows `tun_mode`（vendored tun2socks + Wintun）、GUI TUN 模式 | ⚠️ Windows TUN 已实现并编译；需要管理员，未真实适配器测试；Android VpnService/L3 协议未实现 |
| UDP / ICMP / 透明 DNS / FakeDNS | `SdpDNS`、`FakeDNS`、`Tun2Socks`、`getDnsList` | TUN 的 mapdns；SOCKS5 无 UDP ASSOCIATE | ⚠️ DNS 映射已配置；UDP 业务不保证；Android FakeDNS 未实现 |
| SPA 配置/种子管理 | `/controller/v1/user/spaConfig`、`setSpaConfig`、`spaManualConfig`、`spaFormatCheck` | `SpaConfig`、`SpaSeed`、`SpaManager`、`fetch_spa_config()` | ✅ 解析/存储/校验已实现（单元测试） |
| SPA UDP 发送 | `SdpMobileSpa`、`UdpKnock`、`SpaKnocker` | `SpaKnocker::send_payload()`、`SpaPacketBuilder`、`RawSpaPacket` | ✅ 传输已实现（本地 UDP 单元测试） |
| SPA V1/V2 SM4 密文封包 | `UdpSpaPackageV1`/`V2`、`generateSpaData`、SM4-CBC、MD5/SHA-256/SM3 | `StandardSpaPacket`、`build_spa_packet()`、`SpaKnocker::knock_standard()` | ✅ 已从 native 反编译并实现；独立 Python 参考向量逐字节对比通过；未真实网关验证 |
| 旧版 SSL VPN `/por/*.csp` 登录与资源 | native strings `/por/*.csp` | `endpoints::legacy_svpn` 常量 | ⚠️ 未实现完整协议 |
| CAS 登录 | `auth/cas`、`/passport/v1/public/casLogin`、`/passport/v1/auth/cas`、`/portal/shortcut.html?data=...` | `cas_login_url()`、`login_cas_callback()`、`login_cas_ticket()`、WebView helper、GUI | ✅ 模拟测试 + 真实 SDU CAS/SMS/设备绑定成功 |
| 证书认证 / 非 CAS SSO / 第三方 OAuth / 扫码 | `startCertAuth`、`startThirdAuth`、`qrcode*`、`sangforId`、`dingtalk`、`qywechat` | `client_identity_p12()`、`login_certificate()`、`auth_login_url_for_type()`、`login_third_party_code()`、WebView 门户扫码、GUI | ⚠️ 已实现 mTLS 证书身份、通用 WebView SSO、第三方授权码与门户扫码入口；SDU 未提供这些方式，未真实验证 |
| aTrustMe 桌面 GUI / 身份持久化 | Android 身份、登录、会话、SPA、终端策略 | `src/gui.rs`、`scripts/build-atrustme.ps1` | ✅ 已构建；配置 `%APPDATA%\aTrustMe\config.json`，密码/Cookie 存入 Windows Credential Manager |
| 系统代理模式 | WinINET 系统代理 | HTTP CONNECT/HTTP 转发代理 + `system_proxy` | ⚠️ 实现；受限令牌下注册表写入被拒绝，需正常桌面令牌；HTTP 转发代理未真实联调 |
| 仅 SOCKS5 模式 | 非 Android 原生 UI | `start_socks5_proxy()` + GUI | ✅ 真实 SDU SOCKS5 HTTP/HTTPS 200 已验证 |
| 终端管控策略：水印、截屏、剪贴板、文件/分享/网络隔离、AppLock、clientDebugger | 原生 `emmAppPolicy` 策略模板、`waterMark`、`AppLockEntry` | `TerminalPolicy`、`AppControlPolicy`、`ControlDecision`、`WatermarkSettings` | ✅ 策略解析与判定已实现（单元测试） |
| 进程规则 | `/controller/v1/user/appProcessRules`、`ProcessRules` | `ProcessRules::from_value()`、`allows()`、`fetch_process_rules()` | ✅ 解析与匹配已实现 |
| 终端策略拉取 | `/controller/v1/public/policyInfo`、`endpointStrategy` | `fetch_terminal_policy()`、`fetch_endpoint_strategy()` | ✅ HTTP 入口实现；未真实网关测试 |
| Android 端实际执行（截屏拦截、剪贴板/文件隔离、悬浮窗水印、AppLock、VpnService 网络隔离） | `SdpVpnService`、`VpnServiceSession`、AppLock/Accessibility 组件 | 无 | ❌ 纯 Rust SDK 不提供 OS 执行；由宿主 Android App 实现 |
| Android 浏览器/H5 容器/文件下载 | `RNH5Browser*`、`FileReceiverModule`、`nativeFileDownload` | 无 | ❌ 未实现 |
| 推送/更新/日志上报 | `AppVersionManagerModule`、`reportEnv`、`uploadClientLog` | 端点常量 | ⚠️ 未实现完整流程 |

## 测试覆盖

- `cargo test --features gui,tun,webview --all-targets`：21 个测试通过（含 GUI keyring roundtrip、V1/V2 固定向量对比、CAS 回调模拟测试和 WebView session 恢复测试）；另有 1 个 `#[ignore]` 的 WinINET 注册表 roundtrip 测试，需要普通用户令牌。
- 本地模拟门户验证了请求头、`x-sdp-env`、CSRF、密码 RSA 加密、`reportEnv` HMAC、Cookie 保持、`clientResource` 解析、`queryDevice`。
- 已对 `https://vpn.sdu.edu.cn` 完成真实 WebView CAS + SMS + 设备绑定 + `clientResource` + SOCKS5 HTTP/HTTPS 转发测试；SPA 真实 UDP knock 与 L3 VPN 尚未验证。
