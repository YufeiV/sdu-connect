# 身份验证与参考实现对齐表

参考实现：`analysis/reference/zju-connect/client/atrust/auth/`（AGPL-3.0）与
`analysis/reference/gotrust/core/atrust/client/atrust/auth/`。本项目只对照协议字段/流程，未复制 Go 源码。

| 参考实现 | 行为/字段 | sdu-connect 对应 | 状态 |
|---|---|---|---|
| `auth.go` / `request.go` | 公共参数 `clientType=SDPClient`、`platform`、`lang`；`x-sdp-rid`、`x-sdp-traceid`、`x-csrf-token`、`x-sdp-env` | `AtrustClient::request_raw`、`DeviceProfile::x_sdp_env()` | ✅ 已对齐；默认 `x-sdp-env` 为最小 `{"deviceId":...}` |
| `request.go` `authConfig` | `needTicket=1`（可选 `mod=1`） | `auth_config()` / `auth_config_ex()` | ✅ |
| `psw.go` | `password_antiReplayRand`、RSA PKCS#1 v1.5 分块、`{username,password,rememberPwd:"0"}` | `login_password()`、`crypto::rsa_encrypt_pkcs1v15_chunks()` | ✅ 单元/模拟门户测试 |
| `request.go` `reportEnv` | `{ticket,deviceId,env}`；`X-Request-Sig = HMAC-SHA256(signKey, path?query+body)`；`env.endpoint.device_id/mac_addresses` | `report_env()`、`sangfor_signature_key()` | ✅ 已补齐 `env.endpoint.mac_addresses` |
| `auth.go` 认证链 | `nextService`/`nextServiceList`、`auth/authCheck`、`auth/accessCheck` | `continue_auth_chain()` | ✅ |
| `request.go` `authSms` | `authId` 模式先 `authConfig(mod=1,needTicket=1)`；`GET /passport/v1/auth/sms?action=sendsms`；允许 `75500401` | `continue_auth_chain()` 的 `auth/sms` 分支 | ✅ 已对齐；模拟门户测试 |
| `request.go` `smsCheckCode` | 有 `authId` 用 JSON，无 `authId` 用 form；`skipSecondaryAuth` | `submit_sms()` | ✅ 模拟门户测试 |
| `token.go` | TOTP/RADIUS `POST /passport/v1/auth/token`；challenge 的 token 需 `RSA(code_rand)` | `submit_totp()`、`submit_radius()` | ✅ 代码路径对齐（未真实服务端测试） |
| `bind.go` | `unbindList` 是 JSON 字符串、`reason:""`、`bindStatus=1` 时选择解绑设备 | `submit_bind_device()`、`AuthChallenge::BindDevice` | ✅ 流程对齐 |
| `enhanced.go` | `preEnhancedAuth`/`enhancedConfirm`/`enhancedDone` 顺序 GET，带 `authId` | `continue_auth_chain()` 增强认证分支 | ✅ |
| `device.go` | `queryDevice`、`trustDevice`、`untrustDevice` | `query_device()`、`trust_device()`、`untrust_device()` | ✅ |
| `client.go` / `parse.go` | `clientResource`、`nodeGroupConf`、`majorNodeGroup`、`{{sdpcHost}}` 替换、默认端口 441 | `fetch_client_resource()`、`ClientResources` | ✅ 模拟门户测试 |
| `tcptunnel.go` | TLS 握手 `05 01 81 53 03`、auth JSON 签名、SOCKS5 目标、帧 `01 00 len` | `connect_tcp()`、`TcpTunnelAuth`、`TunnelStream` | ✅ 协议层测试；未真实网关测试 |

## 本轮修正

1. `x-sdp-env` 默认值从“Android 扩展 JSON”改为参考实现的最小 `{"deviceId":...}`；扩展值改名为 `android_x_sdp_env()`，由调用方显式选用。
2. `report_env()` 的 `env.endpoint` 增加 `mac_addresses`（与参考实现一致），同时保留 Android `device.type="android"` 扩展。
3. 二级短信 `authId` 分支补齐 `authConfig?mod=1&needTicket=1`，并容忍发送短信返回码 `75500401`。
4. 当前共 20 个测试覆盖上述行为（其中 6 个模拟门户集成测试；另有 SPA V1/V2、终端策略与 WebView session 恢复测试）。

**仍无法验证的部分**：没有真实门户/账号/网关，因此上述“对齐”是代码路径和本地模拟层面的对齐，不等于真实服务端端到端通过。
