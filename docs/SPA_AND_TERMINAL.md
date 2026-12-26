# SPA 与终端管控（本轮新增）

## 1. 身份验证与参考实现对齐

本轮优先把已实现的门户认证链对齐公开参考实现（zju-connect / goTrust）：

- `x-sdp-env` 默认改为参考实现的**最小形态**：`base64({"deviceId":"..."})`。原 Android 扩展字段保留在 `DeviceProfile::android_x_sdp_env()`，可按需显式使用；默认请求头不再发送扩展字段，避免严格 schema 校验失败。
- `reportEnv` 的 `env.endpoint` 内补齐参考实现使用的 `mac_addresses`（同时保留 Android 的 `device.type="android"` 与 `device_*` 扩展字段）。
- 二级短信 `authId` 模式：发送短信前调用 `authConfig?needTicket=1&mod=1`，并允许 `auth/sms` 返回 `75500401`（参考实现同样容忍该码）。
- 其余对齐项：RSA PKCS#1 v1.5 分块（`password_antiReplayRand`）、`reportEnv` 的 `X-Request-Sig`（path+query+body 的 HMAC-SHA256 大写 hex）、`auth/psw` 请求体、`authCheck` / `accessCheck`、`auth/token`、`auth/challenge`、`bindAuthDevice`（`unbindList` 为 JSON 字符串）、`onlineInfo` Cookie 会话。

## 2. SPA

### 2.1 反编译证据

目标 `libsangforsdk.so` 中包含以下与 SPA 相关的符号/字符串（位于 `analysis/logs/sangfor-strings.txt`）：

```text
SdpMobileSpa/UdpKnock/UdpPackage/UdpSpaPackageV1.h
SdpMobileSpa/UdpKnock/UdpPackage/UdpSpaPackageV1Helper.hpp
UdpSpaPackageV1.cpp / UdpSpaPackageV2
generateSpaData / build_client_hello
spaDataLength >= 512 / spaDataLength is too short, at least 512!
Illegal length as sm4 params! / nullptr as sm4 params!
B10A8DB164E0754105B7A99BE72E3FE5   (MD5("Hello World")，字节序自检常量)
spaConfig::Data / spaConfig::SpaConfig / spaConfig::LoginAddress
spaConfigResponse / SpaSecret / LoginAddress / spaSecret / loginAddress / tpResource
setSpaConfigNative / spaSeedFormatCheck / isSpaSeedExistNative / spaSeedQuery
```

React Native bundle 中对应桥接常量（`analysis/hermes/index.js` 318793 行附近）：

```text
ATRUST_SPA_CONFIG        -> setSpaConfig
ATRUST_SPA_SEEDEXIST     -> isSpaSeedExist
ATRUST_SPA_MANUAL_CONFIG -> spaManualConfig
ATRUST_SPA_SEED_QUERY    -> spaQuery
ATRUST_SPA_SEED_CHECK    -> spaFormatCheck
SDP_TUNNEL_SPA_CONFIG    -> sdp/tunnel/spaManualConfig
SDP_TUNNEL_SPA_QUERY     -> sdp/tunnel/spaQuery
```

UI 调用 `spaManualConfig` 时使用的字段为 `spaSecret` 与 `loginAddress`（`index.js` 649950–651500 行附近）。

### 2.2 已实现

`src/spa.rs`：

- `SpaConfig::from_value()`：解析 `enable`、`spaSecret`/`seeds`、`loginAddress`/`loginAddressList`、`lastLoginAddress`、`tpResource`。
- `SpaSeed`：`login_address`、`spa_secret`、`seed_type`、`expire_at`，支持 camelCase/snake_case 别名。
- `SpaManager`：
  - `load_config(&SpaConfig)`
  - `set_manual_config(&Value)`（对应 `ATrustService.spaManualConfig`）
  - `seed_for(login_address)`、`is_seed_exist()`
  - `format_check()`：非空、长度 16..64 KiB、可打印字符（保守语法检查）
- `fetch_spa_config(&AtrustClient)`：`GET /controller/v1/user/spaConfig`，自动带公共参数、`x-sdp-env`、CSRF、Cookie。
- `SpaKnocker`：Tokio `UdpSocket` 发送；`RawSpaPacket` 可传入任意自定义密文；`SpaPacketBuilder` 为可插拔接口。
- `StandardSpaPacket` / `build_spa_packet()` / `SpaKnocker::knock_standard()`：**已从 native 还原 V1/V2 封包算法**，包括 SM4-CBC+PKCS#7、UUID v4 nonce、SM3 尾部 MAC、V2 的 MD5 密钥派生、type 2 的 SHA-256 字段和 `addExtDataFiled` TLV。

### 2.3 V1/V2 封包算法（已还原）

核心发现（详见 `docs/SPA_PACKET_ALGORITHM.md`）：

- `B10A8DB164E0754105B7A99BE72E3FE5` 是 **MD5("Hello World")**，不是 SM4 key。native 的 `FUN_01c5743c` 用它检测 MD5 字节序；Android 小端下该比较通过，因此 V2 的 MD5 摘要**不做字节交换**。
- SM4 使用 **SM4-CBC + PKCS#7**（`FUN_00f13ee8` 返回 NID 0x46e = SM4-CBC 的 EVP_CIPHER）。
- 种子字符串格式为 `<key>:<type_int 0..3>:<suffix>`。
- V1（key 长度 == 16）：`magic=0x0a000103`、timestamp、UUID v4 nonce、type 前缀、SM4-CBC(`key=part0`, `plaintext=config+0x18`)、可选 ext5、最后 `SM3(packet || key)`。
- V2（key 长度 != 16）：`magic=0x0a000104`；`SM4 key = MD5(part0)`；type 2 在包内放 `SHA256(part0 || "bd8e6db1-8a7f-4d0a-877e-ff824030a281")` 32 字节，type 0/1 放 `suffix + ":" + type`，type 3 无前缀字段；SM4 明文是 `addExtDataFiled` 的 TLV：type 2 时 tag 0x0d(deviceId) + tag 0x0e(hostname)，其他类型只有 tag 0x0e(hostname)；最后 `SM3(packet || part0)`。
- 手动种子路径下 `v1_plaintext`/`ext5`/`ext6` 为空；`v2_plaintext` 由设备 ID 与目标 hostname 生成。`StandardSpaPacket` 允许覆盖这些字段。

```rust
use sdu_connect::{SpaKnocker, SpaSeed};

let seed = SpaSeed { spa_secret: "0123456789abcdef:0:suffix".into(), ..Default::default() };
let knocker = SpaKnocker::default();
knocker.knock_standard(&seed, "portal.example:443", "device-id").await?;
```

验证方式：`analysis/tools/spa_reference.py` 使用 gmssl（独立 SM4/SM3）+ hashlib 实现同一格式；Rust 单元测试对 V1-empty、V1-type2+ext5、V2-type1、V2-type2、V2-type3 五组固定向量逐字节比对通过。仍**没有真实网关抓包**，所以不声称端到端可用。

## 3. 终端管控

### 3.1 反编译证据

`libsangforsdk.so` 内嵌了终端管控策略模板，包含：

```text
emmAppPolicy -> <package> -> {
  androidScreenIntercept, waterMark, iOSScreenShotAudit,
  networkIsolation, backgroudBlur, shareIsolation,
  clipboardIsolation, fileIsolation, iOSScreenIntercept,
  appLock, clientDebugger
}
waterMark -> waterMarkContent, waterMarkUserName, waterMarkBorderColor,
  waterMarkContentColor, waterMarkFontSize, waterMarkIntervalX/Y,
  waterMarkTimestampOnOff, ...
```

相关 native 字符串还包含 `waterMarkBorderColor`、`waterMarkIntervalY`、`appLock`、`clientDebugger`、`appProcessRules` 等。

### 3.2 已实现

`src/terminal.rs`：

- `TerminalPolicy::from_value()`：解析 `data`、`emmPolicy`、`emmAppPolicy`、`waterMark`，并兼容直接传策略 JSON。
- `AppControlPolicy`：屏幕拦截、水印、网络隔离、后台模糊、分享隔离、剪贴板隔离、文件隔离、AppLock、clientDebugger。
- `ControlDecision`：`allow_launch`、`allow_clipboard`、`allow_screenshot`、`allow_file_share`、`allow_network`、`require_app_lock`、`require_background_blur`、`watermark_enabled`、`reasons`。
- `WatermarkSettings::render_text()`：展开 `{userName}` / `{username}` / `{user}` / `{time}` / `{date}`。
- `ProcessRules`：解析 `list`/`rules`/`appProcessRules`，包名/进程名支持 `*` 前缀通配；最后一条匹配规则生效。
- `fetch_terminal_policy()`：`GET /controller/v1/public/policyInfo`。
- `fetch_process_rules()`：`GET /controller/v1/user/appProcessRules`。
- `fetch_endpoint_strategy()`：`GET /controller/v1/public/endpointStrategy`（返回原始 JSON）。

### 3.3 边界

纯 Rust SDK 只能提供**策略数据模型、解析和判定**。以下功能依赖 Android 系统 API/权限，不在本 SDK 内：

- 通过 `FLAG_SECURE` / 系统截屏回调真正拦截截图；
- 通过无障碍/悬浮窗/输入法实现剪贴板隔离与水印覆盖；
- 通过 `VpnService` 或设备管理实现网络隔离；
- 文件加密、分享隔离、AppLock 解锁 UI、clientDebugger 检测；
- 应用列表采集/上报、设备 root/模拟器检测的服务端合规声明。

宿主 Android 应用应把 `TerminalPolicy::evaluate(package)` 的结果映射到上述系统能力，并保持服务端策略的最终决定权。
