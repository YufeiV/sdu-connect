# aTrust Android 客户端协议摘要

本文记录 SDK 实现所依据的协议事实。来源分为三类：

1. 目标 APK 的 Java/native 反编译字符串与桥接方法（见 `REVERSE_ENGINEERING.md`）；
2. 公开的 aTrust 互操作实现（zju-connect / goTrust / atrust-quadlet），用于对照 HTTPS 门户与 TCP 隧道格式；
3. 本项目在本地模拟门户上的集成测试。

> 协议可能随 aTrust 版本变化。SDK 保留 `request_json` 与 `endpoints` 常量以便跟进。

## 1. 通用请求

门户地址为 `https://host[:port]`。除特别说明外，所有请求带公共查询参数：

```text
clientType=SDPClient
platform=Android
lang=zh-CN
```

Android 客户端身份相关请求头：

```text
User-Agent: Mozilla/5.0 (Linux; Android <ver>; <brand> <model>) ... aTrustAndroid/2.710.2 SPCClientType
x-sdp-rid: base64(host[:port])
x-sdp-traceid: 8 hex chars
x-sdp-env: base64(JSON)
x-csrf-token: <authConfig.data.security.csrfToken>
Content-Type: application/json;charset=utf-8
```

`x-sdp-env` 的桌面参考实现只要求 `deviceId`：

```json
{"deviceId":"<32 hex>"}
```

Android 版本使用 `DeviceProfile::x_sdp_env()` 额外携带 `deviceType/deviceBrand/deviceModel/osVersion/clientVersion` 与 `endpoint.*` 字段。服务端若只读取 `deviceId` 则兼容；若做严格 schema 校验，可改用最小 JSON。

## 2. 门户认证

### 2.1 获取认证配置

```http
GET /passport/v1/public/authConfig?clientType=...&platform=Android&lang=zh-CN&needTicket=1
```

响应 `data` 关键字段：

```json
{
  "isLogin": 0,
  "authServerInfoList": [
    {"loginDomain":"local","authId":"...","authType":"auth/psw","authName":"...","subType":"","loginUrl":""}
  ],
  "csrfToken": "...",
  "security": {"csrfToken": "..."},
  "pubKey": "<hex RSA modulus>",
  "pubKeyExp": "65537",
  "antiReplayRand": "<nonce>",
  "defaultDomain": "local",
  "antiMITMAttackData": {
    "enable": 0,
    "devicePubKeyMod": "...",
    "devicePubKeyExp": "...",
    "challenge": "...",
    "encryptedChallenge": "...",
    "mitmSig": "..."
  }
}
```

`antiMITMAttackData` 的 `devicePubKeyMod/devicePubKeyExp/challenge` 用于派生请求签名密钥（SDK 中 `sangfor_signature_key`，常量与公开实现一致）。`reportEnv` 的 `X-Request-Sig` 使用该密钥对 `path?query + body` 做 HMAC-SHA256，输出大写十六进制。

### 2.2 密码认证

```http
POST /passport/v1/auth/psw?clientType=...&platform=Android&lang=zh-CN
Content-Type: application/json
x-csrf-token: ...
x-sdp-env: ...

{
  "username": "<user>@<loginDomain>",
  "password": "<hex RSA ciphertext>",
  "rememberPwd": "0"
}
```

密码原文：

```text
plaintext = UTF8(password + "_" + antiReplayRand)
```

使用 `authConfig.data.pubKey`（十六进制大端模数）与 `pubKeyExp` 进行 RSA PKCS#1 v1.5 加密。对超过 `key_len - 11` 的输入按块加密，每块输出 `key_len` 字节，最后十六进制小写编码。

成功响应 `data`：

```json
{
  "ticket": "...",
  "nextService": "auth/authCheck",
  "antiReplayRand": "<new nonce>",
  "graphCheckCodeEnable": 0
}
```

`graphCheckCodeEnable=1` 表示需要图形验证码；SDK 返回 `Error::CaptchaRequired`，可通过 `captcha_image()` 获取 `/passport/v1/public/checkCode` 图片。

### 2.3 环境上报

```http
POST /controller/v1/public/reportEnv?<公共参数>
X-Request-Sig: HMAC-SHA256(signKey, "/controller/v1/public/reportEnv?" + query + body)
```

桌面参考体：

```json
{"ticket":"...","deviceId":"...","env":{"endpoint":{"device_id":"...","device":{"type":"browser"},"mac_addresses":[]}}}
```

Android SDK 使用 `endpoint.device.*`、`endpoint.imei`、`endpoint.device_brand`、`endpoint.device_model`、`endpoint.device.type="android"` 等字段（来自 `libsangforsdk.so` 字符串）；本项目 `DeviceProfile::report_env` 同时保留桌面字段。

### 2.4 认证链

`nextService` / `nextServiceList` 指定后续步骤。选择规则：

1. 优先匹配 `authType == nextService` 的条目；
2. `nextService == "auth/token"` 时，按 `nextServiceList[].authType` 细分为 `auth/totp` / `auth/radius` / `auth/challenge`；
3. `auth/sendSms` 归一化为 `auth/sms`；
4. `nextService` 为空但存在 `authId` 时按 `auth/sms` 处理。

已实现的步骤：

- `auth/authCheck`：`GET /passport/v1/auth/authCheck`
- `auth/accessCheck`：`GET /passport/v1/auth/accessCheck`
- `auth/sms`：先 `GET /passport/v1/auth/sms?action=sendsms...`，返回 `AuthChallenge::Sms`；`submit_sms(code)` 提交 `action=checkcode`：
  - 有 `authId`：JSON `{"isPrevEffect":false,"code":"...","skipSecondaryAuth":"0|1","taskId":"","authId":"..."}`
  - 无 `authId`：`application/x-www-form-urlencoded`，`code=...&skipSecondaryAuth=0|1`
- `auth/totp`：`POST /passport/v1/auth/token`，体 `{"action":"auth","totpToken":"...","isPrevEffect":false,"skipSecondaryAuth":0|1,"username":"..."}`
- `auth/radius`：`POST /passport/v1/auth/token`，体 `{"radiusToken":"...","skipSecondaryAuth":0|1,"username":"..."}`
- `auth/challenge`：`POST /passport/v1/auth/challenge`，`radiusToken` 必须是 `RSA(radiusCode + "_" + antiReplayRand)` 的十六进制；不要附加 `skipSecondaryAuth`。
- `auth/bindAuthDevice`：`POST /passport/v1/auth/bindAuthDevice`，体 `{"unbindList":"[\"id\"]","reason":""}`；`unbindList` 是 JSON **字符串**。首次空列表返回 `bindStatus=1` 与 `trustedDeviceList`，需要调用者选择解绑设备；SDK 返回 `AuthChallenge::BindDevice`，之后用 `submit_bind_device(&ids)` 继续。

认证链结束后：

```http
GET /passport/v1/user/onlineInfo?...
```

响应 `data.username` 为最终账号；Cookie jar 中的 `sid` 是后续资源/隧道请求的会话标识。

### 2.5 设备信任

```http
GET  /passport/v1/security/queryDevice?...&status=trust
POST /passport/v1/security/trustDevice?...     {"idList":["..."]}
POST /passport/v1/security/untrustDevice?...   {"idList":["..."]}
```

`queryDevice.data`：`selfId`、`deviceTrusted`。

## 3. 资源发现

```http
POST /controller/v1/user/clientResource?...
{
  "resourceType": {
    "sdpPolicy": {}, "appList": {}, "favoriteAppList": {},
    "featureCenter": {}, "uemSpace": {"params": {"action": "login"}}
  }
}
```

响应中与 SDK 相关字段：

```text
data.appList.data.appInfo[].apps[]:
  id, name, nodeGroupID, accessModel, enableTCPPrefL3, addrPretend,
  addressList[]: {protocol, port, host, ip[]}
data.appList.data.config.nodeGroupConf:
  majorNodeGroup.id
  nodeGroupList[]: {id, addressInfo[]: {address, type: "wan"|"lan"}}
data.sdpPolicy.data.clientOption.dnsOption{,.V2}:
  firstDNS, secondDNS
```

节点地址中的 `{{sdpcHost}}` 替换为门户主机；没有端口的地址补 `:441`。SDK 的 `ResourceAddress::matches` 支持端口范围、`tcp`/`all` 协议、域名通配符、IPv4 CIDR 和 IPv4 范围。

## 4. TCP 隧道

### 4.1 连接与握手

连接目标节点组地址（TLS，默认不校验证书，因为 aTrust 节点通常使用内部 CA）。客户端发送：

```text
05 01 81 53 03 <u16_be auth_json_len> <auth_json> <socks5_destination>
```

`auth_json` 结构（字段顺序与公开 Go 实现一致，便于 HMAC 复现）：

```json
{
  "sid": "...",
  "appId": "<resource app id>",
  "url": "tcp://<dest>:<port>",
  "deviceId": "<DeviceProfile.device_id>",
  "connectionId": "<MD5_UPPER(deviceId)>-<unix_micros>",
  "procHash": "<SHA256_UPPER(process path)>",
  "userName": "<user@domain>",
  "rcAppliedInfo": 0,
  "lang": "zh-CN",
  "destAddr": "<dest>:<port>",
  "destIP": "<optional>",
  "env": {
    "application": {
      "runtime": {
        "process": {
          "name": "com.sangfor.atrust",
          "digital_signature": "TrustAppClosed",
          "platform": "Android",
          "fingerprint": "<procHash>",
          "description": "TrustAppClosed",
          "path": "/data/app/com.sangfor.atrust/base.apk",
          "version": "2.710.2",
          "security_env": "normal"
        },
        "process_trusted": "TRUSTED"
      }
    }
  },
  "xRequestSig": "<uppercase hex HMAC-SHA256>"
}
```

签名：先令 `xRequestSig=""`，对序列化后的 JSON 做 HMAC-SHA256，密钥是 64 位十六进制随机串解码后的 32 字节；再把签名写回 `xRequestSig`。`connectionId` 是每次 SDK 初始化时生成一次的 `UPPER(MD5(deviceId)) + "-" + 微秒时间戳`。

`socks5_destination`：

```text
05 01 rsv(00|01) atyp(01=IPv4,03=domain,04=IPv6) addr port_be16
```

`rsv=01` 表示请求 zero-RTT 原始流模式。

### 4.2 服务端响应

```text
05 81                          server hello
53 00 <u16_be len> <json>      auth response: {"code":0,"message":"..."}
05 status reuse atyp addr port SOCKS5 风格连接结果
```

`status != 0` 时按 SOCKS5 错误码映射失败。`atyp` 为 01/04 时读取对应地址长度 + 2 字节端口；03 时先读 1 字节域名长度。

### 4.3 数据帧

非 zero-RTT 模式（默认）：

```text
客户端/服务端 -> 01 00 <u16_be length> <payload>   数据
关闭           -> 01 01 00 00                       单向关闭
```

zero-RTT 模式：握手完成后为原始 TLS 字节流，不再加 4 字节帧；关闭时客户端发送 `01 01 00 00`。

SDK 的 `TunnelStream` 实现 `AsyncRead + AsyncWrite`，可直接用 `tokio::io::copy_bidirectional` 与本地 SOCKS5 客户端桥接。

## 5. 错误码与状态

SDK 将非零 `code` 映射为 `Error::Portal { code, message, data }`。常见 aTrust 会话失效码：`75500002`（会话无效）、`75500001`（会话超时）、`10000004`。TCP 隧道认证返回非零 code 时也映射为 `Portal`。

## 6. 公开参考（仅协议对照）

- `zju-connect/client/atrust/auth/{auth.go,psw.go,request.go,token.go,bind.go}`：门户登录、RSA、SMS/TOTP/RADIUS、绑定设备。
- `zju-connect/client/atrust/{tcptunnel.go,client.go,ip.go,parse.go}`：TCP 隧道、资源解析、节点与连接 ID。
- `atrust-quadlet/docs/DESIGN.md` 与 `atrustd/portal.py`：门户协议和反重放/CSRF 头。

这些项目为 AGPL/GPL 许可；本项目只参考协议事实，Rust 代码为独立实现。

## 7. SPA 配置与终端策略端点

以下端点/字段来自目标 APK 的 native 字符串和 React Native 桥接映射：

- `GET /controller/v1/user/spaConfig`：返回 SPA 配置，包含 `enable`、`spaSecret`、`loginAddress`、`lastLoginAddress`、`tpResource` 等字段。
- `ATrustService` 方法：`setSpaConfig`、`spaManualConfig`、`isSpaSeedExist`、`spaQuery`、`spaFormatCheck`。
- `spaManualConfig` 参数：`{ "loginAddress": "...", "spaSecret": "..." }`。
- `UdpSpaPackageV1/V2` 的 SM4-CBC 报文生成逻辑已从 `libsangforsdk.so` 的 `generateSpaData` 反编译还原（SM3 尾部 MAC、V2 的 MD5 密钥派生与 SHA-256 字段），详见 `docs/SPA_PACKET_ALGORITHM.md`。
- 终端策略：`GET /controller/v1/public/policyInfo`、`GET /controller/v1/user/appProcessRules`、`GET /controller/v1/public/endpointStrategy`。
- 策略字段：`emmPolicy.data.emmAppPolicy.<package>.{androidScreenIntercept,waterMark,networkIsolation,backgroudBlur,shareIsolation,clipboardIsolation,fileIsolation,appLock,clientDebugger}` 以及顶层 `waterMark` 设置。

详细字段、实现与限制见 `docs/SPA_AND_TERMINAL.md`。
