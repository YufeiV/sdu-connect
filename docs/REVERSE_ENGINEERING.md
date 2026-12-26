# 反编译与解包报告

## 1. 目标与结论

| 项 | 值 |
|---|---|
| APK | `com.sangfor.atrust_2.710.2.apk` |
| 包名 / 版本 | `com.sangfor.atrust` / `2.710.2`（versionCode 80） |
| APK 大小 | 76,518,145 bytes |
| APK SHA-256 | `47ca10dc390a56e469678d7429cfc5fc7f939529eabc62fc18b3f835b22de810` |
| minSdk / targetSdk | 23 / 33 |
| 保护壳 | 顶象加固（DingXiang），壳版本 `v5.5.78r`，入口类 `com.security.shell.V5App` |
| 反编译结果 | 4 个原始 DEX、20,997 个 Java 文件；Hermes JS 伪代码 33.6 MB / HASM 60.7 MB |

REA `inspect_android_package` 在未脱壳 APK 上只看到 3 个类：`com.sangfor.atrust.R`、`com.security.shell.V5App`、`kotlin.coroutines.jvm.internal.DebugProbesKt`；manifest 的 application 指向 `com.security.shell.V5App`，证明原始业务 DEX 被壳隐藏。完整 REA 记录已导出到 `analysis/rea-evidence.json`（30 条 Evidence，4,734,217 bytes）。

## 2. 壳与载荷定位

### 2.1 APK 内的壳文件

- `assets/csnac7cc352.data`（35,630,137 bytes）：承载原始 DEX 的主数据文件
- `assets/__param.data`（1,033 bytes）、`assets/__version.txt`（`v5.5.78r`）
- `lib/arm64-v8a/libapk0000.so`、`libstub000.so`：JNI_OnLoad 壳入口
- `lib/arm64-v8a/libsys_misc.so`：包含 `openDexFileNative`、`/libart.so`、`com/security/shell/V5App$40` 等字符串
- `assets/index.android.bundle`：Hermes 字节码版本 94（`0xc61fbc03` magic）

### 2.2 `csnac7cc352.data` 的结构

脚本 `analysis/tools/inspect_payload.py` 扫描后得到：

```text
[0x00000000, 0x00823508)  classes.dex 载荷（前缀 44 字节插入、首 4 KiB 被加密/混淆）
[0x00823508, 0x00823508)  实际上 ZIP local header "classes2.dex" 从 0x823c30 开始
0x823c30  PK\x03\x04  classes2.dex（stored，9,102,176 bytes）
0x823c5c  dex\n035\0   classes2.dex 内容
...       PK\x03\x04  classes3.dex（stored，8,932,924 bytes）
...       PK\x03\x04  classes4.dex（stored，9,059,564 bytes）
...       253 bytes 尾部数据
```

`analysis/tools/carve_dex.py` 直接切出 classes2/3/4：

| 文件 | 槽位 | 大小 | SHA-256 | 校验 |
|---|---:|---:|---|---|
| `classes2.dex` | 0x823c5c | 9,102,176 | `5357701230b501df949929f8bfc1d75063ee374cee5fe9b8ab841b12d47b037b` | SHA-1/Adler-32 通过 |
| `classes3.dex` | 0x10d1da8 | 8,932,924 | `6ec17a761e101c809be61b9f0e63f57a3350722084bc164edb526dfa17806483` | SHA-1/Adler-32 通过 |
| `classes4.dex` | 0x1957b50 | 9,059,564 | `737dd62c90d5103d19c4908702abcdbee5e8c2eb21b2bd61cf526c0f33e5b986` | 尾部 map_list 被加密，校验失败 |

### 2.3 classes4.dex 的 map_list XOR

`classes4.dex` 的 map_list 从 `0x8a3c10` 开始（文件最后 220 字节），与 classes2/3 的明文 map_list 同构。用 8 字节循环 XOR 密钥解密：

```text
key = dd 83 bd 81 e9 db a3 d5
plaintext = ciphertext XOR key[i mod 8]
```

解密后得到 18 个标准 DEX map item（header/string_id/type_id/proto_id/field_id/method_id/class_def/string_data/type_list/...），重新计算 SHA-1/Adler-32 后得到 `analysis/unpacked/classes4.fixed.dex`，SHA-256 `e129e675351ad67674543ecf502dc1e380e527ee008213f6ad3379afbcb12be8`。脚本：`analysis/tools/fix_classes4_map.py`。

### 2.4 classes.dex 的 44 字节插入与首 4 KiB 加密

`csnac` 前缀从 0 开始具备 DEX map list、字符串、类型、proto/field/method/class_def 等完整结构，但：

1. 物理布局相对标准 DEX 整体向后偏移 44 字节（0x2c）：map 中的 `string_ids_off=0x70`，而实际的明文 string_ids 从文件偏移 0x9c 开始；
2. 文件前 0x1000 字节（header 112 bytes + 第一段 string_ids）被壳加密/混淆；
3. 把原文件偏移 `0x70..0x9c` 的 44 字节删除后，所有已存储的 DEX 偏移重新变成有效值，map_list 也回到自身声明的偏移 0x823b28。

因此重建步骤为：

1. 删除 `csnac` 前缀 `0x70..0x9c` 的 44 字节，得到 8,535,044 字节的 DEX 主体；
2. 从新的 string_data 区（0x189b5c）顺序解析 72,628 个 MUTF-8 字符串；
3. 按 DEX 规定的 UTF-16 code unit 字典序排序，补回前 985 个被加密的 string_id；第 985 个之后与原明文逐项比对，0 mismatch；
4. 用已知 section 偏移重建 112 字节 header，重算 SHA-1/Adler-32。

结果：`analysis/unpacked/classes.dex`，大小 8,535,044 bytes，SHA-256 `bf9b6610f6616c0f41bd53ca7232d817517297dccd91bc64ff5fce6d65a11f08`。脚本：`analysis/tools/rebuild_classes_dex2.py`。这是**为静态分析重建的可解析 DEX**，不是声称与壳运行时内存镜像逐字节相同。

## 3. JADX 批量反编译

使用 `Runtime/jadx/lib/jadx-1.5.7-all.jar`，以 `jadx.cli.JadxCLI` 主类运行（注意不能直接 `java -jar`，该 fat jar 的默认入口会启动 GUI 并卡住）：

```powershell
java -Xmx14g -cp jadx-1.5.7-all.jar jadx.cli.JadxCLI `
  --show-bad-code --comments-level info -j 8 `
  -d analysis/jadx/dexN analysis/unpacked/classesN.dex
```

| DEX | Java 文件数 | 方法级错误数 |
|---|---:|---:|
| classes.dex（dex1） | 4,065 | 12 |
| classes2.dex（dex2） | 7,458 | 8 |
| classes3.dex（dex3） | 5,223 | 7 |
| classes4.fixed.dex（dex4） | 4,251 | 130 |
| **合计** | **20,997** | **157** |

classes4 首次反编译时 8 GB 堆在加载类阶段 OOM；使用 14 GB 堆后成功，属于分析器内存限制，不是 DEX 校验失败。日志位于 `analysis/logs/jadx-dex*.log`。

## 4. React Native Hermes 反编译

`assets/index.android.bundle` 是 Hermes 字节码版本 94。使用 `hermes-dec 0.1.8`：

- 元数据：22,366 个函数、22,551 个 identifier、34,635 个字符串、469 个正则
- `analysis/hermes/index.hasm`：60,671,452 bytes
- `analysis/hermes/index.js`：33,642,185 bytes 伪代码

从伪代码中恢复的桥接方法映射位于 `analysis/logs/js-constants.txt` 和 `index.js` 的 `AuthService` 附近，例如：

```text
AUTH_PRIMARYAUTH     -> AuthService.startPrimaryAuth
AUTH_SECONDARYAUTH   -> AuthService.startSecondaryAuth
AUTH_REGET_SMS_CODE  -> AuthService.regetSmsCode
AUTH_STARTTICKETAUTH -> AuthService.startTicketAuth
```

JS 中的 `serverAddress`、`authId`、`authType`、`loginDomain`、`requestAuthInfo` 等字段与 Java `AuthModule`、`RNBridgeModule` 对应。

## 5. 第一方代码与 native SDK

### 5.1 Java 层

- `com.sangfor.sdk.*`（dex1）：公开的 SDK 门面，包括 `SFSecuritySDK`、`SFAuth`、`SFTunnel`、`SFConfig`、`SFSecuritySDKFactory` 等。
- `com.sangfor.sdk.atrust.SFBridge`、`com.sangfor.sdk.device.DeviceIdCacheManager`、`com.sangfor.sdk.auth.*`（dex1/dex2）：设备信息缓存、认证、会话。
- `com.sangfor.atrust.JNIBridge.JniTool`（dex3）：`getAndroidId`、`getImei`、`getDeviceBrand`、`getModel`、`getOsVersion`、`getAndroidDirPath`、`getDnsList`、`getClientIps` 等设备信息方法。
- `com.sangfor.atrust.sdp_tunnel.*`（dex4）：`SdpVpnService`、`VpnServiceSession` 等 Android VPN 集成。
- `com.sangfor.atrust.react.model.*`（dex4）：`AuthModule`、`DeviceInfoModule`、`AppInfoModule` 等 RN 桥接模块。

`DeviceIdCacheManager` 明确使用以下缓存键：

```text
global.deviceinfo.imei
global.deviceinfo.android_id
global.deviceinfo.wifi_mac
global.deviceinfo.uuid
```

这些字段直接映射到 `DeviceProfile`。

### 5.2 Native 层

`lib/arm64-v8a/libsangforsdk.so`（40,817,416 bytes，SHA-256 `42774a5566d9ff65443029503166c6fd4ab94ca2ad3f96ed879bbbf84a676d09`）导出 1,111 个符号，包含大量 C++ 业务符号，例如：

- `sdp::auth::PasswordAuth`、`SdpAuthConfig`、`AuthRunner`、`AuthRuntime`
- `AuthMessage` 类型：`BindAuthDeviceMessage`、`TrustDeviceConfig`、`TrustedDeviceList`
- `TunnelCtrl`、`TunnelStream`、`L3Filter`、`SdpIPProxy`、`Tun2Socks`
- `NativeAuthResultListener`、`NativeTunnelControlListener`、`NativeOnlineListener`
- `SdpMobileSpa` / `UdpKnock` / `UdpSpaPackageV1`

从字符串区恢复的 API 路径（完整列表见 `src/endpoints.rs`）包括：

```text
/passport/v1/public/authConfig
/passport/v1/auth/psw
/passport/v1/auth/sms
/passport/v1/auth/authCheck
/passport/v1/security/queryDevice
/passport/v1/security/trustDevice
/passport/v1/user/getSdpToken
/controller/v1/user/clientResource
/por/login_psw.csp
...
```

`analysis/logs/sangfor-strings.txt` 保存了 99,259 条 ASCII 字符串及文件偏移，供后续协议字段核对。

## 6. REA Evidence 索引

`analysis/rea-evidence.json` 中主要记录（ID 为 REA evidence ID）：

- `ev_c7f0df15d6643db2abd7e02c636bdd73366c8b297fe65ad0f69a86f1bb63a338`：APK 包摘要（JADX 壳类、manifest、组件统计）
- `ev_44c485b0c2b829126ec146f6a53ce7d077406cb23d6c83b3c92c77b1b71d762e`：APK 容器清单（5,049 个条目）
- `ev_2db1aff5b955b83b47ad7b741ee81c8cdd3978d88b1aaab4148204ebb145e555`：壳 DEX 类枚举
- `ev_d6e60a6dd2394f873e2029e85ab5d675a4e1f4f0f2a38ed0ec2f4cae9dcba909`：`com.security.shell.V5App` 类摘要
- `ev_2ed114337d77dbdbe5d6cdf7a1be551c03a48899fabe1df3c5044937f054d1fc`：`libsangforsdk.so` native exports
- `ev_2d8507c22045ad55e80a91e50670afdc34c4051d695e0703393c16fc6fbd5f19`：`libsys_misc.so` native exports

## 7. 未验证项

- 未在 Android 设备/模拟器运行 APK，未做内存 DEX dump 对照；
- 未验证 APK 签名/发布者真实性（REA 报告 `signature_verification: not_performed`）；
- 未对真实 aTrust 门户/网关发起网络请求；
- 157 个 JADX 方法级错误未逐方法手工修复；
- 顶象壳的 native 加载器没有完整反编译，classes.dex 的重建基于文件结构与字符串/表校验，而非壳运行时镜像；
- Hermes 伪代码不是合法 JS 源码，部分控制流可能被工具简化。
