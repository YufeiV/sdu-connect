# SPA V1/V2 SM4 封包算法还原

本文记录 `libsangforsdk.so` 中 `UdpSpaPackageV1` / `UdpSpaPackageV2` 的
`generateSpaData` 算法还原结果，以及 Rust 实现和验证方式。

> 地址约定：文中 `file vaddr` 为 ELF 虚拟地址；Ghidra 中因 image base
> `0x100000`，显示地址 = file vaddr + `0x100000`。完整反编译日志位于
> `analysis/logs/ghidra-spa-*.log`。

## 1. 关键结论

### 1.1 B10A... 不是 SM4 key

`B10A8DB164E0754105B7A99BE72E3FE5` = **MD5("Hello World")**。

`FUN_01c5743c`（file vaddr `0x1b5743c`）会计算 MD5("Hello World")，转成大写
hex，与这个常量比较，然后把结果写入一个全局 flag：

- 若 MD5 字节序是标准小端结果（比较相等），flag = 0；
- 否则 flag = 1，后续 MD5 摘要会做 32-bit 字节交换。

Android 是小端，flag = 0，所以 V2 的 MD5 摘要直接使用标准 `md5` 输出，不需要
`rev`。这个常量是**字节序自检向量**，不是 SM4 密钥或 SPA 密钥。

### 1.2 SM4 模式

`FUN_00f13ee8`（file vaddr `0xe13ee8`）返回一个 EVP_CIPHER 全局指针。该
cipher 描述符（file vaddr `0x2606000`）的字段为：

```text
nid = 0x46e (= 1134 = NID_sm4_cbc)
block_size = 16, key_len = 16, iv_len = 16, flags = 0x1002
```

加密调用为 OpenSSL EVP：

```text
EVP_CIPHER_CTX_new()
EVP_EncryptInit_ex(ctx, EVP_sm4_cbc(), key, iv, 1)
EVP_CIPHER_CTX_set_padding(ctx, 1)       // PKCS#7
EVP_EncryptUpdate(ctx, out, &out_len, plaintext, plaintext_len)
EVP_EncryptFinal_ex(ctx, out + out_len, &final_len)
```

所以：**SM4-CBC + PKCS#7 padding**，key/IV 均为 16 字节。

## 2. 种子格式

`parseSpaSeed`（file vaddr `0x1bd3b34`）按 `:` 分割：

```text
<part0>:<part1>:<part2>
```

- `part0`：seed key（字符串原始字节；V1 要求长度 16）
- `part1`：`atoi` 解析的 SeedType，必须 `< 4`（0/1/2/3）
- `part2`：suffix（V2 的 type 0/1 前缀字段会用到）

`UdpSpaPackageV1::generateSpaData` 内部会再次解析同一个字符串；`part1` 只接受
0..3。

## 3. 静态配置对象（`UdpSpaPackageV1StaticConfig`）

`knockTargetWithIp`（file vaddr `0x1b402f4`）在栈上构造 0x78 字节配置对象：

```text
+0x00 std::string raw_seed       // 完整 "<key>:<type>:<suffix>"
+0x18 std::string v1_plaintext   // V1 SM4 明文；手动种子路径为空
+0x30 std::string v2_plaintext   // addExtDataFiled() 生成的 TLV 列表
+0x48 std::vector<uint8_t> ext5  // 可选 tag 5 数据；手动路径为空
+0x60 std::vector<uint8_t> ext6  // 可选 tag 6 数据（仅 V2）；手动路径为空
```

`UdpSpaPackageV1StaticConfig::addExtDataFiled(uint8_t tag, const std::string &data)`
（file vaddr `0x1b4834c`）向 `+0x30` 的 std::string 追加：

```text
tag(1 byte) || len_be16 || data
```

手动种子路径中 `knockTargetWithIp` 会追加：

- 当 SeedType == 2：`tag=0x0d`，data = 设备 ID；
- 始终：`tag=0x0e`，data = 目标 hostname（不是 host:port）。

## 4. V1 封包（seed key 长度 == 16）

入口：`UdpSpaPackageV1::generateSpaData`（file vaddr `0x1b53dac`）。

### 4.1 字段

```text
offset  size  value
0       4     u32 LE 0x0a000103   -> 03 01 00 0a
4       8     timestamp 字符串前 8 字节（ASCII，snprintf("%ld", time(NULL))）
12      2     timestamp 字符串第 9..10 字节
14      2     u16 LE 2
16      1     0x10
17      16    nonce = UUID v4（16 字节）
33      ...   type 前缀（见下）
...     3+n   tag=4 || len_be16 || SM4-CBC 密文
...     3+m   [可选] tag=5 || len_be16 || ext5
...           [可选] tag=6 不存在于 V1
```

Type 前缀（写入 offset 33 起）：

```text
type 2     : 03 00 00，随后从 offset 36 开始 tag=4 TLV
type 0 / 1 : 07 00 00，随后从 offset 36 开始 tag=4 TLV
type 3     : 无前缀，offset 33 直接是 tag=4 TLV
```

SM4 加密：

```text
key       = part0 原始字节（16 字节）
iv        = 16 字节 nonce（UUID v4）
plaintext = 配置 +0x18（手动路径为空）
padding   = PKCS#7
```

最后 MAC：

```text
base_len = 当前包长度（含 tag4/tag5）
packet += part0（16 字节）
digest = SM3(packet)
packet.truncate(base_len)
packet += digest（32 字节）
最终长度 = base_len + 32
```

注意：seed key 是临时附加到 SM3 输入中，随后被 32 字节摘要覆盖；最终包里不
包含明文 seed。

## 5. V2 封包（seed key 长度 != 16）

入口：`UdpSpaPackageV2::generateSpaData`（file vaddr `0x1b5569c`）。

### 5.1 分派

```text
if part0.length() == 16:
    call UdpSpaPackageV1::generateSpaData(...)   // 使用 V1 header 0x0a000103
```

因此**不能**只看调用的是 V2 就认为一定是 V2 header；key 长度 16 时实际是
V1 包。

### 5.2 非 16 字节 key

```text
sm4_key = MD5(part0)                 // 16 字节，标准摘要（小端 flag=0，不 byte swap）
```

SM4 明文来自配置 `+0x30`（`addExtDataFiled` 构建的 TLV 列表），IV 同样是
16 字节 UUID v4。

### 5.3 Header / Type 字段

```text
offset  size  value
0       4     u32 LE 0x0a000104   -> 04 01 00 0a
4       8     timestamp 前 8 字节
12      2     timestamp 第 9..10 字节
14      2     u16 LE 2
16      1     0x10
17      16    nonce UUID v4
33      ...   type 前缀（见下）
...     3+n   tag=4 || len_be16 || SM4-CBC 密文
...     3+m   [可选] tag=5 || len_be16 || ext5
...     3+k   [可选] tag=6 || len_be16 || ext6
```

Type 前缀：

```text
type 2:
  offset 33: u16 LE 3        (03 00)
  offset 35: 0x20
  offset 36: 32 bytes = SHA256(part0 || "bd8e6db1-8a7f-4d0a-877e-ff824030a281")
  offset 68: tag=4 TLV 密文

type 0 / 1:
  offset 33: 0x07
  offset 34: u16 BE len(extra)
  offset 36: extra = (part2 + ":" + decimal(seed_type)) 的 UTF-8 字节
  offset 36+len(extra): tag=4 TLV 密文

type 3:
  offset 33: 直接 tag=4 TLV 密文（无额外前缀字段）
```

最后的 SM3 与 V1 相同：

```text
base_len = 当前包长度
packet += part0
packet = packet[0..base_len] || SM3(packet)
```

### 5.4 关键常量

```text
UUID salt:
  bd8e6db1-8a7f-4d0a-877e-ff824030a281   (ASCII, file vaddr 0x818f81)

MD5 初始状态（文件 0x6d0d20 / 0x6d75a8）:
  A = 0x67452301  (bytes 01 23 45 67)
  B = 0xefcdab89  (bytes 89 ab cd ef)
  C = 0x98badcfe  (bytes fe dc ba 98)
  D = 0x10325476  (bytes 76 54 32 10)

SM3 初始化常量:
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
```

## 6. Rust 实现与 API

实现位置：`src/spa.rs`

- `StandardSpaPacket`：标准 builder；`device_id` 用于 V2 type 2 的 tag 0x0d，
  `target` 去掉 `:port` 后作为 tag 0x0e hostname。
- `build_spa_packet(seed, device_id, hostname)`：使用手动种子路径的默认字段。
- `build_spa_packet_with(seed, target, &options)`：可覆盖
  `v1_plaintext` / `v2_plaintext` / `ext5` / `ext6` / timestamp / nonce。
- `SpaKnocker::knock_standard(seed, target, device_id)`：构造并发送 UDP 包。
- `SpaManager::build_packet_for(login_address, device_id, hostname)`：按登录地址
  取种子并构造。

## 7. 验证

独立参考实现：`analysis/tools/spa_reference.py`，使用：

- `gmssl.sm4.CryptSM4`（SM4-CBC，自动 PKCS#7）；
- `gmssl.sm3.sm3_hash`；
- Python `hashlib`（MD5 / SHA-256）。

Rust 测试覆盖：

- `MD5("Hello World") = b10a8db164e0754105b7a99be72e3fe5`
- `SM3("abc") = 66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0`
- V1 空明文 + type 0
- V1 type 2 + `hello` 明文 + ext5
- V2 type 2 + deviceId/hostname
- V2 type 1（suffix:type 前缀）
- V2 type 3（无前缀）

五组完整报文与 Python 参考实现逐字节一致（固定 timestamp `1700000000`、
固定 nonce `000102...0f`）。测试代码见 `src/spa.rs` 的 `spa::tests`。

## 8. 仍未验证 / 边界

- 没有真实 aTrust 网关抓包/响应，不能证明服务端接受所有字段；真实网关可能
  还检查设备 ID、时间窗、hostname 或 seed 状态。
- V1 的 `v1_plaintext`、`ext5` 以及 V2 的 `ext5/ext6` 在手动种子路径中由
  `knockTargetWithIp` 保持为空；若门户自动下发种子路径填充了这些字段，可用
  `build_spa_packet_with` 显式覆盖。
- 设备 ID 应使用与目标门户一致的 Android device id；hostname 应使用不带端口
  的目标域名/IP。
- 原 APK 中还有 `build_client_hello`、TLS 自定义扩展等使用 seed 的其他路径；
  本实现覆盖的是 `UdpSpaPackageV1/V2::generateSpaData` 的 UDP knock 报文。
