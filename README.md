# sdu-connect

**Rust aTrust SDK**。目标是让任意 Rust 程序以 Android 设备身份完成 aTrust 门户认证、发现可访问资源，并通过 aTrust TCP 隧道访问这些资源；库同时提供一个可直接运行的本地 SOCKS5 代理。

> 本项目是非官方互操作性实现，与深信服（Sangfor）无隶属关系。它不会绕过 MFA、设备信任、终端准入、应用 ACL 或服务端策略。请仅在你拥有授权的网络和账号上使用。