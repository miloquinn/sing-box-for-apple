# Change Log

## 2026-12-06 — 更名为 OKbox 与浏览器一键安装 MITM 证书

### 改动
- **应用更名为 `OKbox`（隔离官方包名）**：
  - 将 `sing-box.xcodeproj/project.pbxproj`、`SFI/Info.plist`、`Library/Shared/Variant.swift`、`X509CertificateBuilder.swift`、`CertificateAuthority.swift`、`MITMCertificateView.swift`、`Localizable.xcstrings` 中的显示名称、默认 CA 名称与导出文件名统一更新为 `OKbox` / `OKbox MITM Root CA` / `OKbox-MITM-CA.*`。
  - 保留 `BASE_PACKAGE_IDENTIFIER = com.origo.singbox` 与签名团队 `2HD5836RZ2`，确保与 App Store 原版 `sing-box`（`io.nekohasekai.*`）完全隔离不冲突。
- **iOS 浏览器一键下载安装证书（`CertificateAuthority.swift`、`MITMCertificateView.swift`、`Localizable.xcstrings`）**：
  - 新增 `MITMCertificateInstallServer`（基于 `Network` 框架的临时回环 HTTP 服务 `127.0.0.1:<随机端口>`），返回 `Content-Type: application/x-apple-aspen-config` 响应头，并在拉起 Safari 前申请 `UIApplication.beginBackgroundTask` 保活（空闲 30 秒自动关闭）。
  - iOS 端“安装与导出”主按钮改为“通过浏览器安装证书”，点击直接跳转 Safari 触发系统配置描述文件下载弹窗，无需先保存到“文件”App；随后按系统指引进入“设置 → 通用 → VPN 与设备管理”安装并在“证书信任设置”开启完全信任即可。
  - 若设备本地保留了旧版 `Origo-B` 未信任的持久化 Root CA 凭据，在刷新信任状态或拉起浏览器安装时会自动迁移重签为 `OKbox MITM Root CA`，并将 `.mobileconfig` 的 `PayloadIdentifier` 统一更新为 `com.okbox.mitm.*`。
- **大型远端去广告模块导入卡死修复（`AdBlockModuleManager.swift`、`ImportModuleView.swift`）**：
  - 修复导入含上百个外链脚本的大型模块（如 `blockAds.module` 含 9,273 行 / 221 条 `script-path`）时长时间卡在加载状态的根因：将模块格式探测与解析移入 `BlockingIO.run`，导入/更新主文件入库后立即返回并关闭导入弹窗；外链 JS 改由后台 `Task.detached` 通过带 12~25 秒硬超时且 `withTaskGroup` 并发上限为 8 的 `URLSession` 异步缓存（避免无超时串行阻塞）。
  - `ImportModuleView` 在导入加载期间保留“取消”按钮可用，支持随时取消并关闭。
- **`SurgeModuleParser` 规则参数与复合 `AND` 规则校验修复（`SurgeModuleParser.swift`）**：
  - 新增 `normalizeIPCIDR(_:isIPv6:)` 剥离 `IP-CIDR` / `IP-CIDR6` 尾部附带的 Surge 选项（如 `,no-resolve`）并基于 `inet_pton` 验证 IP 与掩码合法性，修复 sing-box 配置解析报 `bad bits after slash: "32,no-resolve"` 导致自动降级的问题。
  - `parseSimpleANDRule` 新增对嵌套 `NOT` / `OR` 及多目标条件组合的拒绝保护，防止将 `AND,((DOMAIN-KEYWORD,...),(DOMAIN-SUFFIX,...))` 误覆盖成整站域名封锁。
- **精简移除 Quantumult X（圈X）模块支持**：
  - 删除 `Library/AdBlock/QuantumultXParser.swift`，精简 `AdBlockModuleFormat` / `AdBlockModuleParser` / `AdBlockScriptRule` / `ScriptRuntime.swift` / `ImportModuleView.swift` / `ModuleListView.swift` / `Localizable.xcstrings` 及 `Project.md`，统一仅支持 Surge（`.sgmodule` / `.module`）模块格式（对历史已存格式值保持兼容解码）。
- **启动提速、`cache-file: timeout` 自愈与按 App 拦截记录（`AdBlockModuleManager.swift`、`AdBlockModule.swift`、`RewriteEngine.swift`、`MITMProxyServer.swift`、`ExtensionProvider.swift`、`ModuleListView.swift`）**：
  - 模块解析结果按文件大小与修改时间缓存在共享目录 `adblock/parsed_cache/`，且移除启动时全量塞入 `bundle.scriptSources` 的 XPC 传输（改为 `RewriteEngine` 命中时懒加载共享目录缓存的 JS），`RewriteEngine` 改为 `LazyRegex` + `hostHint` 按域名快速跳过，显著缩短点击“开始”耗时并降低 50MB 扩展内存占用。
  - `ExtensionProvider.stopService` 调整为先关闭 `commandServer` 再停止 `mitmProxyServer`，`startService` 针对 `initialize cache-file: timeout` 增加最多 4 次退避重试。
  - `SurgeModuleParser` 与 `RewriteEngine` 建立 `# > AppName` 主机映射及主流 App/广告 SDK 归类，`ModuleListView` 新增仿 Swipt 风格“拦截记录”列表（按 App 汇总拦截次数、时间与最近请求明细，支持清空），并在状态卡常驻展示已解密与已拦截计数。
- **TUN 真实流量 TLS SNI 提取与 `cache.db` 重载释放修复（`MITMProxyServer.swift`、`ExtensionProvider.swift`）**：
  - 修复非 FakeIP 模式下 `sing-box` 向 `__sba_mitm_out` 发送 `CONNECT <IP>:443` 导致 `isMITMTarget(host:)` 用 IP 匹配永远失败、MITM 100% 穿透的问题：在 `MITMConnectHandshakeHandler` 中直接从 TLS ClientHello（含分包缓冲）解析 RFC 6066 SNI 或明文 HTTP `Host` 头作为真实目标域名进行 MITM 签发与规则匹配。
  - `reloadServiceLocked()` 启动新服务前主动调用 `commandServer?.closeService()`，并在 `cache-file: timeout` 重试前先释放旧服务以消除 Tailscale 等端点关闭期间引发的 `cache.db` 文件锁超时。
- **消除 45MB OOM 重置卡顿与 Surge 脚本误判（`ScriptRuntime.swift`、`MITMProxyServer.swift`、`RewriteEngine.swift`）**：
  - 移除 JS 桥接注入的 `$prefs` / `$notify` / `$task` 全局对象（防止如 `bilibili.protobuf` 等 Surge 脚本误判处于 Quantumult X 环境报错超时），并将 iOS 端 JS 执行等待超时上限收紧至 4 秒。
  - 将 `MITMProxyServer` 上游回源 TLS 上下文改为全局单实例复用（不再每次 HTTPS 请求新建 `NIOSSLContext` 造成 BoringSSL 原生内存暴涨触发 45MB `oom-killer` 断网重连），iOS 端 `SSLContextCache` 上限下调至 16，单响应缓冲上限调整为 1 MB。
  - `ScriptRuntime` 改为在串行队列内复用单个 `JSVirtualMachine` 并于每次执行结束显式调用 `JSGarbageCollect`（消除每请求新建 VM 带来的 ~4-8MB WebKit `bmalloc` 堆膨胀），同时将 iOS `SSLContextCache` 进一步收紧至 8、响应体缓冲上限收紧至 512 KB。

## 2026-12-06 — 同步官方 `1.15.0-alpha.16`、MITM/CA 安全加固、L1 DNS 拦截与负载均衡集成

### 改动
- **上游同步**：基于 `dev` 合入 `SagerNet/sing-box-for-apple` `upstream/dev`（`34d8911`，`1.15.0-alpha.16`），保留 `swift-nio` / `swift-nio-ssl` 依赖及 `Origo-B` 配置。
- **MITM 与证书加固（`MITMProxyServer.swift`、`ScriptRuntime.swift`、`ExtensionProvider.swift`、`CertificateAuthority.swift`）**：
  - 改为先启动 `MITMProxyServer` 拿到实际监听端口，再通过 `allocateFreeLoopbackPort(excluding:)` 分配不冲突的回源 SOCKS5 端口并动态注入（消除环回端口碰撞风险）。
  - `MITMProxyServer` 新增容量 128 的 `SSLContextCache`（LRU），复用每个域名的 `NIOSSLContext`，降低 iOS NetworkExtension 高并发下的 CPU 与内存峰值。
  - `CertificateAuthorityStore.saveCredentials` 对 `adblock/ca` 目录和 `ca_credentials.json` 标记 `isExcludedFromBackup = true`，iOS 端额外设置 `completeUntilFirstUserAuthentication` 文件保护，防止 Root CA 私钥随云备份泄漏。
- **L1 DNS 广告拦截补全（`ProfileModuleCompiler.swift`）**：
  - `buildL1DNSRules` 现同步将无协议/端口限定的纯域名 `reject` / `rejectDrop` 规则写入 `dns.rules`（`predefined` `NXDOMAIN`），并自动排除 `.direct` 例外域名。
- **FlClash 风格负载均衡集成（`AdBlockModels.swift`、`SharedPreferences.swift`、`AdBlockModuleManager.swift`、`ProfileModuleCompiler.swift`、`ModuleListView.swift`）**：
  - 新增 `loadBalanceEnabled` 与 `loadBalanceStrategy`（`consistent-hashing` / `round-robin` / `sticky-sessions`），启用后编译器自动将配置中 `urltest` 出站组转换为 `loadbalance` 并注入所选策略（配合 `SB` 内核分支 `kral/feat/loadbalance-group` 的 `Libbox` 使用；未启用或旧内核时自动安全降级）。

## 2026-11-27 — 支持 Surge / Quantumult X 去广告模块与进程内 HTTPS MITM 引擎

### 背景与目标
- 原版 `sing-box-for-apple` 依赖 `Libbox`（Go 核心），仅提供 L3/L4/DNS 路由能力，原生不支持 Surge（`.sgmodule`）和 Quantumult X（圈X）格式的去广告模块以及 HTTPS MITM 重写/JS 脚本能力。
- 本次改造在**不修改上游 `Libbox.xcframework`、不改写用户原始 Profile 文件、且保持原有代理链路零回归**的前提下，一步到位补齐了 L1（域名/IP/DNS 拦截）+ L2（本地 HTTPS MITM 解密 + Rewrite + JS 脚本）去广告架构。

### 主要改动

1. **去广告模块存储、解析与配置编译（`Library/AdBlock/`）**
   - 新增 `AdBlockModels.swift`：定义统一中间表示 IR、Surge/圈X 格式自动探测以及 App → Extension 跨进程不可变快照 `ModuleRuntimeBundle`。
   - 新增 `SurgeModuleParser.swift`：支持 `#!name`/`#!desc`/`#!arguments`（含 `{{{key}}}` 占位替换）、`[Rule]`（含 `URL-REGEX` 自动转重写与 `AND` UDP 规则）、`[Host]`、`[URL Rewrite]`、`[Header Rewrite]`、`[Body Rewrite]`（正则与基础 `http-response-jq`）、`[Map Local]`、`[Script]`（容忍正则 `{m,n}` 逗号）与 `[MITM]`（`%APPEND%`/`%INSERT%`/`-exclude`/自定义端口）。
   - 新增 `QuantumultXParser.swift`：支持有/无节区头的圈X过滤与重写配置（`[filter_local]`、`[rewrite_local]`、`[mitm]`、`hostname =`、`url reject*`、`302`/`307`、`script-response-body`/`script-request-header`、`response-body`/`header`）。
   - 新增 `AdBlockModule.swift` & `AdBlockModuleManager.swift`：接入 GRDB `adblock_modules` 表（`Database.swift` 注册 `add_adblock_modules` 迁移），支持远端 URL 导入/批量更新、本地导入、远端 JS 脚本自动缓存及快照打包。
   - 新增 `ProfileModuleCompiler.swift`：纯函数式 JSON5 配置编译器，适配 sing-box 1.12~1.15 规则语法（`action: "sniff"` / `"reject"` / DNS `"predefined"`），未启用模块时字节级原样透传；启用 MITM 时注入防环路由（`__sba_mitm_out` 与内部回源 `__sba_mitm_upstream_in`）并仅对 MITM 域名屏蔽 UDP/443 QUIC 促使 App 回退 TCP HTTPS。

2. **进程内轻量级 HTTPS MITM 与 JS 运行时（`Library/MITM/`，`#if !os(tvOS)`）**
   - 新增 `X509CertificateBuilder.swift` & `CertificateAuthority.swift`：基于 Apple 原生 `CryptoKit`（P-256 ECDSA）零依赖生成符合 Apple 信任规范（≤ 398 天、`serverAuth` EKU、SAN 扩展）的 Root CA 与动态叶证书（LRU 128 域名缓存），并支持导出 `.cer`、`.pem` 和 iOS `.mobileconfig` 描述文件。
   - 新增 `HTTPCompression.swift`：基于系统 `Compression` 框架实现带防炸弹体积上限的 `gzip` / `deflate` / `br` 解压。
   - 新增 `RewriteEngine.swift`：预编译正则引擎，支持全部常见 `reject*`/`302`/`307`/`header`/`Header Rewrite`/`Body Rewrite`/`Map Local`，对未命中规则的连接走零缓冲流式透传，命中 Body 重写时带 iOS 2MB / macOS 16MB 溢出回退保护。
   - 新增 `ScriptRuntime.swift`：基于原生 `JavaScriptCore` 提供 Surge + 圈X 双兼容 API（`$request`、`$response`、`$done`、`$argument`、`$persistentStore`/`$prefs`、`$httpClient`/`$task.fetch`、`$notification.post`/`$notify`、`$environment` 及 `binary-body-mode`/`bodyBytes` `Uint8Array` 二进制支持），短生命周期 `JSContext` 及时回收内存并带超时熔断。
   - 新增 `MITMProxyServer.swift`：基于 Apple 官方 SPM `swift-nio` + `swift-nio-ssl`（纯内存 BoringSSL，兼容 macOS `SystemExtension` 无 Keychain 权限问题）实现单线程 EventLoop 本地 MITM 代理，支持 `HTTP CONNECT` 首字节探测（TLS/明文 HTTP/Raw TCP 透传）、JS 异步卸载不阻塞 EventLoop，以及 SOCKS5 `ATYP=DOMAIN` 无环回源。

3. **现有核心链路极简集成**
   - `Database.swift`：新增 `add_adblock_modules` 表迁移。
   - `SharedPreferences.swift`：新增 `adblockEnabled`（默认开启，无模块时零开销）与 `mitmEnabled`（默认关闭，需信任 CA 后开启）。
   - `ExtensionProfile.swift`：在 `prepareStartOptions()` 中打包附带 `ModuleRuntimeBundle`。
   - `ExtensionProvider.swift`：在 `startService()`/`stopService()` 接入 MITM 代理生命周期与实时内存编译，**增加编译/启动失败自动回退原始配置的容错降级机制**。
   - `sing-box.xcodeproj/project.pbxproj`：仅向 `Library` target 添加 `apple/swift-nio` 与 `apple/swift-nio-ssl` SPM 依赖。

4. **原生风格模块管理 UI（`ApplicationLibrary/Views/Module/` & `SettingView.swift`）**
   - 新增 `ModuleListView.swift`、`ImportModuleView.swift`、`ModuleDetailView.swift`、`MITMCertificateView.swift`，复用项目原生 `FormView`/`FormToggle`/`ShareButtonCompat` 组件，接入设置页 `Modules` 入口。

### 验证结果
- `plutil -lint sing-box.xcodeproj/project.pbxproj` 校验通过；所有新增及修改 Swift 文件 `swiftc -parse` 通过。
- 独立 SwiftPM 测试套件（直接链接本次生产的 `Library/AdBlock` 与 `Library/MITM` 源码及真实 `swift-nio` / `swift-nio-ssl`）**零错误、零警告，7/7 全部通过**：
  - Surge / 圈X 解析器覆盖测试；
  - `ProfileModuleCompiler` JSON5 零改动旁路与防环 MITM 路由编译测试；
  - X.509 根证书与动态叶证书通过 `openssl verify`、Apple `SecCertificateCreateWithData`、`NIOSSLCertificate` 与 `.mobileconfig` `plutil -lint` 校验；
  - `HTTPCompression` 真实 `gzip` 解压与体积上限保护测试；
  - `RewriteEngine` + `JavaScriptCore`（Surge JSON、请求拦截、jq、圈X `bodyBytes` 二进制、超时保护）测试；
  - 端到端实时 `MITMProxyServer` 测试（`HTTP CONNECT` + 真实 TLS 1.3 证书链验证 + 真实 SOCKS5 握手 + 实时 JS 去广告重写），期间还发现并修复了 `SOCKS5ClientHandshakeHandler` 中 `Foundation.Data` 切片索引偏移导致的运行时崩溃隐患。

## 2026-11-27 — 补齐上游依赖并完成 SFI 全量 iOS 实机架构编译校验

### 原因与改动
- 拉取 `Frameworks/Runestone` git submodule，并基于与当前 `dev` 分支匹配的 `SagerNet/sing-box` `testing` 分支（`126ce6c`）构建了含 `ios-arm64` 与 `macos-arm64_x86_64` 切片的 `Libbox.xcframework`。
- 在全量 iOS `arm64` 编译期间发现并修复两处 iOS SDK 适配问题：
  1. `Library/MITM/ScriptRuntime.swift`：替换 iOS 不可用的 `kCFNetworkProxiesSOCKS*` 常量，在 iOS 17+/macOS 14+ 改用原生 `URLSessionConfiguration.proxyConfigurations`（`ProxyConfiguration(socksv5Proxy:)`），旧系统回退字符串键。
  2. `ApplicationLibrary/Views/Module/ModuleDetailView.swift`：将 `.foregroundStyle(cached ? .secondary : .orange)` 显式标注为 `Color.secondary` / `Color.orange` 解决 Swift 类型推导冲突。

### 验证结果
- `xcodebuild build -scheme SFI -configuration Debug -destination 'generic/platform=iOS' CODE_SIGNING_ALLOWED=NO` 全部 9 个目标（`Library`、`ApplicationLibrary`、`SFI`、`Extension`、`WidgetExtension`、`IntentsExtension`、`ShareExtension`、`ActionExtension`、`FileProviderExtension`）**`BUILD SUCCEEDED`（0 error）**。
- 独立 SwiftPM 核心测试套件复测 7/7 全部通过。

## 2026-11-27 — 配置真机签名并安装 SFI 至 SloanePro（iPhone 16 Pro）

### 改动
- `sing-box.xcodeproj/project.pbxproj`：将 `DEVELOPMENT_TEAM` 更新为 `2HD5836RZ2`，将 `BASE_PACKAGE_IDENTIFIER` 更新为 `com.origo.singbox`（对应 App Group `group.com.origo.singbox`）。
- `Extension/Extension.entitlements`：移除需 Apple 单独特批的 `com.apple.developer.networking.multicast` 权限，保留 `packet-tunnel-provider`、`wifi-info` 与 `application-groups` 核心能力。

### 验证结果
- 使用 `xcodebuild build -scheme SFI -destination 'id=00008140-001979421E93001C' -allowProvisioningUpdates` 完成自动签发描述文件与全量编译（`** BUILD SUCCEEDED **`）。
- 通过 `xcrun devicectl device install app` 成功将 `com.origo.singbox` 安装至真机 **SloanePro**。

## 2026-11-27 — 更名为 Origo-B、补齐 Modules/MITM 全量多语言与界面精修

### 改动
- **应用与证书更名**：
  - `sing-box.xcodeproj/project.pbxproj`：所有应用与分享扩展的 `INFOPLIST_KEY_CFBundleDisplayName` 更新为 `Origo-B`；
  - `Library/Shared/Variant.swift`：`applicationName` 统一更新为 `Origo-B`（同步生效于系统 VPN 配置名称）；
  - `SFI/Info.plist`：`NSUbiquitousContainerName` 更新为 `Origo-B`；
  - `Library/MITM/X509CertificateBuilder.swift` & `CertificateAuthority.swift`：默认根证书与导出文件名同步为 `Origo-B MITM Root CA` / `Origo-B-MITM-CA.*`。
- **多语言适配（`Localizable.xcstrings`）**：
  - 为 Modules 与 MITM 全部 64 条新增文案及 `Auto Detect` 补齐 `zh-Hans`、`zh-Hant`、`ru`、`fa`（及 `en` 源语言）完整本地化。
- **界面交互打磨（`ApplicationLibrary/Views/Module/`）**：
  - `ModuleListView.swift`：新增居中留白空状态、启用计数（`active/total`）、精简模块副标题排版、长按右键菜单与左滑操作，修复开关布局避免误触导航；
  - `ImportModuleView.swift`：采用分段选择器切换「链接导入 / 本地粘贴」，新增一键剪贴板粘贴按钮；
  - `ModuleDetailView.swift`：仅展示非零规则统计避免干扰，存在缺失脚本时提供一键「下载缺失脚本」；
  - `MITMCertificateView.swift`：新增 SHA-256 指纹一键复制、重新生成根证书二次确认弹窗及精简分步信任引导。

### 验证结果
- `SFI` 真机签名增量编译 `BUILD SUCCEEDED`，产物 `CFBundleDisplayName = Origo-B`，已覆盖安装至真机 **SloanePro**。

## 2026-11-27 — 真实 CA 系统信任检测、MITM 实时运行态回传、精简 UI 重构与 `with_gvisor` 兼容

### 改动
- **真实系统证书信任评估（`Library/MITM/CertificateAuthority.swift`）**：
  - 新增 `CertificateAuthorityStore.trustStatus()` 与 `evaluateSystemTrust(for:)`，通过动态签发临时叶证书并调用原生 `SecTrustEvaluateWithError` 直接向系统信任库校验，精准区分 `未生成 / 未信任 / 已信任`。
- **Extension 实时运行状态回传（`AdBlockModels.swift`、`MITMProxyServer.swift`、`ExtensionProvider.swift`、`ExtensionProfile.swift`）**：
  - 新增 `AdBlockRuntimeStatus` 与线程安全计数器 `MITMStatsCounter`，统计实际生效的 L1 规则数、MITM 主机数、重写/脚本数以及实时拦截/改写次数。
  - 在 `ExtensionProvider.handleAppMessage` 增加只读状态查询分支（零磁盘写入，兼容全平台），由 `ExtensionProfile.fetchAdBlockRuntimeStatus()` 供 UI 实时拉取。
- **模块与证书页 UI 重构与多语言（`ModuleListView.swift`、`MITMCertificateView.swift`、`Localizable.xcstrings`）**：
  - 将模块页精简为「顶部运行态卡片 + 统一控制分组 + 已安装模块列表」三块，支持下拉刷新及切回前台自动重检；
  - 证书页顶部新增醒目信任态卡片，信任完成后自动折叠教程步骤；同步补齐 31 条新增状态文案的五国语言翻译。
- **内核兼容**：重新构建带 `with_gvisor` 标签的 `Libbox.xcframework`，兼容仍含 `"stack": "mixed"` / `"gvisor"` 的订阅配置。

### 验证结果
- 核心 SwiftPM 单测 7/7 通过；`Origo-B` 真机签名编译 `BUILD SUCCEEDED` 并已安装至 **SloanePro**。

## 2026-11-27 — 修复历史 CA 证书 Issuer DN 不匹配导致的系统信任误判

### 原因与改动
- 应用更名为 `Origo-B` 后，部分设备本地已持久化旧版 `O=sing-box, CN=sing-box MITM Root CA` 根证书，而 `createLeafCertificate` 此前默认按 `caOrganization = "Origo-B"` 构造叶证书 `Issuer` DN，导致与旧根证书 `Subject` DN 不一致，`SecTrustEvaluateWithError` 返回 `errSecCreateChainFailed`（`-25318`），UI 误报「未信任」。
- `Library/MITM/X509CertificateBuilder.swift`：新增 `extractSubjectDER(fromCertificateDER:)`，从根证书 DER 直接提取原始 ASN.1 `subject` 字段；`createLeafCertificate` 优先直接复用该字节序列作为叶证书 `issuer`，确保无论历史还是新版根证书 `Subject`/`Issuer` 永远字节级一致。
- `Library/MITM/CertificateAuthority.swift`：签发动态叶证书与信任评估临时叶证书统一传入 `caCertificateDER`。

### 验证结果
- 独立 SwiftPM 套件新增跨组织根证书 Apple `SecTrustEvaluateWithError` 回归测试，**8/8 全部通过**（同组织 `Origo-B` 与历史 `sing-box` 根证书均稳定通过系统校验）。
- `Origo-B`（`com.origo.singbox`）真机签名增量编译 `BUILD SUCCEEDED`，已覆盖安装至 **SloanePro**。

## 2026-11-27 — 静音 Tailscale / OpenConnect / OpenVPN 后台状态流的瞬态断开误弹窗

### 原因与改动
- 隧道断开、热重载或覆写安装重启 Extension 的瞬间，上游 `StartedService.waitForStarted` 会返回 `os.ErrInvalid`（gRPC 侧表现为 `tailscale status recv: rpc error: code = Unknown desc = invalid argument`），导致即使未配置 Tailscale / OpenConnect / OpenVPN 节点也会触发误导性弹窗。
- `ApplicationLibrary/Views/Tools/TailscaleStatusViewModel.swift`：新增模块内共享过滤工具 `StatusSubscriptionErrorFilter`，在 `StatusHandler.onError(_:)` 中仅当此前存在已配置 endpoint 且错误不属于隧道生命周期瞬态断开（`invalid argument` / `context canceled` / `EOF` / `closed` / `unavailable` 等）时才弹出告警。
- `ApplicationLibrary/Views/Tools/OpenConnectStatusViewModel.swift` & `OpenVPNStatusViewModel.swift`：同步接入相同的 `hadEndpoints` + `StatusSubscriptionErrorFilter` 保护。

### 验证结果
- `Origo-B`（`com.origo.singbox`）真机签名增量编译 `BUILD SUCCEEDED`，已覆盖安装至 **SloanePro**。
