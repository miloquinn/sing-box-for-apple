# Origo-B (sing-box-for-apple) Project Index

基于 `sing-box-for-apple` 的 Apple 全平台客户端（应用名 `Origo-B`，包名 `com.origo.singbox`），现已扩展支持 Surge（`.sgmodule`）与 Quantumult X（圈X）去广告模块、进程内本地 HTTPS MITM 解密/重写/JS 引擎及全量多语言（`en` / `zh-Hans` / `zh-Hant` / `ru` / `fa`）。

---

## 目录结构树

```text
sing-box-for-apple/
├── sing-box.xcodeproj/                # Xcode 工程（PBXFileSystemSynchronizedRootGroup + SPM 依赖）
├── Makefile                           # 构建、打包与格式化脚本
├── Localizable.xcstrings              # 多语言本地化字符串
├── Log.md                             # 变更日志
├── Project.md                         # 项目结构与核心文件索引（本文件）
│
├── Library/                           # 核心共享框架（App 与各 Extension 共用）
│   ├── AdBlock/                       # [新增] Surge、圈X & Egern 去广告模块存储、解析与配置编译
│   │   ├── AdBlockModels.swift        # 统一中间表示 IR、格式自动识别与不可变运行时快照 ModuleRuntimeBundle
│   │   ├── AdBlockModule.swift        # GRDB 模块持久化模型与文件内容读写
│   │   ├── AdBlockModuleManager.swift # 模块 CRUD、远端订阅更新、JS 脚本本地缓存与快照打包
│   │   ├── SurgeModuleParser.swift    # Surge .sgmodule 全语法解析器（Rule/Host/Rewrite/MapLocal/Script/MITM）
│   │   ├── QuantumultXParser.swift    # 圈X filter/rewrite/mitm 解析器（兼容有/无节区头）
│   │   ├── EgernModuleParser.swift    # Egern .yaml/.yml 模块解析器（零外部依赖 YAML 子集解析）
│   │   └── ProfileModuleCompiler.swift# 纯函数式 JSON5 配置编译器（零侵入注入 L1 拦截与防环 L2 MITM 路由）
│   ├── MITM/                          # [新增] 进程内轻量级 HTTPS MITM 引擎（#if !os(tvOS)）
│   │   ├── X509CertificateBuilder.swift # 零依赖 CryptoKit P-256 X.509 v3 Root CA / SAN 叶证书与 .mobileconfig 生成
│   │   ├── CertificateAuthority.swift # CA 凭据存储/导出（.cer/.pem/.mobileconfig）与 LRU 内存动态签发器
│   │   ├── HTTPCompression.swift      # 基于系统 Compression 的 gzip / deflate / br 限流解压器
│   │   ├── RewriteEngine.swift        # 预编译正则重写引擎（Map Local / URL / Header / Body / jq）
│   │   ├── ScriptRuntime.swift        # 基于 JavaScriptCore 的 Surge + 圈X 双兼容 JS 运行时（含二进制 Protobuf 支持）
│   │   └── MITMProxyServer.swift      # 基于 swift-nio + swift-nio-ssl 的单线程本地 MITM 代理与 SOCKS5 回源
│   ├── Database/                      # GRDB SQLite 持久化层
│   │   ├── Database.swift             # settings.db 初始化与迁移（profiles / preferences / remote_servers / adblock_modules）
│   │   ├── Profile*.swift             # sing-box 配置文件模型、读写、更新与分享
│   │   ├── SharedPreferences*.swift   # 全局键值偏好（含 adblockEnabled / mitmEnabled 开关）
│   │   └── RemoteServer*.swift        # 远端控制服务器模型与管理
│   ├── Network/                       # NetworkExtension / Libbox 桥接层
│   │   ├── ExtensionProfile.swift     # App 侧隧道生命周期管理与启动选项打包（含 ModuleRuntimeBundle 下发）
│   │   ├── ExtensionProvider.swift    # PacketTunnelProvider 基类（含 MITM 启停、内存编译与故障自动降级）
│   │   ├── ExtensionPlatformInterface.swift # Libbox 平台接口实现（TUN / 路由 / DNS / WiFi / Shell）
│   │   ├── ExtensionProfileUpdater.swift    # iOS/tvOS 后台远端订阅自动更新
│   │   ├── ExtensionStartOptions.swift      # App <-> Extension 启动参数二进制编解码
│   │   └── HTTPClient.swift           # Libbox HTTP 客户端封装
│   ├── Shared/                        # 路径、应用配置、崩溃/OOM 报告等基础工具
│   └── Update/                        # macOS 独立版自动更新
│
├── ApplicationLibrary/                # 跨平台 SwiftUI 视图与业务层
│   ├── Views/
│   │   ├── Abstract/                  # 通用表单、弹窗、分享、导航兼容组件
│   │   ├── Dashboard/                 # 仪表盘与连接状态总览
│   │   ├── Groups/                    # 出站代理组切换
│   │   ├── Connections/               # 实时连接列表与详情
│   │   ├── Log/                       # 实时日志视图
│   │   ├── Profile/                   # 配置文件导入与编辑
│   │   ├── Module/                    # [新增] 去广告模块与 MITM 证书管理 UI
│   │   │   ├── ModuleListView.swift   # 模块列表、全局/MITM 开关、批量更新与热重载联动
│   │   │   ├── ImportModuleView.swift # 远端 URL / 本地文件 / 粘贴导入弹窗
│   │   │   ├── ModuleDetailView.swift # 模块解析统计、MITM 域名/脚本缓存明细与源码预览
│   │   │   └── MITMCertificateView.swift # Root CA 生成/重置、.mobileconfig/.cer 导出与信任步骤引导
│   │   ├── Setting/                   # 设置页（SettingView 已集成 Modules 入口）
│   │   ├── Tools/                     # 网络质量测试、Tailscale、STUN、报告导出等工具
│   │   └── NavigationPage.swift       # 主导航枚举
│   └── Service/                       # 后台任务与传输服务
│
├── SFI/                               # iOS 主应用入口与编辑器适配
├── SFM/                               # macOS App Store 主应用入口
├── SFM.System/                        # macOS 独立版（SystemExtension）主应用入口与打包配置
├── MacLibrary/                        # macOS 专属窗口与编辑器支持
├── SFT/                               # tvOS 主应用入口
├── Extension/                         # iOS / macOS App Store NetworkExtension (NEPacketTunnelProvider)
├── SystemExtension/                   # macOS 独立版 SystemExtension
├── TVExtension/                       # tvOS NetworkExtension
├── HelperService/                     # macOS RootHelper 守护进程
├── WidgetExtension/                   # 桌面小组件与控制中心开关
├── IntentsExtension/                  # 快捷指令支持
├── ShareExtension/                    # 系统分享导入配置
├── ActionExtension/                   # 系统操作扩展
├── FileProviderExtension/             # Files.app 工作目录访问
└── Frameworks/                        # 本地编辑器依赖（Runestone / TreeSitterJSON5）
```

---

## 核心链路索引

| 能力领域 | 关键入口文件 | 说明 |
| :--- | :--- | :--- |
| 隧道启动与配置编译 | [ExtensionProfile.swift](Library/Network/ExtensionProfile.swift) → [ExtensionProvider.swift](Library/Network/ExtensionProvider.swift) | App 打包原始配置与 `ModuleRuntimeBundle`；Extension 动态绑定本地端口、编译最终配置，失败自动降级原始配置 |
| Surge / 圈X / Egern 解析 | [SurgeModuleParser.swift](Library/AdBlock/SurgeModuleParser.swift) / [QuantumultXParser.swift](Library/AdBlock/QuantumultXParser.swift) / [EgernModuleParser.swift](Library/AdBlock/EgernModuleParser.swift) | 统一输出 `ParsedAdBlockModule` 中间表示，自动提取 Rule/Host、Rewrite、MapLocal、Script 与 MITM |
| 无侵入配置注入 | [ProfileModuleCompiler.swift](Library/AdBlock/ProfileModuleCompiler.swift) | 支持 JSON5；未启用模块时字节级零改动；启用 MITM 时自动注入防环逻辑规则与定向 UDP/443 QUIC 回退 |
| 本地 HTTPS MITM | [MITMProxyServer.swift](Library/MITM/MITMProxyServer.swift) + [CertificateAuthority.swift](Library/MITM/CertificateAuthority.swift) | 单线程 NIO + BoringSSL 纯内存 TLS，未命中重写规则的流量零缓冲透传，命中 Body 重写带内存溢出保护 |
| 重写与 JS 引擎 | [RewriteEngine.swift](Library/MITM/RewriteEngine.swift) + [ScriptRuntime.swift](Library/MITM/ScriptRuntime.swift) | 支持全部主流 reject/redirect/header/body/jq 规则及 Surge/圈X JS API（含 Protobuf `Uint8Array`） |
| 模块管理界面 | [SettingView.swift](ApplicationLibrary/Views/Setting/SettingView.swift) → [ModuleListView.swift](ApplicationLibrary/Views/Module/ModuleListView.swift) | 原生 SwiftUI 表单，提供开关、导入、更新、规则明细及 Root CA 证书导出 |
