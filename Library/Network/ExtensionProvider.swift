import Foundation
import Libbox
import NetworkExtension
import os.log
#if os(iOS)
    import WidgetKit
#endif
#if os(macOS)
    import CoreLocation
#endif

open class ExtensionProvider: NEPacketTunnelProvider {
    private static let logger = Logger(category: "ExtensionProvider")

    private let stateLock = NSLock()
    private var storedCommandServer: LibboxCommandServer?
    public private(set) var commandServer: LibboxCommandServer? {
        get {
            stateLock.lock()
            defer {
                stateLock.unlock()
            }
            return storedCommandServer
        }
        set {
            stateLock.lock()
            defer {
                stateLock.unlock()
            }
            storedCommandServer = newValue
        }
    }

    private lazy var platformInterface = ExtensionPlatformInterface(self)
    private var storedTunnelOptions: [String: NSObject]?
    public var tunnelOptions: [String: NSObject]? {
        get {
            stateLock.lock()
            defer {
                stateLock.unlock()
            }
            return storedTunnelOptions
        }
        set {
            stateLock.lock()
            defer {
                stateLock.unlock()
            }
            storedTunnelOptions = newValue
        }
    }

    private let serviceQueue = DispatchQueue(label: "io.nekohasekai.sfamt.service")
    private var serviceStopped = false
    private var startOptionsURL: URL?
    private var currentWorkingPath: String?
    private var storedAdBlockStatus = AdBlockRuntimeStatus()
    #if !os(tvOS)
        private var mitmProxyServer: MITMProxyServer?
    #endif

    private func setAdBlockStatus(_ status: AdBlockRuntimeStatus) {
        stateLock.lock()
        storedAdBlockStatus = status
        stateLock.unlock()
    }

    private func currentAdBlockStatus() -> AdBlockRuntimeStatus {
        stateLock.lock()
        var status = storedAdBlockStatus
        #if !os(tvOS)
            if let server = mitmProxyServer {
                let counters = server.statsSnapshot()
                status.interceptedRequestCount = counters.intercepted
                status.rewrittenOrBlockedCount = counters.rewrittenOrBlocked
                status.appRecords = counters.appRecords
                status.hostDiagnostics = counters.hostDiagnostics
            }
        #endif
        stateLock.unlock()
        return status
    }

    public struct OverridePreferences {
        public var includeAllNetworks: Bool = false
        public var systemProxyEnabled: Bool = true
        public var excludeDefaultRoute: Bool = false
        public var autoRouteUseSubRangesByDefault: Bool = false
        public var excludeAPNsRoute: Bool = false
    }

    public var overridePreferences: OverridePreferences?
    #if os(iOS)
        private var screenStateObserver: ScreenStateObserver?
    #endif
    #if os(iOS) || os(tvOS)
        private var profileUpdater: ExtensionProfileUpdater?
    #endif

    private func applyStartOptions(_ options: [String: NSObject]) throws {
        try ApplicationLocale.apply(options["locale"] as? String)
        tunnelOptions = options
        overridePreferences = OverridePreferences(
            includeAllNetworks: (options["includeAllNetworks"] as? NSNumber)?.boolValue ?? false,
            systemProxyEnabled: (options["systemProxyEnabled"] as? NSNumber)?.boolValue ?? true,
            excludeDefaultRoute: (options["excludeDefaultRoute"] as? NSNumber)?.boolValue ?? false,
            autoRouteUseSubRangesByDefault: (options["autoRouteUseSubRangesByDefault"] as? NSNumber)?.boolValue ?? false,
            excludeAPNsRoute: (options["excludeAPNsRoute"] as? NSNumber)?.boolValue ?? false
        )
    }

    private func platformMetadata() -> String {
        var metadata: [String: Any] = [:]
        #if !os(tvOS)
            var networkExtension: [String: Any] = [
                "includeAllNetworks": protocolConfiguration.includeAllNetworks,
                "excludeLocalNetworks": protocolConfiguration.excludeLocalNetworks,
                "enforceRoutes": protocolConfiguration.enforceRoutes,
            ]
            if #available(iOS 16.4, macOS 13.3, *) {
                networkExtension["excludeAPNs"] = protocolConfiguration.excludeAPNs
                networkExtension["excludeCellularServices"] = protocolConfiguration.excludeCellularServices
            }
            if #available(iOS 17.4, macOS 14.4, *) {
                networkExtension["excludeDeviceCommunication"] = protocolConfiguration.excludeDeviceCommunication
            }
            metadata["networkExtension"] = networkExtension
        #endif
        if let overridePreferences {
            metadata["profileOverride"] = [
                "systemProxyEnabled": overridePreferences.systemProxyEnabled,
                "excludeDefaultRoute": overridePreferences.excludeDefaultRoute,
                "autoRouteUseSubRangesByDefault": overridePreferences.autoRouteUseSubRangesByDefault,
                "excludeAPNsRoute": overridePreferences.excludeAPNsRoute,
            ]
        }
        return PlatformMetadata.json(metadata)
    }

    private func persistStartOptions(_ options: [String: NSObject]) throws {
        guard let startOptionsURL else {
            return
        }
        let data = try ExtensionStartOptions.encode(options)
        try data.write(to: startOptionsURL, options: .atomic)
    }

    private func loadPersistedStartOptions() throws -> [String: NSObject]? {
        guard let startOptionsURL, FileManager.default.fileExists(atPath: startOptionsURL.path) else {
            return nil
        }
        let data = try Data(contentsOf: startOptionsURL)
        return try ExtensionStartOptions.decode(data)
    }

    private func resolveStartOptions(_ startOptions: [String: NSObject]?) async throws -> [String: NSObject] {
        if let startOptions, startOptions["configContent"] as? String != nil {
            return startOptions
        }
        let persistedOptions: [String: NSObject]?
        do {
            persistedOptions = try loadPersistedStartOptions()
        } catch {
            throw ExtensionStartupError("(packet-tunnel) error: load start options: \(error.localizedDescription)")
        }
        guard var options = persistedOptions else {
            throw ExtensionStartupError("(packet-tunnel) error: missing start options")
        }
        if let startOptions {
            options.merge(startOptions) { _, new in new }
        }
        #if os(iOS) || os(tvOS)
            do {
                let profileID = await SharedPreferences.selectedProfileID.get()
                if let profile = try await ProfileManager.get(profileID), profile.type != .icloud {
                    options["configContent"] = try await NSString(string: profile.readAsync())
                    options["profileID"] = NSNumber(value: profileID)
                }
            } catch {
                Self.logger.error("read profile failed, using snapshot: \(error.localizedDescription, privacy: .public)")
            }
            let freshBundle = await AdBlockModuleManager.buildRuntimeBundle()
            if !freshBundle.isEffectivelyEmpty, let bundleData = try? freshBundle.encodeData() {
                options[ModuleRuntimeBundle.startOptionsKey] = NSData(data: bundleData)
            } else {
                options.removeValue(forKey: ModuleRuntimeBundle.startOptionsKey)
            }
        #endif
        return options
    }

    #if os(macOS)
        private var xpcListener: NSXPCListener!
        private var xpcService: CommandXPCService!
        private var locationManager: CLLocationManager?
        private var locationDelegate: stubLocationDelegate?
    #endif

    override public init() {
        LibboxPrepareCrashSignalHandlers()
        #if os(macOS)
            if Variant.useSystemExtension {
                NativeCrashReporter.installForCurrentProcess(
                    basePath: FileManager.default.homeDirectoryForCurrentUser
                        .appendingPathComponent("NativeCrash")
                )
            } else {
                NativeCrashReporter.installForCurrentProcess()
            }
        #else
            NativeCrashReporter.installForCurrentProcess()
        #endif
        LibboxReinstallCrashSignalHandlers()
        super.init()
    }

    override open func startTunnel(options startOptions: [String: NSObject]?) async throws {
        let basePath: String
        let workingPath: String
        let tempPath: String

        #if os(macOS)
            if Variant.useSystemExtension {
                let containerURL = FileManager.default.homeDirectoryForCurrentUser
                basePath = containerURL.path
                workingPath = containerURL.appendingPathComponent("Working").path
                tempPath = containerURL.appendingPathComponent("Temp").path
            } else {
                basePath = FilePath.sharedDirectory.relativePath
                workingPath = FilePath.workingDirectory.relativePath
                tempPath = FilePath.cacheDirectory.relativePath
            }
        #else
            basePath = FilePath.sharedDirectory.relativePath
            workingPath = FilePath.workingDirectory.relativePath
            tempPath = FilePath.cacheDirectory.relativePath
        #endif

        startOptionsURL = URL(fileURLWithPath: basePath).appendingPathComponent(ExtensionStartOptions.snapshotFileName)
        currentWorkingPath = workingPath

        #if os(macOS)
            if Variant.useSystemExtension {
                let socketPath = basePath + "/command.sock"
                let machServiceName = AppConfiguration.systemExtensionMachServiceName
                xpcService = CommandXPCService(socketPath: socketPath)
                xpcListener = NSXPCListener(machServiceName: machServiceName)
                xpcListener.delegate = xpcService
            }
        #endif

        let effectiveOptions = try await resolveStartOptions(startOptions)
        try applyStartOptions(effectiveOptions)
        if effectiveOptions["configContent"] == nil {
            throw ExtensionStartupError("(packet-tunnel) error: missing configContent in tunnel options")
        }
        do {
            try persistStartOptions(effectiveOptions)
        } catch {
            throw ExtensionStartupError("(packet-tunnel) error: persist start options: \(error.localizedDescription)")
        }
        let options = LibboxSetupOptions()
        options.basePath = basePath
        options.workingPath = workingPath
        options.tempPath = tempPath

        #if os(iOS)
            options.logMaxLines = 1000
        #else
            options.logMaxLines = 3000
        #endif
        options.debug = Variant.inDebug
        options.crashReportSource = "NetworkExtension"
        options.appVersion = Bundle.application.versionNumber
        options.appMarketingVersion = Bundle.application.version
        options.platformMetadata = platformMetadata()

        #if os(tvOS)
            if let port = effectiveOptions["commandServerPort"] as? NSNumber {
                options.commandServerListenPort = port.int32Value
            }
            if let secret = effectiveOptions["commandServerSecret"] as? String {
                options.commandServerSecret = secret
            }
        #endif

        #if os(macOS)
            options.oomKillerEnabled = (effectiveOptions["oomKillerEnabled"] as? NSNumber)?.boolValue ?? false
            let oomMemoryLimitMB = (effectiveOptions["oomMemoryLimitMB"] as? NSNumber)?.int64Value ?? 0
            options.oomMemoryLimit = oomMemoryLimitMB * 1024 * 1024
            options.oomKillerDisabled = !((effectiveOptions["oomKillerKillConnections"] as? NSNumber)?.boolValue ?? false)
        #else
            options.oomKillerEnabled = true
            #if os(iOS)
                options.goMemoryLimit = 36 * 1024 * 1024
                options.goGCPercent = 50
            #endif
        #endif
        options.powerReportEnabled = (effectiveOptions["powerReportEnabled"] as? NSNumber)?.boolValue ?? false

        var setupError: NSError?
        LibboxSetup(options, &setupError)
        if let setupError {
            throw ExtensionStartupError("(packet-tunnel) error: setup service: \(setupError.localizedDescription)")
        }
        LibboxPromoteOOMDraft()
        LibboxDiscardPowerReportDraft()

        var error: NSError?
        commandServer = LibboxNewCommandServer(platformInterface, platformInterface, &error)
        if let error {
            throw ExtensionStartupError("(packet-tunnel): create command server error: \(error.localizedDescription)")
        }
        do {
            try commandServer!.start()
        } catch {
            throw ExtensionStartupError("(packet-tunnel): start command server error: \(error.localizedDescription)")
        }

        #if os(macOS)
            if Variant.useSystemExtension {
                xpcListener.resume()
                Self.logger.info("set Command Server")
                xpcService.commandServer = commandServer
            }
        #endif

        do {
            try startService()
        } catch {
            #if os(macOS)
                if Variant.useSystemExtension {
                    xpcService.markServiceNotReady(error)
                }
            #endif
            throw error
        }
        writeMessage("(packet-tunnel): Here I stand")
        #if os(iOS) || os(tvOS)
            let profileUpdater = ExtensionProfileUpdater(self)
            self.profileUpdater = profileUpdater
            profileUpdater.check()
        #endif
        #if os(iOS)
            if let commandServer {
                screenStateObserver = ScreenStateObserver(commandServer: commandServer) {
                    profileUpdater.check()
                }
            }
        #endif
        #if os(macOS)
            if Variant.useSystemExtension {
                xpcService.markServiceReady()
            }
        #endif
        #if os(iOS)
            if #available(iOS 18.0, *) {
                ControlCenter.shared.reloadControls(ofKind: ExtensionProfile.controlKind)
            }
        #endif
    }

    func writeMessage(_ message: String, level: LogLevel = .error) {
        if let commandServer {
            commandServer.writeMessage(Int32(level.rawValue), message: message)
        }
    }

    private func stopMITMProxy() {
        #if !os(tvOS)
            stateLock.lock()
            let server = mitmProxyServer
            mitmProxyServer = nil
            stateLock.unlock()
            server?.stop()
        #endif
    }

    private func applyIOSGoMemoryTuning(mitmActive: Bool) {
        #if os(iOS)
            if mitmActive {
                // Keep GOMEMLIMIT safely above Go's ~20-21MB irreducible runtime baseline on iOS
                // (setting it below baseline causes permanent 300-600 GC/sec CPU thrashing and sync.Pool misses).
                LibboxSetGoMemoryTuning(28 * 1024 * 1024, 35)
                writeMessage("(mitm) Go memory tuning applied: GOMEMLIMIT=28MB, GOGC=35", level: .info)
            } else {
                LibboxSetGoMemoryTuning(36 * 1024 * 1024, 50)
            }
        #endif
    }

    private func prepareCompiledConfig(rawConfig: String) -> (configContent: String, didModify: Bool) {
        autoreleasepool {
            prepareCompiledConfigInner(rawConfig: rawConfig)
        }
    }

    private func prepareCompiledConfigInner(rawConfig: String) -> (configContent: String, didModify: Bool) {
        stopMITMProxy()

        guard let bundleData = tunnelOptions?[ModuleRuntimeBundle.startOptionsKey] as? Data else {
            applyIOSGoMemoryTuning(mitmActive: false)
            setAdBlockStatus(AdBlockRuntimeStatus(state: .inactive))
            return (rawConfig, false)
        }
        let bundle: ModuleRuntimeBundle
        do {
            bundle = try ModuleRuntimeBundle.decodeData(bundleData)
        } catch {
            applyIOSGoMemoryTuning(mitmActive: false)
            writeMessage("(adblock) decode runtime bundle failed, using raw config: \(error.localizedDescription)", level: .warn)
            setAdBlockStatus(AdBlockRuntimeStatus(state: .degraded, degradedReason: error.localizedDescription))
            return (rawConfig, false)
        }


        guard !bundle.isEffectivelyEmpty else {
            applyIOSGoMemoryTuning(mitmActive: false)
            setAdBlockStatus(AdBlockRuntimeStatus(state: .inactive))
            return (rawConfig, false)
        }

        var mitmPort: Int?
        var upstreamPort: Int?
        var mitmDegradeReason: String?

        #if !os(tvOS)
            if bundle.hasActiveMITM {
                do {
                    let server = try MITMProxyServer(
                        bundle: bundle,
                        upstreamSocksPort: 0,
                        workingPath: currentWorkingPath,
                        logHandler: { [weak self] message in
                            self?.writeMessage(message, level: .info)
                        }
                    )
                    let boundMITMPort = try server.start()
                    let allocatedUpstream = try MITMProxyServer.allocateFreeLoopbackPort(excluding: boundMITMPort)
                    server.setUpstreamSocksPort(allocatedUpstream)
                    stateLock.lock()
                    mitmProxyServer = server
                    stateLock.unlock()
                    mitmPort = boundMITMPort
                    upstreamPort = allocatedUpstream
                    writeMessage("(mitm) proxy listening on 127.0.0.1:\(boundMITMPort) (upstream socks 127.0.0.1:\(allocatedUpstream))", level: .info)
                } catch {
                    stopMITMProxy()
                    mitmDegradeReason = error.localizedDescription
                    writeMessage("(mitm) startup failed, degrading gracefully without MITM: \(error.localizedDescription)", level: .warn)
                }
            }
        #endif

        let rewriteAndScriptCount = bundle.urlRewrites.count + bundle.headerRewrites.count + bundle.bodyRewrites.count + bundle.mapLocals.count + bundle.scripts.count

        do {
            let compiled = try ProfileModuleCompiler.compile(
                rawConfig: rawConfig,
                bundle: bundle,
                mitmListenPort: mitmPort,
                mitmUpstreamPort: upstreamPort
            )
            if compiled.didModify {
                writeMessage(
                    "(adblock) compiled profile: L1 rules=\(compiled.appliedL1Rules), MITM=\(compiled.appliedMITMRouting)",
                    level: .info
                )
            }
            if !compiled.appliedMITMRouting {
                stopMITMProxy()
            }
            let runtimeState: AdBlockRuntimeState
            if compiled.appliedMITMRouting {
                runtimeState = .active
            } else if mitmDegradeReason != nil {
                runtimeState = .degraded
            } else if compiled.appliedL1Rules > 0 {
                runtimeState = .l1Only
            } else {
                runtimeState = .inactive
            }
            applyIOSGoMemoryTuning(mitmActive: compiled.appliedMITMRouting)
            setAdBlockStatus(AdBlockRuntimeStatus(
                state: runtimeState,
                mitmActive: compiled.appliedMITMRouting,
                mitmListenPort: compiled.appliedMITMRouting ? (mitmPort ?? 0) : 0,
                appliedL1Rules: compiled.appliedL1Rules,
                mitmHostnameCount: compiled.appliedMITMRouting ? bundle.mitmHostnames.count : 0,
                rewriteAndScriptCount: compiled.appliedMITMRouting ? rewriteAndScriptCount : 0,
                degradedReason: mitmDegradeReason
            ))
            return (compiled.configContent, compiled.didModify)
        } catch {
            stopMITMProxy()
            applyIOSGoMemoryTuning(mitmActive: false)
            setAdBlockStatus(AdBlockRuntimeStatus(state: .degraded, degradedReason: error.localizedDescription))
            writeMessage("(adblock) compile failed, falling back to raw config: \(error.localizedDescription)", level: .warn)
            return (rawConfig, false)
        }
    }

    private func startService() throws {
        guard let commandServer else {
            throw ExtensionStartupError("(packet-tunnel) error: command server stopped")
        }
        guard let rawConfigContent = tunnelOptions?["configContent"] as? String else {
            throw ExtensionStartupError("(packet-tunnel) error: missing configContent in tunnel options")
        }

        let (effectiveConfig, didModify) = prepareCompiledConfig(rawConfig: rawConfigContent)

        let options = LibboxOverrideOptions()
        do {
            try startOrReloadWithCacheRetry(commandServer, config: effectiveConfig, options: options)
        } catch {
            if didModify {
                stopMITMProxy()
                setAdBlockStatus(AdBlockRuntimeStatus(state: .degraded, degradedReason: error.localizedDescription))
                writeMessage("(adblock) compiled config failed to start (\(error.localizedDescription)), falling back to original profile", level: .warn)
                do {
                    try startOrReloadWithCacheRetry(commandServer, config: rawConfigContent, options: options)
                } catch let fallbackError {
                    throw ExtensionStartupError("(packet-tunnel) error: start service: \(fallbackError.localizedDescription)")
                }
            } else {
                throw ExtensionStartupError("(packet-tunnel) error: start service: \(error.localizedDescription)")
            }
        }
        #if os(macOS)
            if !Variant.useSystemExtension, commandServer.needWIFIState() {
                locationManager = CLLocationManager()
                locationDelegate = stubLocationDelegate()
                locationManager!.delegate = locationDelegate
                locationManager!.requestLocation()
            }
        #endif
    }

    private func startOrReloadWithCacheRetry(
        _ server: LibboxCommandServer,
        config: String,
        options: LibboxOverrideOptions
    ) throws {
        let maxAttempts = 4
        for attempt in 1 ... maxAttempts {
            do {
                try server.startOrReloadService(config, options: options)
                return
            } catch {
                let message = error.localizedDescription.lowercased()
                if attempt < maxAttempts, message.contains("cache-file"), message.contains("timeout") {
                    writeMessage("(packet-tunnel) cache-file lock busy (attempt \(attempt)/\(maxAttempts)), closing & retrying...", level: .warn)
                    try? server.closeService()
                    Thread.sleep(forTimeInterval: 0.8)
                    continue
                }
                throw error
            }
        }
    }

    #if os(macOS)

        class stubLocationDelegate: NSObject, CLLocationManagerDelegate {
            func locationManagerDidChangeAuthorization(_: CLLocationManager) {}

            func locationManager(_: CLLocationManager, didUpdateLocations _: [CLLocation]) {}

            func locationManager(_: CLLocationManager, didFailWithError _: Error) {}
        }

    #endif

    func stopService() {
        setAdBlockStatus(AdBlockRuntimeStatus(state: .inactive))
        do {
            try commandServer?.closeService()
        } catch {
            writeMessage("(packet-tunnel) stop service: \(error.localizedDescription)")
        }
        stopMITMProxy()
        platformInterface.reset()
    }

    private func runOnServiceQueue<T>(_ body: @escaping () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            serviceQueue.async {
                continuation.resume(with: Result { try body() })
            }
        }
    }

    private func reloadServiceLocked() throws {
        if serviceStopped {
            throw ExtensionStartupError("(packet-tunnel) error: service stopped")
        }
        writeMessage("(packet-tunnel) reloading service")
        reasserting = true
        defer {
            reasserting = false
        }
        try? commandServer?.closeService()
        try startService()
    }

    func reloadService() async throws {
        try await runOnServiceQueue { [self] in
            try reloadServiceLocked()
        }
    }

    func reloadService(configContent: String, profileID: Int64, isCurrent: @escaping () -> Bool) async throws {
        try await runOnServiceQueue { [self] in
            guard !serviceStopped, isCurrent(), var options = tunnelOptions, (options["profileID"] as? NSNumber)?.int64Value == profileID else {
                throw CancellationError()
            }
            options["configContent"] = NSString(string: configContent)
            try persistStartOptions(options)
            tunnelOptions = options
            try reloadServiceLocked()
        }
    }

    override open func stopTunnel(with reason: NEProviderStopReason) async {
        writeMessage("(packet-tunnel) stopping, reason: \(reason)")
        #if os(iOS)
            screenStateObserver?.cancel()
            screenStateObserver = nil
        #endif
        #if os(iOS) || os(tvOS)
            profileUpdater?.cancel()
            profileUpdater = nil
        #endif
        _ = try? await runOnServiceQueue { [self] in
            serviceStopped = true
            stopService()
        }
        if let server = commandServer {
            try? await Task.sleep(nanoseconds: 100 * NSEC_PER_MSEC)
            server.close()
            commandServer = nil
        }
        #if os(macOS)
            if Variant.useSystemExtension {
                xpcService.markServiceNotReady(NSError(domain: "CommandXPC", code: -1, userInfo: [
                    NSLocalizedDescriptionKey: "Command server stopped",
                ]))
                xpcListener.invalidate()
                xpcListener = nil
                xpcService.commandServer = nil
                xpcService = nil
            }
            locationManager = nil
            locationDelegate = nil
        #endif
        #if os(iOS)
            if #available(iOS 18.0, *) {
                ControlCenter.shared.reloadControls(ofKind: ExtensionProfile.controlKind)
            }
        #endif
    }

    override open func handleAppMessage(_ messageData: Data) async -> Data? {
        if messageData == AdBlockRuntimeStatus.queryMessageData {
            return try? currentAdBlockStatus().encodeData()
        }
        if messageData == AdBlockRuntimeStatus.clearRecordsMessageData {
            #if !os(tvOS)
                stateLock.lock()
                let server = mitmProxyServer
                stateLock.unlock()
                server?.clearStatsRecords()
            #endif
            return try? currentAdBlockStatus().encodeData()
        }
        #if os(iOS) || os(tvOS)
            profileUpdater?.cancel()
            defer {
                profileUpdater?.check()
            }
        #endif
        do {
            let options = try ExtensionStartOptions.decode(messageData)
            try await runOnServiceQueue { [self] in
                try applyStartOptions(options)
                try persistStartOptions(options)
                try reloadServiceLocked()
            }
            return nil
        } catch {
            return error.localizedDescription.data(using: .utf8)
        }
    }

    override open func sleep() async {
        if let commandServer {
            commandServer.pause()
        }
    }

    override open func wake() {
        if let commandServer {
            commandServer.wake()
        }
        #if os(iOS) || os(tvOS)
            profileUpdater?.check()
        #endif
    }
}
