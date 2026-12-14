#if !os(tvOS)
    import Foundation
    import NIOCore
    import NIOHTTP1
    import NIOHTTP2
    import NIOPosix
    import NIOSSL
    import NIOTLS

    /// In-process, single-EventLoop HTTP/1.1 + HTTP/2 (including gRPC) MITM proxy server for sing-box-for-apple.
    ///
    /// Architecture:
    /// 1. Listens on `127.0.0.1:<ephemeralPort>` accepting `HTTP CONNECT host:port` from sing-box's `__sba_mitm_out`.
    /// 2. Sniffs the first byte after `200 Connection Established`:
    ///    - `0x16` (TLS ClientHello) + MITM target match -> dynamic leaf cert via `DynamicCertificateAuthority`
    ///      + `NIOSSLServerHandler` (ALPN `h2`, `http/1.1`) + `ApplicationProtocolNegotiationHandler`
    ///      -> HTTP/2 multiplexed stream pipeline (with gRPC + trailers) or HTTP/1.1 rewrite/script pipeline.
    ///    - Plain HTTP method prefix -> HTTP/1.1 rewrite/script pipeline directly.
    ///    - Non-HTTP or non-MITM host -> transparent raw TCP tunnel to upstream SOCKS5 (never breaks non-HTTP traffic).
    /// 3. Forwards upstream via sing-box's internal `__sba_mitm_upstream_in` SOCKS5 inbound (`ATYP=DOMAIN`), preserving all user sing-box routing rules with zero loops.
    /// Thread-safe runtime statistics for live MITM status reporting.
    public final class MITMStatsCounter: @unchecked Sendable {
        private let lock = NSLock()
        private var _interceptedRequests = 0
        private var _rewrittenOrBlocked = 0
        private var _appRecords: [String: AdBlockAppRecord] = [:]
        private var _hostDiagnostics: [String: MITMHostDiagnostic] = [:]

        public init() {}

        public func recordInterceptedRequest() {
            lock.lock()
            _interceptedRequests += 1
            lock.unlock()
        }

        public func recordHostDiagnostic(host: String, status: String) {
            let key = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !key.isEmpty else { return }
            let now = Date()
            lock.lock()
            if var existing = _hostDiagnostics[key] {
                existing.hitCount += 1
                existing.lastSeenAt = now
                // Keep stronger status ("rewritten" / "h2Bypass" / "tlsPinBypass") over passive "passthrough"
                if status != "passthrough" || existing.status == "passthrough" {
                    existing.status = status
                }
                _hostDiagnostics[key] = existing
            } else {
                _hostDiagnostics[key] = MITMHostDiagnostic(host: key, status: status, hitCount: 1, lastSeenAt: now)
                if _hostDiagnostics.count > 40,
                   let oldestKey = _hostDiagnostics.min(by: { $0.value.lastSeenAt < $1.value.lastSeenAt })?.key
                {
                    _hostDiagnostics.removeValue(forKey: oldestKey)
                }
            }
            lock.unlock()
        }

        public func recordRewrittenOrBlocked(
            appName: String,
            host: String,
            url: String,
            action: String
        ) {
            let now = Date()
            let event = AdBlockHitEvent(
                timestamp: now,
                host: host,
                url: String(url.prefix(240)),
                action: action
            )
            lock.lock()
            _rewrittenOrBlocked += 1
            let hostKey = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !hostKey.isEmpty {
                if var diag = _hostDiagnostics[hostKey] {
                    diag.status = "rewritten"
                    diag.hitCount += 1
                    diag.lastSeenAt = now
                    _hostDiagnostics[hostKey] = diag
                } else {
                    _hostDiagnostics[hostKey] = MITMHostDiagnostic(host: hostKey, status: "rewritten", hitCount: 1, lastSeenAt: now)
                    if _hostDiagnostics.count > 40,
                       let oldestKey = _hostDiagnostics.min(by: { $0.value.lastSeenAt < $1.value.lastSeenAt })?.key
                    {
                        _hostDiagnostics.removeValue(forKey: oldestKey)
                    }
                }
            }
            if var existing = _appRecords[appName] {
                existing.hitCount += 1
                existing.lastHitAt = now
                existing.recentEvents.insert(event, at: 0)
                if existing.recentEvents.count > 20 {
                    existing.recentEvents.removeLast(existing.recentEvents.count - 20)
                }
                _appRecords[appName] = existing
            } else {
                _appRecords[appName] = AdBlockAppRecord(
                    appName: appName,
                    hitCount: 1,
                    lastHitAt: now,
                    recentEvents: [event]
                )
                if _appRecords.count > 100,
                   let oldestKey = _appRecords.min(by: { $0.value.lastHitAt < $1.value.lastHitAt })?.key
                {
                    _appRecords.removeValue(forKey: oldestKey)
                }
            }
            lock.unlock()
        }

        public func clearRecords() {
            lock.lock()
            _rewrittenOrBlocked = 0
            _appRecords.removeAll()
            _hostDiagnostics.removeAll()
            lock.unlock()
        }

        public func snapshot() -> (intercepted: Int, rewrittenOrBlocked: Int, appRecords: [AdBlockAppRecord], hostDiagnostics: [MITMHostDiagnostic]) {
            lock.lock()
            let records = _appRecords.values.sorted { $0.lastHitAt > $1.lastHitAt }
            let diagnostics = _hostDiagnostics.values.sorted { $0.lastSeenAt > $1.lastSeenAt }
            let intercepted = _interceptedRequests
            let rewritten = _rewrittenOrBlocked
            lock.unlock()
            return (intercepted, rewritten, records, diagnostics)
        }
    }

    final class UpstreamPortBox: @unchecked Sendable {
        private let lock = NSLock()
        private var port: Int

        init(_ port: Int) {
            self.port = port
        }

        func get() -> Int {
            lock.lock()
            defer { lock.unlock() }
            return port
        }

        func set(_ newPort: Int) {
            lock.lock()
            port = newPort
            lock.unlock()
        }
    }

    private final class SSLContextCache: @unchecked Sendable {
        private struct Entry {
            let context: NIOSSLContext
            let expiresAt: Date
        }

        private let lock = NSLock()
        private let maxEntries: Int
        private var entries: [String: Entry] = [:]
        private var lruOrder: [String] = []

        init(maxEntries: Int = 128) {
            self.maxEntries = max(4, maxEntries)
        }

        func clear() {
            lock.lock()
            entries.removeAll(keepingCapacity: false)
            lruOrder.removeAll(keepingCapacity: false)
            lock.unlock()
        }

        func evictHalf() {
            lock.lock()
            let evictCount = lruOrder.count / 2
            if evictCount > 0 {
                for _ in 0 ..< evictCount {
                    let evicted = lruOrder.removeFirst()
                    entries.removeValue(forKey: evicted)
                }
            }
            lock.unlock()
        }

        func context(for host: String, using ca: DynamicCertificateAuthority) throws -> NIOSSLContext {
            let key = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let now = Date()

            lock.lock()
            if let existing = entries[key], existing.expiresAt > now.addingTimeInterval(3600) {
                if let idx = lruOrder.firstIndex(of: key) {
                    lruOrder.remove(at: idx)
                    lruOrder.append(key)
                }
                lock.unlock()
                return existing.context
            }
            lock.unlock()

            let leaf = try ca.identity(for: key)
            let leafCert = try NIOSSLCertificate(bytes: leaf.leafCertDER, format: .der)
            let caCert = try NIOSSLCertificate(bytes: leaf.caCertDER, format: .der)
            let leafKey = try NIOSSLPrivateKey(bytes: leaf.leafPrivateKeyPKCS8DER, format: .der)

            var tlsConfig = TLSConfiguration.makeServerConfiguration(
                certificateChain: [.certificate(leafCert), .certificate(caCert)],
                privateKey: .privateKey(leafKey)
            )
            // Offer both HTTP/2 and HTTP/1.1 via ALPN so gRPC/H2-only clients (e.g. Bilibili, YouTube)
            // and standard HTTPS clients are cleanly decrypted and routed by negotiated protocol.
            tlsConfig.applicationProtocols = ["h2", "http/1.1"]

            let sslContext = try NIOSSLContext(configuration: tlsConfig)
            let expiresAt = now.addingTimeInterval(360 * 86400)

            lock.lock()
            entries[key] = Entry(context: sslContext, expiresAt: expiresAt)
            lruOrder.removeAll { $0 == key }
            lruOrder.append(key)
            while lruOrder.count > maxEntries {
                let evicted = lruOrder.removeFirst()
                entries.removeValue(forKey: evicted)
            }
            lock.unlock()

            return sslContext
        }
    }

    final class ActiveMITMCounter: @unchecked Sendable {
        private let lock = NSLock()
        private var count: Int = 0
        private let limit: Int

        init(limit: Int) {
            self.limit = limit
        }

        func tryAcquire() -> Bool {
            lock.lock()
            defer { lock.unlock() }
            if limit > 0, count >= limit {
                return false
            }
            count += 1
            return true
        }

        func release() {
            lock.lock()
            if count > 0 {
                count -= 1
            }
            lock.unlock()
        }
    }

    /// Thread-safe temporary bypass list for hosts that repeatedly fail TLS cert validation (e.g. certificate pinning).
    final class TLSBypassCache: @unchecked Sendable {
        private let lock = NSLock()
        private let ttl: TimeInterval = 5 * 60
        private let alertWindow: TimeInterval = 30
        private let maxEntries = 128
        private var bypasses: [String: Date] = [:]
        private var recentAlerts: [String: (count: Int, firstAt: Date)] = [:]

        func shouldBypass(_ host: String) -> Bool {
            let key = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !key.isEmpty else { return false }
            let now = Date()
            lock.lock()
            defer { lock.unlock() }
            guard let expiry = bypasses[key] else { return false }
            if expiry > now {
                return true
            }
            bypasses.removeValue(forKey: key)
            return false
        }

        func recordSuccess(for host: String) {
            let key = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !key.isEmpty else { return }
            lock.lock()
            recentAlerts.removeValue(forKey: key)
            bypasses.removeValue(forKey: key)
            lock.unlock()
        }

        @discardableResult
        func recordFailure(for host: String) -> Bool {
            let key = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !key.isEmpty else { return false }
            let now = Date()
            lock.lock()
            defer { lock.unlock() }

            if let existing = recentAlerts[key], now.timeIntervalSince(existing.firstAt) <= alertWindow {
                let newCount = existing.count + 1
                recentAlerts[key] = (count: newCount, firstAt: existing.firstAt)
                if newCount >= 2 {
                    recentAlerts.removeValue(forKey: key)
                    bypasses[key] = now.addingTimeInterval(ttl)
                    if bypasses.count > maxEntries {
                        let expiredKeys = bypasses.filter { $0.value <= now }.map(\.key)
                        for k in expiredKeys { bypasses.removeValue(forKey: k) }
                        if bypasses.count > maxEntries, let oldest = bypasses.min(by: { $0.value < $1.value })?.key {
                            bypasses.removeValue(forKey: oldest)
                        }
                    }
                    return true
                }
                return false
            }

            recentAlerts[key] = (count: 1, firstAt: now)
            if recentAlerts.count > maxEntries {
                let stale = recentAlerts.filter { now.timeIntervalSince($0.value.firstAt) > alertWindow }.map(\.key)
                for k in stale { recentAlerts.removeValue(forKey: k) }
            }
            return false
        }
    }

    public final class MITMProxyServer: @unchecked Sendable {
        private let eventLoopGroup: MultiThreadedEventLoopGroup
        // Serial worker queue prevents piling up concurrent GCD threads (512KB stack each)
        // all blocked waiting on ScriptRuntime's serial executionQueue.
        private let scriptDispatchQueue = DispatchQueue(label: "io.nekohasekai.sfa.mitm.script-worker", qos: .userInitiated)
        private var serverChannel: Channel?
        private let ca: DynamicCertificateAuthority
        #if os(iOS)
            private let sslContextCache = SSLContextCache(maxEntries: 8)
            static let clientIdleTimeout: TimeAmount = .seconds(45)
            static let upstreamReadTimeout: TimeAmount = .seconds(30)
        #else
            private let sslContextCache = SSLContextCache(maxEntries: 128)
            static let clientIdleTimeout: TimeAmount = .seconds(120)
            static let upstreamReadTimeout: TimeAmount = .seconds(60)
        #endif
        private let tlsBypassCache = TLSBypassCache()
        #if os(iOS)
            private let activeMITMCounter = ActiveMITMCounter(limit: 8)
        #else
            private let activeMITMCounter = ActiveMITMCounter(limit: 0)
        #endif
        private var memoryPressureSource: DispatchSourceMemoryPressure?
        private let upstreamSSLContext: NIOSSLContext
        private let upstreamH2SSLContext: NIOSSLContext
        private let rewriteEngine: RewriteEngine
        private let scriptRuntime: ScriptRuntime
        private let stats = MITMStatsCounter()
        private let upstreamPortBox: UpstreamPortBox
        private let logHandler: ((String) -> Void)?

        public private(set) var listenPort: Int = 0

        public func statsSnapshot() -> (intercepted: Int, rewrittenOrBlocked: Int, appRecords: [AdBlockAppRecord], hostDiagnostics: [MITMHostDiagnostic]) {
            stats.snapshot()
        }

        public func clearStatsRecords() {
            stats.clearRecords()
        }

        public func setUpstreamSocksPort(_ port: Int) {
            upstreamPortBox.set(port)
        }

        public init(
            bundle: ModuleRuntimeBundle,
            upstreamSocksPort: Int = 0,
            workingPath: String? = nil,
            logHandler: ((String) -> Void)? = nil
        ) throws {
            guard let credentials = bundle.caCredentials else {
                throw NSError(domain: "MITMProxyServer", code: -1, userInfo: [
                    NSLocalizedDescriptionKey: "Missing MITM Root CA credentials",
                ])
            }
            let portBox = UpstreamPortBox(upstreamSocksPort)
            upstreamPortBox = portBox
            #if os(iOS)
                ca = try DynamicCertificateAuthority(credentials: credentials, maxCacheSize: 16)
            #else
                ca = try DynamicCertificateAuthority(credentials: credentials, maxCacheSize: 128)
            #endif
            var upstreamTLS = TLSConfiguration.makeClientConfiguration()
            upstreamTLS.applicationProtocols = ["http/1.1"]
            upstreamSSLContext = try NIOSSLContext(configuration: upstreamTLS)
            var upstreamH2TLS = TLSConfiguration.makeClientConfiguration()
            upstreamH2TLS.applicationProtocols = ["h2", "http/1.1"]
            upstreamH2SSLContext = try NIOSSLContext(configuration: upstreamH2TLS)
            rewriteEngine = RewriteEngine(bundle: bundle)
            scriptRuntime = ScriptRuntime(
                workingPath: workingPath,
                upstreamProxyPortProvider: {
                    let port = portBox.get()
                    return port > 0 ? port : nil
                },
                logHandler: logHandler
            )
            self.logHandler = logHandler
            // Single event-loop thread keeps memory footprint tiny inside iOS NEPacketTunnelProvider.
            eventLoopGroup = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        }

        public func start() throws -> Int {
            let ca = self.ca
            let sslContextCache = self.sslContextCache
            let tlsBypassCache = self.tlsBypassCache
            let activeMITMCounter = self.activeMITMCounter
            let upstreamSSLContext = self.upstreamSSLContext
            let upstreamH2SSLContext = self.upstreamH2SSLContext
            let rewriteEngine = self.rewriteEngine
            let scriptRuntime = self.scriptRuntime
            let scriptDispatchQueue = self.scriptDispatchQueue
            let stats = self.stats
            let upstreamPortBox = self.upstreamPortBox
            let logHandler = self.logHandler

            if memoryPressureSource == nil {
                let source = DispatchSource.makeMemoryPressureSource(
                    eventMask: [.warning, .critical],
                    queue: DispatchQueue.global(qos: .utility)
                )
                source.setEventHandler { [weak source, weak sslContextCache, weak ca, weak rewriteEngine, weak scriptRuntime] in
                    guard let data = source?.data else { return }
                    if data.contains(.critical) {
                        sslContextCache?.clear()
                        ca?.clearCache()
                        rewriteEngine?.clearCaches()
                        scriptRuntime?.handleMemoryPressure(critical: true)
                    } else if data.contains(.warning) {
                        sslContextCache?.evictHalf()
                        scriptRuntime?.handleMemoryPressure(critical: false)
                    }
                }
                source.resume()
                memoryPressureSource = source
            }

            let clientIdleTimeout = Self.clientIdleTimeout
            let bootstrap = ServerBootstrap(group: eventLoopGroup)
                .serverChannelOption(ChannelOptions.backlog, value: 128)
                .serverChannelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
                .childChannelInitializer { channel in
                    channel.pipeline.addHandlers([
                        IdleStateHandler(allTimeout: clientIdleTimeout),
                        MITMConnectHandshakeHandler(
                            ca: ca,
                            sslContextCache: sslContextCache,
                            tlsBypassCache: tlsBypassCache,
                            activeMITMCounter: activeMITMCounter,
                            upstreamSSLContext: upstreamSSLContext,
                            upstreamH2SSLContext: upstreamH2SSLContext,
                            rewriteEngine: rewriteEngine,
                            scriptRuntime: scriptRuntime,
                            scriptDispatchQueue: scriptDispatchQueue,
                            stats: stats,
                            upstreamPortBox: upstreamPortBox,
                            logHandler: logHandler
                        ),
                    ])
                }
                .childChannelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
                .childChannelOption(ChannelOptions.maxMessagesPerRead, value: 16)

            let channel = try bootstrap.bind(host: "127.0.0.1", port: 0).wait()
            guard let boundPort = channel.localAddress?.port, boundPort > 0 else {
                try? channel.close().wait()
                throw NSError(domain: "MITMProxyServer", code: -2, userInfo: [
                    NSLocalizedDescriptionKey: "Failed to resolve bound MITM loopback port",
                ])
            }
            serverChannel = channel
            listenPort = boundPort
            return boundPort
        }

        public func stop() {
            memoryPressureSource?.cancel()
            memoryPressureSource = nil
            if let ch = serverChannel {
                serverChannel = nil
                try? ch.close().wait()
            }
            try? eventLoopGroup.syncShutdownGracefully()
            sslContextCache.clear()
            ca.clearCache()
            rewriteEngine.clearCaches()
            scriptRuntime.releaseVirtualMachineNow()
            listenPort = 0
        }

        /// Reserves and releases an ephemeral loopback TCP port so sing-box's internal SOCKS5 inbound never collides.
        public static func allocateFreeLoopbackPort(excluding excludedPort: Int = 0) throws -> Int {
            for _ in 0 ..< 16 {
                let candidate = try bindAndReleaseEphemeralLoopbackPort()
                if candidate != excludedPort {
                    return candidate
                }
            }
            throw NSError(domain: "MITMProxyServer", code: -3, userInfo: [
                NSLocalizedDescriptionKey: "Unable to allocate a distinct loopback port",
            ])
        }

        private static func bindAndReleaseEphemeralLoopbackPort() throws -> Int {
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else {
                throw NSError(domain: "MITMProxyServer", code: Int(errno), userInfo: [
                    NSLocalizedDescriptionKey: "socket() failed allocating loopback port",
                ])
            }
            defer { close(fd) }

            var reuse: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))

            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = 0
            addr.sin_addr.s_addr = inet_addr("127.0.0.1")

            let bindRes = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            guard bindRes == 0 else {
                throw NSError(domain: "MITMProxyServer", code: Int(errno), userInfo: [
                    NSLocalizedDescriptionKey: "bind() failed allocating loopback port",
                ])
            }

            var boundAddr = sockaddr_in()
            var len = socklen_t(MemoryLayout<sockaddr_in>.size)
            let nameRes = withUnsafeMutablePointer(to: &boundAddr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    getsockname(fd, $0, &len)
                }
            }
            guard nameRes == 0 else {
                throw NSError(domain: "MITMProxyServer", code: Int(errno), userInfo: [
                    NSLocalizedDescriptionKey: "getsockname() failed allocating loopback port",
                ])
            }

            return Int(UInt16(bigEndian: boundAddr.sin_port))
        }
    }

    // MARK: - Stage 1: HTTP CONNECT Handshake + Protocol Sniffer

    private final class MITMConnectHandshakeHandler: ChannelInboundHandler, RemovableChannelHandler {
        typealias InboundIn = ByteBuffer
        typealias InboundOut = ByteBuffer
        typealias OutboundOut = ByteBuffer

        private enum State {
            case awaitingConnect
            case awaitingFirstPayload(host: String, port: Int)
            case upgraded
        }

        private let ca: DynamicCertificateAuthority
        private let sslContextCache: SSLContextCache
        private let tlsBypassCache: TLSBypassCache
        private let activeMITMCounter: ActiveMITMCounter
        private let upstreamSSLContext: NIOSSLContext
        private let upstreamH2SSLContext: NIOSSLContext
        private let rewriteEngine: RewriteEngine
        private let scriptRuntime: ScriptRuntime
        private let scriptDispatchQueue: DispatchQueue
        private let stats: MITMStatsCounter
        private let upstreamPortBox: UpstreamPortBox
        private let logHandler: ((String) -> Void)?

        private var state: State = .awaitingConnect
        private var headerBuffer = Data()
        private var payloadBuffer: ByteBuffer?

        init(
            ca: DynamicCertificateAuthority,
            sslContextCache: SSLContextCache,
            tlsBypassCache: TLSBypassCache,
            activeMITMCounter: ActiveMITMCounter,
            upstreamSSLContext: NIOSSLContext,
            upstreamH2SSLContext: NIOSSLContext,
            rewriteEngine: RewriteEngine,
            scriptRuntime: ScriptRuntime,
            scriptDispatchQueue: DispatchQueue,
            stats: MITMStatsCounter,
            upstreamPortBox: UpstreamPortBox,
            logHandler: ((String) -> Void)?
        ) {
            self.ca = ca
            self.sslContextCache = sslContextCache
            self.tlsBypassCache = tlsBypassCache
            self.activeMITMCounter = activeMITMCounter
            self.upstreamSSLContext = upstreamSSLContext
            self.upstreamH2SSLContext = upstreamH2SSLContext
            self.rewriteEngine = rewriteEngine
            self.scriptRuntime = scriptRuntime
            self.scriptDispatchQueue = scriptDispatchQueue
            self.stats = stats
            self.upstreamPortBox = upstreamPortBox
            self.logHandler = logHandler
        }

        func channelRead(context: ChannelHandlerContext, data: NIOAny) {
            var buf = unwrapInboundIn(data)
            switch state {
            case .awaitingConnect:
                guard let bytes = buf.readBytes(length: buf.readableBytes) else { return }
                headerBuffer.append(contentsOf: bytes)
                if headerBuffer.count > 16384 {
                    context.close(promise: nil)
                    return
                }
                let marker = Data([0x0D, 0x0A, 0x0D, 0x0A])
                guard let range = headerBuffer.range(of: marker) else { return }

                let headData = headerBuffer.subdata(in: 0 ..< range.lowerBound)
                let trailing = headerBuffer.subdata(in: range.upperBound ..< headerBuffer.count)
                headerBuffer.removeAll(keepingCapacity: false)

                guard let headStr = String(data: headData, encoding: .utf8),
                      let (host, port) = parseConnectTarget(headStr)
                else {
                    context.close(promise: nil)
                    return
                }

                let okResponse = "HTTP/1.1 200 Connection Established\r\n\r\n"
                var out = context.channel.allocator.buffer(capacity: okResponse.utf8.count)
                out.writeString(okResponse)
                context.writeAndFlush(wrapOutboundOut(out), promise: nil)

                state = .awaitingFirstPayload(host: host, port: port)
                if !trailing.isEmpty {
                    var remBuf = context.channel.allocator.buffer(capacity: trailing.count)
                    remBuf.writeBytes(trailing)
                    handleFirstPayload(context: context, host: host, port: port, firstChunk: remBuf)
                }

            case let .awaitingFirstPayload(host, port):
                handleFirstPayload(context: context, host: host, port: port, firstChunk: buf)

            case .upgraded:
                context.fireChannelRead(data)
            }
        }

        func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
            if event is IdleStateHandler.IdleStateEvent {
                headerBuffer.removeAll(keepingCapacity: false)
                payloadBuffer = nil
                context.close(promise: nil)
                return
            }
            context.fireUserInboundEventTriggered(event)
        }

        func errorCaught(context: ChannelHandlerContext, error _: Error) {
            headerBuffer.removeAll(keepingCapacity: false)
            payloadBuffer = nil
            context.close(promise: nil)
        }

        private func parseConnectTarget(_ head: String) -> (String, Int)? {
            guard let firstLine = head.components(separatedBy: "\r\n").first else { return nil }
            let parts = firstLine.split(separator: " ")
            guard parts.count >= 2, parts[0].uppercased() == "CONNECT" else { return nil }
            let authority = String(parts[1])
            // Handle IPv6 `[::1]:443` or `host:443`
            if authority.hasPrefix("["), let closeBracket = authority.firstIndex(of: "]") {
                let host = String(authority[authority.index(after: authority.startIndex) ..< closeBracket])
                let after = authority[authority.index(after: closeBracket)...]
                let port = after.hasPrefix(":") ? (Int(after.dropFirst()) ?? 443) : 443
                return (host, port)
            }
            if let colon = authority.lastIndex(of: ":"), let port = Int(authority[authority.index(after: colon)...]) {
                let host = String(authority[..<colon])
                return (host, port)
            }
            return (authority, 443)
        }

        private func handleFirstPayload(
            context: ChannelHandlerContext,
            host: String,
            port: Int,
            firstChunk: ByteBuffer
        ) {
            var workingChunk: ByteBuffer
            if var existing = payloadBuffer {
                var incoming = firstChunk
                existing.writeBuffer(&incoming)
                workingChunk = existing
            } else {
                workingChunk = firstChunk
            }

            guard workingChunk.readableBytes > 0,
                  let firstByte = workingChunk.getBytes(at: workingChunk.readerIndex, length: 1)?.first
            else {
                return
            }

            // If TLS ClientHello arrives split across TCP segments, buffer until full record (or 16 KB cap) before SNI inspection.
            if firstByte == 0x16 {
                let neededBytes: Int
                if workingChunk.readableBytes >= 5,
                   let lenBytes = workingChunk.getBytes(at: workingChunk.readerIndex + 3, length: 2)
                {
                    let recordLen = (Int(lenBytes[0]) << 8) | Int(lenBytes[1])
                    neededBytes = min(5 + recordLen, 16384)
                } else {
                    neededBytes = 5
                }
                if workingChunk.readableBytes < neededBytes && workingChunk.readableBytes < 16384 {
                    payloadBuffer = workingChunk
                    return
                }
            }
            payloadBuffer = nil

            state = .upgraded
            let pipeline = context.pipeline

            // sing-box dials __sba_mitm_out with the resolved IP in HTTP CONNECT; extract real domain from TLS SNI / HTTP Host.
            let effectiveHost: String
            if firstByte == 0x16 {
                let hello = extractTLSClientHelloInfo(from: workingChunk)
                effectiveHost = hello.sni ?? host
            } else if looksLikePlainHTTP(workingChunk) {
                effectiveHost = extractHTTPHost(from: workingChunk) ?? host
            } else {
                effectiveHost = host
            }

            let targetMatched = rewriteEngine.isMITMTarget(host: effectiveHost)
            let tlsPinBypassed = tlsBypassCache.shouldBypass(effectiveHost)
            if tlsPinBypassed && targetMatched {
                stats.recordHostDiagnostic(host: effectiveHost, status: "tlsPinBypass")
            }
            let shouldMITM = targetMatched && !tlsPinBypassed

            // TLS ClientHello starts with record content-type 0x16
            if firstByte == 0x16, shouldMITM {
                if activeMITMCounter.tryAcquire() {
                    do {
                        let sslContext = try sslContextCache.context(for: effectiveHost, using: ca)
                        let sslHandler = NIOSSLServerHandler(context: sslContext)
                        let tlsGuard = MITMTLSConnectionGuardHandler(
                            targetHost: effectiveHost,
                            tlsBypassCache: tlsBypassCache,
                            activeMITMCounter: activeMITMCounter,
                            stats: stats,
                            logHandler: logHandler
                        )

                        let tlsBypassCache = self.tlsBypassCache
                        let upstreamSSLContext = self.upstreamSSLContext
                        let upstreamH2SSLContext = self.upstreamH2SSLContext
                        let rewriteEngine = self.rewriteEngine
                        let scriptRuntime = self.scriptRuntime
                        let scriptDispatchQueue = self.scriptDispatchQueue
                        let stats = self.stats
                        let upstreamPortBox = self.upstreamPortBox
                        let logHandler = self.logHandler

                        let alpnHandler = ApplicationProtocolNegotiationHandler { result, channel in
                            switch result {
                            case .negotiated("h2"):
                                return configureMITMHTTP2ServerPipeline(
                                    on: channel,
                                    targetHost: effectiveHost,
                                    targetPort: port,
                                    tlsGuard: tlsGuard,
                                    upstreamH2SSLContext: upstreamH2SSLContext,
                                    upstreamH1SSLContext: upstreamSSLContext,
                                    rewriteEngine: rewriteEngine,
                                    scriptRuntime: scriptRuntime,
                                    scriptDispatchQueue: scriptDispatchQueue,
                                    stats: stats,
                                    upstreamPortBox: upstreamPortBox,
                                    logHandler: logHandler
                                )

                            case .negotiated("http/1.1"), .fallback:
                                let exchangeHandler = MITMHTTPExchangeHandler(
                                    targetHost: effectiveHost,
                                    targetPort: port,
                                    isTLS: true,
                                    tlsGuard: tlsGuard,
                                    tlsBypassCache: tlsBypassCache,
                                    activeMITMCounter: nil,
                                    upstreamSSLContext: upstreamSSLContext,
                                    rewriteEngine: rewriteEngine,
                                    scriptRuntime: scriptRuntime,
                                    scriptDispatchQueue: scriptDispatchQueue,
                                    stats: stats,
                                    upstreamPortBox: upstreamPortBox,
                                    logHandler: logHandler
                                )
                                do {
                                    try channel.pipeline.syncOperations.addHandlers([
                                        ByteToMessageHandler(HTTPRequestDecoder(leftOverBytesStrategy: .forwardBytes)),
                                        HTTPResponseEncoder(),
                                        exchangeHandler,
                                    ])
                                    return channel.eventLoop.makeSucceededFuture(())
                                } catch {
                                    return channel.eventLoop.makeFailedFuture(error)
                                }

                            case .negotiated:
                                return channel.close()
                            }
                        }

                        try pipeline.syncOperations.addHandlers([
                            sslHandler,
                            tlsGuard,
                            alpnHandler,
                        ])
                        context.fireChannelRead(wrapInboundOut(workingChunk))
                        _ = pipeline.removeHandler(self)
                        return
                    } catch {
                        activeMITMCounter.release()
                        logHandler?("(mitm) cert/TLS init failed for \(effectiveHost): \(error), falling back to raw tunnel")
                    }
                } else {
                    stats.recordHostDiagnostic(host: effectiveHost, status: "passthrough")
                }
            }

            // Plain HTTP detection
            if shouldMITM && looksLikePlainHTTP(workingChunk) {
                let exchangeHandler = MITMHTTPExchangeHandler(
                    targetHost: effectiveHost,
                    targetPort: port,
                    isTLS: false,
                    tlsGuard: nil,
                    tlsBypassCache: tlsBypassCache,
                    activeMITMCounter: nil,
                    upstreamSSLContext: upstreamSSLContext,
                    rewriteEngine: rewriteEngine,
                    scriptRuntime: scriptRuntime,
                    scriptDispatchQueue: scriptDispatchQueue,
                    stats: stats,
                    upstreamPortBox: upstreamPortBox,
                    logHandler: logHandler
                )
                do {
                    try pipeline.syncOperations.addHandlers([
                        ByteToMessageHandler(HTTPRequestDecoder(leftOverBytesStrategy: .forwardBytes)),
                        HTTPResponseEncoder(),
                        exchangeHandler,
                    ])
                    context.fireChannelRead(wrapInboundOut(workingChunk))
                    _ = pipeline.removeHandler(self)
                } catch {
                    context.close(promise: nil)
                }
                return
            }

            // Fallback: transparent raw TCP tunnel to upstream SOCKS5 (zero decryption, zero breakage)
            let rawTunnel = RawSOCKSTunnelHandler(
                targetHost: effectiveHost,
                targetPort: port,
                upstreamPortBox: upstreamPortBox,
                initialData: workingChunk
            )
            do {
                try pipeline.syncOperations.addHandler(rawTunnel)
                _ = pipeline.removeHandler(self)
            } catch {
                context.close(promise: nil)
            }
        }

        private func extractTLSClientHelloInfo(from buf: ByteBuffer) -> (sni: String?, alpnProtocols: [String]) {
            let count = min(buf.readableBytes, 16384)
            guard count >= 43, let bytes = buf.getBytes(at: buf.readerIndex, length: count) else {
                return (nil, [])
            }
            guard bytes[0] == 0x16, bytes[5] == 0x01 else { return (nil, []) }

            var pos = 43
            guard pos < count else { return (nil, []) }
            let sessionIDLen = Int(bytes[pos])
            pos += 1 + sessionIDLen

            guard pos + 2 <= count else { return (nil, []) }
            let cipherSuitesLen = (Int(bytes[pos]) << 8) | Int(bytes[pos + 1])
            pos += 2 + cipherSuitesLen

            guard pos + 1 <= count else { return (nil, []) }
            let compMethodsLen = Int(bytes[pos])
            pos += 1 + compMethodsLen

            guard pos + 2 <= count else { return (nil, []) }
            let extsLen = (Int(bytes[pos]) << 8) | Int(bytes[pos + 1])
            pos += 2
            let extsEnd = min(count, pos + extsLen)

            var extractedSNI: String?
            var alpnProtocols: [String] = []

            while pos + 4 <= extsEnd {
                let extType = (UInt16(bytes[pos]) << 8) | UInt16(bytes[pos + 1])
                let extLen = (Int(bytes[pos + 2]) << 8) | Int(bytes[pos + 3])
                pos += 4
                guard pos + extLen <= extsEnd else { break }

                if extType == 0x0000, extLen >= 2, extractedSNI == nil {
                    let listLen = (Int(bytes[pos]) << 8) | Int(bytes[pos + 1])
                    var sPos = pos + 2
                    let sEnd = min(pos + extLen, sPos + listLen)
                    while sPos + 3 <= sEnd {
                        let nameType = bytes[sPos]
                        let nameLen = (Int(bytes[sPos + 1]) << 8) | Int(bytes[sPos + 2])
                        sPos += 3
                        guard sPos + nameLen <= sEnd else { break }
                        if nameType == 0x00,
                           let sni = String(data: Data(bytes[sPos ..< sPos + nameLen]), encoding: .utf8)?
                               .trimmingCharacters(in: .whitespacesAndNewlines)
                               .lowercased(),
                           !sni.isEmpty
                        {
                            extractedSNI = sni
                            break
                        }
                        sPos += nameLen
                    }
                } else if extType == 0x0010, extLen >= 2 {
                    let listLen = (Int(bytes[pos]) << 8) | Int(bytes[pos + 1])
                    var aPos = pos + 2
                    let aEnd = min(pos + extLen, aPos + listLen)
                    while aPos < aEnd {
                        let protoLen = Int(bytes[aPos])
                        aPos += 1
                        guard protoLen > 0, aPos + protoLen <= aEnd else { break }
                        if let proto = String(data: Data(bytes[aPos ..< aPos + protoLen]), encoding: .utf8)?
                            .trimmingCharacters(in: .whitespacesAndNewlines)
                            .lowercased(),
                            !proto.isEmpty
                        {
                            alpnProtocols.append(proto)
                        }
                        aPos += protoLen
                    }
                }
                pos += extLen
            }
            return (extractedSNI, alpnProtocols)
        }

        private func extractHTTPHost(from buf: ByteBuffer) -> String? {
            let sampleLen = min(buf.readableBytes, 4096)
            guard let text = buf.getString(at: buf.readerIndex, length: sampleLen) else { return nil }
            for line in text.components(separatedBy: "\r\n") {
                if line.lowercased().hasPrefix("host:") {
                    var value = line.dropFirst(5).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    if value.hasPrefix("["), let close = value.firstIndex(of: "]") {
                        value = String(value[value.index(after: value.startIndex) ..< close])
                    } else if let colon = value.lastIndex(of: ":") {
                        value = String(value[..<colon])
                    }
                    return value.isEmpty ? nil : value
                }
            }
            return nil
        }

        private func looksLikePlainHTTP(_ buf: ByteBuffer) -> Bool {
            let sampleLen = min(buf.readableBytes, 8)
            guard let str = buf.getString(at: buf.readerIndex, length: sampleLen) else { return false }
            let methods = ["GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "PATCH ", "OPTIONS "]
            return methods.contains { str.hasPrefix($0) }
        }
    }

    // MARK: - Stage 2: HTTP/1.1 MITM Exchange Handler (with Streaming Spillover Safety)

    private final class MITMHTTPExchangeHandler: ChannelInboundHandler {
        typealias InboundIn = HTTPServerRequestPart
        typealias OutboundOut = HTTPServerResponsePart

        private let targetHost: String
        private let targetPort: Int
        private let isTLS: Bool
        private weak var tlsGuard: MITMTLSConnectionGuardHandler?
        private let tlsBypassCache: TLSBypassCache
        private let activeMITMCounter: ActiveMITMCounter?
        private let upstreamSSLContext: NIOSSLContext
        private let rewriteEngine: RewriteEngine
        private let scriptRuntime: ScriptRuntime
        private let scriptDispatchQueue: DispatchQueue
        private let stats: MITMStatsCounter
        private let upstreamPortBox: UpstreamPortBox
        private let logHandler: ((String) -> Void)?

        private var didReceiveAnyHTTPRequest = false
        private var recordedTLSFailure = false
        private var releasedActiveSlot = false
        private var currentHead: HTTPRequestHead?
        private var currentURL: String = ""
        private var requestBodyBuffer = Data()
        private var bufferingRequestBody = false
        private var isStreamingRequest = false
        private var streamingUpstreamChannel: Channel?
        private var pendingStreamParts: [HTTPClientRequestPart] = []
        private var upstreamConnectFailed = false

        init(
            targetHost: String,
            targetPort: Int,
            isTLS: Bool,
            tlsGuard: MITMTLSConnectionGuardHandler?,
            tlsBypassCache: TLSBypassCache,
            activeMITMCounter: ActiveMITMCounter?,
            upstreamSSLContext: NIOSSLContext,
            rewriteEngine: RewriteEngine,
            scriptRuntime: ScriptRuntime,
            scriptDispatchQueue: DispatchQueue,
            stats: MITMStatsCounter,
            upstreamPortBox: UpstreamPortBox,
            logHandler: ((String) -> Void)?
        ) {
            self.targetHost = targetHost
            self.targetPort = targetPort
            self.isTLS = isTLS
            self.tlsGuard = tlsGuard
            self.tlsBypassCache = tlsBypassCache
            self.activeMITMCounter = activeMITMCounter
            self.upstreamSSLContext = upstreamSSLContext
            self.rewriteEngine = rewriteEngine
            self.scriptRuntime = scriptRuntime
            self.scriptDispatchQueue = scriptDispatchQueue
            self.stats = stats
            self.upstreamPortBox = upstreamPortBox
            self.logHandler = logHandler
        }

        deinit {
            releaseActiveSlotIfNeeded()
        }

        private func releaseActiveSlotIfNeeded() {
            guard !releasedActiveSlot, let counter = activeMITMCounter else { return }
            releasedActiveSlot = true
            counter.release()
        }

        func channelRead(context: ChannelHandlerContext, data: NIOAny) {
            let part = unwrapInboundIn(data)
            switch part {
            case let .head(head):
                if isTLS && !didReceiveAnyHTTPRequest {
                    if let tlsGuard {
                        tlsGuard.markApplicationRequestReceived()
                    } else {
                        tlsBypassCache.recordSuccess(for: targetHost)
                    }
                }
                didReceiveAnyHTTPRequest = true
                currentHead = head
                requestBodyBuffer.removeAll(keepingCapacity: false)
                bufferingRequestBody = false
                isStreamingRequest = false
                streamingUpstreamChannel = nil
                pendingStreamParts.removeAll(keepingCapacity: false)
                upstreamConnectFailed = false

                let hostHeader = head.headers.first(name: "Host") ?? formatHostHeader(host: targetHost, port: targetPort, isTLS: isTLS)
                let scheme = isTLS ? "https" : "http"
                let uri = head.uri.hasPrefix("http://") || head.uri.hasPrefix("https://")
                    ? head.uri
                    : "\(scheme)://\(hostHeader)\(head.uri.hasPrefix("/") ? head.uri : "/\(head.uri)")"
                currentURL = uri

                let contentLen = head.headers.first(name: "Content-Length").flatMap { Int($0) } ?? 0
                if contentLen > rewriteEngine.bodyBufferLimit {
                    startStreamingUpstreamRequest(context: context, head: head, url: uri)
                } else {
                    bufferingRequestBody = contentLen > 0 || rewriteEngine.needsRequestBuffering(for: uri)
                        || head.headers.contains(name: "Transfer-Encoding")
                }

            case var .body(buf):
                if isStreamingRequest {
                    enqueueOrWriteStreamPart(.body(.byteBuffer(buf)))
                    return
                }
                guard bufferingRequestBody else { return }
                if requestBodyBuffer.count + buf.readableBytes > rewriteEngine.bodyBufferLimit {
                    if let head = currentHead {
                        startStreamingUpstreamRequest(context: context, head: head, url: currentURL)
                        if !requestBodyBuffer.isEmpty {
                            var spillBuf = context.channel.allocator.buffer(capacity: requestBodyBuffer.count)
                            spillBuf.writeBytes(requestBodyBuffer)
                            requestBodyBuffer.removeAll(keepingCapacity: false)
                            enqueueOrWriteStreamPart(.body(.byteBuffer(spillBuf)))
                        }
                        enqueueOrWriteStreamPart(.body(.byteBuffer(buf)))
                    }
                    return
                }
                if let bytes = buf.readBytes(length: buf.readableBytes) {
                    requestBodyBuffer.append(contentsOf: bytes)
                }

            case .end:
                if isStreamingRequest {
                    _ = context.channel.setOption(ChannelOptions.autoRead, value: false)
                    stats.recordInterceptedRequest()
                    enqueueOrWriteStreamPart(.end(nil))
                    currentHead = nil
                    return
                }
                guard let head = currentHead else { return }
                let capturedBody = requestBodyBuffer
                requestBodyBuffer.removeAll(keepingCapacity: false)
                currentHead = nil

                let headers = head.headers.map { MITMHTTPHeader(name: $0.name, value: $0.value) }
                let request = MITMHTTPRequest(
                    method: head.method.rawValue,
                    url: currentURL,
                    host: targetHost,
                    port: targetPort,
                    isTLS: isTLS,
                    path: head.uri,
                    headers: headers,
                    body: capturedBody
                )

                // Pause client reads while handling this HTTP/1.1 transaction so keep-alive stays strictly serialized.
                let keepAlive = head.isKeepAlive
                _ = context.channel.setOption(ChannelOptions.autoRead, value: false)
                processRequest(context: context, request: request, keepAlive: keepAlive)
            }
        }

        func errorCaught(context: ChannelHandlerContext, error: Error) {
            recordTLSHandshakeFailureIfNeeded(error: error)
            releaseActiveSlotIfNeeded()
            pendingStreamParts.removeAll(keepingCapacity: false)
            requestBodyBuffer.removeAll(keepingCapacity: false)
            streamingUpstreamChannel?.close(promise: nil)
            streamingUpstreamChannel = nil
            context.close(promise: nil)
        }

        func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
            if event is IdleStateHandler.IdleStateEvent {
                releaseActiveSlotIfNeeded()
                pendingStreamParts.removeAll(keepingCapacity: false)
                requestBodyBuffer.removeAll(keepingCapacity: false)
                streamingUpstreamChannel?.close(promise: nil)
                streamingUpstreamChannel = nil
                context.close(promise: nil)
                return
            }
            context.fireUserInboundEventTriggered(event)
        }

        func channelInactive(context _: ChannelHandlerContext) {
            releaseActiveSlotIfNeeded()
            pendingStreamParts.removeAll(keepingCapacity: false)
            requestBodyBuffer.removeAll(keepingCapacity: false)
            streamingUpstreamChannel?.close(promise: nil)
            streamingUpstreamChannel = nil
        }

        private func recordTLSHandshakeFailureIfNeeded(error: Error) {
            guard tlsGuard == nil, isTLS, !didReceiveAnyHTTPRequest, !recordedTLSFailure else { return }
            guard case let NIOSSLError.handshakeFailed(.sslError(stack)) = error,
                  !stack.contains(.eofDuringHandshake),
                  !stack.contains(.eofDuringAdditionalCertficiateChainValidation)
            else {
                return
            }
            let desc = String(describing: stack).lowercased()
            if desc.contains("close_notify") || desc.contains("user_canceled") {
                return
            }
            guard desc.contains("unknown_ca")
                || desc.contains("bad_certificate")
                || desc.contains("certificate_unknown")
                || desc.contains("certificate_revoked")
                || desc.contains("certificate_expired")
                || desc.contains("unsupported_certificate")
            else {
                return
            }
            recordedTLSFailure = true
            stats.recordHostDiagnostic(host: targetHost, status: "tlsPinBypass")
            if tlsBypassCache.recordFailure(for: targetHost) {
                logHandler?("(mitm) repeated TLS cert rejection for \(targetHost); auto-bypassing host for 5m")
            }
        }

        private func enqueueOrWriteStreamPart(_ part: HTTPClientRequestPart) {
            guard !upstreamConnectFailed else { return }
            if let ch = streamingUpstreamChannel {
                ch.write(part, promise: nil)
                if case .end = part {
                    ch.flush()
                }
            } else {
                pendingStreamParts.append(part)
            }
        }

        private func startStreamingUpstreamRequest(context: ChannelHandlerContext, head: HTTPRequestHead, url: String) {
            isStreamingRequest = true
            bufferingRequestBody = false

            var nioHeaders = HTTPHeaders()
            for h in head.headers {
                if h.name.lowercased() == "proxy-connection" { continue }
                nioHeaders.add(name: h.name, value: h.value)
            }
            if !nioHeaders.contains(name: "Host") {
                nioHeaders.add(name: "Host", value: formatHostHeader(host: targetHost, port: targetPort, isTLS: isTLS))
            }
            nioHeaders.replaceOrAdd(name: "Connection", value: "close")

            let outHead = HTTPRequestHead(
                version: .http1_1,
                method: head.method,
                uri: head.uri,
                headers: nioHeaders
            )
            pendingStreamParts.append(.head(outHead))

            let dummyReq = MITMHTTPRequest(
                method: head.method.rawValue,
                url: url,
                host: targetHost,
                port: targetPort,
                isTLS: isTLS,
                path: head.uri,
                headers: head.headers.map { MITMHTTPHeader(name: $0.name, value: $0.value) },
                body: Data()
            )
            let needsResBuffering = rewriteEngine.needsResponseBuffering(for: url)
            let needsBodyBuffer = needsResBuffering && (rewriteEngine.needsResponseBodyBuffering(for: url) || rewriteEngine.hasMatchingResponseScript(for: url))

            let eventLoop = context.eventLoop
            let clientChannel = context.channel
            let rewriteEngine = self.rewriteEngine
            let scriptRuntime = self.scriptRuntime

            let upstreamPort = upstreamPortBox.get()
            guard upstreamPort > 0 else {
                upstreamConnectFailed = true
                pendingStreamParts.removeAll(keepingCapacity: false)
                let errResp = MITMHTTPResponse(statusCode: 502, headers: [
                    MITMHTTPHeader(name: "Content-Length", value: "0"),
                ])
                if clientChannel.isActive {
                    writeResponse(errResp, to: context, keepAlive: false)
                }
                return
            }

            let bootstrap = ClientBootstrap(group: eventLoop)
                .connectTimeout(.seconds(15))
                .channelInitializer { [weak self] upstreamChannel in
                    upstreamChannel.pipeline.addHandler(
                        SOCKS5ClientHandshakeHandler(
                            targetHost: self?.targetHost ?? "",
                            targetPort: self?.targetPort ?? 443,
                            onConnected: { [weak self] in
                                guard let self, clientChannel.isActive else {
                                    upstreamChannel.close(promise: nil)
                                    return
                                }
                                var handlers: [ChannelHandler] = []
                                if self.isTLS {
                                    do {
                                        let sni = self.isIPAddress(self.targetHost) ? nil : self.targetHost
                                        let sslHandler = try NIOSSLClientHandler(context: self.upstreamSSLContext, serverHostname: sni)
                                        handlers.append(sslHandler)
                                    } catch {
                                        self.upstreamConnectFailed = true
                                        self.pendingStreamParts.removeAll(keepingCapacity: false)
                                        upstreamChannel.close(promise: nil)
                                        clientChannel.close(promise: nil)
                                        return
                                    }
                                }

                                let relayHandler = UpstreamHTTPResponseRelayHandler(
                                    clientChannel: clientChannel,
                                    request: dummyReq,
                                    needsResponseRewrite: needsResBuffering,
                                    needsResponseBodyBuffer: needsBodyBuffer,
                                    keepAlive: head.isKeepAlive,
                                    rewriteEngine: rewriteEngine,
                                    scriptRuntime: scriptRuntime,
                                    scriptDispatchQueue: self.scriptDispatchQueue,
                                    stats: self.stats
                                )
                                handlers.append(IdleStateHandler(readTimeout: MITMProxyServer.upstreamReadTimeout))
                                handlers.append(HTTPRequestEncoder())
                                handlers.append(ByteToMessageHandler(HTTPResponseDecoder(leftOverBytesStrategy: .dropBytes)))
                                handlers.append(relayHandler)

                                do {
                                    try upstreamChannel.pipeline.syncOperations.addHandlers(handlers)
                                    self.streamingUpstreamChannel = upstreamChannel
                                    for pending in self.pendingStreamParts {
                                        upstreamChannel.write(pending, promise: nil)
                                    }
                                    self.pendingStreamParts.removeAll(keepingCapacity: false)
                                    upstreamChannel.flush()
                                } catch {
                                    self.upstreamConnectFailed = true
                                    self.pendingStreamParts.removeAll(keepingCapacity: false)
                                    upstreamChannel.close(promise: nil)
                                    clientChannel.close(promise: nil)
                                }
                            },
                            onError: { [weak self] _ in
                                self?.upstreamConnectFailed = true
                                self?.pendingStreamParts.removeAll(keepingCapacity: false)
                                upstreamChannel.close(promise: nil)
                                clientChannel.close(promise: nil)
                            }
                        )
                    )
                }

            bootstrap.connect(host: "127.0.0.1", port: upstreamPort).whenFailure { [weak self] _ in
                self?.upstreamConnectFailed = true
                self?.pendingStreamParts.removeAll(keepingCapacity: false)
                let errResp = MITMHTTPResponse(statusCode: 502, headers: [
                    MITMHTTPHeader(name: "Content-Length", value: "0"),
                ])
                if clientChannel.isActive {
                    eventLoop.execute {
                        self?.writeResponse(errResp, to: context, keepAlive: false)
                    }
                }
            }
        }

        private func processRequest(
            context: ChannelHandlerContext,
            request: MITMHTTPRequest,
            keepAlive: Bool
        ) {
            stats.recordInterceptedRequest()
            let applyDecision: (MITMRequestDecision) -> Void = { [weak self] decision in
                guard let self, context.channel.isActive else { return }
                switch decision {
                case .closeConnection:
                    let appName = self.rewriteEngine.resolveAppName(forHost: request.host)
                    self.stats.recordRewrittenOrBlocked(
                        appName: appName,
                        host: request.host,
                        url: request.url,
                        action: "拦截"
                    )
                    context.close(promise: nil)

                case let .respond(response):
                    let appName = self.rewriteEngine.resolveAppName(forHost: request.host)
                    let actionLabel = response.statusCode == 200 ? "本地替换" : "拦截"
                    self.stats.recordRewrittenOrBlocked(
                        appName: appName,
                        host: request.host,
                        url: request.url,
                        action: actionLabel
                    )
                    self.writeResponse(response, to: context, keepAlive: keepAlive)

                case let .forward(forwardedReq, needsResBuffering):
                    if forwardedReq.url != request.url || forwardedReq.headers != request.headers || forwardedReq.body != request.body {
                        let appName = self.rewriteEngine.resolveAppName(forHost: request.host)
                        self.stats.recordRewrittenOrBlocked(
                            appName: appName,
                            host: request.host,
                            url: request.url,
                            action: "重写请求"
                        )
                    }
                    let needsBodyBuffer = needsResBuffering && (self.rewriteEngine.needsResponseBodyBuffering(for: forwardedReq.url) || self.rewriteEngine.hasMatchingResponseScript(for: forwardedReq.url))
                    self.forwardUpstream(
                        context: context,
                        request: forwardedReq,
                        needsResponseRewrite: needsResBuffering,
                        needsResponseBodyBuffer: needsBodyBuffer,
                        keepAlive: keepAlive
                    )
                }
            }

            // Offload JS execution off the single NIO EventLoop thread so concurrent connections never stall.
            if rewriteEngine.hasMatchingRequestScript(for: request.url) {
                let engine = rewriteEngine
                let runtime = scriptRuntime
                let loop = context.eventLoop
                scriptDispatchQueue.async {
                    let decision = engine.evaluateRequest(request, scriptRuntime: runtime)
                    loop.execute {
                        applyDecision(decision)
                    }
                }
            } else {
                let decision = rewriteEngine.evaluateRequest(request, scriptRuntime: nil)
                applyDecision(decision)
            }
        }

        private func writeResponse(_ response: MITMHTTPResponse, to context: ChannelHandlerContext, keepAlive: Bool) {
            var nioHeaders = HTTPHeaders()
            for h in response.headers {
                nioHeaders.add(name: h.name, value: h.value)
            }
            if !nioHeaders.contains(name: "Content-Length") {
                nioHeaders.add(name: "Content-Length", value: "\(response.body.count)")
            }
            nioHeaders.replaceOrAdd(name: "Connection", value: keepAlive ? "keep-alive" : "close")

            let head = HTTPResponseHead(
                version: .http1_1,
                status: HTTPResponseStatus(statusCode: response.statusCode, reasonPhrase: response.reasonPhrase),
                headers: nioHeaders
            )
            context.write(wrapOutboundOut(.head(head)), promise: nil)
            if !response.body.isEmpty {
                var buf = context.channel.allocator.buffer(capacity: response.body.count)
                buf.writeBytes(response.body)
                context.write(wrapOutboundOut(.body(.byteBuffer(buf))), promise: nil)
            }
            let ch = context.channel
            context.writeAndFlush(wrapOutboundOut(.end(nil))).whenComplete { _ in
                if keepAlive {
                    ch.eventLoop.execute {
                        guard ch.isActive else { return }
                        _ = ch.setOption(ChannelOptions.autoRead, value: true)
                        ch.read()
                    }
                } else {
                    ch.close(promise: nil)
                }
            }
        }

        private func forwardUpstream(
            context: ChannelHandlerContext,
            request: MITMHTTPRequest,
            needsResponseRewrite: Bool,
            needsResponseBodyBuffer: Bool,
            keepAlive: Bool
        ) {
            let eventLoop = context.eventLoop
            let clientChannel = context.channel
            let rewriteEngine = self.rewriteEngine
            let scriptRuntime = self.scriptRuntime

            let bootstrap = ClientBootstrap(group: eventLoop)
                .connectTimeout(.seconds(15))
                .channelInitializer { [weak self] upstreamChannel in
                    upstreamChannel.pipeline.addHandler(
                        SOCKS5ClientHandshakeHandler(
                            targetHost: request.host,
                            targetPort: request.port,
                            onConnected: { [weak self] in
                                guard let self else {
                                    upstreamChannel.close(promise: nil)
                                    return
                                }
                                var handlers: [ChannelHandler] = []
                                if request.isTLS {
                                    do {
                                        let sni = self.isIPAddress(request.host) ? nil : request.host
                                        let sslHandler = try NIOSSLClientHandler(context: self.upstreamSSLContext, serverHostname: sni)
                                        handlers.append(sslHandler)
                                    } catch {
                                        self.logHandler?("(mitm) upstream TLS init error: \(error)")
                                        upstreamChannel.close(promise: nil)
                                        clientChannel.close(promise: nil)
                                        return
                                    }
                                }

                                let relayHandler = UpstreamHTTPResponseRelayHandler(
                                    clientChannel: clientChannel,
                                    request: request,
                                    needsResponseRewrite: needsResponseRewrite,
                                    needsResponseBodyBuffer: needsResponseBodyBuffer,
                                    keepAlive: keepAlive,
                                    rewriteEngine: rewriteEngine,
                                    scriptRuntime: scriptRuntime,
                                    scriptDispatchQueue: self.scriptDispatchQueue,
                                    stats: self.stats
                                )

                                handlers.append(IdleStateHandler(readTimeout: MITMProxyServer.upstreamReadTimeout))
                                handlers.append(HTTPRequestEncoder())
                                handlers.append(ByteToMessageHandler(HTTPResponseDecoder(leftOverBytesStrategy: .dropBytes)))
                                handlers.append(relayHandler)

                                do {
                                    try upstreamChannel.pipeline.syncOperations.addHandlers(handlers)
                                    self.sendUpstreamHTTPRequest(request, on: upstreamChannel)
                                } catch {
                                    upstreamChannel.close(promise: nil)
                                    clientChannel.close(promise: nil)
                                }
                            },
                            onError: { _ in
                                upstreamChannel.close(promise: nil)
                                clientChannel.close(promise: nil)
                            }
                        )
                    )
                }

            let upstreamPort = upstreamPortBox.get()
            guard upstreamPort > 0 else {
                let errResp = MITMHTTPResponse(statusCode: 502, headers: [
                    MITMHTTPHeader(name: "Content-Length", value: "0"),
                ])
                if clientChannel.isActive {
                    context.eventLoop.execute {
                        self.writeResponse(errResp, to: context, keepAlive: false)
                    }
                }
                return
            }

            bootstrap.connect(host: "127.0.0.1", port: upstreamPort).whenFailure { _ in
                let errResp = MITMHTTPResponse(statusCode: 502, headers: [
                    MITMHTTPHeader(name: "Content-Length", value: "0"),
                ])
                if clientChannel.isActive {
                    context.eventLoop.execute {
                        self.writeResponse(errResp, to: context, keepAlive: false)
                    }
                }
            }
        }

        private func sendUpstreamHTTPRequest(_ request: MITMHTTPRequest, on channel: Channel) {
            var nioHeaders = HTTPHeaders()
            for h in request.headers {
                if h.name.lowercased() == "proxy-connection" { continue }
                nioHeaders.add(name: h.name, value: h.value)
            }
            if !nioHeaders.contains(name: "Host") {
                nioHeaders.add(name: "Host", value: formatHostHeader(host: request.host, port: request.port, isTLS: request.isTLS))
            }
            nioHeaders.replaceOrAdd(name: "Connection", value: "close")
            if !request.body.isEmpty {
                nioHeaders.remove(name: "Transfer-Encoding")
                nioHeaders.replaceOrAdd(name: "Content-Length", value: "\(request.body.count)")
            }

            let head = HTTPRequestHead(
                version: .http1_1,
                method: HTTPMethod(rawValue: request.method),
                uri: request.path,
                headers: nioHeaders
            )
            channel.write(HTTPClientRequestPart.head(head), promise: nil)
            if !request.body.isEmpty {
                var buf = channel.allocator.buffer(capacity: request.body.count)
                buf.writeBytes(request.body)
                channel.write(HTTPClientRequestPart.body(.byteBuffer(buf)), promise: nil)
            }
            channel.writeAndFlush(HTTPClientRequestPart.end(nil), promise: nil)
        }

        private func formatHostHeader(host: String, port: Int, isTLS: Bool) -> String {
            if (isTLS && port == 443) || (!isTLS && port == 80) {
                return host
            }
            return "\(host):\(port)"
        }

        private func isIPAddress(_ host: String) -> Bool {
            var a4 = in_addr()
            if host.withCString({ inet_pton(AF_INET, $0, &a4) }) == 1 { return true }
            var a6 = in6_addr()
            let clean = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            return clean.withCString({ inet_pton(AF_INET6, $0, &a6) }) == 1
        }
    }

    // MARK: - Upstream HTTP Response Relay (Zero-Buffering Fast Path + Bounded Rewrite Path)

    private final class UpstreamHTTPResponseRelayHandler: ChannelInboundHandler {
        typealias InboundIn = HTTPClientResponsePart

        private let clientChannel: Channel
        private let request: MITMHTTPRequest
        private let needsResponseRewrite: Bool
        private let needsResponseBodyBuffer: Bool
        private let keepAlive: Bool
        private let rewriteEngine: RewriteEngine
        private let scriptRuntime: ScriptRuntime
        private let scriptDispatchQueue: DispatchQueue
        private let stats: MITMStatsCounter

        private var responseHead: HTTPResponseHead?
        private var bodyBuffer = Data()
        private var isStreamingPassthrough = false
        private var effectiveKeepAlive = false
        private var didFinish = false

        init(
            clientChannel: Channel,
            request: MITMHTTPRequest,
            needsResponseRewrite: Bool,
            needsResponseBodyBuffer: Bool,
            keepAlive: Bool,
            rewriteEngine: RewriteEngine,
            scriptRuntime: ScriptRuntime,
            scriptDispatchQueue: DispatchQueue,
            stats: MITMStatsCounter
        ) {
            self.clientChannel = clientChannel
            self.request = request
            self.needsResponseRewrite = needsResponseRewrite
            self.needsResponseBodyBuffer = needsResponseBodyBuffer
            self.keepAlive = keepAlive
            self.rewriteEngine = rewriteEngine
            self.scriptRuntime = scriptRuntime
            self.scriptDispatchQueue = scriptDispatchQueue
            self.stats = stats
        }

        func channelRead(context: ChannelHandlerContext, data: NIOAny) {
            let part = unwrapInboundIn(data)
            switch part {
            case let .head(head):
                responseHead = head
                let contentLen = head.headers.first(name: "Content-Length").flatMap { Int($0) }
                let exceedsLimit = contentLen.map { $0 > rewriteEngine.bodyBufferLimit } ?? false
                let hasExplicitFraming = head.headers.contains(name: "Content-Length")
                    || head.headers.contains(name: "Transfer-Encoding")
                    || head.status.code == 204
                    || head.status.code == 304
                    || (head.status.code >= 100 && head.status.code < 200)
                effectiveKeepAlive = keepAlive && hasExplicitFraming

                if !needsResponseRewrite || exceedsLimit {
                    // Fast zero-buffering streaming path
                    isStreamingPassthrough = true
                    var outHead = head
                    outHead.headers.replaceOrAdd(name: "Connection", value: effectiveKeepAlive ? "keep-alive" : "close")
                    clientChannel.writeAndFlush(HTTPServerResponsePart.head(outHead), promise: nil)
                } else if !needsResponseBodyBuffer {
                    // Header-only rewrite/script: run immediately on head and stream body without buffering
                    isStreamingPassthrough = true
                    let mitmRes = MITMHTTPResponse(
                        statusCode: Int(head.status.code),
                        reasonPhrase: head.status.reasonPhrase,
                        headers: head.headers.map { MITMHTTPHeader(name: $0.name, value: $0.value) },
                        body: Data()
                    )
                    let updated = rewriteEngine.evaluateResponse(request: request, response: mitmRes, scriptRuntime: scriptRuntime)
                    if updated.headers != mitmRes.headers || updated.statusCode != mitmRes.statusCode {
                        let appName = rewriteEngine.resolveAppName(forHost: request.host)
                        stats.recordRewrittenOrBlocked(
                            appName: appName,
                            host: request.host,
                            url: request.url,
                            action: "响应净化"
                        )
                    }
                    var outHeaders = HTTPHeaders()
                    for h in updated.headers {
                        outHeaders.add(name: h.name, value: h.value)
                    }
                    outHeaders.replaceOrAdd(name: "Connection", value: effectiveKeepAlive ? "keep-alive" : "close")
                    let outHead = HTTPResponseHead(
                        version: .http1_1,
                        status: HTTPResponseStatus(statusCode: updated.statusCode, reasonPhrase: updated.reasonPhrase),
                        headers: outHeaders
                    )
                    clientChannel.writeAndFlush(HTTPServerResponsePart.head(outHead), promise: nil)
                }

            case var .body(buf):
                if isStreamingPassthrough {
                    clientChannel.writeAndFlush(HTTPServerResponsePart.body(.byteBuffer(buf)), promise: nil)
                } else if let bytes = buf.readBytes(length: buf.readableBytes) {
                    if bodyBuffer.count + bytes.count <= rewriteEngine.bodyBufferLimit {
                        bodyBuffer.append(contentsOf: bytes)
                    } else {
                        // Mid-stream overflow safeguard: flush buffered data immediately & switch to streaming passthrough!
                        isStreamingPassthrough = true
                        if var head = responseHead {
                            head.headers.replaceOrAdd(name: "Connection", value: effectiveKeepAlive ? "keep-alive" : "close")
                            clientChannel.write(HTTPServerResponsePart.head(head), promise: nil)
                        }
                        if !bodyBuffer.isEmpty {
                            var flushBuf = clientChannel.allocator.buffer(capacity: bodyBuffer.count)
                            flushBuf.writeBytes(bodyBuffer)
                            bodyBuffer.removeAll(keepingCapacity: false)
                            clientChannel.write(HTTPServerResponsePart.body(.byteBuffer(flushBuf)), promise: nil)
                        }
                        var curBuf = clientChannel.allocator.buffer(capacity: bytes.count)
                        curBuf.writeBytes(bytes)
                        clientChannel.writeAndFlush(HTTPServerResponsePart.body(.byteBuffer(curBuf)), promise: nil)
                    }
                }

            case .end:
                didFinish = true
                if isStreamingPassthrough {
                    stats.recordHostDiagnostic(host: request.host, status: "passthrough")
                    let ch = self.clientChannel
                    let ka = self.effectiveKeepAlive
                    ch.writeAndFlush(HTTPServerResponsePart.end(nil)).whenComplete { _ in
                        if ka {
                            ch.eventLoop.execute {
                                guard ch.isActive else { return }
                                _ = ch.setOption(ChannelOptions.autoRead, value: true)
                                ch.read()
                            }
                        } else {
                            ch.close(promise: nil)
                        }
                    }
                    context.close(promise: nil)
                } else if let head = responseHead {
                    let mitmRes = MITMHTTPResponse(
                        statusCode: Int(head.status.code),
                        reasonPhrase: head.status.reasonPhrase,
                        headers: head.headers.map { MITMHTTPHeader(name: $0.name, value: $0.value) },
                        body: bodyBuffer
                    )
                    bodyBuffer.removeAll(keepingCapacity: false)
                    context.close(promise: nil)

                    let clientChannel = self.clientChannel
                    let keepAlive = self.keepAlive
                    let sendFinalResponse: (MITMHTTPResponse) -> Void = { updated in
                        guard clientChannel.isActive else { return }
                        var outHeaders = HTTPHeaders()
                        for h in updated.headers {
                            outHeaders.add(name: h.name, value: h.value)
                        }
                        outHeaders.remove(name: "Transfer-Encoding")
                        outHeaders.replaceOrAdd(name: "Content-Length", value: "\(updated.body.count)")
                        outHeaders.replaceOrAdd(name: "Connection", value: keepAlive ? "keep-alive" : "close")

                        let outHead = HTTPResponseHead(
                            version: .http1_1,
                            status: HTTPResponseStatus(statusCode: updated.statusCode, reasonPhrase: updated.reasonPhrase),
                            headers: outHeaders
                        )
                        clientChannel.write(HTTPServerResponsePart.head(outHead), promise: nil)
                        if !updated.body.isEmpty {
                            var outBuf = clientChannel.allocator.buffer(capacity: updated.body.count)
                            outBuf.writeBytes(updated.body)
                            clientChannel.write(HTTPServerResponsePart.body(.byteBuffer(outBuf)), promise: nil)
                        }
                        clientChannel.writeAndFlush(HTTPServerResponsePart.end(nil)).whenComplete { _ in
                            if keepAlive {
                                clientChannel.eventLoop.execute {
                                    guard clientChannel.isActive else { return }
                                    _ = clientChannel.setOption(ChannelOptions.autoRead, value: true)
                                    clientChannel.read()
                                }
                            } else {
                                clientChannel.close(promise: nil)
                            }
                        }
                    }

                    if rewriteEngine.hasMatchingResponseScript(for: request.url) {
                        let engine = rewriteEngine
                        let runtime = scriptRuntime
                        let req = request
                        let stats = self.stats
                        scriptDispatchQueue.async {
                            let updated = engine.evaluateResponse(request: req, response: mitmRes, scriptRuntime: runtime)
                            if updated.body != mitmRes.body || updated.headers != mitmRes.headers || updated.statusCode != mitmRes.statusCode {
                                let appName = engine.resolveAppName(forHost: req.host)
                                stats.recordRewrittenOrBlocked(
                                    appName: appName,
                                    host: req.host,
                                    url: req.url,
                                    action: "响应净化"
                                )
                            } else {
                                stats.recordHostDiagnostic(host: req.host, status: "passthrough")
                            }
                            clientChannel.eventLoop.execute {
                                sendFinalResponse(updated)
                            }
                        }
                    } else {
                        let updated = rewriteEngine.evaluateResponse(request: request, response: mitmRes, scriptRuntime: nil)
                        if updated.body != mitmRes.body || updated.headers != mitmRes.headers || updated.statusCode != mitmRes.statusCode {
                            let appName = rewriteEngine.resolveAppName(forHost: request.host)
                            stats.recordRewrittenOrBlocked(
                                appName: appName,
                                host: request.host,
                                url: request.url,
                                action: "响应净化"
                            )
                        } else {
                            stats.recordHostDiagnostic(host: request.host, status: "passthrough")
                        }
                        sendFinalResponse(updated)
                    }
                } else {
                    context.close(promise: nil)
                }
            }
        }

        func handlerAdded(context: ChannelHandlerContext) {
            let upstreamChannel = context.channel
            clientChannel.closeFuture.whenComplete { _ in
                if upstreamChannel.isActive {
                    upstreamChannel.close(promise: nil)
                }
            }
        }

        func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
            if event is IdleStateHandler.IdleStateEvent {
                bodyBuffer.removeAll(keepingCapacity: false)
                context.close(promise: nil)
                if !didFinish {
                    clientChannel.close(promise: nil)
                }
                return
            }
            context.fireUserInboundEventTriggered(event)
        }

        func errorCaught(context: ChannelHandlerContext, error _: Error) {
            bodyBuffer.removeAll(keepingCapacity: false)
            context.close(promise: nil)
            if !didFinish {
                clientChannel.close(promise: nil)
            }
        }

        func channelInactive(context _: ChannelHandlerContext) {
            bodyBuffer.removeAll(keepingCapacity: false)
            if !didFinish {
                clientChannel.close(promise: nil)
            }
        }
    }

    // MARK: - SOCKS5 Client Handshake (ATYP=DOMAIN -> Sing-box Internal Upstream Inbound)

    final class SOCKS5ClientHandshakeHandler: ChannelInboundHandler, RemovableChannelHandler {
        typealias InboundIn = ByteBuffer
        typealias OutboundOut = ByteBuffer

        private enum Stage {
            case greeting
            case request
            case done
        }

        private let targetHost: String
        private let targetPort: Int
        private let onConnected: () -> Void
        private let onError: (Error) -> Void

        private var stage: Stage = .greeting
        private var readBuf: [UInt8] = []

        init(
            targetHost: String,
            targetPort: Int,
            onConnected: @escaping () -> Void,
            onError: @escaping (Error) -> Void
        ) {
            self.targetHost = targetHost
            self.targetPort = targetPort
            self.onConnected = onConnected
            self.onError = onError
        }

        func channelActive(context: ChannelHandlerContext) {
            // SOCKS5 Greeting: VER=5, NMETHODS=1, NO_AUTH=0
            var buf = context.channel.allocator.buffer(capacity: 3)
            buf.writeBytes([0x05, 0x01, 0x00])
            context.writeAndFlush(wrapOutboundOut(buf), promise: nil)
        }

        func channelRead(context: ChannelHandlerContext, data: NIOAny) {
            var buf = unwrapInboundIn(data)
            guard let bytes = buf.readBytes(length: buf.readableBytes) else { return }
            readBuf.append(contentsOf: bytes)

            switch stage {
            case .greeting:
                guard readBuf.count >= 2 else { return }
                guard readBuf[0] == 0x05 && readBuf[1] == 0x00 else {
                    fail(context, message: "SOCKS5 greeting rejected")
                    return
                }
                readBuf.removeFirst(2)
                stage = .request
                sendConnectRequest(context)

            case .request:
                guard readBuf.count >= 4 else { return }
                guard readBuf[0] == 0x05 && readBuf[1] == 0x00 else {
                    fail(context, message: "SOCKS5 connect rejected (code \(readBuf[1]))")
                    return
                }
                let atyp = readBuf[3]
                let expectedLen: Int
                switch atyp {
                case 0x01:
                    expectedLen = 4 + 4 + 2
                case 0x03:
                    guard readBuf.count >= 5 else { return }
                    expectedLen = 4 + 1 + Int(readBuf[4]) + 2
                case 0x04:
                    expectedLen = 4 + 16 + 2
                default:
                    fail(context, message: "SOCKS5 unknown ATYP \(atyp)")
                    return
                }
                guard readBuf.count >= expectedLen else { return }
                let trailing = Array(readBuf.dropFirst(expectedLen))
                readBuf.removeAll(keepingCapacity: false)
                stage = .done

                let pipeline = context.pipeline
                onConnected()
                if !trailing.isEmpty {
                    var remBuf = context.channel.allocator.buffer(capacity: trailing.count)
                    remBuf.writeBytes(trailing)
                    context.fireChannelRead(NIOAny(remBuf))
                }
                _ = pipeline.removeHandler(self)

            case .done:
                context.fireChannelRead(data)
            }
        }

        func errorCaught(context: ChannelHandlerContext, error: Error) {
            onError(error)
            context.close(promise: nil)
        }

        private func sendConnectRequest(_ context: ChannelHandlerContext) {
            let hostBytes = [UInt8](targetHost.utf8)
            guard hostBytes.count <= 255 else {
                fail(context, message: "SOCKS5 hostname too long")
                return
            }
            var req: [UInt8] = [0x05, 0x01, 0x00, 0x03, UInt8(hostBytes.count)]
            req.append(contentsOf: hostBytes)
            req.append(UInt8((targetPort >> 8) & 0xFF))
            req.append(UInt8(targetPort & 0xFF))
            var buf = context.channel.allocator.buffer(capacity: req.count)
            buf.writeBytes(req)
            context.writeAndFlush(wrapOutboundOut(buf), promise: nil)
        }

        private func fail(_ context: ChannelHandlerContext, message: String) {
            onError(NSError(domain: "SOCKS5Client", code: -1, userInfo: [NSLocalizedDescriptionKey: message]))
            context.close(promise: nil)
        }
    }

    // MARK: - Raw TCP Fallback Tunnel (for non-HTTP or non-MITM connections)

    private final class RawSOCKSTunnelHandler: ChannelInboundHandler {
        typealias InboundIn = ByteBuffer

        private let targetHost: String
        private let targetPort: Int
        private let upstreamPortBox: UpstreamPortBox
        private var pendingChunks: [ByteBuffer]
        private var upstreamChannel: Channel?

        init(targetHost: String, targetPort: Int, upstreamPortBox: UpstreamPortBox, initialData: ByteBuffer) {
            self.targetHost = targetHost
            self.targetPort = targetPort
            self.upstreamPortBox = upstreamPortBox
            pendingChunks = [initialData]
        }

        func handlerAdded(context: ChannelHandlerContext) {
            let clientChannel = context.channel
            let targetHost = self.targetHost
            let targetPort = self.targetPort
            let bootstrap = ClientBootstrap(group: context.eventLoop)
                .connectTimeout(.seconds(15))
                .channelInitializer { [weak self] upstream in
                    upstream.pipeline.addHandler(
                        SOCKS5ClientHandshakeHandler(
                            targetHost: targetHost,
                            targetPort: targetPort,
                            onConnected: { [weak self] in
                                guard let self, clientChannel.isActive else {
                                    upstream.close(promise: nil)
                                    return
                                }
                                do {
                                    try upstream.pipeline.syncOperations.addHandler(RawPipeForwarder(peer: clientChannel))
                                    self.upstreamChannel = upstream
                                    for chunk in self.pendingChunks {
                                        upstream.write(chunk, promise: nil)
                                    }
                                    self.pendingChunks.removeAll(keepingCapacity: false)
                                    upstream.flush()
                                } catch {
                                    self.pendingChunks.removeAll(keepingCapacity: false)
                                    upstream.close(promise: nil)
                                    clientChannel.close(promise: nil)
                                }
                            },
                            onError: { _ in
                                upstream.close(promise: nil)
                                clientChannel.close(promise: nil)
                            }
                        )
                    )
                }

            let upstreamPort = upstreamPortBox.get()
            guard upstreamPort > 0 else {
                clientChannel.close(promise: nil)
                return
            }

            bootstrap.connect(host: "127.0.0.1", port: upstreamPort).whenFailure { _ in
                clientChannel.close(promise: nil)
            }
        }

        func channelRead(context _: ChannelHandlerContext, data: NIOAny) {
            let buf = unwrapInboundIn(data)
            if let upstream = upstreamChannel {
                upstream.writeAndFlush(buf, promise: nil)
            } else {
                pendingChunks.append(buf)
            }
        }

        func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
            if event is IdleStateHandler.IdleStateEvent {
                pendingChunks.removeAll(keepingCapacity: false)
                upstreamChannel?.close(promise: nil)
                upstreamChannel = nil
                context.close(promise: nil)
                return
            }
            context.fireUserInboundEventTriggered(event)
        }

        func channelInactive(context _: ChannelHandlerContext) {
            pendingChunks.removeAll(keepingCapacity: false)
            upstreamChannel?.close(promise: nil)
            upstreamChannel = nil
        }

        func errorCaught(context: ChannelHandlerContext, error _: Error) {
            pendingChunks.removeAll(keepingCapacity: false)
            upstreamChannel?.close(promise: nil)
            upstreamChannel = nil
            context.close(promise: nil)
        }
    }

    private final class RawPipeForwarder: ChannelInboundHandler {
        typealias InboundIn = ByteBuffer
        private let peer: Channel

        init(peer: Channel) {
            self.peer = peer
        }

        func channelRead(context _: ChannelHandlerContext, data: NIOAny) {
            let buf = unwrapInboundIn(data)
            peer.writeAndFlush(buf, promise: nil)
        }

        func channelInactive(context _: ChannelHandlerContext) {
            peer.close(promise: nil)
        }

        func errorCaught(context: ChannelHandlerContext, error _: Error) {
            peer.close(promise: nil)
            context.close(promise: nil)
        }
    }
#endif
