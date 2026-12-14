#if !os(tvOS)
    import Foundation
    import NIOCore
    import NIOHTTP1
    import NIOHTTP2
    import NIOPosix
    import NIOSSL
    import NIOTLS

    // MARK: - Client TLS Lifecycle, Admission Slot & Certificate-Pinning Alert Guard

    /// Sits immediately after `NIOSSLServerHandler` on every decrypted TLS connection (both HTTP/2 and HTTP/1.1):
    /// 1. Guarantees `activeMITMCounter.release()` runs **exactly once** when the client TLS connection closes.
    /// 2. Distinguishes genuine client TLS handshake/certificate alerts (certificate pinning) from normal EOFs,
    ///    `close_notify` / `user_canceled` alerts, and post-handshake upstream errors so `TLSBypassCache` never
    ///    falsely bypasses active MITM hosts.
    final class MITMTLSConnectionGuardHandler: ChannelInboundHandler {
        typealias InboundIn = ByteBuffer
        typealias InboundOut = ByteBuffer

        private let targetHost: String
        private let tlsBypassCache: TLSBypassCache
        private let activeMITMCounter: ActiveMITMCounter
        private let stats: MITMStatsCounter
        private let logHandler: ((String) -> Void)?

        private var tlsHandshakeCompleted = false
        private var didReceiveFirstApplicationRequest = false
        private var recordedTLSFailure = false
        private var releasedActiveSlot = false

        init(
            targetHost: String,
            tlsBypassCache: TLSBypassCache,
            activeMITMCounter: ActiveMITMCounter,
            stats: MITMStatsCounter,
            logHandler: ((String) -> Void)?
        ) {
            self.targetHost = targetHost
            self.tlsBypassCache = tlsBypassCache
            self.activeMITMCounter = activeMITMCounter
            self.stats = stats
            self.logHandler = logHandler
        }

        deinit {
            releaseActiveSlotIfNeeded()
        }

        func markApplicationRequestReceived() {
            guard !didReceiveFirstApplicationRequest else { return }
            didReceiveFirstApplicationRequest = true
            tlsBypassCache.recordSuccess(for: targetHost)
        }

        private func releaseActiveSlotIfNeeded() {
            guard !releasedActiveSlot else { return }
            releasedActiveSlot = true
            activeMITMCounter.release()
        }

        func channelRead(context: ChannelHandlerContext, data: NIOAny) {
            context.fireChannelRead(data)
        }

        func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
            if let tlsEvent = event as? TLSUserEvent {
                if case .handshakeCompleted = tlsEvent {
                    tlsHandshakeCompleted = true
                }
                context.fireUserInboundEventTriggered(event)
                return
            }
            if event is IdleStateHandler.IdleStateEvent {
                releaseActiveSlotIfNeeded()
                context.close(promise: nil)
                return
            }
            context.fireUserInboundEventTriggered(event)
        }

        func errorCaught(context: ChannelHandlerContext, error: Error) {
            recordTLSHandshakeFailureIfNeeded(error: error)
            if !tlsHandshakeCompleted {
                releaseActiveSlotIfNeeded()
                context.close(promise: nil)
                return
            }
            context.fireErrorCaught(error)
        }

        func channelInactive(context: ChannelHandlerContext) {
            releaseActiveSlotIfNeeded()
            context.fireChannelInactive()
        }

        private func recordTLSHandshakeFailureIfNeeded(error: Error) {
            guard !didReceiveFirstApplicationRequest, !recordedTLSFailure else { return }
            let errorStack: NIOBoringSSLErrorStack
            switch error {
            case let NIOSSLError.handshakeFailed(.sslError(stack)):
                errorStack = stack
            case let NIOSSLError.shutdownFailed(.sslError(stack)) where !tlsHandshakeCompleted:
                errorStack = stack
            default:
                return
            }

            if errorStack.contains(.eofDuringHandshake)
                || errorStack.contains(.eofDuringAdditionalCertficiateChainValidation)
            {
                return
            }

            let desc = String(describing: errorStack).lowercased()
            if desc.contains("close_notify") || desc.contains("user_canceled") {
                return
            }
            guard desc.contains("unknown_ca")
                || desc.contains("bad_certificate")
                || desc.contains("certificate_unknown")
                || desc.contains("certificate_revoked")
                || desc.contains("certificate_expired")
                || desc.contains("unsupported_certificate")
                || desc.contains("decrypt_error")
                || desc.contains("access_denied")
                || desc.contains("insufficient_security")
                || desc.contains("tlsv1_alert_")
                || desc.contains("sslv3_alert_")
            else {
                return
            }

            recordedTLSFailure = true
            stats.recordHostDiagnostic(host: targetHost, status: "tlsPinBypass")
            if tlsBypassCache.recordFailure(for: targetHost) {
                logHandler?("(mitm) repeated TLS cert rejection for \(targetHost); auto-bypassing host for 5m")
            }
        }
    }

    // MARK: - HTTP/2 Server Pipeline Bootstrap

    private enum MITMHTTP2Settings {
        // Memory-bounded HTTP/2 settings tailored for the 50 MB iOS NEPacketTunnelProvider budget:
        // 16 max concurrent streams * 64 KB window keeps worst-case per-connection flow-control memory small.
        static let serverInitialSettings: [HTTP2Setting] = [
            HTTP2Setting(parameter: .maxConcurrentStreams, value: 16),
            HTTP2Setting(parameter: .maxFrameSize, value: 16384),
            HTTP2Setting(parameter: .initialWindowSize, value: 65535),
            HTTP2Setting(parameter: .headerTableSize, value: 4096),
        ]

        static let clientInitialSettings: [HTTP2Setting] = [
            HTTP2Setting(parameter: .enablePush, value: 0),
            HTTP2Setting(parameter: .maxConcurrentStreams, value: 16),
            HTTP2Setting(parameter: .maxFrameSize, value: 16384),
            HTTP2Setting(parameter: .initialWindowSize, value: 65535),
            HTTP2Setting(parameter: .headerTableSize, value: 4096),
        ]

        static let targetWindowSize = 65535
    }

    func configureMITMHTTP2ServerPipeline(
        on clientChannel: Channel,
        targetHost: String,
        targetPort: Int,
        tlsGuard: MITMTLSConnectionGuardHandler,
        upstreamH2SSLContext: NIOSSLContext,
        upstreamH1SSLContext: NIOSSLContext,
        rewriteEngine: RewriteEngine,
        scriptRuntime: ScriptRuntime,
        scriptDispatchQueue: DispatchQueue,
        stats: MITMStatsCounter,
        upstreamPortBox: UpstreamPortBox,
        logHandler: ((String) -> Void)?
    ) -> EventLoopFuture<Void> {
        let upstreamSession = MITMHTTP2UpstreamSession(
            eventLoop: clientChannel.eventLoop,
            targetHost: targetHost,
            targetPort: targetPort,
            upstreamH2SSLContext: upstreamH2SSLContext,
            upstreamH1SSLContext: upstreamH1SSLContext,
            upstreamPortBox: upstreamPortBox,
            logHandler: logHandler
        )

        clientChannel.closeFuture.whenComplete { _ in
            clientChannel.eventLoop.execute {
                upstreamSession.shutdown()
            }
        }

        return clientChannel.configureHTTP2Pipeline(
            mode: .server,
            initialLocalSettings: MITMHTTP2Settings.serverInitialSettings,
            targetWindowSize: MITMHTTP2Settings.targetWindowSize
        ) { streamChannel in
            do {
                let streamHandler = MITMHTTP2StreamHandler(
                    targetHost: targetHost,
                    targetPort: targetPort,
                    tlsGuard: tlsGuard,
                    upstreamSession: upstreamSession,
                    rewriteEngine: rewriteEngine,
                    scriptRuntime: scriptRuntime,
                    scriptDispatchQueue: scriptDispatchQueue,
                    stats: stats,
                    logHandler: logHandler
                )
                try streamChannel.pipeline.syncOperations.addHandlers([
                    HTTP2FramePayloadToHTTP1ServerCodec(normalizeHTTPHeaders: true),
                    streamHandler,
                ])
                return streamChannel.eventLoop.makeSucceededFuture(())
            } catch {
                return streamChannel.eventLoop.makeFailedFuture(error)
            }
        }.flatMap { _ in
            do {
                try clientChannel.pipeline.syncOperations.addHandler(
                    MITMHTTP2RootErrorHandler(upstreamSession: upstreamSession)
                )
                return clientChannel.eventLoop.makeSucceededFuture(())
            } catch {
                upstreamSession.shutdown()
                return clientChannel.eventLoop.makeFailedFuture(error)
            }
        }
    }

    private final class MITMHTTP2RootErrorHandler: ChannelInboundHandler {
        typealias InboundIn = Any

        private let upstreamSession: MITMHTTP2UpstreamSession

        init(upstreamSession: MITMHTTP2UpstreamSession) {
            self.upstreamSession = upstreamSession
        }

        func errorCaught(context: ChannelHandlerContext, error _: Error) {
            upstreamSession.shutdown()
            context.close(promise: nil)
        }

        func channelInactive(context: ChannelHandlerContext) {
            upstreamSession.shutdown()
            context.fireChannelInactive()
        }
    }

    // MARK: - Shared Upstream Connection Session (H2 Multiplexed + H1 Fallback)

    enum MITMNegotiatedUpstreamTransport {
        case http2(channel: Channel, multiplexer: HTTP2StreamMultiplexer, isReused: Bool)
        case http1Channel(Channel)
    }

    /// Manages the paired upstream connection for a single client HTTP/2 connection.
    /// All methods run exclusively on `eventLoop` (single-EventLoop design).
    final class MITMHTTP2UpstreamSession: @unchecked Sendable {
        private enum State {
            case idle
            case connecting([(Result<MITMNegotiatedUpstreamTransport, Error>) -> Void])
            case readyH2(channel: Channel, multiplexer: HTTP2StreamMultiplexer, connectionID: UInt64)
            case knownHTTP1Only
            case shutDown
        }

        private let eventLoop: EventLoop
        let targetHost: String
        let targetPort: Int
        private let upstreamH2SSLContext: NIOSSLContext
        private let upstreamH1SSLContext: NIOSSLContext
        private let upstreamPortBox: UpstreamPortBox
        private let logHandler: ((String) -> Void)?

        private var state: State = .idle
        private var nextConnectionID: UInt64 = 0

        init(
            eventLoop: EventLoop,
            targetHost: String,
            targetPort: Int,
            upstreamH2SSLContext: NIOSSLContext,
            upstreamH1SSLContext: NIOSSLContext,
            upstreamPortBox: UpstreamPortBox,
            logHandler: ((String) -> Void)?
        ) {
            self.eventLoop = eventLoop
            self.targetHost = targetHost
            self.targetPort = targetPort
            self.upstreamH2SSLContext = upstreamH2SSLContext
            self.upstreamH1SSLContext = upstreamH1SSLContext
            self.upstreamPortBox = upstreamPortBox
            self.logHandler = logHandler
        }

        func shutdown() {
            eventLoop.assertInEventLoop()
            switch state {
            case .shutDown:
                return
            case .idle, .knownHTTP1Only:
                state = .shutDown
            case let .connecting(waiters):
                state = .shutDown
                let err = ChannelError.ioOnClosedChannel
                for waiter in waiters {
                    waiter(.failure(err))
                }
            case let .readyH2(channel, _, _):
                state = .shutDown
                channel.close(promise: nil)
            }
        }

        /// Invalidates a cached H2 upstream channel (e.g., if the server sent GOAWAY) so a retry dials fresh.
        func invalidateCachedH2Channel(_ channel: Channel) {
            eventLoop.assertInEventLoop()
            if case let .readyH2(current, _, _) = state, current === channel {
                state = .idle
            }
        }

        /// Acquires either the shared H2 upstream multiplexer or a dedicated HTTP/1.1 upstream `Channel`.
        func acquireUpstream(
            forHost host: String,
            port: Int,
            isTLS: Bool,
            completion: @escaping (Result<MITMNegotiatedUpstreamTransport, Error>) -> Void
        ) {
            eventLoop.assertInEventLoop()
            guard case .shutDown = state else {
                // If URL rewrite redirected this single stream to a different host/port or plain HTTP,
                // dial a dedicated one-off HTTP/1.1 connection without disturbing the shared H2 session.
                if host.lowercased() != targetHost.lowercased() || port != targetPort || !isTLS {
                    dialDedicatedHTTP1Channel(host: host, port: port, isTLS: isTLS, completion: completion)
                    return
                }

                switch state {
                case .shutDown:
                    completion(.failure(ChannelError.ioOnClosedChannel))

                case let .readyH2(channel, multiplexer, _):
                    if channel.isActive {
                        completion(.success(.http2(channel: channel, multiplexer: multiplexer, isReused: true)))
                    } else {
                        state = .idle
                        startSharedConnect(firstWaiter: completion)
                    }

                case .knownHTTP1Only:
                    dialDedicatedHTTP1Channel(host: targetHost, port: targetPort, isTLS: true, completion: completion)

                case var .connecting(waiters):
                    waiters.append(completion)
                    state = .connecting(waiters)

                case .idle:
                    startSharedConnect(firstWaiter: completion)
                }
                return
            }
            completion(.failure(ChannelError.ioOnClosedChannel))
        }

        private func startSharedConnect(
            firstWaiter: @escaping (Result<MITMNegotiatedUpstreamTransport, Error>) -> Void
        ) {
            let upstreamPort = upstreamPortBox.get()
            guard upstreamPort > 0 else {
                firstWaiter(.failure(MITMHTTP2ProxyError.missingUpstreamPort))
                return
            }

            state = .connecting([firstWaiter])
            nextConnectionID &+= 1
            let connID = nextConnectionID
            let host = targetHost
            let port = targetPort
            let sslContext = upstreamH2SSLContext

            let bootstrap = ClientBootstrap(group: eventLoop)
                .connectTimeout(.seconds(15))
                .channelInitializer { [weak self] upstreamChannel in
                    upstreamChannel.pipeline.addHandler(
                        SOCKS5ClientHandshakeHandler(
                            targetHost: host,
                            targetPort: port,
                            onConnected: { [weak self] in
                                guard let self else {
                                    upstreamChannel.close(promise: nil)
                                    return
                                }
                                if case .shutDown = self.state {
                                    upstreamChannel.close(promise: nil)
                                    return
                                }
                                do {
                                    let sni = MITMHTTP2HeaderUtils.isIPAddress(host) ? nil : host
                                    let sslHandler = try NIOSSLClientHandler(context: sslContext, serverHostname: sni)
                                    let alpnHandler = ApplicationProtocolNegotiationHandler { [weak self] alpnResult, ch in
                                        guard let self else {
                                            return ch.close()
                                        }
                                        return self.handleUpstreamALPNNegotiated(
                                            result: alpnResult,
                                            channel: ch,
                                            connectionID: connID
                                        )
                                    }
                                    try upstreamChannel.pipeline.syncOperations.addHandlers([
                                        IdleStateHandler(allTimeout: MITMProxyServer.clientIdleTimeout),
                                        sslHandler,
                                        alpnHandler,
                                    ])
                                } catch {
                                    upstreamChannel.close(promise: nil)
                                    self.failConnecting(connectionID: connID, error: error)
                                }
                            },
                            onError: { [weak self] error in
                                upstreamChannel.close(promise: nil)
                                self?.failConnecting(connectionID: connID, error: error)
                            }
                        )
                    )
                }

            bootstrap.connect(host: "127.0.0.1", port: upstreamPort).whenComplete { [weak self] result in
                switch result {
                case let .success(ch):
                    ch.closeFuture.whenComplete { [weak self] _ in
                        self?.eventLoop.execute {
                            self?.handleUpstreamChannelClosed(connectionID: connID, channel: ch)
                        }
                    }
                case let .failure(error):
                    self?.eventLoop.execute {
                        self?.failConnecting(connectionID: connID, error: error)
                    }
                }
            }
        }

        private func handleUpstreamALPNNegotiated(
            result: ALPNResult,
            channel: Channel,
            connectionID: UInt64
        ) -> EventLoopFuture<Void> {
            eventLoop.assertInEventLoop()
            if case .shutDown = state {
                return channel.close()
            }

            switch result {
            case .negotiated("h2"):
                return channel.configureHTTP2Pipeline(
                    mode: .client,
                    initialLocalSettings: MITMHTTP2Settings.clientInitialSettings,
                    targetWindowSize: MITMHTTP2Settings.targetWindowSize,
                    inboundStreamInitializer: nil
                ).map { [weak self] multiplexer in
                    guard let self else {
                        channel.close(promise: nil)
                        return
                    }
                    guard case let .connecting(waiters) = self.state else {
                        channel.close(promise: nil)
                        return
                    }
                    try? channel.pipeline.syncOperations.addHandler(UpstreamIdleCloseHandler())
                    self.state = .readyH2(channel: channel, multiplexer: multiplexer, connectionID: connectionID)
                    for (idx, waiter) in waiters.enumerated() {
                        waiter(.success(.http2(channel: channel, multiplexer: multiplexer, isReused: idx > 0)))
                    }
                }

            case .negotiated("http/1.1"), .fallback:
                guard case var .connecting(waiters) = state else {
                    return channel.close()
                }
                state = .knownHTTP1Only
                if !waiters.isEmpty {
                    // Hand the already-handshaked TLS channel directly to the first stream (zero wasted handshake),
                    // and open independent HTTP/1.1 connections for any remaining concurrent streams.
                    let first = waiters.removeFirst()
                    first(.success(.http1Channel(channel)))
                    for waiter in waiters {
                        dialDedicatedHTTP1Channel(
                            host: targetHost,
                            port: targetPort,
                            isTLS: true,
                            completion: waiter
                        )
                    }
                } else {
                    channel.close(promise: nil)
                }
                return channel.eventLoop.makeSucceededFuture(())

            case .negotiated:
                let err = MITMHTTP2ProxyError.unsupportedALPN
                failConnecting(connectionID: connectionID, error: err)
                return channel.close()
            }
        }

        private func failConnecting(connectionID: UInt64, error: Error) {
            eventLoop.assertInEventLoop()
            guard connectionID == nextConnectionID else { return }
            if case let .connecting(waiters) = state {
                state = .idle
                for waiter in waiters {
                    waiter(.failure(error))
                }
            }
        }

        private func handleUpstreamChannelClosed(connectionID: UInt64, channel: Channel) {
            eventLoop.assertInEventLoop()
            switch state {
            case let .readyH2(activeChannel, _, activeID) where activeID == connectionID || activeChannel === channel:
                state = .idle
            case .connecting where connectionID == nextConnectionID:
                failConnecting(connectionID: connectionID, error: ChannelError.eof)
            default:
                break
            }
        }

        func dialDedicatedHTTP1Channel(
            host: String,
            port: Int,
            isTLS: Bool,
            completion: @escaping (Result<MITMNegotiatedUpstreamTransport, Error>) -> Void
        ) {
            eventLoop.assertInEventLoop()
            let upstreamPort = upstreamPortBox.get()
            guard upstreamPort > 0 else {
                completion(.failure(MITMHTTP2ProxyError.missingUpstreamPort))
                return
            }

            let sslContext = upstreamH1SSLContext
            var completed = false
            let finishOnce: (Result<MITMNegotiatedUpstreamTransport, Error>) -> Void = { res in
                guard !completed else { return }
                completed = true
                completion(res)
            }

            let bootstrap = ClientBootstrap(group: eventLoop)
                .connectTimeout(.seconds(15))
                .channelInitializer { upstreamChannel in
                    upstreamChannel.pipeline.addHandler(
                        SOCKS5ClientHandshakeHandler(
                            targetHost: host,
                            targetPort: port,
                            onConnected: {
                                if isTLS {
                                    do {
                                        let sni = MITMHTTP2HeaderUtils.isIPAddress(host) ? nil : host
                                        let sslHandler = try NIOSSLClientHandler(context: sslContext, serverHostname: sni)
                                        try upstreamChannel.pipeline.syncOperations.addHandler(sslHandler)
                                    } catch {
                                        upstreamChannel.close(promise: nil)
                                        finishOnce(.failure(error))
                                        return
                                    }
                                }
                                finishOnce(.success(.http1Channel(upstreamChannel)))
                            },
                            onError: { error in
                                upstreamChannel.close(promise: nil)
                                finishOnce(.failure(error))
                            }
                        )
                    )
                }

            bootstrap.connect(host: "127.0.0.1", port: upstreamPort).whenFailure { [weak self] error in
                self?.eventLoop.execute {
                    finishOnce(.failure(error))
                }
            }
        }
    }

    private final class UpstreamIdleCloseHandler: ChannelInboundHandler {
        typealias InboundIn = Any

        func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
            if event is IdleStateHandler.IdleStateEvent {
                context.close(promise: nil)
                return
            }
            context.fireUserInboundEventTriggered(event)
        }
    }

    private enum MITMHTTP2ProxyError: Error {
        case missingUpstreamPort
        case unsupportedALPN
    }

    // MARK: - Per-Stream HTTP/2 MITM Exchange Handler (with Streaming & gRPC Trailers)

    private final class MITMHTTP2StreamHandler: ChannelInboundHandler {
        typealias InboundIn = HTTPServerRequestPart
        typealias OutboundOut = HTTPServerResponsePart

        private enum UpstreamStreamTarget {
            case none
            case connecting([HTTPClientRequestPart])
            case active(Channel)
            case failed
        }

        private let targetHost: String
        private let targetPort: Int
        private weak var tlsGuard: MITMTLSConnectionGuardHandler?
        private let upstreamSession: MITMHTTP2UpstreamSession
        private let rewriteEngine: RewriteEngine
        private let scriptRuntime: ScriptRuntime
        private let scriptDispatchQueue: DispatchQueue
        private let stats: MITMStatsCounter
        private let logHandler: ((String) -> Void)?

        private var currentHead: HTTPRequestHead?
        private var currentURL: String = ""
        private var isGRPCRequest = false
        private var bufferingRequestBody = false
        private var isStreamingRequest = false
        private var didReceiveClientEnd = false
        private var didCompleteResponse = false
        private var requestBodyBuffer = Data()
        private var upstreamTarget: UpstreamStreamTarget = .none

        init(
            targetHost: String,
            targetPort: Int,
            tlsGuard: MITMTLSConnectionGuardHandler,
            upstreamSession: MITMHTTP2UpstreamSession,
            rewriteEngine: RewriteEngine,
            scriptRuntime: ScriptRuntime,
            scriptDispatchQueue: DispatchQueue,
            stats: MITMStatsCounter,
            logHandler: ((String) -> Void)?
        ) {
            self.targetHost = targetHost
            self.targetPort = targetPort
            self.tlsGuard = tlsGuard
            self.upstreamSession = upstreamSession
            self.rewriteEngine = rewriteEngine
            self.scriptRuntime = scriptRuntime
            self.scriptDispatchQueue = scriptDispatchQueue
            self.stats = stats
            self.logHandler = logHandler
        }

        func channelRead(context: ChannelHandlerContext, data: NIOAny) {
            let part = unwrapInboundIn(data)
            switch part {
            case let .head(head):
                tlsGuard?.markApplicationRequestReceived()
                currentHead = head
                requestBodyBuffer.removeAll(keepingCapacity: false)
                didReceiveClientEnd = false
                didCompleteResponse = false
                upstreamTarget = .none

                let authority = head.headers.first(name: "Host")
                    ?? MITMHTTP2HeaderUtils.formatHostHeader(host: targetHost, port: targetPort, isTLS: true)
                let uri = MITMHTTP2HeaderUtils.buildHTTPSURL(authority: authority, path: head.uri)
                currentURL = uri
                isGRPCRequest = head.headers.first(name: "content-type")?
                    .lowercased()
                    .hasPrefix("application/grpc") ?? false

                let contentLen = head.headers.first(name: "Content-Length").flatMap { Int($0) } ?? 0
                let wantsReqBodyBuffer = rewriteEngine.needsRequestBuffering(for: uri)

                if !wantsReqBodyBuffer || contentLen > rewriteEngine.bodyBufferLimit {
                    // Fast path (covers gRPC unary/streaming, GETs, and >512 KB uploads):
                    // Evaluate URL / map-local / header rewrites / non-body request scripts immediately on `.head`
                    // and stream any incoming DATA frames + request TRAILERS directly without buffering in RAM.
                    isStreamingRequest = true
                    bufferingRequestBody = false
                    beginStreamingEvaluatedRequest(context: context, head: head, url: uri)
                } else {
                    isStreamingRequest = false
                    bufferingRequestBody = true
                }

            case var .body(buf):
                guard !didCompleteResponse else { return }
                if isStreamingRequest {
                    enqueueOrWriteUpstreamPart(.body(.byteBuffer(buf)))
                    return
                }
                guard bufferingRequestBody else { return }
                if requestBodyBuffer.count + buf.readableBytes > rewriteEngine.bodyBufferLimit {
                    // Mid-stream >512 KB spillover: switch to streaming immediately without OOM.
                    isStreamingRequest = true
                    bufferingRequestBody = false
                    if let head = currentHead {
                        let buffered = requestBodyBuffer
                        requestBodyBuffer.removeAll(keepingCapacity: false)
                        beginStreamingEvaluatedRequest(
                            context: context,
                            head: head,
                            url: currentURL,
                            initialSpilloverBody: buffered,
                            trailingChunk: buf
                        )
                    }
                    return
                }
                if let bytes = buf.readBytes(length: buf.readableBytes) {
                    requestBodyBuffer.append(contentsOf: bytes)
                }

            case let .end(reqTrailers):
                didReceiveClientEnd = true
                guard !didCompleteResponse else { return }
                let cleanReqTrailers = MITMHTTP2HeaderUtils.sanitizeTrailers(reqTrailers)

                if isStreamingRequest {
                    enqueueOrWriteUpstreamPart(.end(cleanReqTrailers))
                    currentHead = nil
                    return
                }

                guard let head = currentHead else { return }
                let capturedBody = requestBodyBuffer
                requestBodyBuffer.removeAll(keepingCapacity: false)
                currentHead = nil

                let sanitizedHeaders = MITMHTTP2HeaderUtils.extractMITMRequestHeaders(from: head.headers)
                let request = MITMHTTPRequest(
                    method: head.method.rawValue,
                    url: currentURL,
                    host: targetHost,
                    port: targetPort,
                    isTLS: true,
                    path: head.uri.isEmpty ? "/" : head.uri,
                    headers: sanitizedHeaders,
                    body: capturedBody
                )
                evaluateAndDispatchBufferedRequest(
                    context: context,
                    request: request,
                    requestTrailers: cleanReqTrailers
                )
            }
        }

        func channelInactive(context _: ChannelHandlerContext) {
            requestBodyBuffer.removeAll(keepingCapacity: false)
            if case let .active(upstreamStream) = upstreamTarget, !didCompleteResponse {
                upstreamStream.close(promise: nil)
            }
            upstreamTarget = .failed
        }

        func errorCaught(context: ChannelHandlerContext, error _: Error) {
            requestBodyBuffer.removeAll(keepingCapacity: false)
            if case let .active(upstreamStream) = upstreamTarget {
                upstreamStream.close(promise: nil)
            }
            upstreamTarget = .failed
            context.close(promise: nil)
        }

        // MARK: - Streaming Request Evaluation (Zero Request-Body Buffering)

        private func beginStreamingEvaluatedRequest(
            context: ChannelHandlerContext,
            head: HTTPRequestHead,
            url: String,
            initialSpilloverBody: Data? = nil,
            trailingChunk: ByteBuffer? = nil
        ) {
            stats.recordInterceptedRequest()
            var pendingParts: [HTTPClientRequestPart] = []
            if let initialSpilloverBody, !initialSpilloverBody.isEmpty {
                var spillBuf = context.channel.allocator.buffer(capacity: initialSpilloverBody.count)
                spillBuf.writeBytes(initialSpilloverBody)
                pendingParts.append(.body(.byteBuffer(spillBuf)))
            }
            if let trailingChunk, trailingChunk.readableBytes > 0 {
                pendingParts.append(.body(.byteBuffer(trailingChunk)))
            }
            upstreamTarget = .connecting(pendingParts)

            let sanitizedHeaders = MITMHTTP2HeaderUtils.extractMITMRequestHeaders(from: head.headers)
            let headOnlyRequest = MITMHTTPRequest(
                method: head.method.rawValue,
                url: url,
                host: targetHost,
                port: targetPort,
                isTLS: true,
                path: head.uri.isEmpty ? "/" : head.uri,
                headers: sanitizedHeaders,
                body: Data()
            )

            let handleDecision: (MITMRequestDecision) -> Void = { [weak self] decision in
                guard let self, context.channel.isActive else { return }
                switch decision {
                case .closeConnection:
                    self.didCompleteResponse = true
                    self.upstreamTarget = .failed
                    let appName = self.rewriteEngine.resolveAppName(forHost: headOnlyRequest.host)
                    self.stats.recordRewrittenOrBlocked(
                        appName: appName,
                        host: headOnlyRequest.host,
                        url: headOnlyRequest.url,
                        action: "拦截"
                    )
                    context.close(promise: nil)

                case let .respond(response):
                    self.didCompleteResponse = true
                    self.upstreamTarget = .failed
                    let appName = self.rewriteEngine.resolveAppName(forHost: headOnlyRequest.host)
                    let actionLabel = response.statusCode == 200 ? "本地替换" : "拦截"
                    self.stats.recordRewrittenOrBlocked(
                        appName: appName,
                        host: headOnlyRequest.host,
                        url: headOnlyRequest.url,
                        action: actionLabel
                    )
                    self.writeLocalH2Response(response, to: context)

                case let .forward(forwardedReq, needsResBuffering):
                    if forwardedReq.url != headOnlyRequest.url
                        || forwardedReq.headers != headOnlyRequest.headers
                    {
                        let appName = self.rewriteEngine.resolveAppName(forHost: headOnlyRequest.host)
                        self.stats.recordRewrittenOrBlocked(
                            appName: appName,
                            host: headOnlyRequest.host,
                            url: headOnlyRequest.url,
                            action: "重写请求"
                        )
                    }
                    let needsBodyBuffer = needsResBuffering && (
                        self.rewriteEngine.needsResponseBodyBuffering(for: forwardedReq.url)
                            || self.rewriteEngine.hasMatchingResponseScript(for: forwardedReq.url)
                    )
                    self.openUpstreamAndForwardStreaming(
                        context: context,
                        forwardedRequest: forwardedReq,
                        needsResponseRewrite: needsResBuffering,
                        needsResponseBodyBuffer: needsBodyBuffer,
                        allowRetryOnGoaway: true
                    )
                }
            }

            if rewriteEngine.hasMatchingRequestScript(for: url) {
                let engine = rewriteEngine
                let runtime = scriptRuntime
                let loop = context.eventLoop
                scriptDispatchQueue.async {
                    let decision = engine.evaluateRequest(headOnlyRequest, scriptRuntime: runtime)
                    loop.execute {
                        handleDecision(decision)
                    }
                }
            } else {
                let decision = rewriteEngine.evaluateRequest(headOnlyRequest, scriptRuntime: nil)
                handleDecision(decision)
            }
        }

        // MARK: - Buffered Request Evaluation (<= 512 KB Request Body Rule/Script)

        private func evaluateAndDispatchBufferedRequest(
            context: ChannelHandlerContext,
            request: MITMHTTPRequest,
            requestTrailers: HTTPHeaders?
        ) {
            stats.recordInterceptedRequest()
            let handleDecision: (MITMRequestDecision) -> Void = { [weak self] decision in
                guard let self, context.channel.isActive else { return }
                switch decision {
                case .closeConnection:
                    self.didCompleteResponse = true
                    self.upstreamTarget = .failed
                    let appName = self.rewriteEngine.resolveAppName(forHost: request.host)
                    self.stats.recordRewrittenOrBlocked(
                        appName: appName,
                        host: request.host,
                        url: request.url,
                        action: "拦截"
                    )
                    context.close(promise: nil)

                case let .respond(response):
                    self.didCompleteResponse = true
                    self.upstreamTarget = .failed
                    let appName = self.rewriteEngine.resolveAppName(forHost: request.host)
                    let actionLabel = response.statusCode == 200 ? "本地替换" : "拦截"
                    self.stats.recordRewrittenOrBlocked(
                        appName: appName,
                        host: request.host,
                        url: request.url,
                        action: actionLabel
                    )
                    self.writeLocalH2Response(response, to: context)

                case let .forward(forwardedReq, needsResBuffering):
                    if forwardedReq.url != request.url
                        || forwardedReq.headers != request.headers
                        || forwardedReq.body != request.body
                    {
                        let appName = self.rewriteEngine.resolveAppName(forHost: request.host)
                        self.stats.recordRewrittenOrBlocked(
                            appName: appName,
                            host: request.host,
                            url: request.url,
                            action: "重写请求"
                        )
                    }
                    let needsBodyBuffer = needsResBuffering && (
                        self.rewriteEngine.needsResponseBodyBuffering(for: forwardedReq.url)
                            || self.rewriteEngine.hasMatchingResponseScript(for: forwardedReq.url)
                    )
                    var parts: [HTTPClientRequestPart] = []
                    if !forwardedReq.body.isEmpty {
                        var bodyBuf = context.channel.allocator.buffer(capacity: forwardedReq.body.count)
                        bodyBuf.writeBytes(forwardedReq.body)
                        parts.append(.body(.byteBuffer(bodyBuf)))
                    }
                    parts.append(.end(requestTrailers))
                    self.upstreamTarget = .connecting(parts)
                    self.openUpstreamAndForwardStreaming(
                        context: context,
                        forwardedRequest: forwardedReq,
                        updateContentLengthTo: forwardedReq.body.count,
                        needsResponseRewrite: needsResBuffering,
                        needsResponseBodyBuffer: needsBodyBuffer,
                        allowRetryOnGoaway: true
                    )
                }
            }

            if rewriteEngine.hasMatchingRequestScript(for: request.url) {
                let engine = rewriteEngine
                let runtime = scriptRuntime
                let loop = context.eventLoop
                scriptDispatchQueue.async {
                    let decision = engine.evaluateRequest(request, scriptRuntime: runtime)
                    loop.execute {
                        handleDecision(decision)
                    }
                }
            } else {
                let decision = rewriteEngine.evaluateRequest(request, scriptRuntime: nil)
                handleDecision(decision)
            }
        }

        // MARK: - Upstream Stream Acquisition (H2 Multiplexed or H1 Fallback)

        private func openUpstreamAndForwardStreaming(
            context: ChannelHandlerContext,
            forwardedRequest: MITMHTTPRequest,
            updateContentLengthTo explicitBodyLength: Int? = nil,
            needsResponseRewrite: Bool,
            needsResponseBodyBuffer: Bool,
            allowRetryOnGoaway: Bool
        ) {
            let clientStreamChannel = context.channel
            upstreamSession.acquireUpstream(
                forHost: forwardedRequest.host,
                port: forwardedRequest.port,
                isTLS: forwardedRequest.isTLS
            ) { [weak self] result in
                guard let self else {
                    if case let .success(.http1Channel(h1Ch)) = result {
                        h1Ch.close(promise: nil)
                    }
                    return
                }
                guard clientStreamChannel.isActive, !self.didCompleteResponse else {
                    if case let .success(.http1Channel(h1Ch)) = result {
                        h1Ch.close(promise: nil)
                    }
                    return
                }

                switch result {
                case let .failure(error):
                    self.logHandler?("(mitm-h2) upstream connect failed for \(forwardedRequest.host): \(error)")
                    self.failWithBadGateway(context: context)

                case let .success(.http2(parentUpstreamChannel, multiplexer, isReused)):
                    self.openUpstreamH2ChildStream(
                        context: context,
                        parentUpstreamChannel: parentUpstreamChannel,
                        multiplexer: multiplexer,
                        isReusedConnection: isReused,
                        forwardedRequest: forwardedRequest,
                        explicitBodyLength: explicitBodyLength,
                        needsResponseRewrite: needsResponseRewrite,
                        needsResponseBodyBuffer: needsResponseBodyBuffer,
                        allowRetryOnGoaway: allowRetryOnGoaway
                    )

                case let .success(.http1Channel(h1UpstreamChannel)):
                    self.attachHTTP1FallbackUpstream(
                        context: context,
                        h1UpstreamChannel: h1UpstreamChannel,
                        forwardedRequest: forwardedRequest,
                        explicitBodyLength: explicitBodyLength,
                        needsResponseRewrite: needsResponseRewrite,
                        needsResponseBodyBuffer: needsResponseBodyBuffer
                    )
                }
            }
        }

        private func openUpstreamH2ChildStream(
            context: ChannelHandlerContext,
            parentUpstreamChannel: Channel,
            multiplexer: HTTP2StreamMultiplexer,
            isReusedConnection: Bool,
            forwardedRequest: MITMHTTPRequest,
            explicitBodyLength: Int?,
            needsResponseRewrite: Bool,
            needsResponseBodyBuffer: Bool,
            allowRetryOnGoaway: Bool
        ) {
            let clientStreamChannel = context.channel
            let rewriteEngine = self.rewriteEngine
            let scriptRuntime = self.scriptRuntime
            let scriptDispatchQueue = self.scriptDispatchQueue
            let stats = self.stats
            let isGRPC = self.isGRPCRequest

            let promise = context.eventLoop.makePromise(of: Channel.self)
            multiplexer.createStreamChannel(promise: promise) { [weak self] upstreamStreamChannel in
                do {
                    let relay = MITMHTTP2UpstreamResponseRelayHandler(
                        clientStreamChannel: clientStreamChannel,
                        request: forwardedRequest,
                        isGRPCRequest: isGRPC,
                        isHTTP1UpstreamFallback: false,
                        needsResponseRewrite: needsResponseRewrite,
                        needsResponseBodyBuffer: needsResponseBodyBuffer,
                        rewriteEngine: rewriteEngine,
                        scriptRuntime: scriptRuntime,
                        scriptDispatchQueue: scriptDispatchQueue,
                        stats: stats,
                        onResponseCompleted: { [weak self] in
                            self?.didCompleteResponse = true
                            if self?.didReceiveClientEnd == false, clientStreamChannel.isActive {
                                clientStreamChannel.close(promise: nil)
                            }
                        }
                    )
                    let scheme: HTTP2FramePayloadToHTTP1ClientCodec.HTTPProtocol = forwardedRequest.isTLS ? .https : .http
                    try upstreamStreamChannel.pipeline.syncOperations.addHandlers([
                        IdleStateHandler(readTimeout: MITMProxyServer.upstreamReadTimeout),
                        HTTP2FramePayloadToHTTP1ClientCodec(httpProtocol: scheme, normalizeHTTPHeaders: true),
                        relay,
                    ])
                    return upstreamStreamChannel.eventLoop.makeSucceededFuture(())
                } catch {
                    return upstreamStreamChannel.eventLoop.makeFailedFuture(error)
                }
            }

            promise.futureResult.whenComplete { [weak self] streamResult in
                guard let self else {
                    if case let .success(ch) = streamResult {
                        ch.close(promise: nil)
                    }
                    return
                }
                guard clientStreamChannel.isActive, !self.didCompleteResponse else {
                    if case let .success(ch) = streamResult {
                        ch.close(promise: nil)
                    }
                    return
                }

                switch streamResult {
                case let .success(upstreamStreamChannel):
                    let outHead = MITMHTTP2HeaderUtils.buildOutboundH2RequestHead(
                        from: forwardedRequest,
                        explicitBodyLength: explicitBodyLength,
                        isGRPC: self.isGRPCRequest
                    )
                    self.activateUpstreamStream(
                        upstreamStreamChannel,
                        initialHead: outHead
                    )

                case let .failure(error):
                    // If a reused H2 connection rejected stream creation (e.g. server sent GOAWAY or hit stream limit),
                    // invalidate the cached connection and transparently retry once on a fresh upstream connection.
                    if isReusedConnection, allowRetryOnGoaway {
                        self.upstreamSession.invalidateCachedH2Channel(parentUpstreamChannel)
                        self.openUpstreamAndForwardStreaming(
                            context: context,
                            forwardedRequest: forwardedRequest,
                            updateContentLengthTo: explicitBodyLength,
                            needsResponseRewrite: needsResponseRewrite,
                            needsResponseBodyBuffer: needsResponseBodyBuffer,
                            allowRetryOnGoaway: false
                        )
                        return
                    }
                    self.logHandler?("(mitm-h2) failed opening upstream H2 stream for \(forwardedRequest.host): \(error)")
                    self.failWithBadGateway(context: context)
                }
            }
        }

        private func attachHTTP1FallbackUpstream(
            context: ChannelHandlerContext,
            h1UpstreamChannel: Channel,
            forwardedRequest: MITMHTTPRequest,
            explicitBodyLength: Int?,
            needsResponseRewrite: Bool,
            needsResponseBodyBuffer: Bool
        ) {
            let clientStreamChannel = context.channel
            let relay = MITMHTTP2UpstreamResponseRelayHandler(
                clientStreamChannel: clientStreamChannel,
                request: forwardedRequest,
                isGRPCRequest: isGRPCRequest,
                isHTTP1UpstreamFallback: true,
                needsResponseRewrite: needsResponseRewrite,
                needsResponseBodyBuffer: needsResponseBodyBuffer,
                rewriteEngine: rewriteEngine,
                scriptRuntime: scriptRuntime,
                scriptDispatchQueue: scriptDispatchQueue,
                stats: stats,
                onResponseCompleted: { [weak self] in
                    self?.didCompleteResponse = true
                    if self?.didReceiveClientEnd == false, clientStreamChannel.isActive {
                        clientStreamChannel.close(promise: nil)
                    }
                }
            )
            do {
                try h1UpstreamChannel.pipeline.syncOperations.addHandlers([
                    IdleStateHandler(readTimeout: MITMProxyServer.upstreamReadTimeout),
                    HTTPRequestEncoder(),
                    ByteToMessageHandler(HTTPResponseDecoder(leftOverBytesStrategy: .dropBytes)),
                    relay,
                ])
                let hasQueuedBodyParts: Bool
                if case let .connecting(queued) = upstreamTarget {
                    hasQueuedBodyParts = queued.contains {
                        if case .body = $0 { return true }
                        return false
                    }
                } else {
                    hasQueuedBodyParts = false
                }
                let outHead = MITMHTTP2HeaderUtils.buildOutboundH1FallbackRequestHead(
                    from: forwardedRequest,
                    explicitBodyLength: explicitBodyLength,
                    hasStreamingBody: !didReceiveClientEnd || hasQueuedBodyParts
                )
                activateUpstreamStream(h1UpstreamChannel, initialHead: outHead)
            } catch {
                h1UpstreamChannel.close(promise: nil)
                failWithBadGateway(context: context)
            }
        }

        private func activateUpstreamStream(_ channel: Channel, initialHead: HTTPRequestHead) {
            guard case let .connecting(queuedParts) = upstreamTarget else {
                channel.close(promise: nil)
                return
            }
            upstreamTarget = .active(channel)
            channel.write(HTTPClientRequestPart.head(initialHead), promise: nil)
            var sawEnd = false
            for part in queuedParts {
                channel.write(part, promise: nil)
                if case .end = part {
                    sawEnd = true
                }
            }
            channel.flush()
            if !sawEnd, didReceiveClientEnd {
                channel.writeAndFlush(HTTPClientRequestPart.end(nil), promise: nil)
            }
        }

        private func enqueueOrWriteUpstreamPart(_ part: HTTPClientRequestPart) {
            switch upstreamTarget {
            case .none, .failed:
                break
            case var .connecting(parts):
                parts.append(part)
                upstreamTarget = .connecting(parts)
            case let .active(channel):
                if case .end = part {
                    channel.writeAndFlush(part, promise: nil)
                } else {
                    channel.writeAndFlush(part, promise: nil)
                }
            }
        }

        // MARK: - Local / Error Responses on Client H2 Stream

        private func failWithBadGateway(context: ChannelHandlerContext) {
            guard context.channel.isActive, !didCompleteResponse else { return }
            didCompleteResponse = true
            upstreamTarget = .failed
            let errResp = MITMHTTPResponse(
                statusCode: 502,
                headers: [MITMHTTPHeader(name: "content-length", value: "0")]
            )
            writeLocalH2Response(errResp, to: context)
        }

        private func writeLocalH2Response(_ response: MITMHTTPResponse, to context: ChannelHandlerContext) {
            var outHeaders = MITMHTTP2HeaderUtils.buildOutboundH2ResponseHeaders(
                from: response.headers,
                bodyLength: response.body.count,
                statusCode: response.statusCode,
                requestMethod: currentHead?.method.rawValue ?? "GET",
                isGRPC: isGRPCRequest
            )

            var trailers: HTTPHeaders?
            if isGRPCRequest, response.statusCode == 200 {
                if !outHeaders.contains(name: "content-type")
                    || (response.body.isEmpty && outHeaders.first(name: "content-type")?.hasPrefix("text/plain") == true)
                {
                    outHeaders.replaceOrAdd(name: "content-type", value: "application/grpc")
                    outHeaders.remove(name: "content-length")
                }
                if !outHeaders.contains(name: "grpc-status") {
                    var grpcTrailers = HTTPHeaders()
                    grpcTrailers.add(name: "grpc-status", value: "0")
                    trailers = grpcTrailers
                }
            }

            let head = HTTPResponseHead(
                version: .init(major: 2, minor: 0),
                status: HTTPResponseStatus(statusCode: response.statusCode, reasonPhrase: response.reasonPhrase),
                headers: outHeaders
            )
            context.write(wrapOutboundOut(.head(head)), promise: nil)
            if !response.body.isEmpty {
                var buf = context.channel.allocator.buffer(capacity: response.body.count)
                buf.writeBytes(response.body)
                context.write(wrapOutboundOut(.body(.byteBuffer(buf))), promise: nil)
            }
            let ch = context.channel
            let clientEnded = didReceiveClientEnd
            context.writeAndFlush(wrapOutboundOut(.end(trailers))).whenComplete { _ in
                if !clientEnded, ch.isActive {
                    ch.close(promise: nil)
                }
            }
        }
    }

    // MARK: - Upstream H2 / H1-Fallback Response Relay (with 512 KB Cap & gRPC Trailers Preservation)

    private final class MITMHTTP2UpstreamResponseRelayHandler: ChannelInboundHandler {
        typealias InboundIn = HTTPClientResponsePart

        private let clientStreamChannel: Channel
        private let request: MITMHTTPRequest
        private let isGRPCRequest: Bool
        private let isHTTP1UpstreamFallback: Bool
        private let needsResponseRewrite: Bool
        private let needsResponseBodyBuffer: Bool
        private let rewriteEngine: RewriteEngine
        private let scriptRuntime: ScriptRuntime
        private let scriptDispatchQueue: DispatchQueue
        private let stats: MITMStatsCounter
        private let onResponseCompleted: () -> Void

        private var responseHead: HTTPResponseHead?
        private var bodyBuffer = Data()
        private var isStreamingPassthrough = false
        private var isGRPCResponse = false
        private var didFinish = false

        init(
            clientStreamChannel: Channel,
            request: MITMHTTPRequest,
            isGRPCRequest: Bool,
            isHTTP1UpstreamFallback: Bool,
            needsResponseRewrite: Bool,
            needsResponseBodyBuffer: Bool,
            rewriteEngine: RewriteEngine,
            scriptRuntime: ScriptRuntime,
            scriptDispatchQueue: DispatchQueue,
            stats: MITMStatsCounter,
            onResponseCompleted: @escaping () -> Void
        ) {
            self.clientStreamChannel = clientStreamChannel
            self.request = request
            self.isGRPCRequest = isGRPCRequest
            self.isHTTP1UpstreamFallback = isHTTP1UpstreamFallback
            self.needsResponseRewrite = needsResponseRewrite
            self.needsResponseBodyBuffer = needsResponseBodyBuffer
            self.rewriteEngine = rewriteEngine
            self.scriptRuntime = scriptRuntime
            self.scriptDispatchQueue = scriptDispatchQueue
            self.stats = stats
            self.onResponseCompleted = onResponseCompleted
        }

        func handlerAdded(context: ChannelHandlerContext) {
            let upstreamStreamChannel = context.channel
            clientStreamChannel.closeFuture.whenComplete { [weak self] _ in
                upstreamStreamChannel.eventLoop.execute {
                    if self?.didFinish != true, upstreamStreamChannel.isActive {
                        upstreamStreamChannel.close(promise: nil)
                    }
                }
            }
        }

        func channelRead(context: ChannelHandlerContext, data: NIOAny) {
            let part = unwrapInboundIn(data)
            switch part {
            case let .head(head):
                // Forward 1xx informational response headers (100 Continue, 103 Early Hints) transparently.
                if (100 ..< 200).contains(head.status.code) {
                    if head.status.code != 101 {
                        let infoHeaders = MITMHTTP2HeaderUtils.sanitizeStreamingH2ResponseHeaders(head.headers)
                        let infoHead = HTTPResponseHead(
                            version: .init(major: 2, minor: 0),
                            status: head.status,
                            headers: infoHeaders
                        )
                        clientStreamChannel.writeAndFlush(HTTPServerResponsePart.head(infoHead), promise: nil)
                    }
                    return
                }

                responseHead = head
                isGRPCResponse = isGRPCRequest || (
                    head.headers.first(name: "content-type")?
                        .lowercased()
                        .hasPrefix("application/grpc") ?? false
                )

                let contentLen = head.headers.first(name: "Content-Length").flatMap { Int($0) }
                let exceedsLimit = contentLen.map { $0 > rewriteEngine.bodyBufferLimit } ?? false

                if !needsResponseRewrite || exceedsLimit {
                    isStreamingPassthrough = true
                    let outHead = HTTPResponseHead(
                        version: .init(major: 2, minor: 0),
                        status: head.status,
                        headers: MITMHTTP2HeaderUtils.sanitizeStreamingH2ResponseHeaders(head.headers)
                    )
                    clientStreamChannel.writeAndFlush(HTTPServerResponsePart.head(outHead), promise: nil)
                } else if !needsResponseBodyBuffer {
                    // Header-only rewrite or non-body response script: evaluate immediately and stream body + trailers.
                    isStreamingPassthrough = true
                    let cleanHeaders = MITMHTTP2HeaderUtils.extractMITMResponseHeaders(from: head.headers)
                    let mitmRes = MITMHTTPResponse(
                        statusCode: Int(head.status.code),
                        reasonPhrase: head.status.reasonPhrase,
                        headers: cleanHeaders,
                        body: Data()
                    )
                    let updated = rewriteEngine.evaluateResponse(
                        request: request,
                        response: mitmRes,
                        scriptRuntime: scriptRuntime
                    )
                    if updated.headers != mitmRes.headers || updated.statusCode != mitmRes.statusCode {
                        let appName = rewriteEngine.resolveAppName(forHost: request.host)
                        stats.recordRewrittenOrBlocked(
                            appName: appName,
                            host: request.host,
                            url: request.url,
                            action: "响应净化"
                        )
                    }
                    var rawUpdated = HTTPHeaders()
                    for h in updated.headers {
                        rawUpdated.add(name: h.name, value: h.value)
                    }
                    let outHead = HTTPResponseHead(
                        version: .init(major: 2, minor: 0),
                        status: HTTPResponseStatus(statusCode: updated.statusCode, reasonPhrase: updated.reasonPhrase),
                        headers: MITMHTTP2HeaderUtils.sanitizeStreamingH2ResponseHeaders(rawUpdated)
                    )
                    clientStreamChannel.writeAndFlush(HTTPServerResponsePart.head(outHead), promise: nil)
                }

            case var .body(buf):
                if isStreamingPassthrough {
                    clientStreamChannel.writeAndFlush(HTTPServerResponsePart.body(.byteBuffer(buf)), promise: nil)
                } else if let bytes = buf.readBytes(length: buf.readableBytes) {
                    if bodyBuffer.count + bytes.count <= rewriteEngine.bodyBufferLimit {
                        bodyBuffer.append(contentsOf: bytes)
                    } else {
                        // Mid-stream >512 KB overflow safeguard: flush buffered data & switch to streaming passthrough!
                        isStreamingPassthrough = true
                        if let head = responseHead {
                            let outHead = HTTPResponseHead(
                                version: .init(major: 2, minor: 0),
                                status: head.status,
                                headers: MITMHTTP2HeaderUtils.sanitizeStreamingH2ResponseHeaders(head.headers)
                            )
                            clientStreamChannel.write(HTTPServerResponsePart.head(outHead), promise: nil)
                        }
                        if !bodyBuffer.isEmpty {
                            var flushBuf = clientStreamChannel.allocator.buffer(capacity: bodyBuffer.count)
                            flushBuf.writeBytes(bodyBuffer)
                            bodyBuffer.removeAll(keepingCapacity: false)
                            clientStreamChannel.write(HTTPServerResponsePart.body(.byteBuffer(flushBuf)), promise: nil)
                        }
                        var curBuf = clientStreamChannel.allocator.buffer(capacity: bytes.count)
                        curBuf.writeBytes(bytes)
                        clientStreamChannel.writeAndFlush(HTTPServerResponsePart.body(.byteBuffer(curBuf)), promise: nil)
                    }
                }

            case let .end(trailers):
                didFinish = true
                let cleanTrailers = MITMHTTP2HeaderUtils.sanitizeTrailers(trailers)

                if isStreamingPassthrough {
                    stats.recordHostDiagnostic(host: request.host, status: "passthrough")
                    onResponseCompleted()
                    clientStreamChannel.writeAndFlush(HTTPServerResponsePart.end(cleanTrailers), promise: nil)
                    if isHTTP1UpstreamFallback {
                        context.close(promise: nil)
                    }
                } else if let head = responseHead {
                    let cleanHeaders = MITMHTTP2HeaderUtils.extractMITMResponseHeaders(from: head.headers)
                    let mitmRes = MITMHTTPResponse(
                        statusCode: Int(head.status.code),
                        reasonPhrase: head.status.reasonPhrase,
                        headers: cleanHeaders,
                        body: bodyBuffer
                    )
                    bodyBuffer.removeAll(keepingCapacity: false)
                    if isHTTP1UpstreamFallback {
                        context.close(promise: nil)
                    }

                    let clientStreamChannel = self.clientStreamChannel
                    let isGRPC = self.isGRPCResponse
                    let reqMethod = self.request.method
                    let onCompleted = self.onResponseCompleted

                    let sendFinalResponse: (MITMHTTPResponse) -> Void = { updated in
                        guard clientStreamChannel.isActive else { return }
                        onCompleted()
                        let outHeaders = MITMHTTP2HeaderUtils.buildOutboundH2ResponseHeaders(
                            from: updated.headers,
                            bodyLength: updated.body.count,
                            statusCode: updated.statusCode,
                            requestMethod: reqMethod,
                            isGRPC: isGRPC
                        )
                        let outHead = HTTPResponseHead(
                            version: .init(major: 2, minor: 0),
                            status: HTTPResponseStatus(statusCode: updated.statusCode, reasonPhrase: updated.reasonPhrase),
                            headers: outHeaders
                        )
                        clientStreamChannel.write(HTTPServerResponsePart.head(outHead), promise: nil)
                        if !updated.body.isEmpty {
                            var outBuf = clientStreamChannel.allocator.buffer(capacity: updated.body.count)
                            outBuf.writeBytes(updated.body)
                            clientStreamChannel.write(HTTPServerResponsePart.body(.byteBuffer(outBuf)), promise: nil)
                        }
                        clientStreamChannel.writeAndFlush(HTTPServerResponsePart.end(cleanTrailers), promise: nil)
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
                            clientStreamChannel.eventLoop.execute {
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
                } else if isHTTP1UpstreamFallback {
                    context.close(promise: nil)
                }
            }
        }

        func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
            if event is IdleStateHandler.IdleStateEvent {
                bodyBuffer.removeAll(keepingCapacity: false)
                context.close(promise: nil)
                if !didFinish, clientStreamChannel.isActive {
                    clientStreamChannel.close(promise: nil)
                }
                return
            }
            context.fireUserInboundEventTriggered(event)
        }

        func errorCaught(context: ChannelHandlerContext, error _: Error) {
            bodyBuffer.removeAll(keepingCapacity: false)
            context.close(promise: nil)
            if !didFinish, clientStreamChannel.isActive {
                clientStreamChannel.close(promise: nil)
            }
        }

        func channelInactive(context _: ChannelHandlerContext) {
            bodyBuffer.removeAll(keepingCapacity: false)
            if !didFinish, clientStreamChannel.isActive {
                clientStreamChannel.close(promise: nil)
            }
        }
    }

    // MARK: - HTTP/2 & gRPC Header / Trailer Normalization Utilities

    enum MITMHTTP2HeaderUtils {
        private static let forbiddenHopByHopNames: Set<String> = [
            "connection",
            "keep-alive",
            "proxy-connection",
            "transfer-encoding",
            "upgrade",
        ]

        private static let forbiddenTrailerNames: Set<String> = [
            "connection",
            "keep-alive",
            "proxy-connection",
            "transfer-encoding",
            "upgrade",
            "te",
            "host",
            "content-length",
            "trailer",
        ]

        static func buildHTTPSURL(authority: String, path: String) -> String {
            if path.hasPrefix("http://") || path.hasPrefix("https://") {
                return path
            }
            if path == "*" {
                return "https://\(authority)/*"
            }
            let normalizedPath = path.isEmpty ? "/" : (path.hasPrefix("/") ? path : "/\(path)")
            return "https://\(authority)\(normalizedPath)"
        }

        /// Extracts clean request headers for `RewriteEngine` / `ScriptRuntime`, stripping synthetic
        /// `transfer-encoding: chunked` added by `HTTP2FramePayloadToHTTP1ServerCodec` while preserving `te: trailers`.
        static func extractMITMRequestHeaders(from headers: HTTPHeaders) -> [MITMHTTPHeader] {
            var out: [MITMHTTPHeader] = []
            out.reserveCapacity(headers.count)
            for h in headers {
                let lower = h.name.lowercased()
                if lower.hasPrefix(":") || forbiddenHopByHopNames.contains(lower) {
                    continue
                }
                if lower == "te" {
                    if allowsTETrailers(h.value) {
                        out.append(MITMHTTPHeader(name: "te", value: "trailers"))
                    }
                    continue
                }
                out.append(MITMHTTPHeader(name: h.name, value: h.value))
            }
            return out
        }

        /// Extracts clean response headers for `RewriteEngine` / `ScriptRuntime`, stripping synthetic
        /// `transfer-encoding: chunked` added by `HTTP2FramePayloadToHTTP1ClientCodec`.
        static func extractMITMResponseHeaders(from headers: HTTPHeaders) -> [MITMHTTPHeader] {
            var out: [MITMHTTPHeader] = []
            out.reserveCapacity(headers.count)
            for h in headers {
                let lower = h.name.lowercased()
                if lower.hasPrefix(":") || forbiddenHopByHopNames.contains(lower) {
                    continue
                }
                out.append(MITMHTTPHeader(name: h.name, value: h.value))
            }
            return out
        }

        /// Builds an `HTTPRequestHead` safe for `HTTP2FramePayloadToHTTP1ClientCodec`:
        /// - Guarantees **exactly one** `Host` header (mapped to `:authority` by NIOHTTP2; 0 or >=2 throws).
        /// - Preserves `te: trailers` (required by gRPC over HTTP/2 per RFC 9113 §8.2.2) while stripping other `te` values and hop-by-hop headers.
        static func buildOutboundH2RequestHead(
            from request: MITMHTTPRequest,
            explicitBodyLength: Int?,
            isGRPC: Bool
        ) -> HTTPRequestHead {
            var nioHeaders = HTTPHeaders()
            var authority: String?

            for h in request.headers {
                let lower = h.name.lowercased()
                if lower == "host" || lower == ":authority" {
                    if !h.value.isEmpty {
                        authority = h.value
                    }
                    continue
                }
                if lower.hasPrefix(":") || forbiddenHopByHopNames.contains(lower) {
                    continue
                }
                if lower == "te" {
                    if allowsTETrailers(h.value) {
                        nioHeaders.replaceOrAdd(name: "te", value: "trailers")
                    }
                    continue
                }
                if lower == "content-length", explicitBodyLength != nil {
                    continue
                }
                nioHeaders.add(name: h.name, value: h.value)
            }

            let finalAuthority = authority ?? formatHostHeader(host: request.host, port: request.port, isTLS: request.isTLS)
            nioHeaders.add(name: "Host", value: finalAuthority)

            if let explicitBodyLength {
                if isGRPC, explicitBodyLength > 0 {
                    // gRPC frames carry length prefixes in DATA; omit content-length unless empty.
                    nioHeaders.remove(name: "content-length")
                } else if explicitBodyLength > 0 || request.headers.contains(where: { $0.name.lowercased() == "content-length" }) {
                    nioHeaders.replaceOrAdd(name: "content-length", value: "\(explicitBodyLength)")
                }
            }

            let rawPath = request.path.isEmpty ? "/" : request.path
            return HTTPRequestHead(
                version: .init(major: 2, minor: 0),
                method: HTTPMethod(rawValue: request.method),
                uri: rawPath,
                headers: nioHeaders
            )
        }

        /// Builds an `HTTPRequestHead` when falling back from a client HTTP/2 stream to an HTTP/1.1-only upstream.
        static func buildOutboundH1FallbackRequestHead(
            from request: MITMHTTPRequest,
            explicitBodyLength: Int?,
            hasStreamingBody: Bool
        ) -> HTTPRequestHead {
            var nioHeaders = HTTPHeaders()
            var authority: String?

            for h in request.headers {
                let lower = h.name.lowercased()
                if lower == "host" || lower == ":authority" {
                    if !h.value.isEmpty {
                        authority = h.value
                    }
                    continue
                }
                if lower.hasPrefix(":") || forbiddenHopByHopNames.contains(lower) || lower == "te" {
                    continue
                }
                nioHeaders.add(name: h.name, value: h.value)
            }

            let finalAuthority = authority ?? formatHostHeader(host: request.host, port: request.port, isTLS: request.isTLS)
            nioHeaders.add(name: "Host", value: finalAuthority)
            nioHeaders.replaceOrAdd(name: "Connection", value: "close")

            if let explicitBodyLength {
                nioHeaders.remove(name: "Transfer-Encoding")
                if explicitBodyLength > 0 || nioHeaders.contains(name: "Content-Length") {
                    nioHeaders.replaceOrAdd(name: "Content-Length", value: "\(explicitBodyLength)")
                }
            } else if hasStreamingBody, !nioHeaders.contains(name: "Content-Length") {
                nioHeaders.replaceOrAdd(name: "Transfer-Encoding", value: "chunked")
            }

            let rawPath = request.path.isEmpty ? "/" : request.path
            return HTTPRequestHead(
                version: .http1_1,
                method: HTTPMethod(rawValue: request.method),
                uri: rawPath,
                headers: nioHeaders
            )
        }

        /// Sanitizes streaming response headers for `HTTP2FramePayloadToHTTP1ServerCodec`.
        static func sanitizeStreamingH2ResponseHeaders(_ headers: HTTPHeaders) -> HTTPHeaders {
            var out = HTTPHeaders()
            var seenContentLength: String?
            for h in headers {
                let lower = h.name.lowercased()
                if lower.hasPrefix(":") || forbiddenHopByHopNames.contains(lower) {
                    continue
                }
                if lower == "content-length" {
                    // Deduplicate identical content-length headers; drop conflicting duplicates to avoid H2 verifier errors.
                    if seenContentLength == nil {
                        seenContentLength = h.value
                        out.add(name: "content-length", value: h.value)
                    }
                    continue
                }
                out.add(name: lower, value: h.value)
            }
            return out
        }

        /// Builds final buffered response headers for `HTTP2FramePayloadToHTTP1ServerCodec`,
        /// ensuring `content-length` matches `NIOHTTP2`'s `ContentLengthVerifier` and gRPC expectations.
        static func buildOutboundH2ResponseHeaders(
            from headers: [MITMHTTPHeader],
            bodyLength: Int,
            statusCode: Int,
            requestMethod: String,
            isGRPC: Bool
        ) -> HTTPHeaders {
            var out = HTTPHeaders()
            var existingContentLength: String?

            for h in headers {
                let lower = h.name.lowercased()
                if lower.hasPrefix(":") || forbiddenHopByHopNames.contains(lower) {
                    continue
                }
                if lower == "content-length" {
                    existingContentLength = h.value
                    continue
                }
                out.add(name: lower, value: h.value)
            }

            let upperMethod = requestMethod.uppercased()
            if isGRPC {
                // gRPC frames carry explicit 5-byte message headers and complete with TRAILERS (`grpc-status`);
                // omitting HTTP `content-length` matches native gRPC servers and avoids mismatch after protobuf edits.
            } else if upperMethod == "HEAD" || statusCode == 304 {
                if let existingContentLength {
                    out.add(name: "content-length", value: existingContentLength)
                }
            } else if statusCode == 204 || (100 ..< 200).contains(statusCode) {
                // RFC 9110: 1xx and 204 responses carry no content-length.
            } else {
                out.add(name: "content-length", value: "\(bodyLength)")
            }

            return out
        }

        /// Sanitizes HTTP/2 trailers (e.g. `grpc-status`, `grpc-message`, `grpc-status-details-bin`).
        static func sanitizeTrailers(_ trailers: HTTPHeaders?) -> HTTPHeaders? {
            guard let trailers else { return nil }
            var out = HTTPHeaders()
            for h in trailers {
                let lower = h.name.lowercased()
                if lower.hasPrefix(":") || forbiddenTrailerNames.contains(lower) {
                    continue
                }
                out.add(name: lower, value: h.value)
            }
            return out.isEmpty ? nil : out
        }

        private static func allowsTETrailers(_ rawValue: String) -> Bool {
            rawValue
                .split(separator: ",")
                .contains { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "trailers" }
        }

        static func formatHostHeader(host: String, port: Int, isTLS: Bool) -> String {
            let bracketedHost: String
            if host.contains(":"), !host.hasPrefix("[") {
                bracketedHost = "[\(host)]"
            } else {
                bracketedHost = host
            }
            if (isTLS && port == 443) || (!isTLS && port == 80) {
                return bracketedHost
            }
            return "\(bracketedHost):\(port)"
        }

        static func isIPAddress(_ host: String) -> Bool {
            var a4 = in_addr()
            if host.withCString({ inet_pton(AF_INET, $0, &a4) }) == 1 { return true }
            var a6 = in6_addr()
            let clean = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            return clean.withCString({ inet_pton(AF_INET6, $0, &a6) }) == 1
        }
    }
#endif
