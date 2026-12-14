#if !os(tvOS)
    import Foundation

    // MARK: - HTTP Exchange Models

    public struct MITMHTTPHeader: Equatable, Sendable {
        public var name: String
        public var value: String

        public init(name: String, value: String) {
            self.name = name
            self.value = value
        }
    }

    public struct MITMHTTPRequest: Sendable {
        public var method: String
        public var url: String
        public var host: String
        public var port: Int
        public var isTLS: Bool
        public var path: String
        public var headers: [MITMHTTPHeader]
        public var body: Data

        public init(
            method: String,
            url: String,
            host: String,
            port: Int,
            isTLS: Bool,
            path: String,
            headers: [MITMHTTPHeader],
            body: Data = Data()
        ) {
            self.method = method
            self.url = url
            self.host = host
            self.port = port
            self.isTLS = isTLS
            self.path = path
            self.headers = headers
            self.body = body
        }

        public func headerValue(named name: String) -> String? {
            let lower = name.lowercased()
            return headers.first { $0.name.lowercased() == lower }?.value
        }

        public mutating func setHeader(named name: String, value: String) {
            let lower = name.lowercased()
            if let idx = headers.firstIndex(where: { $0.name.lowercased() == lower }) {
                headers[idx].value = value
            } else {
                headers.append(MITMHTTPHeader(name: name, value: value))
            }
        }

        public mutating func removeHeader(named name: String) {
            let lower = name.lowercased()
            headers.removeAll { $0.name.lowercased() == lower }
        }

        public var headersDictionary: [String: String] {
            var dict: [String: String] = [:]
            for h in headers {
                dict[h.name] = h.value
            }
            return dict
        }

        public mutating func replaceHeaders(from dict: [String: String]) {
            headers = dict.map { MITMHTTPHeader(name: $0.key, value: $0.value) }
        }
    }

    public struct MITMHTTPResponse: Sendable {
        public var statusCode: Int
        public var reasonPhrase: String
        public var headers: [MITMHTTPHeader]
        public var body: Data

        public init(
            statusCode: Int,
            reasonPhrase: String? = nil,
            headers: [MITMHTTPHeader] = [],
            body: Data = Data()
        ) {
            self.statusCode = statusCode
            self.reasonPhrase = reasonPhrase ?? Self.defaultReasonPhrase(for: statusCode)
            self.headers = headers
            self.body = body
        }

        public func headerValue(named name: String) -> String? {
            let lower = name.lowercased()
            return headers.first { $0.name.lowercased() == lower }?.value
        }

        public mutating func setHeader(named name: String, value: String) {
            let lower = name.lowercased()
            if let idx = headers.firstIndex(where: { $0.name.lowercased() == lower }) {
                headers[idx].value = value
            } else {
                headers.append(MITMHTTPHeader(name: name, value: value))
            }
        }

        public mutating func removeHeader(named name: String) {
            let lower = name.lowercased()
            headers.removeAll { $0.name.lowercased() == lower }
        }

        public var headersDictionary: [String: String] {
            var dict: [String: String] = [:]
            for h in headers {
                dict[h.name] = h.value
            }
            return dict
        }

        public mutating func replaceHeaders(from dict: [String: String]) {
            headers = dict.map { MITMHTTPHeader(name: $0.key, value: $0.value) }
        }

        public static func defaultReasonPhrase(for statusCode: Int) -> String {
            switch statusCode {
            case 200: return "OK"
            case 204: return "No Content"
            case 301: return "Moved Permanently"
            case 302: return "Found"
            case 304: return "Not Modified"
            case 307: return "Temporary Redirect"
            case 400: return "Bad Request"
            case 403: return "Forbidden"
            case 404: return "Not Found"
            case 500: return "Internal Server Error"
            case 502: return "Bad Gateway"
            default: return "OK"
            }
        }
    }

    public enum MITMRequestDecision: Sendable {
        case closeConnection
        case respond(MITMHTTPResponse)
        case forward(MITMHTTPRequest, needsResponseBuffering: Bool)
    }

    // MARK: - Rewrite Engine

    /// Pre-compiled, immutable HTTP/HTTPS rewrite & match engine.
    /// Compiles regex rules once at startup so hot-path URL inspection is fast and allocation-light.
    public final class RewriteEngine: @unchecked Sendable {
        // 1x1 transparent GIF (43 bytes) for reject-img / reject-tinygif
        public static let tinyGIFData = Data([
            0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00,
            0x00, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x21, 0xF9, 0x04, 0x01, 0x00,
            0x00, 0x00, 0x00, 0x2C, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00,
            0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3B,
        ])

        private final class LazyRegex: @unchecked Sendable {
            let pattern: String
            private let lock = NSLock()
            private var resolved = false
            private var compiled: NSRegularExpression?

            init(pattern: String) {
                self.pattern = pattern
            }

            func expression() -> NSRegularExpression? {
                lock.lock()
                defer { lock.unlock() }
                if !resolved {
                    compiled = try? NSRegularExpression(pattern: pattern)
                    resolved = true
                }
                return compiled
            }
        }

        private struct CompiledURLRewrite {
            let hostHint: String?
            let regex: LazyRegex
            let rule: AdBlockURLRewriteRule
        }

        private struct CompiledHeaderRewrite {
            let hostHint: String?
            let urlRegex: LazyRegex
            let valueRegex: LazyRegex?
            let rule: AdBlockHeaderRewriteRule
        }

        private struct CompiledBodyRewrite {
            let hostHint: String?
            let urlRegex: LazyRegex
            let bodyRegex: LazyRegex?
            let rule: AdBlockBodyRewriteRule
        }

        private struct CompiledMapLocal {
            let hostHint: String?
            let regex: LazyRegex
            let rule: AdBlockMapLocalRule
        }

        private struct CompiledScript {
            let hostHint: String?
            let regex: LazyRegex
            let rule: AdBlockScriptRule
        }

        private let mitmTargetMatcher: AdBlockPatternUtility.PrecompiledMITMHostMatcher
        private let mitmExcludedMatcher: AdBlockPatternUtility.PrecompiledMITMHostMatcher
        private let appHostMap: [String: String]
        private let bundledScriptSources: [String: String]
        private let scriptSourceLock = NSLock()
        private var lazyScriptCache: [String: String] = [:]
        private var missingScriptURLs: Set<String> = []
        private let urlRewrites: [CompiledURLRewrite]
        private let requestHeaderRewrites: [CompiledHeaderRewrite]
        private let responseHeaderRewrites: [CompiledHeaderRewrite]
        private let requestBodyRewrites: [CompiledBodyRewrite]
        private let responseBodyRewrites: [CompiledBodyRewrite]
        private let mapLocals: [CompiledMapLocal]
        private let requestScripts: [CompiledScript]
        private let responseScripts: [CompiledScript]
        private let maxBodyBytes: Int

        private struct HostRuleIndex<Element> {
            let byHost: [String: [Element]]
            let wildcard: [Element]

            init(_ items: [Element], hostHintOf: (Element) -> String?) {
                var map: [String: [Element]] = [:]
                var anyHost: [Element] = []
                for item in items {
                    if let hint = hostHintOf(item) {
                        map[hint, default: []].append(item)
                    } else {
                        anyHost.append(item)
                    }
                }
                byHost = map
                wildcard = anyHost
            }

            func candidates(forHost host: String?) -> [Element] {
                guard let host, let specific = byHost[host] else {
                    return wildcard
                }
                return wildcard.isEmpty ? specific : (specific + wildcard)
            }
        }

        private let urlRewriteIndex: HostRuleIndex<CompiledURLRewrite>
        private let reqHeaderIndex: HostRuleIndex<CompiledHeaderRewrite>
        private let resHeaderIndex: HostRuleIndex<CompiledHeaderRewrite>
        private let reqBodyIndex: HostRuleIndex<CompiledBodyRewrite>
        private let resBodyIndex: HostRuleIndex<CompiledBodyRewrite>
        private let mapLocalIndex: HostRuleIndex<CompiledMapLocal>
        private let reqScriptIndex: HostRuleIndex<CompiledScript>
        private let resScriptIndex: HostRuleIndex<CompiledScript>
        private let knownExactRuleHosts: Set<String>

        private static let fallbackAppKeywords: [(String, String)] = [
            ("bilibili", "哔哩哔哩"), ("biliapi", "哔哩哔哩"), ("hdslb.com", "哔哩哔哩"),
            ("tieba", "百度贴吧"),
            ("cainiao", "菜鸟"),
            ("taobao", "淘宝 / 阿里"), ("alicdn", "淘宝 / 阿里"), ("mmstat", "淘宝 / 阿里"), ("tanx.com", "淘宝 / 阿里"),
            ("jd.com", "京东"), ("360buy", "京东"),
            ("xiaohongshu", "小红书"), ("xhscdn", "小红书"),
            ("weibo", "微博"),
            ("zhihu", "知乎"),
            ("pangolin", "抖音 / 穿山甲"), ("pangle", "抖音 / 穿山甲"), ("snssdk", "抖音 / 穿山甲"), ("douyin", "抖音 / 穿山甲"), ("zijieapi", "字节跳动"),
            ("gdt.qq.com", "腾讯广告"), ("e.qq.com", "腾讯广告"),
            ("qq.com", "腾讯 / QQ"), ("weixin", "微信"), ("wechat", "微信"),
            ("baidu.com", "百度"), ("pos.baidu.com", "百度广告"),
            ("meituan", "美团"), ("dianping", "大众点评"),
            ("amap.com", "高德地图"),
            ("pocketuni.net", "PU口袋校园"),
            ("12306.cn", "铁路 12306"),
            ("youtube", "YouTube"), ("googlevideo", "YouTube"),
            ("doubleclick", "Google Ads"), ("googlesyndication", "Google Ads"),
        ]

        public init(bundle: ModuleRuntimeBundle, maxBodyBytes: Int? = nil) {
            #if os(iOS)
                self.maxBodyBytes = maxBodyBytes ?? (512 * 1024)
            #else
                self.maxBodyBytes = maxBodyBytes ?? (16 * 1024 * 1024)
            #endif
            let safeTargets = bundle.mitmHostnames.filter {
                AdBlockPatternUtility.isValidMITMHostnamePattern($0) && !AdBlockPatternUtility.isNeverMITMHost($0)
            }
            mitmTargetMatcher = AdBlockPatternUtility.PrecompiledMITMHostMatcher(patterns: safeTargets)
            mitmExcludedMatcher = AdBlockPatternUtility.PrecompiledMITMHostMatcher(patterns: bundle.mitmExcludedHostnames)
            appHostMap = bundle.appHostMap
            bundledScriptSources = bundle.scriptSources

            urlRewrites = bundle.urlRewrites.compactMap { rule in
                guard !rule.pattern.isEmpty else { return nil }
                return CompiledURLRewrite(
                    hostHint: Self.extractHostHint(fromPattern: rule.pattern),
                    regex: LazyRegex(pattern: rule.pattern),
                    rule: rule
                )
            }

            var reqHeaders: [CompiledHeaderRewrite] = []
            var resHeaders: [CompiledHeaderRewrite] = []
            for rule in bundle.headerRewrites where !rule.urlPattern.isEmpty {
                let valRegex = rule.matchPattern.flatMap { $0.isEmpty ? nil : LazyRegex(pattern: $0) }
                let compiled = CompiledHeaderRewrite(
                    hostHint: Self.extractHostHint(fromPattern: rule.urlPattern),
                    urlRegex: LazyRegex(pattern: rule.urlPattern),
                    valueRegex: valRegex,
                    rule: rule
                )
                if rule.direction == .request {
                    reqHeaders.append(compiled)
                } else {
                    resHeaders.append(compiled)
                }
            }
            requestHeaderRewrites = reqHeaders
            responseHeaderRewrites = resHeaders

            var reqBodies: [CompiledBodyRewrite] = []
            var resBodies: [CompiledBodyRewrite] = []
            for rule in bundle.bodyRewrites where !rule.urlPattern.isEmpty {
                let bodyRegex = (rule.isJQ || rule.matchPattern.isEmpty) ? nil : LazyRegex(pattern: rule.matchPattern)
                let compiled = CompiledBodyRewrite(
                    hostHint: Self.extractHostHint(fromPattern: rule.urlPattern),
                    urlRegex: LazyRegex(pattern: rule.urlPattern),
                    bodyRegex: bodyRegex,
                    rule: rule
                )
                if rule.direction == .request {
                    reqBodies.append(compiled)
                } else {
                    resBodies.append(compiled)
                }
            }
            requestBodyRewrites = reqBodies
            responseBodyRewrites = resBodies

            mapLocals = bundle.mapLocals.compactMap { rule in
                guard !rule.urlPattern.isEmpty else { return nil }
                return CompiledMapLocal(
                    hostHint: Self.extractHostHint(fromPattern: rule.urlPattern),
                    regex: LazyRegex(pattern: rule.urlPattern),
                    rule: rule
                )
            }

            var reqScripts: [CompiledScript] = []
            var resScripts: [CompiledScript] = []
            for rule in bundle.scripts where !rule.urlPattern.isEmpty && !rule.scriptURL.isEmpty {
                let compiled = CompiledScript(
                    hostHint: Self.extractHostHint(fromPattern: rule.urlPattern),
                    regex: LazyRegex(pattern: rule.urlPattern),
                    rule: rule
                )
                if rule.type == .httpRequest {
                    reqScripts.append(compiled)
                } else {
                    resScripts.append(compiled)
                }
            }
            requestScripts = reqScripts
            responseScripts = resScripts

            urlRewriteIndex = HostRuleIndex(urlRewrites, hostHintOf: \.hostHint)
            reqHeaderIndex = HostRuleIndex(reqHeaders, hostHintOf: \.hostHint)
            resHeaderIndex = HostRuleIndex(resHeaders, hostHintOf: \.hostHint)
            reqBodyIndex = HostRuleIndex(reqBodies, hostHintOf: \.hostHint)
            resBodyIndex = HostRuleIndex(resBodies, hostHintOf: \.hostHint)
            mapLocalIndex = HostRuleIndex(mapLocals, hostHintOf: \.hostHint)
            reqScriptIndex = HostRuleIndex(reqScripts, hostHintOf: \.hostHint)
            resScriptIndex = HostRuleIndex(resScripts, hostHintOf: \.hostHint)

            var exactRuleHosts = Set<String>()
            exactRuleHosts.formUnion(urlRewriteIndex.byHost.keys)
            exactRuleHosts.formUnion(reqHeaderIndex.byHost.keys)
            exactRuleHosts.formUnion(resHeaderIndex.byHost.keys)
            exactRuleHosts.formUnion(reqBodyIndex.byHost.keys)
            exactRuleHosts.formUnion(resBodyIndex.byHost.keys)
            exactRuleHosts.formUnion(mapLocalIndex.byHost.keys)
            exactRuleHosts.formUnion(reqScriptIndex.byHost.keys)
            exactRuleHosts.formUnion(resScriptIndex.byHost.keys)
            knownExactRuleHosts = exactRuleHosts
        }

        public var bodyBufferLimit: Int {
            maxBodyBytes
        }

        public func isMITMTarget(host: String) -> Bool {
            let lower = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !lower.isEmpty else { return false }
            if AdBlockPatternUtility.isNeverMITMHost(lower) {
                return false
            }
            if mitmExcludedMatcher.matches(lower) {
                return false
            }
            return mitmTargetMatcher.matches(lower)
        }

        public func hostHasActiveRules(_ host: String) -> Bool {
            let lower = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !lower.isEmpty else { return false }
            if knownExactRuleHosts.contains(lower) {
                return true
            }
            return isMITMTarget(host: lower)
        }

        public func resolveAppName(forHost rawHost: String) -> String {
            let host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !host.isEmpty else { return "Unknown" }

            if let exact = appHostMap[host] {
                return exact
            }
            var candidate = host
            while let dot = candidate.firstIndex(of: ".") {
                candidate = String(candidate[candidate.index(after: dot)...])
                if !candidate.contains(".") { break }
                if let mapped = appHostMap[candidate] {
                    return mapped
                }
            }

            for (keyword, name) in Self.fallbackAppKeywords where host.contains(keyword) {
                return name
            }
            return host
        }

        public func needsRequestBuffering(for url: String) -> Bool {
            let host = Self.hostFromURLString(url)
            if reqBodyIndex.candidates(forHost: host).contains(where: { matchesURL($0.urlRegex, hostHint: $0.hostHint, url: url, reqHost: host) }) {
                return true
            }
            if reqScriptIndex.candidates(forHost: host).contains(where: { $0.rule.requiresBody && matchesURL($0.regex, hostHint: $0.hostHint, url: url, reqHost: host) }) {
                return true
            }
            return false
        }

        public func needsResponseBuffering(for url: String) -> Bool {
            let host = Self.hostFromURLString(url)
            if resHeaderIndex.candidates(forHost: host).contains(where: { matchesURL($0.urlRegex, hostHint: $0.hostHint, url: url, reqHost: host) }) {
                return true
            }
            if resBodyIndex.candidates(forHost: host).contains(where: { matchesURL($0.urlRegex, hostHint: $0.hostHint, url: url, reqHost: host) }) {
                return true
            }
            if resScriptIndex.candidates(forHost: host).contains(where: { matchesURL($0.regex, hostHint: $0.hostHint, url: url, reqHost: host) }) {
                return true
            }
            return false
        }

        public func needsResponseBodyBuffering(for url: String) -> Bool {
            let host = Self.hostFromURLString(url)
            if resBodyIndex.candidates(forHost: host).contains(where: { matchesURL($0.urlRegex, hostHint: $0.hostHint, url: url, reqHost: host) }) {
                return true
            }
            if resScriptIndex.candidates(forHost: host).contains(where: { $0.rule.requiresBody && matchesURL($0.regex, hostHint: $0.hostHint, url: url, reqHost: host) }) {
                return true
            }
            return false
        }

        public func hasMatchingRequestScript(for url: String) -> Bool {
            let host = Self.hostFromURLString(url)
            return reqScriptIndex.candidates(forHost: host).contains { matchesURL($0.regex, hostHint: $0.hostHint, url: url, reqHost: host) }
        }

        public func hasMatchingResponseScript(for url: String) -> Bool {
            let host = Self.hostFromURLString(url)
            return resScriptIndex.candidates(forHost: host).contains { matchesURL($0.regex, hostHint: $0.hostHint, url: url, reqHost: host) }
        }

        // MARK: - Request Phase

        public func evaluateRequest(
            _ originalRequest: MITMHTTPRequest,
            scriptRuntime: ScriptRuntime?
        ) -> MITMRequestDecision {
            var request = originalRequest
            var reqHost = request.host.lowercased()

            // 1. Map Local
            for entry in mapLocalIndex.candidates(forHost: reqHost) where matchesURL(entry.regex, hostHint: entry.hostHint, url: request.url, reqHost: reqHost) {
                return .respond(buildMapLocalResponse(entry.rule))
            }

            // 2. URL Rewrite
            for entry in urlRewriteIndex.candidates(forHost: reqHost) where matchesURL(entry.regex, hostHint: entry.hostHint, url: request.url, reqHost: reqHost) {
                switch entry.rule.action {
                case .reject:
                    return .closeConnection
                case .reject200:
                    return .respond(MITMHTTPResponse(
                        statusCode: 200,
                        headers: [
                            MITMHTTPHeader(name: "Content-Type", value: "text/plain; charset=utf-8"),
                            MITMHTTPHeader(name: "Content-Length", value: "0"),
                        ],
                        body: Data()
                    ))
                case .rejectImg:
                    return .respond(MITMHTTPResponse(
                        statusCode: 200,
                        headers: [
                            MITMHTTPHeader(name: "Content-Type", value: "image/gif"),
                            MITMHTTPHeader(name: "Content-Length", value: "\(Self.tinyGIFData.count)"),
                        ],
                        body: Self.tinyGIFData
                    ))
                case .rejectDict:
                    let body = Data("{}".utf8)
                    return .respond(MITMHTTPResponse(
                        statusCode: 200,
                        headers: [
                            MITMHTTPHeader(name: "Content-Type", value: "application/json; charset=utf-8"),
                            MITMHTTPHeader(name: "Content-Length", value: "\(body.count)"),
                        ],
                        body: body
                    ))
                case .rejectArray:
                    let body = Data("[]".utf8)
                    return .respond(MITMHTTPResponse(
                        statusCode: 200,
                        headers: [
                            MITMHTTPHeader(name: "Content-Type", value: "application/json; charset=utf-8"),
                            MITMHTTPHeader(name: "Content-Length", value: "\(body.count)"),
                        ],
                        body: body
                    ))
                case .redirect302, .redirect307:
                    if let replacement = entry.rule.replacement {
                        let targetURL = replaceMatches(entry.regex, in: request.url, template: replacement)
                        let code = entry.rule.action == .redirect307 ? 307 : 302
                        return .respond(MITMHTTPResponse(
                            statusCode: code,
                            headers: [
                                MITMHTTPHeader(name: "Location", value: targetURL),
                                MITMHTTPHeader(name: "Content-Length", value: "0"),
                            ],
                            body: Data()
                        ))
                    }
                case .header:
                    if let replacement = entry.rule.replacement {
                        let newURL = replaceMatches(entry.regex, in: request.url, template: replacement)
                        applyRewrittenURL(newURL, to: &request)
                        reqHost = request.host.lowercased()
                    }
                }
            }

            // 3. Request Header Rewrites
            for entry in reqHeaderIndex.candidates(forHost: reqHost) where matchesURL(entry.urlRegex, hostHint: entry.hostHint, url: request.url, reqHost: reqHost) {
                applyHeaderRewrite(entry, to: &request.headers)
            }

            // 4. Request Body Rewrites
            if !request.body.isEmpty {
                let matchingBodyRules = reqBodyIndex.candidates(forHost: reqHost).filter {
                    matchesURL($0.urlRegex, hostHint: $0.hostHint, url: request.url, reqHost: reqHost)
                }
                if !matchingBodyRules.isEmpty, var text = String(data: request.body, encoding: .utf8) {
                    var changed = false
                    for entry in matchingBodyRules {
                        if let bodyRegex = entry.bodyRegex {
                            let updated = replaceMatches(bodyRegex, in: text, template: entry.rule.replacement)
                            if updated != text {
                                text = updated
                                changed = true
                            }
                        }
                    }
                    if changed {
                        request.body = Data(text.utf8)
                        request.setHeader(named: "Content-Length", value: "\(request.body.count)")
                        request.removeHeader(named: "Transfer-Encoding")
                    }
                }
            }

            // 5. Request Scripts
            if let scriptRuntime {
                for entry in reqScriptIndex.candidates(forHost: reqHost) where matchesURL(entry.regex, hostHint: entry.hostHint, url: request.url, reqHost: reqHost) {
                    guard let source = resolveScriptSource(for: entry.rule.scriptURL) else { continue }
                    let outcome = scriptRuntime.executeRequestScript(
                        rule: entry.rule,
                        source: source,
                        request: request
                    )
                    switch outcome {
                    case .passthrough:
                        break
                    case let .shortCircuit(response):
                        return .respond(response)
                    case let .modifiedRequest(updated):
                        request = updated
                        reqHost = request.host.lowercased()
                    }
                }
            }

            let needsResBuffering = needsResponseBuffering(for: request.url)
            return .forward(request, needsResponseBuffering: needsResBuffering)
        }

        // MARK: - Response Phase

        public func evaluateResponse(
            request: MITMHTTPRequest,
            response originalResponse: MITMHTTPResponse,
            scriptRuntime: ScriptRuntime?
        ) -> MITMHTTPResponse {
            var response = originalResponse
            let reqHost = request.host.lowercased()

            // 1. Response Header Rewrites
            for entry in resHeaderIndex.candidates(forHost: reqHost) where matchesURL(entry.urlRegex, hostHint: entry.hostHint, url: request.url, reqHost: reqHost) {
                applyHeaderRewrite(entry, to: &response.headers)
            }

            let matchingBodyRules = resBodyIndex.candidates(forHost: reqHost).filter {
                matchesURL($0.urlRegex, hostHint: $0.hostHint, url: request.url, reqHost: reqHost)
            }
            let matchingScripts = resScriptIndex.candidates(forHost: reqHost).filter {
                matchesURL($0.regex, hostHint: $0.hostHint, url: request.url, reqHost: reqHost)
            }
            guard !matchingBodyRules.isEmpty || !matchingScripts.isEmpty else {
                return response
            }

            let needsBody = !matchingBodyRules.isEmpty || matchingScripts.contains(where: { $0.rule.requiresBody })
            var bodyWasDecompressed = false
            var bodyModified = false

            if needsBody && !response.body.isEmpty {
                if let encoding = response.headerValue(named: "Content-Encoding"), !encoding.isEmpty, encoding.lowercased() != "identity" {
                    if let decoded = HTTPCompression.decompress(response.body, contentEncoding: encoding, maxOutputBytes: maxBodyBytes) {
                        response.body = decoded
                        bodyWasDecompressed = true
                    }
                }
            }

            // 2. Response Body Rewrites
            if !matchingBodyRules.isEmpty && !response.body.isEmpty,
               var text = String(data: response.body, encoding: .utf8)
            {
                for entry in matchingBodyRules {
                    if entry.rule.isJQ {
                        if let updated = applyBasicJQTransform(text, expression: entry.rule.matchPattern) {
                            text = updated
                            bodyModified = true
                        }
                    } else if let bodyRegex = entry.bodyRegex {
                        let updated = replaceMatches(bodyRegex, in: text, template: entry.rule.replacement)
                        if updated != text {
                            text = updated
                            bodyModified = true
                        }
                    }
                }
                if bodyModified {
                    response.body = Data(text.utf8)
                }
            }

            // 3. Response Scripts
            if let scriptRuntime {
                for entry in matchingScripts {
                    guard let source = resolveScriptSource(for: entry.rule.scriptURL) else { continue }
                    if let updated = scriptRuntime.executeResponseScript(
                        rule: entry.rule,
                        source: source,
                        request: request,
                        response: response
                    ) {
                        if updated.body != response.body {
                            bodyModified = true
                        }
                        response = updated
                    }
                }
            }

            if bodyWasDecompressed || bodyModified {
                response.removeHeader(named: "Content-Encoding")
                response.removeHeader(named: "Transfer-Encoding")
                response.setHeader(named: "Content-Length", value: "\(response.body.count)")
            }

            return response
        }

        public func clearCaches() {
            scriptSourceLock.lock()
            lazyScriptCache.removeAll(keepingCapacity: false)
            missingScriptURLs.removeAll(keepingCapacity: false)
            scriptSourceLock.unlock()
        }

        // MARK: - Helpers

        private func resolveScriptSource(for scriptURL: String) -> String? {

            if let bundled = bundledScriptSources[scriptURL], !bundled.isEmpty {
                return bundled
            }
            scriptSourceLock.lock()
            if let cached = lazyScriptCache[scriptURL] {
                scriptSourceLock.unlock()
                return cached
            }
            if missingScriptURLs.contains(scriptURL) {
                scriptSourceLock.unlock()
                return nil
            }
            scriptSourceLock.unlock()

            let loaded = AdBlockModuleManager.readCachedScript(for: scriptURL)
            scriptSourceLock.lock()
            if let loaded, !loaded.isEmpty {
                lazyScriptCache[scriptURL] = loaded
                scriptSourceLock.unlock()
                return loaded
            }
            missingScriptURLs.insert(scriptURL)
            scriptSourceLock.unlock()
            return nil
        }

        private static func hostFromURLString(_ urlString: String) -> String? {
            URL(string: urlString)?.host?.lowercased()
        }

        private static func extractHostHint(fromPattern pattern: String) -> String? {
            var s = pattern.trimmingCharacters(in: .whitespacesAndNewlines)
            guard s.hasPrefix("^") else { return nil }
            s.removeFirst()

            var matchedPrefix = false
            for prefix in ["https?:\\/\\/", "https?://", "https:\\/\\/", "https://", "http:\\/\\/", "http://"] {
                if s.lowercased().hasPrefix(prefix) {
                    s = String(s.dropFirst(prefix.count))
                    matchedPrefix = true
                    break
                }
            }
            guard matchedPrefix else { return nil }

            var host = ""
            var escaped = false
            var endedAtSlash = false
            for ch in s {
                if escaped {
                    if ch == "." {
                        host.append(".")
                    } else if ch == "/" {
                        endedAtSlash = true
                        break
                    } else {
                        return nil
                    }
                    escaped = false
                    continue
                }
                if ch == "\\" {
                    escaped = true
                    continue
                }
                if ch == "/" || ch == ":" {
                    endedAtSlash = true
                    break
                }
                // Any regex metacharacter inside host part disables host hint so regex runs normally.
                if "*+?()[]{}|^$.".contains(ch) {
                    return nil
                }
                host.append(ch)
            }
            guard endedAtSlash else { return nil }
            let lower = host.lowercased()
            let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz0123456789.-")
            guard !lower.isEmpty,
                  lower.contains("."),
                  !lower.hasPrefix("."),
                  !lower.hasSuffix("."),
                  lower.unicodeScalars.allSatisfy({ allowed.contains($0) })
            else {
                return nil
            }
            return lower
        }

        private func matchesURL(_ lazyRegex: LazyRegex, hostHint: String?, url: String, reqHost: String?) -> Bool {
            if let hostHint, let reqHost, hostHint != reqHost {
                return false
            }
            guard let regex = lazyRegex.expression() else { return false }
            let range = NSRange(url.startIndex ..< url.endIndex, in: url)
            return regex.firstMatch(in: url, options: [], range: range) != nil
        }

        private func replaceMatches(_ lazyRegex: LazyRegex, in text: String, template: String) -> String {
            guard let regex = lazyRegex.expression() else { return text }
            let range = NSRange(text.startIndex ..< text.endIndex, in: text)
            return regex.stringByReplacingMatches(in: text, options: [], range: range, withTemplate: template)
        }

        private func applyRewrittenURL(_ newURLString: String, to request: inout MITMHTTPRequest) {
            guard let url = URL(string: newURLString) else { return }
            request.url = newURLString
            if let host = url.host, !host.isEmpty {
                request.host = host
                request.port = url.port ?? (url.scheme?.lowercased() == "https" ? 443 : 80)
                request.isTLS = url.scheme?.lowercased() == "https"
                let hostHeader = url.port != nil ? "\(host):\(url.port!)" : host
                request.setHeader(named: "Host", value: hostHeader)
            }
            var path = url.path.isEmpty ? "/" : url.path
            if let query = url.query, !query.isEmpty {
                path += "?\(query)"
            }
            request.path = path
        }

        private func applyHeaderRewrite(_ entry: CompiledHeaderRewrite, to headers: inout [MITMHTTPHeader]) {
            let targetLower = entry.rule.headerName.lowercased()
            switch entry.rule.operation {
            case .delete:
                headers.removeAll { $0.name.lowercased() == targetLower }
            case .add:
                headers.append(MITMHTTPHeader(name: entry.rule.headerName, value: entry.rule.value ?? ""))
            case .replace:
                let newVal = entry.rule.value ?? ""
                if let idx = headers.firstIndex(where: { $0.name.lowercased() == targetLower }) {
                    headers[idx].value = newVal
                } else {
                    headers.append(MITMHTTPHeader(name: entry.rule.headerName, value: newVal))
                }
            case .replaceRegex:
                guard let valRegex = entry.valueRegex else { return }
                let replacement = entry.rule.value ?? ""
                for idx in headers.indices where headers[idx].name.lowercased() == targetLower {
                    headers[idx].value = replaceMatches(valRegex, in: headers[idx].value, template: replacement)
                }
            }
        }

        private func buildMapLocalResponse(_ rule: AdBlockMapLocalRule) -> MITMHTTPResponse {
            let body: Data
            var defaultContentType = "text/plain; charset=utf-8"
            switch rule.dataType {
            case .tinyGif:
                body = Self.tinyGIFData
                defaultContentType = "image/gif"
            case .base64:
                body = Data(base64Encoded: rule.data) ?? Data()
                defaultContentType = "application/octet-stream"
            case .text:
                body = Data(rule.data.utf8)
                let trimmed = rule.data.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.hasPrefix("{") || trimmed.hasPrefix("[") {
                    defaultContentType = "application/json; charset=utf-8"
                }
            }

            var headers = rule.headers.map { MITMHTTPHeader(name: $0.key, value: $0.value) }
            if !headers.contains(where: { $0.name.lowercased() == "content-type" }) {
                headers.append(MITMHTTPHeader(name: "Content-Type", value: defaultContentType))
            }
            headers.removeAll { $0.name.lowercased() == "content-length" }
            headers.append(MITMHTTPHeader(name: "Content-Length", value: "\(body.count)"))

            return MITMHTTPResponse(statusCode: rule.statusCode, headers: headers, body: body)
        }

        /// Handles common Surge `http-response-jq` ad-stripping idioms (including `|` pipelines):
        /// - `del(.a.b, .c.d)`
        /// - `delpaths([["a","b"],["c","d"]])`
        /// - `.a.b = <json5_value>`
        /// - `.a.b |= map(select(.k != "v"))` / `== "v"`
        private func applyBasicJQTransform(_ jsonString: String, expression: String) -> String? {
            let trimmed = expression.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty,
                  let data = jsonString.data(using: .utf8),
                  var obj = (try? JSONSerialization.jsonObject(with: data, options: [.mutableContainers])) as? [String: Any]
            else {
                return nil
            }

            let stages = splitJQPipelineStages(trimmed)
            var changed = false

            for stage in stages {
                let s = stage.trimmingCharacters(in: .whitespacesAndNewlines)
                if s.hasPrefix("del("), s.hasSuffix(")") {
                    let inner = String(s.dropFirst(4).dropLast())
                    let pathLists = inner
                        .split(separator: ",")
                        .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: ".").map(String.init).filter { !$0.isEmpty } }
                        .filter { !$0.isEmpty }
                    for components in pathLists where removeJSONPath(components, in: &obj) {
                        changed = true
                    }
                } else if s.hasPrefix("delpaths("), s.hasSuffix(")") {
                    let inner = String(s.dropFirst(9).dropLast())
                    if let innerData = inner.data(using: .utf8),
                       let parsed = try? JSONSerialization.jsonObject(with: innerData, options: [.json5Allowed]) as? [[String]]
                    {
                        for components in parsed where !components.isEmpty && removeJSONPath(components, in: &obj) {
                            changed = true
                        }
                    }
                } else if let eqRange = findTopLevelAssignment(in: s, op: "|=") {
                    let lhs = String(s[..<eqRange.lowerBound]).trimmingCharacters(in: .whitespacesAndNewlines)
                    let rhs = String(s[eqRange.upperBound...]).trimmingCharacters(in: .whitespacesAndNewlines)
                    let components = lhs.split(separator: ".").map(String.init).filter { !$0.isEmpty }
                    if !components.isEmpty,
                       let filter = parseSimpleMapSelect(rhs),
                       applyMapSelectFilter(components: components, filter: filter, in: &obj)
                    {
                        changed = true
                    }
                } else if let eqRange = findTopLevelAssignment(in: s, op: "=") {
                    let lhs = String(s[..<eqRange.lowerBound]).trimmingCharacters(in: .whitespacesAndNewlines)
                    let rhs = String(s[eqRange.upperBound...]).trimmingCharacters(in: .whitespacesAndNewlines)
                    let components = lhs.split(separator: ".").map(String.init).filter { !$0.isEmpty }
                    if !components.isEmpty,
                       let rhsData = rhs.data(using: .utf8),
                       let rhsValue = try? JSONSerialization.jsonObject(with: rhsData, options: [.fragmentsAllowed, .json5Allowed]),
                       setJSONPath(components, value: rhsValue, in: &obj)
                    {
                        changed = true
                    }
                }
            }

            guard changed,
                  let outData = try? JSONSerialization.data(withJSONObject: obj, options: []),
                  let outStr = String(data: outData, encoding: .utf8)
            else {
                return nil
            }
            return outStr
        }

        private func splitJQPipelineStages(_ expr: String) -> [String] {
            var stages: [String] = []
            var current = ""
            var depthParen = 0
            var depthBracket = 0
            var depthBrace = 0
            var inQuote = false
            var escaped = false

            for ch in expr {
                if escaped {
                    current.append(ch)
                    escaped = false
                    continue
                }
                if ch == "\\" && inQuote {
                    current.append(ch)
                    escaped = true
                    continue
                }
                if ch == "\"" {
                    inQuote.toggle()
                    current.append(ch)
                    continue
                }
                if !inQuote {
                    switch ch {
                    case "(": depthParen += 1
                    case ")": depthParen = max(0, depthParen - 1)
                    case "[": depthBracket += 1
                    case "]": depthBracket = max(0, depthBracket - 1)
                    case "{": depthBrace += 1
                    case "}": depthBrace = max(0, depthBrace - 1)
                    case "|":
                        if depthParen == 0 && depthBracket == 0 && depthBrace == 0 {
                            stages.append(current)
                            current = ""
                            continue
                        }
                    default: break
                    }
                }
                current.append(ch)
            }
            if !current.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                stages.append(current)
            }
            return stages
        }

        private func findTopLevelAssignment(in stage: String, op: String) -> Range<String.Index>? {
            var depthParen = 0
            var depthBracket = 0
            var depthBrace = 0
            var inQuote = false
            var escaped = false
            var idx = stage.startIndex

            while idx < stage.endIndex {
                let ch = stage[idx]
                if escaped {
                    escaped = false
                    idx = stage.index(after: idx)
                    continue
                }
                if ch == "\\" && inQuote {
                    escaped = true
                    idx = stage.index(after: idx)
                    continue
                }
                if ch == "\"" {
                    inQuote.toggle()
                } else if !inQuote {
                    switch ch {
                    case "(": depthParen += 1
                    case ")": depthParen = max(0, depthParen - 1)
                    case "[": depthBracket += 1
                    case "]": depthBracket = max(0, depthBracket - 1)
                    case "{": depthBrace += 1
                    case "}": depthBrace = max(0, depthBrace - 1)
                    default:
                        if depthParen == 0 && depthBracket == 0 && depthBrace == 0,
                           stage[idx...].hasPrefix(op)
                        {
                            let end = stage.index(idx, offsetBy: op.count)
                            // Avoid mistaking == or != for =
                            if op == "=" {
                                if idx > stage.startIndex {
                                    let prev = stage[stage.index(before: idx)]
                                    if prev == "!" || prev == "=" || prev == "<" || prev == ">" || prev == "|" {
                                        idx = stage.index(after: idx)
                                        continue
                                    }
                                }
                                if end < stage.endIndex && stage[end] == "=" {
                                    idx = stage.index(after: end)
                                    continue
                                }
                            }
                            return idx ..< end
                        }
                    }
                }
                idx = stage.index(after: idx)
            }
            return nil
        }

        private struct SimpleMapSelectFilter {
            let fieldPath: [String]
            let isNegated: Bool
            let matchValue: String
        }

        private func parseSimpleMapSelect(_ rhs: String) -> SimpleMapSelectFilter? {
            let t = rhs.trimmingCharacters(in: .whitespacesAndNewlines)
            guard t.hasPrefix("map("), t.hasSuffix(")") else { return nil }
            let innerMap = String(t.dropFirst(4).dropLast()).trimmingCharacters(in: .whitespacesAndNewlines)
            guard innerMap.hasPrefix("select("), innerMap.hasSuffix(")") else { return nil }
            let cond = String(innerMap.dropFirst(7).dropLast()).trimmingCharacters(in: .whitespacesAndNewlines)

            let op: String
            let isNegated: Bool
            if cond.contains("!=") {
                op = "!="
                isNegated = true
            } else if cond.contains("==") {
                op = "=="
                isNegated = false
            } else {
                return nil
            }
            let parts = cond.components(separatedBy: op)
            guard parts.count == 2 else { return nil }
            let fieldParts = parts[0].trimmingCharacters(in: .whitespacesAndNewlines)
                .split(separator: ".").map(String.init).filter { !$0.isEmpty }
            guard !fieldParts.isEmpty else { return nil }
            var valStr = parts[1].trimmingCharacters(in: .whitespacesAndNewlines)
            if valStr.hasPrefix("\""), valStr.hasSuffix("\""), valStr.count >= 2 {
                valStr = String(valStr.dropFirst().dropLast())
            }
            return SimpleMapSelectFilter(fieldPath: fieldParts, isNegated: isNegated, matchValue: valStr)
        }

        private func applyMapSelectFilter(components: [String], filter: SimpleMapSelectFilter, in dict: inout [String: Any]) -> Bool {
            guard let first = components.first else { return false }
            if components.count == 1 {
                guard let arr = dict[first] as? [[String: Any]] else { return false }
                let filtered = arr.filter { item in
                    var cur: Any? = item
                    for key in filter.fieldPath {
                        guard let m = cur as? [String: Any] else { cur = nil; break }
                        cur = m[key]
                    }
                    let strVal = cur.map { "\($0)" } ?? ""
                    let matches = strVal == filter.matchValue
                    return filter.isNegated ? !matches : matches
                }
                if filtered.count != arr.count {
                    dict[first] = filtered
                    return true
                }
                return false
            }
            if var child = dict[first] as? [String: Any] {
                let updated = applyMapSelectFilter(components: Array(components.dropFirst()), filter: filter, in: &child)
                if updated { dict[first] = child }
                return updated
            }
            return false
        }

        private func setJSONPath(_ components: [String], value: Any, in dict: inout [String: Any]) -> Bool {
            guard let first = components.first else { return false }
            if components.count == 1 {
                guard dict[first] != nil else { return false }
                dict[first] = value
                return true
            }
            if var child = dict[first] as? [String: Any] {
                let updated = setJSONPath(Array(components.dropFirst()), value: value, in: &child)
                if updated { dict[first] = child }
                return updated
            }
            return false
        }

        private func removeJSONPath(_ components: [String], in dict: inout [String: Any]) -> Bool {
            guard let first = components.first else { return false }
            if components.count == 1 {
                return dict.removeValue(forKey: first) != nil
            }
            if var child = dict[first] as? [String: Any] {
                let removed = removeJSONPath(Array(components.dropFirst()), in: &child)
                if removed {
                    dict[first] = child
                }
                return removed
            }
            return false
        }
    }
#endif
