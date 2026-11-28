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

        private struct CompiledURLRewrite {
            let regex: NSRegularExpression
            let rule: AdBlockURLRewriteRule
        }

        private struct CompiledHeaderRewrite {
            let urlRegex: NSRegularExpression
            let valueRegex: NSRegularExpression?
            let rule: AdBlockHeaderRewriteRule
        }

        private struct CompiledBodyRewrite {
            let urlRegex: NSRegularExpression
            let bodyRegex: NSRegularExpression?
            let rule: AdBlockBodyRewriteRule
        }

        private struct CompiledMapLocal {
            let regex: NSRegularExpression
            let rule: AdBlockMapLocalRule
        }

        private struct CompiledScript {
            let regex: NSRegularExpression
            let rule: AdBlockScriptRule
            let source: String
        }

        private let mitmHostnames: [String]
        private let mitmExcludedHostnames: [String]
        private let urlRewrites: [CompiledURLRewrite]
        private let requestHeaderRewrites: [CompiledHeaderRewrite]
        private let responseHeaderRewrites: [CompiledHeaderRewrite]
        private let requestBodyRewrites: [CompiledBodyRewrite]
        private let responseBodyRewrites: [CompiledBodyRewrite]
        private let mapLocals: [CompiledMapLocal]
        private let requestScripts: [CompiledScript]
        private let responseScripts: [CompiledScript]
        private let maxBodyBytes: Int

        public init(bundle: ModuleRuntimeBundle, maxBodyBytes: Int? = nil) {
            #if os(iOS)
                self.maxBodyBytes = maxBodyBytes ?? (2 * 1024 * 1024)
            #else
                self.maxBodyBytes = maxBodyBytes ?? (16 * 1024 * 1024)
            #endif
            mitmHostnames = bundle.mitmHostnames
            mitmExcludedHostnames = bundle.mitmExcludedHostnames

            urlRewrites = bundle.urlRewrites.compactMap { rule in
                guard let regex = try? NSRegularExpression(pattern: rule.pattern) else { return nil }
                return CompiledURLRewrite(regex: regex, rule: rule)
            }

            var reqHeaders: [CompiledHeaderRewrite] = []
            var resHeaders: [CompiledHeaderRewrite] = []
            for rule in bundle.headerRewrites {
                guard let urlRegex = try? NSRegularExpression(pattern: rule.urlPattern) else { continue }
                let valRegex = rule.matchPattern.flatMap { try? NSRegularExpression(pattern: $0) }
                let compiled = CompiledHeaderRewrite(urlRegex: urlRegex, valueRegex: valRegex, rule: rule)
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
            for rule in bundle.bodyRewrites {
                guard let urlRegex = try? NSRegularExpression(pattern: rule.urlPattern) else { continue }
                let bodyRegex = rule.isJQ ? nil : (try? NSRegularExpression(pattern: rule.matchPattern))
                let compiled = CompiledBodyRewrite(urlRegex: urlRegex, bodyRegex: bodyRegex, rule: rule)
                if rule.direction == .request {
                    reqBodies.append(compiled)
                } else {
                    resBodies.append(compiled)
                }
            }
            requestBodyRewrites = reqBodies
            responseBodyRewrites = resBodies

            mapLocals = bundle.mapLocals.compactMap { rule in
                guard let regex = try? NSRegularExpression(pattern: rule.urlPattern) else { return nil }
                return CompiledMapLocal(regex: regex, rule: rule)
            }

            var reqScripts: [CompiledScript] = []
            var resScripts: [CompiledScript] = []
            for rule in bundle.scripts {
                guard let regex = try? NSRegularExpression(pattern: rule.urlPattern),
                      let source = bundle.scriptSources[rule.scriptURL],
                      !source.isEmpty
                else {
                    continue
                }
                let compiled = CompiledScript(regex: regex, rule: rule, source: source)
                if rule.type == .httpRequest {
                    reqScripts.append(compiled)
                } else {
                    resScripts.append(compiled)
                }
            }
            requestScripts = reqScripts
            responseScripts = resScripts
        }

        public var bodyBufferLimit: Int {
            maxBodyBytes
        }

        public func isMITMTarget(host: String) -> Bool {
            let lower = host.lowercased()
            for excluded in mitmExcludedHostnames {
                if AdBlockPatternUtility.matchesMITMHostname(lower, pattern: excluded) {
                    return false
                }
            }
            for pattern in mitmHostnames {
                if AdBlockPatternUtility.matchesMITMHostname(lower, pattern: pattern) {
                    return true
                }
            }
            return false
        }

        public func needsRequestBuffering(for url: String) -> Bool {
            if requestBodyRewrites.contains(where: { matches($0.urlRegex, url) }) {
                return true
            }
            if requestScripts.contains(where: { $0.rule.requiresBody && matches($0.regex, url) }) {
                return true
            }
            return false
        }

        public func needsResponseBuffering(for url: String) -> Bool {
            if responseHeaderRewrites.contains(where: { matches($0.urlRegex, url) }) {
                return true
            }
            if responseBodyRewrites.contains(where: { matches($0.urlRegex, url) }) {
                return true
            }
            if responseScripts.contains(where: { matches($0.regex, url) }) {
                return true
            }
            return false
        }

        public func needsResponseBodyBuffering(for url: String) -> Bool {
            if responseBodyRewrites.contains(where: { matches($0.urlRegex, url) }) {
                return true
            }
            if responseScripts.contains(where: { $0.rule.requiresBody && matches($0.regex, url) }) {
                return true
            }
            return false
        }

        public func hasMatchingRequestScript(for url: String) -> Bool {
            requestScripts.contains { matches($0.regex, url) }
        }

        public func hasMatchingResponseScript(for url: String) -> Bool {
            responseScripts.contains { matches($0.regex, url) }
        }

        // MARK: - Request Phase

        public func evaluateRequest(
            _ originalRequest: MITMHTTPRequest,
            scriptRuntime: ScriptRuntime?
        ) -> MITMRequestDecision {
            var request = originalRequest

            // 1. Map Local
            for entry in mapLocals where matches(entry.regex, request.url) {
                return .respond(buildMapLocalResponse(entry.rule))
            }

            // 2. URL Rewrite
            for entry in urlRewrites where matches(entry.regex, request.url) {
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
                    }
                }
            }

            // 3. Request Header Rewrites
            for entry in requestHeaderRewrites where matches(entry.urlRegex, request.url) {
                applyHeaderRewrite(entry, to: &request.headers)
            }

            // 4. Request Body Rewrites
            if !request.body.isEmpty {
                let matchingBodyRules = requestBodyRewrites.filter { matches($0.urlRegex, request.url) }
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
                for entry in requestScripts where matches(entry.regex, request.url) {
                    let outcome = scriptRuntime.executeRequestScript(
                        rule: entry.rule,
                        source: entry.source,
                        request: request
                    )
                    switch outcome {
                    case .passthrough:
                        break
                    case let .shortCircuit(response):
                        return .respond(response)
                    case let .modifiedRequest(updated):
                        request = updated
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

            // 1. Response Header Rewrites
            for entry in responseHeaderRewrites where matches(entry.urlRegex, request.url) {
                applyHeaderRewrite(entry, to: &response.headers)
            }

            let matchingBodyRules = responseBodyRewrites.filter { matches($0.urlRegex, request.url) }
            let matchingScripts = responseScripts.filter { matches($0.regex, request.url) }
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
                    if let updated = scriptRuntime.executeResponseScript(
                        rule: entry.rule,
                        source: entry.source,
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

        // MARK: - Helpers

        private func matches(_ regex: NSRegularExpression, _ text: String) -> Bool {
            let range = NSRange(text.startIndex ..< text.endIndex, in: text)
            return regex.firstMatch(in: text, options: [], range: range) != nil
        }

        private func replaceMatches(_ regex: NSRegularExpression, in text: String, template: String) -> String {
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

        /// Handles the most common Surge `http-response-jq` ad-stripping idiom: `del(.a.b, .c.d)`.
        private func applyBasicJQTransform(_ jsonString: String, expression: String) -> String? {
            let trimmed = expression.trimmingCharacters(in: .whitespacesAndNewlines)
            guard trimmed.hasPrefix("del("), trimmed.hasSuffix(")") else { return nil }
            let inner = String(trimmed.dropFirst(4).dropLast())
            let paths = inner.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            guard !paths.isEmpty,
                  let data = jsonString.data(using: .utf8),
                  var obj = (try? JSONSerialization.jsonObject(with: data, options: [.mutableContainers])) as? [String: Any]
            else {
                return nil
            }

            var changed = false
            for path in paths {
                let components = path.split(separator: ".").map(String.init).filter { !$0.isEmpty }
                if !components.isEmpty, removeJSONPath(components, in: &obj) {
                    changed = true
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
