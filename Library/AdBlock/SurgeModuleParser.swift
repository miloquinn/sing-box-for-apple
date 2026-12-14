import Foundation

public enum SurgeModuleParser {
    private enum Section: String {
        case none
        case general
        case rule
        case host
        case urlRewrite = "url rewrite"
        case headerRewrite = "header rewrite"
        case bodyRewrite = "body rewrite"
        case mapLocal = "map local"
        case script
        case mitm
        case unknown
    }

    private static let knownScriptKeys: Set<String> = [
        "type", "pattern", "script-path", "requires-body", "max-size",
        "binary-body-mode", "timeout", "argument", "debug", "cronexpr",
        "wake-system", "ability", "engine",
    ]

    public static func parse(content: String, customArguments: [String: String] = [:]) -> ParsedAdBlockModule {
        var result = ParsedAdBlockModule(format: .surge)
        let lines = content.replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
            .components(separatedBy: "\n")

        // First pass: extract `#!` metadata and default arguments so `{{{key}}}` substitution works everywhere.
        for rawLine in lines {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            guard trimmed.hasPrefix("#!") else { continue }
            let meta = String(trimmed.dropFirst(2))
            guard let eqIndex = meta.firstIndex(of: "=") else { continue }
            let key = meta[..<eqIndex].trimmingCharacters(in: .whitespaces).lowercased()
            let value = meta[meta.index(after: eqIndex)...].trimmingCharacters(in: .whitespaces)
            switch key {
            case "name":
                if result.name.isEmpty { result.name = value }
            case "desc":
                if result.description.isEmpty { result.description = value }
            case "author":
                result.author = value
            case "homepage":
                result.homepage = value
            case "category":
                result.category = value
            case "arguments":
                result.defaultArguments = parseArgumentsHeader(value)
            default:
                break
            }
        }

        var mergedArguments = result.defaultArguments
        for (k, v) in customArguments {
            mergedArguments[k] = v
        }

        var section: Section = .none
        var currentAppLabel: String?

        for rawLine in lines {
            var line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty {
                continue
            }

            if !mergedArguments.isEmpty && line.contains("{{{") {
                line = substituteArguments(line, arguments: mergedArguments)
            }

            if line.hasPrefix("#") || line.hasPrefix("//") || line.hasPrefix(";") {
                if line.hasPrefix("#") {
                    parseAppAttributionComment(line, currentAppLabel: &currentAppLabel, into: &result)
                }
                continue
            }

            if line.hasPrefix("["), let endIdx = line.firstIndex(of: "]") {
                let secName = String(line[line.index(after: line.startIndex) ..< endIdx])
                    .trimmingCharacters(in: .whitespaces)
                    .lowercased()
                section = Section(rawValue: secName) ?? .unknown
                currentAppLabel = nil
                continue
            }

            switch section {
            case .rule:
                parseRuleLine(line, appLabel: currentAppLabel, into: &result)
            case .host:
                parseHostLine(line, into: &result)
            case .urlRewrite:
                parseURLRewriteLine(line, appLabel: currentAppLabel, into: &result)
            case .headerRewrite:
                parseHeaderRewriteLine(line, appLabel: currentAppLabel, into: &result)
            case .bodyRewrite:
                parseBodyRewriteLine(line, appLabel: currentAppLabel, into: &result)
            case .mapLocal:
                parseMapLocalLine(line, appLabel: currentAppLabel, into: &result)
            case .script:
                parseScriptLine(line, appLabel: currentAppLabel, into: &result)
            case .mitm:
                parseMITMLine(line, into: &result)
            case .none, .general, .unknown:
                break
            }
        }

        return result
    }

    private static func parseAppAttributionComment(
        _ commentLine: String,
        currentAppLabel: inout String?,
        into result: inout ParsedAdBlockModule
    ) {
        let body = commentLine.dropFirst().trimmingCharacters(in: .whitespaces)
        if body.hasPrefix(">") {
            let candidate = body.dropFirst().trimmingCharacters(in: .whitespaces)
            let lower = candidate.lowercased()
            if !candidate.isEmpty,
               candidate.count <= 48,
               !candidate.contains(">>>"),
               !candidate.contains("<<<"),
               !candidate.contains("✅"),
               !candidate.contains("🟣"),
               !lower.hasPrefix("hostname"),
               !lower.hasPrefix("http://"),
               !lower.hasPrefix("https://")
            {
                currentAppLabel = candidate
            }
            return
        }

        if let label = currentAppLabel {
            let lower = body.lowercased()
            if lower.hasPrefix("hostname") || lower.hasPrefix("host ") || lower.hasPrefix("host=") {
                if let eqIdx = body.firstIndex(of: "=") {
                    let hostList = String(body[body.index(after: eqIdx)...])
                    for rawToken in hostList.split(separator: ",") {
                        recordAppHost(String(rawToken), label: label, into: &result)
                    }
                }
            }
        }
    }

    private static func recordAppHost(_ rawHost: String, label: String?, into result: inout ParsedAdBlockModule) {
        guard let label, !label.isEmpty else { return }
        var h = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if h.hasPrefix("%append%") {
            h = String(h.dropFirst("%append%".count)).trimmingCharacters(in: .whitespaces)
        } else if h.hasPrefix("%insert%") {
            h = String(h.dropFirst("%insert%".count)).trimmingCharacters(in: .whitespaces)
        }
        if h.hasPrefix("-") { return }
        while h.hasPrefix("*.") {
            h = String(h.dropFirst(2))
        }
        if h.hasPrefix(".") {
            h = String(h.dropFirst())
        }
        if let colon = h.firstIndex(of: ":") {
            h = String(h[..<colon])
        }
        guard !h.isEmpty, h.count <= 128, h.contains("."), !h.contains("*"), !h.contains("?") else { return }
        if result.appHostMap[h] == nil {
            result.appHostMap[h] = label
        }
    }

    private static func extractLiteralHost(fromPattern pattern: String) -> String? {
        var s = pattern.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.hasPrefix("^") { s.removeFirst() }
        for prefix in ["https?:\\/\\/", "https?://", "https:\\/\\/", "https://", "http:\\/\\/", "http://"] {
            if s.lowercased().hasPrefix(prefix) {
                s = String(s.dropFirst(prefix.count))
                break
            }
        }
        let terminators: Set<Character> = ["/", "\\", ":", "?", "$", "(", "["]
        var raw = ""
        var escaped = false
        for ch in s {
            if escaped {
                if ch == "." {
                    raw.append(".")
                } else if ch == "/" {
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
            if terminators.contains(ch) {
                break
            }
            raw.append(ch)
        }
        let cleaned = raw.lowercased()
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz0123456789.-")
        guard !cleaned.isEmpty,
              cleaned.contains("."),
              !cleaned.hasPrefix("."),
              !cleaned.hasSuffix("."),
              cleaned.unicodeScalars.allSatisfy({ allowed.contains($0) })
        else {
            return nil
        }
        return cleaned
    }

    // MARK: - Header Arguments

    private static func parseArgumentsHeader(_ raw: String) -> [String: String] {
        var dict: [String: String] = [:]
        for pair in splitOutsideQuotes(raw, separator: ",") {
            guard let colonIdx = pair.firstIndex(of: ":") else { continue }
            let key = pair[..<colonIdx].trimmingCharacters(in: .whitespaces)
            var value = pair[pair.index(after: colonIdx)...].trimmingCharacters(in: .whitespaces)
            if value.hasPrefix("\""), value.hasSuffix("\""), value.count >= 2 {
                value = String(value.dropFirst().dropLast())
            }
            if !key.isEmpty {
                dict[key] = value
            }
        }
        return dict
    }

    private static func substituteArguments(_ line: String, arguments: [String: String]) -> String {
        var output = line
        for (key, value) in arguments {
            output = output.replacingOccurrences(of: "{{{\(key)}}}", with: value)
        }
        return output
    }

    // MARK: - [Rule]

    private static func parseRuleLine(_ line: String, appLabel: String? = nil, into result: inout ParsedAdBlockModule) {
        let cleaned = stripInlineComment(line)
        guard !cleaned.isEmpty else { return }

        // Handle compound AND rules commonly used to block QUIC/UDP for specific ad domains:
        // e.g. AND,((DOMAIN-SUFFIX,ad.com),(PROTOCOL,UDP)),REJECT
        if cleaned.uppercased().hasPrefix("AND,") {
            if let entry = parseSimpleANDRule(cleaned) {
                result.rules.append(entry)
            }
            return
        }

        let parts = cleaned.split(separator: ",", omittingEmptySubsequences: false)
            .map { $0.trimmingCharacters(in: .whitespaces) }
        guard parts.count >= 2 else { return }

        let ruleType = parts[0].uppercased()
        let value = parts[1]
        let policy = parts.count >= 3 ? parts[2].uppercased() : "REJECT"

        // URL-REGEX in [Rule] translates to a L2 URL Rewrite rule.
        if ruleType == "URL-REGEX" {
            if let rewriteAction = mapRejectPolicyToURLRewriteAction(policy) {
                if let host = extractLiteralHost(fromPattern: value) {
                    recordAppHost(host, label: appLabel, into: &result)
                }
                result.urlRewrites.append(AdBlockURLRewriteRule(pattern: value, replacement: nil, action: rewriteAction))
            }
            return
        }

        guard let action = mapRulePolicy(policy) else { return }

        switch ruleType {
        case "DOMAIN", "HOST":
            if !value.isEmpty {
                let host = value.lowercased()
                recordAppHost(host, label: appLabel, into: &result)
                result.rules.append(AdBlockRuleEntry(kind: .domain, value: host, action: action))
            }
        case "DOMAIN-SUFFIX", "HOST-SUFFIX":
            if !value.isEmpty {
                let host = value.lowercased()
                recordAppHost(host, label: appLabel, into: &result)
                result.rules.append(AdBlockRuleEntry(kind: .domainSuffix, value: host, action: action))
            }
        case "DOMAIN-KEYWORD", "HOST-KEYWORD":
            if !value.isEmpty {
                result.rules.append(AdBlockRuleEntry(kind: .domainKeyword, value: value.lowercased(), action: action))
            }
        case "DOMAIN-REGEX":
            if !value.isEmpty {
                result.rules.append(AdBlockRuleEntry(kind: .domainRegex, value: value, action: action))
            }
        case "DOMAIN-WILDCARD", "HOST-WILDCARD":
            if !value.isEmpty {
                let regex = AdBlockPatternUtility.wildcardToRegex(value.lowercased())
                result.rules.append(AdBlockRuleEntry(kind: .domainRegex, value: regex, action: action))
            }
        case "IP-CIDR":
            if let normalized = normalizeIPCIDR(value, isIPv6: false) {
                result.rules.append(AdBlockRuleEntry(kind: .ipCIDR, value: normalized, action: action))
            }
        case "IP-CIDR6", "IP6-CIDR":
            if let normalized = normalizeIPCIDR(value, isIPv6: true) {
                result.rules.append(AdBlockRuleEntry(kind: .ipCIDR6, value: normalized, action: action))
            }
        default:
            break
        }
    }

    private static func normalizeIPCIDR(_ raw: String, isIPv6: Bool) -> String? {
        let firstArg = raw.split(separator: ",", maxSplits: 1, omittingEmptySubsequences: false)
            .first?
            .trimmingCharacters(in: .whitespaces) ?? ""
        let parts = firstArg.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        guard parts.count == 2 else { return nil }
        let ip = String(parts[0]).trimmingCharacters(in: .whitespaces)
        let prefixStr = String(parts[1]).trimmingCharacters(in: .whitespaces)
        guard !ip.isEmpty, let prefix = Int(prefixStr) else { return nil }

        if isIPv6 {
            guard prefix >= 0, prefix <= 128 else { return nil }
            var addr6 = in6_addr()
            guard ip.withCString({ inet_pton(AF_INET6, $0, &addr6) }) == 1 else { return nil }
        } else {
            guard prefix >= 0, prefix <= 32 else { return nil }
            var addr4 = in_addr()
            guard ip.withCString({ inet_pton(AF_INET, $0, &addr4) }) == 1 else { return nil }
        }
        return "\(ip)/\(prefix)"
    }

    private static func parseSimpleANDRule(_ line: String) -> AdBlockRuleEntry? {
        guard let lastComma = line.lastIndex(of: ",") else { return nil }
        let policy = line[line.index(after: lastComma)...].trimmingCharacters(in: .whitespaces).uppercased()
        guard let action = mapRulePolicy(policy) else { return nil }

        let body = String(line[..<lastComma])
        let upperBody = body.uppercased()
        // Reject nested NOT/OR boolean trees since flat AdBlockRuleEntry only represents a single matcher + optional proto/port.
        if upperBody.contains("NOT,") || upperBody.contains("OR,") || upperBody.contains("NOT(") || upperBody.contains("OR(") {
            return nil
        }

        // Extract inner clauses like (DOMAIN-SUFFIX,example.com) and (PROTOCOL,UDP) or (DEST-PORT,443)
        guard let regex = try? NSRegularExpression(pattern: #"\(([A-Z0-9-]+)\s*,\s*([^()]+)\)"#, options: [.caseInsensitive]) else {
            return nil
        }
        let range = NSRange(body.startIndex ..< body.endIndex, in: body)
        let matches = regex.matches(in: body, options: [], range: range)

        var kind: AdBlockRuleKind?
        var value: String?
        var proto: String?
        var port: Int?

        for match in matches {
            guard let r1 = Range(match.range(at: 1), in: body),
                  let r2 = Range(match.range(at: 2), in: body)
            else { continue }
            let key = body[r1].trimmingCharacters(in: .whitespaces).uppercased()
            let val = body[r2].trimmingCharacters(in: .whitespaces)
            let firstArg = val.split(separator: ",", maxSplits: 1, omittingEmptySubsequences: false)
                .first?
                .trimmingCharacters(in: .whitespaces) ?? ""

            switch key {
            case "DOMAIN":
                guard kind == nil, !firstArg.isEmpty else { return nil }
                kind = .domain
                value = firstArg.lowercased()
            case "DOMAIN-SUFFIX":
                guard kind == nil, !firstArg.isEmpty else { return nil }
                kind = .domainSuffix
                value = firstArg.lowercased()
            case "DOMAIN-KEYWORD":
                guard kind == nil, !firstArg.isEmpty else { return nil }
                kind = .domainKeyword
                value = firstArg.lowercased()
            case "DOMAIN-REGEX":
                guard kind == nil, !firstArg.isEmpty else { return nil }
                kind = .domainRegex
                value = firstArg
            case "IP-CIDR":
                guard kind == nil, let normalized = normalizeIPCIDR(firstArg, isIPv6: false) else { return nil }
                kind = .ipCIDR
                value = normalized
            case "IP-CIDR6", "IP6-CIDR":
                guard kind == nil, let normalized = normalizeIPCIDR(firstArg, isIPv6: true) else { return nil }
                kind = .ipCIDR6
                value = normalized
            case "PROTOCOL":
                let lower = firstArg.lowercased()
                if lower == "udp" || lower == "tcp" || lower == "quic" {
                    proto = lower
                }
            case "DEST-PORT":
                if let p = Int(firstArg), p > 0, p <= 65535 {
                    port = p
                }
            default:
                return nil
            }
        }

        guard let resolvedKind = kind, let resolvedValue = value else { return nil }
        return AdBlockRuleEntry(kind: resolvedKind, value: resolvedValue, action: action, protocolFilter: proto, portFilter: port)
    }

    static func mapRulePolicy(_ policy: String) -> AdBlockRuleAction? {
        switch policy {
        case "REJECT", "REJECT-TINYGIF", "REJECT-200", "REJECT-IMG", "REJECT-DICT", "REJECT-ARRAY", "REJECT-NO-DROP":
            return .reject
        case "REJECT-DROP":
            return .rejectDrop
        case "DIRECT":
            return .direct
        default:
            return nil
        }
    }

    static func mapRejectPolicyToURLRewriteAction(_ policy: String) -> AdBlockURLRewriteAction? {
        switch policy.uppercased() {
        case "REJECT", "REJECT-DROP", "REJECT-NO-DROP":
            return .reject
        case "REJECT-200":
            return .reject200
        case "REJECT-TINYGIF", "REJECT-IMG":
            return .rejectImg
        case "REJECT-DICT":
            return .rejectDict
        case "REJECT-ARRAY":
            return .rejectArray
        default:
            return nil
        }
    }

    // MARK: - [Host]

    private static func parseHostLine(_ line: String, into result: inout ParsedAdBlockModule) {
        let cleaned = stripInlineComment(line)
        guard let eqIdx = cleaned.firstIndex(of: "=") else { return }
        let host = cleaned[..<eqIdx].trimmingCharacters(in: .whitespaces).lowercased()
        let val = cleaned[cleaned.index(after: eqIdx)...].trimmingCharacters(in: .whitespaces)
        guard !host.isEmpty, !val.isEmpty else { return }
        let lowerVal = val.lowercased()
        // Ignore upstream DNS server redirects like `server:8.8.8.8` or `system`
        if lowerVal.hasPrefix("server:") || lowerVal == "system" {
            return
        }
        result.hosts.append(AdBlockHostEntry(pattern: host, value: val))
    }

    // MARK: - [URL Rewrite]

    private static func parseURLRewriteLine(_ line: String, appLabel: String? = nil, into result: inout ParsedAdBlockModule) {
        let tokens = tokenizeWhitespacePreservingQuotes(line)
        guard tokens.count >= 2 else { return }

        let pattern = tokens[0]
        let lastLower = tokens[tokens.count - 1].lowercased()

        // 2-token shorthand: `<regex> reject-200`
        if tokens.count == 2 {
            if let action = parseURLRewriteAction(lastLower) {
                if let host = extractLiteralHost(fromPattern: pattern) {
                    recordAppHost(host, label: appLabel, into: &result)
                }
                result.urlRewrites.append(AdBlockURLRewriteRule(pattern: pattern, replacement: nil, action: action))
            }
            return
        }

        // Standard 3-token Surge form: `<regex> <replacement-or-dash> <type>`
        let replacementToken = tokens[1]
        if let action = parseURLRewriteAction(lastLower) {
            if let host = extractLiteralHost(fromPattern: pattern) {
                recordAppHost(host, label: appLabel, into: &result)
            }
            let replacement: String? = (replacementToken == "-" || replacementToken == "_") ? nil : replacementToken
            result.urlRewrites.append(AdBlockURLRewriteRule(pattern: pattern, replacement: replacement, action: action))
        }
    }

    private static func parseURLRewriteAction(_ token: String) -> AdBlockURLRewriteAction? {
        switch token {
        case "reject", "reject-drop", "reject-no-drop":
            return .reject
        case "reject-200":
            return .reject200
        case "reject-img", "reject-tinygif":
            return .rejectImg
        case "reject-dict":
            return .rejectDict
        case "reject-array":
            return .rejectArray
        case "302":
            return .redirect302
        case "307":
            return .redirect307
        case "header", "header-replace":
            return .header
        default:
            return nil
        }
    }

    // MARK: - [Header Rewrite]

    private static func parseHeaderRewriteLine(_ line: String, appLabel: String? = nil, into result: inout ParsedAdBlockModule) {
        let tokens = tokenizeWhitespacePreservingQuotes(line)
        guard tokens.count >= 4 else { return }

        var idx = 0
        var direction: AdBlockRewriteDirection = .request
        let firstLower = tokens[0].lowercased()
        if firstLower == "http-request" {
            direction = .request
            idx = 1
        } else if firstLower == "http-response" {
            direction = .response
            idx = 1
        }

        guard tokens.count >= idx + 3 else { return }
        let urlPattern = tokens[idx]
        if let host = extractLiteralHost(fromPattern: urlPattern) {
            recordAppHost(host, label: appLabel, into: &result)
        }
        let opToken = tokens[idx + 1].lowercased()
        let headerName = tokens[idx + 2]

        switch opToken {
        case "header-del":
            result.headerRewrites.append(AdBlockHeaderRewriteRule(
                direction: direction,
                urlPattern: urlPattern,
                operation: .delete,
                headerName: headerName
            ))
        case "header-add":
            let value = tokens.count > idx + 3 ? tokens[(idx + 3)...].joined(separator: " ") : ""
            result.headerRewrites.append(AdBlockHeaderRewriteRule(
                direction: direction,
                urlPattern: urlPattern,
                operation: .add,
                headerName: headerName,
                value: unquote(value)
            ))
        case "header-replace":
            let value = tokens.count > idx + 3 ? tokens[(idx + 3)...].joined(separator: " ") : ""
            result.headerRewrites.append(AdBlockHeaderRewriteRule(
                direction: direction,
                urlPattern: urlPattern,
                operation: .replace,
                headerName: headerName,
                value: unquote(value)
            ))
        case "header-replace-regex":
            guard tokens.count >= idx + 5 else { return }
            let matchPat = unquote(tokens[idx + 3])
            let repl = unquote(tokens[(idx + 4)...].joined(separator: " "))
            result.headerRewrites.append(AdBlockHeaderRewriteRule(
                direction: direction,
                urlPattern: urlPattern,
                operation: .replaceRegex,
                headerName: headerName,
                value: repl,
                matchPattern: matchPat
            ))
        default:
            break
        }
    }

    // MARK: - [Body Rewrite]

    private static func parseBodyRewriteLine(_ line: String, appLabel: String? = nil, into result: inout ParsedAdBlockModule) {
        let tokens = tokenizeWhitespacePreservingQuotes(line)
        guard tokens.count >= 3 else { return }
        if let host = extractLiteralHost(fromPattern: tokens[1]) {
            recordAppHost(host, label: appLabel, into: &result)
        }

        let kind = tokens[0].lowercased()
        switch kind {
        case "http-response":
            guard tokens.count >= 4 else { return }
            result.bodyRewrites.append(AdBlockBodyRewriteRule(
                direction: .response,
                urlPattern: tokens[1],
                matchPattern: unquote(tokens[2]),
                replacement: unquote(tokens[3]),
                isJQ: false
            ))
        case "http-request":
            guard tokens.count >= 4 else { return }
            result.bodyRewrites.append(AdBlockBodyRewriteRule(
                direction: .request,
                urlPattern: tokens[1],
                matchPattern: unquote(tokens[2]),
                replacement: unquote(tokens[3]),
                isJQ: false
            ))
        case "http-response-jq":
            let jqExpr = unquote(tokens[2...].joined(separator: " "))
            result.bodyRewrites.append(AdBlockBodyRewriteRule(
                direction: .response,
                urlPattern: tokens[1],
                matchPattern: jqExpr,
                replacement: "",
                isJQ: true
            ))
        default:
            break
        }
    }

    // MARK: - [Map Local]

    private static func parseMapLocalLine(_ line: String, appLabel: String? = nil, into result: inout ParsedAdBlockModule) {
        let tokens = tokenizeWhitespacePreservingQuotes(line)
        guard tokens.count >= 2 else { return }

        let urlPattern = tokens[0]
        if let host = extractLiteralHost(fromPattern: urlPattern) {
            recordAppHost(host, label: appLabel, into: &result)
        }
        var dataType: AdBlockMapLocalDataType = .text
        var dataValue = ""
        var statusCode = 200
        var headers: [String: String] = [:]

        for token in tokens.dropFirst() {
            guard let eqIdx = token.firstIndex(of: "=") else { continue }
            let key = token[..<eqIdx].lowercased()
            let val = unquote(String(token[token.index(after: eqIdx)...]))
            switch key {
            case "data-type":
                switch val.lowercased() {
                case "text":
                    dataType = .text
                case "base64":
                    dataType = .base64
                case "tiny-gif":
                    dataType = .tinyGif
                default:
                    // Unsupported external file map-local
                    return
                }
            case "data":
                dataValue = val
            case "status-code":
                if let code = Int(val), code >= 100, code <= 599 {
                    statusCode = code
                }
            case "header":
                for headerPair in val.components(separatedBy: "|") {
                    if let colonIdx = headerPair.firstIndex(of: ":") {
                        let hk = headerPair[..<colonIdx].trimmingCharacters(in: .whitespaces)
                        let hv = headerPair[headerPair.index(after: colonIdx)...].trimmingCharacters(in: .whitespaces)
                        if !hk.isEmpty {
                            headers[hk] = hv
                        }
                    }
                }
            default:
                break
            }
        }

        result.mapLocals.append(AdBlockMapLocalRule(
            urlPattern: urlPattern,
            dataType: dataType,
            data: dataValue,
            statusCode: statusCode,
            headers: headers
        ))
    }

    // MARK: - [Script]

    private static func parseScriptLine(_ line: String, appLabel: String? = nil, into result: inout ParsedAdBlockModule) {
        guard let eqIdx = line.firstIndex(of: "=") else { return }
        let name = line[..<eqIdx].trimmingCharacters(in: .whitespaces)
        let body = String(line[line.index(after: eqIdx)...]).trimmingCharacters(in: .whitespaces)
        let params = parseKeyValueParameters(body, knownKeys: knownScriptKeys)

        guard let typeStr = params["type"]?.lowercased() else { return }
        let scriptType: AdBlockScriptType
        switch typeStr {
        case "http-response":
            scriptType = .httpResponse
        case "http-request":
            scriptType = .httpRequest
        default:
            // Skip cron/event/dns/generic scripts cleanly.
            return
        }

        guard let pattern = params["pattern"], !pattern.isEmpty,
              let scriptPath = params["script-path"], !scriptPath.isEmpty
        else {
            return
        }
        if let host = extractLiteralHost(fromPattern: pattern) {
            recordAppHost(host, label: appLabel, into: &result)
        }

        let requiresBody = parseBool(params["requires-body"])
        let binaryBodyMode = parseBool(params["binary-body-mode"])
        let maxSize = params["max-size"].flatMap { Int($0) }
        let timeout = params["timeout"].flatMap { Double($0) } ?? 5.0
        let argument = params["argument"]

        result.scripts.append(AdBlockScriptRule(
            name: name.isEmpty ? "Script" : name,
            type: scriptType,
            urlPattern: pattern,
            scriptURL: scriptPath,
            requiresBody: requiresBody,
            binaryBodyMode: binaryBodyMode,
            maxSize: maxSize,
            timeoutSeconds: max(1.0, min(timeout, 30.0)),
            argument: argument
        ))
    }

    /// Parses Surge `[Script]` `key=value, key2=value2` while tolerating unquoted commas inside regex quantifiers (e.g. `pattern=^https://a\.com/\d{1,4}`).
    static func parseKeyValueParameters(_ input: String, knownKeys: Set<String>) -> [String: String] {
        var params: [String: String] = [:]
        var index = input.startIndex
        let end = input.endIndex

        func skipWhitespaceAndCommas() {
            while index < end && (input[index] == " " || input[index] == "\t" || input[index] == ",") {
                index = input.index(after: index)
            }
        }

        while index < end {
            skipWhitespaceAndCommas()
            guard index < end else { break }

            // Read key up to '='
            guard let eqIdx = input[index ..< end].firstIndex(of: "=") else { break }
            let key = input[index ..< eqIdx].trimmingCharacters(in: .whitespaces).lowercased()
            var valStart = input.index(after: eqIdx)
            while valStart < end && (input[valStart] == " " || input[valStart] == "\t") {
                valStart = input.index(after: valStart)
            }

            if valStart < end && input[valStart] == "\"" {
                // Quoted value (note: Surge modules often embed unescaped JSON inside outer quotes, e.g.
                // `argument="{"captionLang":"off","blockUpload":true}"`, so only treat `"` as closing quote
                // when followed by whitespace/comma + `<knownKey>=` or end-of-string!).
                var cursor = input.index(after: valStart)
                var valueChars = ""
                while cursor < end {
                    let ch = input[cursor]
                    if ch == "\\", input.index(after: cursor) < end {
                        let next = input.index(after: cursor)
                        if input[next] == "\"" || input[next] == "\\" {
                            valueChars.append(input[next])
                            cursor = input.index(after: next)
                            continue
                        }
                    }
                    if ch == "\"" {
                        var look = input.index(after: cursor)
                        while look < end && (input[look] == " " || input[look] == "\t") {
                            look = input.index(after: look)
                        }
                        var isClosingQuote = (look == end)
                        if !isClosingQuote && input[look] == "," {
                            var afterComma = input.index(after: look)
                            while afterComma < end && (input[afterComma] == " " || input[afterComma] == "\t") {
                                afterComma = input.index(after: afterComma)
                            }
                            if afterComma == end {
                                isClosingQuote = true
                            } else if let nextEq = input[afterComma ..< end].firstIndex(of: "=") {
                                let candidateKey = input[afterComma ..< nextEq].trimmingCharacters(in: .whitespaces).lowercased()
                                if knownKeys.contains(candidateKey) {
                                    isClosingQuote = true
                                }
                            }
                        }
                        if isClosingQuote {
                            cursor = input.index(after: cursor)
                            break
                        }
                    }
                    valueChars.append(ch)
                    cursor = input.index(after: cursor)
                }
                params[key] = valueChars
                index = cursor
            } else {
                // Unquoted value: advance until a comma followed by `<knownKey>=` or end-of-string.
                var cursor = valStart
                var valEnd = end
                while cursor < end {
                    if input[cursor] == "," {
                        var lookahead = input.index(after: cursor)
                        while lookahead < end && (input[lookahead] == " " || input[lookahead] == "\t") {
                            lookahead = input.index(after: lookahead)
                        }
                        if let nextEq = input[lookahead ..< end].firstIndex(of: "=") {
                            let candidateKey = input[lookahead ..< nextEq].trimmingCharacters(in: .whitespaces).lowercased()
                            if knownKeys.contains(candidateKey) {
                                valEnd = cursor
                                break
                            }
                        }
                    }
                    cursor = input.index(after: cursor)
                }
                let rawValue = input[valStart ..< valEnd].trimmingCharacters(in: .whitespaces)
                params[key] = rawValue
                index = valEnd < end ? input.index(after: valEnd) : end
            }
        }

        return params
    }

    // MARK: - [MITM]

    private static func parseMITMLine(_ line: String, into result: inout ParsedAdBlockModule) {
        let cleaned = stripInlineComment(line)
        guard let eqIdx = cleaned.firstIndex(of: "=") else { return }
        let key = cleaned[..<eqIdx].trimmingCharacters(in: .whitespaces).lowercased()
        guard key == "hostname" else { return }

        var rawList = String(cleaned[cleaned.index(after: eqIdx)...]).trimmingCharacters(in: .whitespaces)
        for directive in ["%APPEND%", "%INSERT%", "%append%", "%insert%"] {
            if rawList.hasPrefix(directive) {
                rawList = String(rawList.dropFirst(directive.count)).trimmingCharacters(in: .whitespaces)
            }
        }

        for rawToken in rawList.split(separator: ",") {
            var token = rawToken.trimmingCharacters(in: .whitespaces)
            for directive in ["%APPEND%", "%INSERT%", "%append%", "%insert%"] {
                if token.hasPrefix(directive) {
                    token = String(token.dropFirst(directive.count)).trimmingCharacters(in: .whitespaces)
                }
            }
            // Strip accidental concatenated `hostname...` suffix from merged community modules (e.g. `cupid.51job*.comhostname`)
            if let badRange = token.range(of: "hostname", options: [.caseInsensitive]),
               badRange.lowerBound > token.startIndex
            {
                token = String(token[..<badRange.lowerBound]).trimmingCharacters(in: .whitespaces)
            }
            guard !token.isEmpty else { continue }
            if token.hasPrefix("-") {
                let excluded = String(token.dropFirst()).trimmingCharacters(in: .whitespaces).lowercased()
                if !excluded.isEmpty,
                   AdBlockPatternUtility.isValidMITMHostnamePattern(excluded),
                   !result.mitmExcludedHostnames.contains(excluded)
                {
                    result.mitmExcludedHostnames.append(excluded)
                }
            } else {
                let normalized = token.lowercased()
                guard AdBlockPatternUtility.isValidMITMHostnamePattern(normalized) else {
                    result.warnings.append("Ignored invalid MITM hostname pattern: \(token)")
                    continue
                }
                guard !AdBlockPatternUtility.isNeverMITMHost(normalized) else {
                    continue
                }
                if !result.mitmHostnames.contains(normalized) {
                    result.mitmHostnames.append(normalized)
                }
            }
        }
    }

    // MARK: - Tokenization Helpers

    static func stripInlineComment(_ line: String) -> String {
        var inQuotes = false
        var prev: Character = " "
        for idx in line.indices {
            let ch = line[idx]
            if ch == "\"" && prev != "\\" {
                inQuotes.toggle()
            } else if !inQuotes && ch == "#" && (prev == " " || prev == "\t") {
                return String(line[..<idx]).trimmingCharacters(in: .whitespaces)
            }
            prev = ch
        }
        return line.trimmingCharacters(in: .whitespaces)
    }

    static func tokenizeWhitespacePreservingQuotes(_ line: String) -> [String] {
        var tokens: [String] = []
        var current = ""
        var quoteChar: Character?
        var idx = line.startIndex

        while idx < line.endIndex {
            let ch = line[idx]
            if let activeQuote = quoteChar {
                if ch == "\\", line.index(after: idx) < line.endIndex {
                    current.append(ch)
                    idx = line.index(after: idx)
                    current.append(line[idx])
                } else if ch == activeQuote {
                    current.append(ch)
                    quoteChar = nil
                } else {
                    current.append(ch)
                }
            } else if ch == "\"" || ch == "'" {
                quoteChar = ch
                current.append(ch)
            } else if ch == " " || ch == "\t" {
                if !current.isEmpty {
                    tokens.append(current)
                    current = ""
                }
            } else {
                current.append(ch)
            }
            idx = line.index(after: idx)
        }
        if !current.isEmpty {
            tokens.append(current)
        }
        return tokens
    }

    static func splitOutsideQuotes(_ input: String, separator: Character) -> [String] {
        var parts: [String] = []
        var current = ""
        var inQuotes = false
        for ch in input {
            if ch == "\"" {
                inQuotes.toggle()
                current.append(ch)
            } else if ch == separator && !inQuotes {
                parts.append(current)
                current = ""
            } else {
                current.append(ch)
            }
        }
        parts.append(current)
        return parts
    }

    static func unquote(_ s: String) -> String {
        if (s.hasPrefix("\"") && s.hasSuffix("\"")) || (s.hasPrefix("'") && s.hasSuffix("'")), s.count >= 2 {
            return String(s.dropFirst().dropLast())
        }
        return s
    }

    static func parseBool(_ s: String?) -> Bool {
        guard let lower = s?.trimmingCharacters(in: .whitespaces).lowercased() else { return false }
        return lower == "1" || lower == "true" || lower == "yes"
    }
}
