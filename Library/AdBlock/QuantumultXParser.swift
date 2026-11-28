import Foundation

public enum QuantumultXParser {
    private enum Section: String {
        case none
        case filterLocal = "filter_local"
        case rewriteLocal = "rewrite_local"
        case mitm
        case unknown
    }

    public static func parse(content: String, customArguments: [String: String] = [:]) -> ParsedAdBlockModule {
        var result = ParsedAdBlockModule(format: .quantumultX)
        let lines = content.replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
            .components(separatedBy: "\n")

        var section: Section = .none
        var scriptIndex = 0

        for rawLine in lines {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty { continue }

            // Extract optional metadata headers `#!name=...` or `// ==UserScript==` style comments
            if trimmed.hasPrefix("#!") {
                let meta = String(trimmed.dropFirst(2))
                if let eqIdx = meta.firstIndex(of: "=") {
                    let key = meta[..<eqIdx].trimmingCharacters(in: .whitespaces).lowercased()
                    let val = meta[meta.index(after: eqIdx)...].trimmingCharacters(in: .whitespaces)
                    switch key {
                    case "name":
                        if result.name.isEmpty { result.name = val }
                    case "desc":
                        if result.description.isEmpty { result.description = val }
                    case "author":
                        result.author = val
                    case "homepage":
                        result.homepage = val
                    case "category":
                        result.category = val
                    default:
                        break
                    }
                }
                continue
            }

            if trimmed.hasPrefix("#") || trimmed.hasPrefix(";") || trimmed.hasPrefix("//") {
                continue
            }

            if trimmed.hasPrefix("["), let endIdx = trimmed.firstIndex(of: "]") {
                let secName = String(trimmed[trimmed.index(after: trimmed.startIndex) ..< endIdx])
                    .trimmingCharacters(in: .whitespaces)
                    .lowercased()
                section = Section(rawValue: secName) ?? .unknown
                continue
            }

            // Quantumult X remote rewrite files often omit section headers and place `hostname = ...` inline.
            if isHostnameDirective(trimmed) {
                parseHostnameDirective(trimmed, into: &result)
                continue
            }

            switch section {
            case .mitm:
                parseHostnameDirective(trimmed, into: &result)
            case .filterLocal:
                parseFilterLine(trimmed, into: &result)
            case .rewriteLocal:
                parseRewriteLine(trimmed, scriptIndex: &scriptIndex, customArguments: customArguments, into: &result)
            case .none:
                // Auto-classify sectionless lines
                if trimmed.contains(" url ") {
                    parseRewriteLine(trimmed, scriptIndex: &scriptIndex, customArguments: customArguments, into: &result)
                } else if isFilterRuleLine(trimmed) {
                    parseFilterLine(trimmed, into: &result)
                }
            case .unknown:
                break
            }
        }

        return result
    }

    private static func isHostnameDirective(_ line: String) -> Bool {
        let lower = line.lowercased()
        guard lower.hasPrefix("hostname") else { return false }
        let rest = lower.dropFirst("hostname".count).trimmingCharacters(in: .whitespaces)
        return rest.hasPrefix("=")
    }

    private static func isFilterRuleLine(_ line: String) -> Bool {
        let upper = line.uppercased()
        let prefixes = [
            "HOST,", "HOST-SUFFIX,", "HOST-KEYWORD,", "HOST-WILDCARD,",
            "DOMAIN,", "DOMAIN-SUFFIX,", "DOMAIN-KEYWORD,", "DOMAIN-WILDCARD,",
            "IP-CIDR,", "IP6-CIDR,", "IP-CIDR6,",
        ]
        return prefixes.contains { upper.hasPrefix($0) }
    }

    private static func parseHostnameDirective(_ line: String, into result: inout ParsedAdBlockModule) {
        let cleaned = SurgeModuleParser.stripInlineComment(line)
        guard let eqIdx = cleaned.firstIndex(of: "=") else { return }
        var rawList = String(cleaned[cleaned.index(after: eqIdx)...]).trimmingCharacters(in: .whitespaces)
        for directive in ["%APPEND%", "%INSERT%", "%append%", "%insert%"] {
            if rawList.hasPrefix(directive) {
                rawList = String(rawList.dropFirst(directive.count)).trimmingCharacters(in: .whitespaces)
            }
        }
        for rawToken in rawList.split(separator: ",") {
            let token = rawToken.trimmingCharacters(in: .whitespaces)
            guard !token.isEmpty else { continue }
            if token.hasPrefix("-") {
                let excluded = String(token.dropFirst()).trimmingCharacters(in: .whitespaces).lowercased()
                if !excluded.isEmpty && !result.mitmExcludedHostnames.contains(excluded) {
                    result.mitmExcludedHostnames.append(excluded)
                }
            } else {
                let normalized = token.lowercased()
                if !result.mitmHostnames.contains(normalized) {
                    result.mitmHostnames.append(normalized)
                }
            }
        }
    }

    private static func parseFilterLine(_ line: String, into result: inout ParsedAdBlockModule) {
        let cleaned = SurgeModuleParser.stripInlineComment(line)
        let parts = cleaned.split(separator: ",", omittingEmptySubsequences: false)
            .map { $0.trimmingCharacters(in: .whitespaces) }
        guard parts.count >= 2 else { return }

        let ruleType = parts[0].uppercased()
        let value = parts[1]
        let policy = parts.count >= 3 ? parts[2].uppercased() : "REJECT"
        guard let action = SurgeModuleParser.mapRulePolicy(policy) else { return }

        switch ruleType {
        case "HOST", "DOMAIN":
            if !value.isEmpty {
                result.rules.append(AdBlockRuleEntry(kind: .domain, value: value.lowercased(), action: action))
            }
        case "HOST-SUFFIX", "DOMAIN-SUFFIX":
            if !value.isEmpty {
                result.rules.append(AdBlockRuleEntry(kind: .domainSuffix, value: value.lowercased(), action: action))
            }
        case "HOST-KEYWORD", "DOMAIN-KEYWORD":
            if !value.isEmpty {
                result.rules.append(AdBlockRuleEntry(kind: .domainKeyword, value: value.lowercased(), action: action))
            }
        case "HOST-WILDCARD", "DOMAIN-WILDCARD":
            if !value.isEmpty {
                let regex = AdBlockPatternUtility.wildcardToRegex(value.lowercased())
                result.rules.append(AdBlockRuleEntry(kind: .domainRegex, value: regex, action: action))
            }
        case "IP-CIDR":
            if !value.isEmpty {
                result.rules.append(AdBlockRuleEntry(kind: .ipCIDR, value: value, action: action))
            }
        case "IP6-CIDR", "IP-CIDR6":
            if !value.isEmpty {
                result.rules.append(AdBlockRuleEntry(kind: .ipCIDR6, value: value, action: action))
            }
        default:
            break
        }
    }

    private static func parseRewriteLine(
        _ line: String,
        scriptIndex: inout Int,
        customArguments: [String: String],
        into result: inout ParsedAdBlockModule
    ) {
        let tokens = SurgeModuleParser.tokenizeWhitespacePreservingQuotes(line)
        guard tokens.count >= 3, tokens[1].lowercased() == "url" else { return }

        let pattern = tokens[0]
        let actionToken = tokens[2].lowercased()

        switch actionToken {
        case "reject", "reject-no-drop", "reject-drop":
            result.urlRewrites.append(AdBlockURLRewriteRule(pattern: pattern, action: .reject))
        case "reject-200":
            result.urlRewrites.append(AdBlockURLRewriteRule(pattern: pattern, action: .reject200))
        case "reject-img", "reject-tinygif":
            result.urlRewrites.append(AdBlockURLRewriteRule(pattern: pattern, action: .rejectImg))
        case "reject-dict":
            result.urlRewrites.append(AdBlockURLRewriteRule(pattern: pattern, action: .rejectDict))
        case "reject-array":
            result.urlRewrites.append(AdBlockURLRewriteRule(pattern: pattern, action: .rejectArray))
        case "302":
            if tokens.count >= 4 {
                result.urlRewrites.append(AdBlockURLRewriteRule(pattern: pattern, replacement: tokens[3], action: .redirect302))
            }
        case "307":
            if tokens.count >= 4 {
                result.urlRewrites.append(AdBlockURLRewriteRule(pattern: pattern, replacement: tokens[3], action: .redirect307))
            }
        case "script-response-body", "script-analyze-echo-response":
            if tokens.count >= 4 {
                scriptIndex += 1
                result.scripts.append(AdBlockScriptRule(
                    name: "QX-Response-\(scriptIndex)",
                    type: .httpResponse,
                    urlPattern: pattern,
                    scriptURL: tokens[3],
                    requiresBody: true,
                    binaryBodyMode: false,
                    argument: customArguments.isEmpty ? nil : formatArguments(customArguments),
                    isQuantumultX: true
                ))
            }
        case "script-response-header":
            if tokens.count >= 4 {
                scriptIndex += 1
                result.scripts.append(AdBlockScriptRule(
                    name: "QX-ResponseHeader-\(scriptIndex)",
                    type: .httpResponse,
                    urlPattern: pattern,
                    scriptURL: tokens[3],
                    requiresBody: false,
                    binaryBodyMode: false,
                    argument: customArguments.isEmpty ? nil : formatArguments(customArguments),
                    isQuantumultX: true
                ))
            }
        case "script-request-body":
            if tokens.count >= 4 {
                scriptIndex += 1
                result.scripts.append(AdBlockScriptRule(
                    name: "QX-Request-\(scriptIndex)",
                    type: .httpRequest,
                    urlPattern: pattern,
                    scriptURL: tokens[3],
                    requiresBody: true,
                    binaryBodyMode: false,
                    argument: customArguments.isEmpty ? nil : formatArguments(customArguments),
                    isQuantumultX: true
                ))
            }
        case "script-request-header":
            if tokens.count >= 4 {
                scriptIndex += 1
                result.scripts.append(AdBlockScriptRule(
                    name: "QX-RequestHeader-\(scriptIndex)",
                    type: .httpRequest,
                    urlPattern: pattern,
                    scriptURL: tokens[3],
                    requiresBody: false,
                    binaryBodyMode: false,
                    argument: customArguments.isEmpty ? nil : formatArguments(customArguments),
                    isQuantumultX: true
                ))
            }
        case "response-body":
            // `<url-regex> url response-body <match> response-body <replacement>`
            if let secondIdx = tokens[3...].firstIndex(where: { $0.lowercased() == "response-body" }) {
                let matchPat = tokens[3 ..< secondIdx].joined(separator: " ")
                let replacement = tokens.index(after: secondIdx) < tokens.endIndex
                    ? tokens[tokens.index(after: secondIdx)...].joined(separator: " ")
                    : ""
                if !matchPat.isEmpty {
                    result.bodyRewrites.append(AdBlockBodyRewriteRule(
                        direction: .response,
                        urlPattern: pattern,
                        matchPattern: SurgeModuleParser.unquote(matchPat),
                        replacement: SurgeModuleParser.unquote(replacement),
                        isJQ: false
                    ))
                }
            }
        case "request-body":
            if let secondIdx = tokens[3...].firstIndex(where: { $0.lowercased() == "request-body" }) {
                let matchPat = tokens[3 ..< secondIdx].joined(separator: " ")
                let replacement = tokens.index(after: secondIdx) < tokens.endIndex
                    ? tokens[tokens.index(after: secondIdx)...].joined(separator: " ")
                    : ""
                if !matchPat.isEmpty {
                    result.bodyRewrites.append(AdBlockBodyRewriteRule(
                        direction: .request,
                        urlPattern: pattern,
                        matchPattern: SurgeModuleParser.unquote(matchPat),
                        replacement: SurgeModuleParser.unquote(replacement),
                        isJQ: false
                    ))
                }
            }
        case "request-header", "response-header":
            let direction: AdBlockRewriteDirection = actionToken == "request-header" ? .request : .response
            if let secondIdx = tokens[3...].firstIndex(where: { $0.lowercased() == actionToken }) {
                let matchPart = tokens[3 ..< secondIdx].joined(separator: " ")
                let replacePart = tokens.index(after: secondIdx) < tokens.endIndex
                    ? tokens[tokens.index(after: secondIdx)...].joined(separator: " ")
                    : ""
                parseQXHeaderPair(
                    direction: direction,
                    urlPattern: pattern,
                    matchPart: matchPart,
                    replacePart: replacePart,
                    into: &result
                )
            }
        default:
            break
        }
    }

    private static func parseQXHeaderPair(
        direction: AdBlockRewriteDirection,
        urlPattern: String,
        matchPart: String,
        replacePart: String,
        into result: inout ParsedAdBlockModule
    ) {
        // Common QX header rewrite syntax: `(\r\n)Header-Name:.*(\r\n)` -> `$1Header-Name: value$2` or `Header-Name: old` -> `Header-Name: new`
        let cleanedReplace = replacePart
            .replacingOccurrences(of: "$1", with: "")
            .replacingOccurrences(of: "$2", with: "")
            .replacingOccurrences(of: "\\r\\n", with: "")
            .trimmingCharacters(in: .whitespaces)
        if let colonIdx = cleanedReplace.firstIndex(of: ":") {
            let headerName = cleanedReplace[..<colonIdx].trimmingCharacters(in: .whitespaces)
            let headerValue = cleanedReplace[cleanedReplace.index(after: colonIdx)...].trimmingCharacters(in: .whitespaces)
            if !headerName.isEmpty {
                result.headerRewrites.append(AdBlockHeaderRewriteRule(
                    direction: direction,
                    urlPattern: urlPattern,
                    operation: .replace,
                    headerName: headerName,
                    value: headerValue
                ))
                return
            }
        }
        // Fallback: deletion when replacePart is empty or `$1$2`
        if cleanedReplace.isEmpty {
            let cleanedMatch = matchPart
                .replacingOccurrences(of: "(\\r\\n)", with: "")
                .replacingOccurrences(of: "\\r\\n", with: "")
                .trimmingCharacters(in: .whitespaces)
            if let colonIdx = cleanedMatch.firstIndex(of: ":") {
                let headerName = cleanedMatch[..<colonIdx].trimmingCharacters(in: .whitespaces)
                if !headerName.isEmpty {
                    result.headerRewrites.append(AdBlockHeaderRewriteRule(
                        direction: direction,
                        urlPattern: urlPattern,
                        operation: .delete,
                        headerName: headerName
                    ))
                }
            }
        }
    }

    private static func formatArguments(_ args: [String: String]) -> String {
        args.map { "\($0.key)=\($0.value)" }.joined(separator: "&")
    }
}
