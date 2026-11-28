import Foundation

/// Dependency-free parser for Egern YAML modules (`.yaml` / `.yml`).
public enum EgernModuleParser {
    public static func parse(
        content: String,
        customArguments: [String: String] = [:]
    ) -> ParsedAdBlockModule {
        var result = ParsedAdBlockModule(format: .egern)
        let normalizedContent = content
            .replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
        let lines = normalizedContent.components(separatedBy: "\n")

        // First pass: extract optional `#!` metadata headers and default arguments.
        for rawLine in lines {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            guard trimmed.hasPrefix("#!") else { continue }
            let meta = String(trimmed.dropFirst(2))
            guard let eqIdx = meta.firstIndex(of: "=") else { continue }
            let key = meta[..<eqIdx].trimmingCharacters(in: .whitespaces).lowercased()
            let value = meta[meta.index(after: eqIdx)...].trimmingCharacters(in: .whitespaces)
            switch key {
            case "name":
                if result.name.isEmpty { result.name = value }
            case "desc", "description":
                if result.description.isEmpty { result.description = value }
            case "author":
                result.author = value
            case "homepage":
                result.homepage = value
            case "category":
                result.category = value
            case "arguments":
                for pair in SurgeModuleParser.splitOutsideQuotes(value, separator: ",") {
                    guard let colonIdx = pair.firstIndex(of: ":") else { continue }
                    let argKey = pair[..<colonIdx].trimmingCharacters(in: .whitespaces)
                    let argVal = SurgeModuleParser.unquote(pair[pair.index(after: colonIdx)...].trimmingCharacters(in: .whitespaces))
                    if !argKey.isEmpty {
                        result.defaultArguments[argKey] = argVal
                    }
                }
            default:
                break
            }
        }

        var mergedArguments = result.defaultArguments
        for (k, v) in customArguments {
            mergedArguments[k] = v
        }

        let effectiveContent: String
        if mergedArguments.isEmpty || !normalizedContent.contains("{{{") {
            effectiveContent = normalizedContent
        } else {
            var substituted = normalizedContent
            for (k, v) in mergedArguments {
                substituted = substituted.replacingOccurrences(of: "{{{\(k)}}}", with: v)
            }
            effectiveContent = substituted
        }

        let root = YAMLSubsetParser.parse(effectiveContent)
        guard case let .mapping(doc) = root else {
            return result
        }

        if let name = doc["name"]?.scalarString, !name.isEmpty {
            result.name = name
        }
        if let desc = (doc["description"] ?? doc["desc"])?.scalarString, !desc.isEmpty {
            result.description = desc
        }
        if let author = doc["author"]?.scalarString, !author.isEmpty {
            result.author = author
        }
        if let homepage = doc["homepage"]?.scalarString, !homepage.isEmpty {
            result.homepage = homepage
        }
        if let category = doc["category"]?.scalarString, !category.isEmpty {
            result.category = category
        }

        // MITM hostnames (`mitm.hostnames` / `mitm.hostname`)
        if case let .mapping(mitmMap) = doc["mitm"] {
            if let hostnamesNode = mitmMap["hostnames"] {
                parseMITMHostnames(hostnamesNode, into: &result)
            }
            if let hostnameNode = mitmMap["hostname"] {
                parseMITMHostnames(hostnameNode, into: &result)
            }
        }

        // Optional L1 rules (`rules:`)
        if case let .sequence(ruleNodes) = doc["rules"] {
            for node in ruleNodes {
                if let ruleLine = node.scalarString {
                    parseRuleLine(ruleLine, into: &result)
                }
            }
        }

        // URL rewrites (`url_rewrites:` / `url_rewrite:`)
        if case let .sequence(urlNodes) = (doc["url_rewrites"] ?? doc["url_rewrite"]) {
            for node in urlNodes {
                guard case let .mapping(u) = node else { continue }
                parseURLRewrite(u, into: &result)
            }
        }

        // Header rewrites (`header_rewrites:` / `header_rewrite:`)
        if case let .sequence(hdrNodes) = (doc["header_rewrites"] ?? doc["header_rewrite"]) {
            for node in hdrNodes {
                guard case let .mapping(h) = node else { continue }
                parseHeaderRewrite(h, into: &result)
            }
        }

        // Body rewrites (`body_rewrites:` / `body_rewrite:`)
        if case let .sequence(bodyNodes) = (doc["body_rewrites"] ?? doc["body_rewrite"]) {
            for node in bodyNodes {
                guard case let .mapping(b) = node else { continue }
                parseBodyRewrite(b, into: &result)
            }
        }

        // Scriptings (`scriptings:` / `scripts:`)
        if case let .sequence(scriptNodes) = (doc["scriptings"] ?? doc["scripts"]) {
            for node in scriptNodes {
                guard case let .mapping(entry) = node else { continue }
                if case let .mapping(reqScript) = entry["http_request"] {
                    if let parsed = convertScript(type: .httpRequest, dict: reqScript, customArguments: customArguments) {
                        result.scripts.append(parsed)
                    }
                }
                if case let .mapping(respScript) = entry["http_response"] {
                    if let parsed = convertScript(type: .httpResponse, dict: respScript, customArguments: customArguments) {
                        result.scripts.append(parsed)
                    }
                }
                if entry["http_request"] == nil && entry["http_response"] == nil,
                   let directType = entry["type"]?.scalarString?.lowercased()
                {
                    let scriptType: AdBlockScriptType = (directType == "request" || directType == "http-request" || directType == "http_request")
                        ? .httpRequest
                        : .httpResponse
                    if let parsed = convertScript(type: scriptType, dict: entry, customArguments: customArguments) {
                        result.scripts.append(parsed)
                    }
                }
            }
        }

        return result
    }

    // MARK: - Section Converters

    private static func parseMITMHostnames(_ node: YAMLNode, into result: inout ParsedAdBlockModule) {
        var rawTokens: [String] = []
        switch node {
        case let .scalar(value):
            rawTokens.append(value)
        case let .sequence(items):
            for item in items {
                if let s = item.scalarString {
                    rawTokens.append(s)
                }
            }
        case .mapping:
            break
        }

        for raw in rawTokens {
            var cleaned = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            for directive in ["%APPEND%", "%INSERT%", "%append%", "%insert%"] {
                if cleaned.hasPrefix(directive) {
                    cleaned = String(cleaned.dropFirst(directive.count)).trimmingCharacters(in: .whitespaces)
                }
            }
            for part in cleaned.split(separator: ",") {
                let token = part.trimmingCharacters(in: .whitespaces)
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
    }

    private static func parseRuleLine(_ line: String, into result: inout ParsedAdBlockModule) {
        let cleaned = SurgeModuleParser.stripInlineComment(line)
        let parts = cleaned.split(separator: ",", omittingEmptySubsequences: false)
            .map { $0.trimmingCharacters(in: .whitespaces) }
        guard parts.count >= 2 else { return }

        let ruleType = parts[0].uppercased()
        let value = parts[1]
        let policy = parts.count >= 3 ? parts[2].uppercased() : "REJECT"

        if ruleType == "URL-REGEX" {
            if let rewriteAction = SurgeModuleParser.mapRejectPolicyToURLRewriteAction(policy) {
                result.urlRewrites.append(AdBlockURLRewriteRule(pattern: value, replacement: nil, action: rewriteAction))
            }
            return
        }

        guard let action = SurgeModuleParser.mapRulePolicy(policy) else { return }
        switch ruleType {
        case "DOMAIN", "HOST":
            if !value.isEmpty {
                result.rules.append(AdBlockRuleEntry(kind: .domain, value: value.lowercased(), action: action))
            }
        case "DOMAIN-SUFFIX", "HOST-SUFFIX":
            if !value.isEmpty {
                result.rules.append(AdBlockRuleEntry(kind: .domainSuffix, value: value.lowercased(), action: action))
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
            if !value.isEmpty {
                result.rules.append(AdBlockRuleEntry(kind: .ipCIDR, value: value, action: action))
            }
        case "IP-CIDR6", "IP6-CIDR":
            if !value.isEmpty {
                result.rules.append(AdBlockRuleEntry(kind: .ipCIDR6, value: value, action: action))
            }
        default:
            break
        }
    }

    private static func parseURLRewrite(_ u: [String: YAMLNode], into result: inout ParsedAdBlockModule) {
        guard let match = u["match"]?.scalarString, !match.isEmpty else { return }
        let location = u["location"]?.scalarString ?? ""
        let header = u["header"]?.scalarString ?? ""
        let statusCode = u["status_code"]?.intValue ?? 0
        let rawAction = u["action"]?.scalarString ?? u["type"]?.scalarString ?? ""
        let ruleType = rawAction.trimmingCharacters(in: .whitespaces).lowercased()

        switch ruleType {
        case "reject", "reject-drop", "reject-no-drop":
            result.urlRewrites.append(AdBlockURLRewriteRule(pattern: match, action: .reject))
        case "reject-200":
            result.urlRewrites.append(AdBlockURLRewriteRule(pattern: match, action: .reject200))
        case "reject-img", "reject-tinygif":
            result.urlRewrites.append(AdBlockURLRewriteRule(pattern: match, action: .rejectImg))
        case "reject-dict":
            result.urlRewrites.append(AdBlockURLRewriteRule(pattern: match, action: .rejectDict))
        case "reject-array":
            result.urlRewrites.append(AdBlockURLRewriteRule(pattern: match, action: .rejectArray))
        case "302", "307", "redirect":
            let action: AdBlockURLRewriteAction = (statusCode == 307 || ruleType == "307") ? .redirect307 : .redirect302
            result.urlRewrites.append(AdBlockURLRewriteRule(pattern: match, replacement: location, action: action))
        case "header", "header-replace":
            let replacement = !location.isEmpty ? location : (!header.isEmpty ? header : nil)
            result.urlRewrites.append(AdBlockURLRewriteRule(pattern: match, replacement: replacement, action: .header))
        default:
            if !location.isEmpty {
                let action: AdBlockURLRewriteAction = statusCode == 307 ? .redirect307 : .redirect302
                result.urlRewrites.append(AdBlockURLRewriteRule(pattern: match, replacement: location, action: action))
            } else if statusCode == 200 {
                result.urlRewrites.append(AdBlockURLRewriteRule(pattern: match, action: .reject200))
            } else {
                result.urlRewrites.append(AdBlockURLRewriteRule(pattern: match, action: .reject))
            }
        }
    }

    private static func parseHeaderRewrite(_ h: [String: YAMLNode], into result: inout ParsedAdBlockModule) {
        guard let match = h["match"]?.scalarString, !match.isEmpty,
              let name = h["name"]?.scalarString, !name.isEmpty
        else { return }

        let rawType = (h["type"]?.scalarString ?? "").trimmingCharacters(in: .whitespaces).lowercased()
        let direction: AdBlockRewriteDirection = (rawType == "response" || rawType == "http-response" || rawType == "http_response")
            ? .response
            : .request

        let rawAction = (h["action"]?.scalarString ?? "replace").trimmingCharacters(in: .whitespaces).lowercased()
        let operation: AdBlockHeaderOperation
        switch rawAction {
        case "delete", "del", "remove":
            operation = .delete
        case "add":
            operation = .add
        case "replace-regex", "regex":
            operation = .replaceRegex
        default:
            operation = .replace
        }

        let value = h["value"]?.scalarString
        result.headerRewrites.append(AdBlockHeaderRewriteRule(
            direction: direction,
            urlPattern: match,
            operation: operation,
            headerName: name,
            value: value
        ))
    }

    private static func parseBodyRewrite(_ b: [String: YAMLNode], into result: inout ParsedAdBlockModule) {
        guard let match = b["match"]?.scalarString, !match.isEmpty else { return }
        let rawType = (b["type"]?.scalarString ?? "").trimmingCharacters(in: .whitespaces).lowercased()
        let jqExpr = b["jq"]?.scalarString ?? ""
        let regexPat = b["regex"]?.scalarString ?? ""
        let plainPat = b["pattern"]?.scalarString ?? ""

        let isJQ = !jqExpr.isEmpty || rawType == "jq" || rawType == "http-response-jq" || rawType == "http-request-jq"
        let matchPattern: String
        if !regexPat.isEmpty {
            matchPattern = regexPat
        } else if !plainPat.isEmpty {
            matchPattern = plainPat
        } else {
            matchPattern = jqExpr
        }
        guard !matchPattern.isEmpty else { return }

        let direction: AdBlockRewriteDirection = (rawType == "request" || rawType == "http-request" || rawType == "http_request" || rawType == "http-request-jq")
            ? .request
            : .response
        let replacement = b["replacement"]?.scalarString ?? ""

        result.bodyRewrites.append(AdBlockBodyRewriteRule(
            direction: direction,
            urlPattern: match,
            matchPattern: matchPattern,
            replacement: replacement,
            isJQ: isJQ
        ))
    }

    private static func convertScript(
        type: AdBlockScriptType,
        dict: [String: YAMLNode],
        customArguments: [String: String]
    ) -> AdBlockScriptRule? {
        guard let match = dict["match"]?.scalarString, !match.isEmpty else { return nil }
        let scriptURL = dict["script_url"]?.scalarString ?? dict["script_path"]?.scalarString ?? ""
        guard !scriptURL.isEmpty else { return nil }

        let rawName = dict["name"]?.scalarString ?? ""
        let name = !rawName.isEmpty ? rawName : (URL(string: scriptURL)?.lastPathComponent ?? "Egern-Script")
        let requiresBody = (dict["body_required"]?.boolValue ?? false) || (dict["requires_body"]?.boolValue ?? false)
        let binaryBody = (dict["binary_body"]?.boolValue ?? false) || (dict["binary_body_mode"]?.boolValue ?? false)
        let maxSize = dict["max_size"]?.intValue
        let timeout = dict["timeout"]?.doubleValue ?? 5.0
        var argument = dict["arguments"]?.scalarString ?? dict["argument"]?.scalarString
        if (argument == nil || argument?.isEmpty == true) && !customArguments.isEmpty {
            argument = customArguments.map { "\($0.key)=\($0.value)" }.joined(separator: "&")
        }

        return AdBlockScriptRule(
            name: name,
            type: type,
            urlPattern: match,
            scriptURL: scriptURL,
            requiresBody: requiresBody,
            binaryBodyMode: binaryBody,
            maxSize: maxSize,
            timeoutSeconds: timeout > 0 ? timeout : 5.0,
            argument: (argument?.isEmpty == false) ? argument : nil,
            isQuantumultX: false
        )
    }
}

// MARK: - Dependency-Free YAML Subset Parser

private indirect enum YAMLNode {
    case scalar(String)
    case sequence([YAMLNode])
    case mapping([String: YAMLNode])

    var scalarString: String? {
        guard case let .scalar(s) = self else { return nil }
        return s
    }

    var intValue: Int? {
        guard let s = scalarString?.trimmingCharacters(in: .whitespaces) else { return nil }
        return Int(s)
    }

    var doubleValue: Double? {
        guard let s = scalarString?.trimmingCharacters(in: .whitespaces) else { return nil }
        return Double(s)
    }

    var boolValue: Bool? {
        guard let lower = scalarString?.trimmingCharacters(in: .whitespaces).lowercased() else { return nil }
        switch lower {
        case "true", "yes", "1":
            return true
        case "false", "no", "0":
            return false
        default:
            return nil
        }
    }
}

private enum YAMLSubsetParser {
    private struct Line {
        let indent: Int
        let text: String
    }

    static func parse(_ content: String) -> YAMLNode {
        let lines = tokenizeLines(content)
        var index = 0
        guard index < lines.count else {
            return .mapping([:])
        }
        return parseNode(lines: lines, index: &index, expectedIndent: lines[index].indent)
    }

    private static func tokenizeLines(_ content: String) -> [Line] {
        var result: [Line] = []
        for rawLine in content.components(separatedBy: "\n") {
            let stripped = stripCommentOutsideQuotes(rawLine)
            let trimmed = stripped.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed == "---" || trimmed == "..." {
                continue
            }
            let indent = rawLine.prefix(while: { $0 == " " }).count
            result.append(Line(indent: indent, text: trimmed))
        }
        return result
    }

    private static func parseNode(lines: [Line], index: inout Int, expectedIndent: Int) -> YAMLNode {
        guard index < lines.count else { return .scalar("") }
        let line = lines[index]
        if isSequenceItem(line.text) {
            return parseSequence(lines: lines, index: &index, seqIndent: line.indent)
        }
        if splitKeyValue(line.text) != nil {
            return parseMapping(lines: lines, index: &index, mapIndent: expectedIndent)
        }
        index += 1
        return parseScalarNode(line.text)
    }

    private static func parseMapping(lines: [Line], index: inout Int, mapIndent: Int) -> YAMLNode {
        var dict: [String: YAMLNode] = [:]

        while index < lines.count {
            let line = lines[index]
            if line.indent < mapIndent || line.indent > mapIndent {
                break
            }
            if isSequenceItem(line.text) {
                break
            }
            guard let (rawKey, rawVal) = splitKeyValue(line.text) else {
                break
            }
            let key = unquoteYAML(rawKey)
            index += 1

            if !rawVal.isEmpty {
                dict[key] = parseInlineValue(rawVal)
            } else if index < lines.count {
                let next = lines[index]
                if isSequenceItem(next.text) && next.indent >= mapIndent {
                    dict[key] = parseSequence(lines: lines, index: &index, seqIndent: next.indent)
                } else if next.indent > mapIndent {
                    dict[key] = parseNode(lines: lines, index: &index, expectedIndent: next.indent)
                } else {
                    dict[key] = .scalar("")
                }
            } else {
                dict[key] = .scalar("")
            }
        }

        return .mapping(dict)
    }

    private static func parseSequence(lines: [Line], index: inout Int, seqIndent: Int) -> YAMLNode {
        var items: [YAMLNode] = []

        while index < lines.count {
            let line = lines[index]
            if line.indent != seqIndent || !isSequenceItem(line.text) {
                break
            }
            let afterDashRaw = String(line.text.dropFirst())
            let spacesAfterDash = afterDashRaw.prefix(while: { $0 == " " }).count
            let itemIndent = seqIndent + 1 + spacesAfterDash
            let rest = afterDashRaw.trimmingCharacters(in: .whitespaces)
            index += 1

            if rest.isEmpty {
                if index < lines.count && lines[index].indent > seqIndent {
                    let nextIndent = lines[index].indent
                    items.append(parseNode(lines: lines, index: &index, expectedIndent: nextIndent))
                } else {
                    items.append(.scalar(""))
                }
                continue
            }

            if let (rawKey, rawVal) = splitKeyValue(rest) {
                var itemMap: [String: YAMLNode] = [:]
                let firstKey = unquoteYAML(rawKey)
                if !rawVal.isEmpty {
                    itemMap[firstKey] = parseInlineValue(rawVal)
                } else if index < lines.count {
                    let next = lines[index]
                    if isSequenceItem(next.text) && next.indent >= itemIndent {
                        itemMap[firstKey] = parseSequence(lines: lines, index: &index, seqIndent: next.indent)
                    } else if next.indent > itemIndent {
                        itemMap[firstKey] = parseNode(lines: lines, index: &index, expectedIndent: next.indent)
                    } else {
                        itemMap[firstKey] = .scalar("")
                    }
                } else {
                    itemMap[firstKey] = .scalar("")
                }

                // Parse sibling keys belonging to the same sequence element mapping
                if index < lines.count && lines[index].indent == itemIndent && !isSequenceItem(lines[index].text) {
                    if case let .mapping(siblingMap) = parseMapping(lines: lines, index: &index, mapIndent: itemIndent) {
                        for (k, v) in siblingMap {
                            itemMap[k] = v
                        }
                    }
                }
                items.append(.mapping(itemMap))
            } else {
                items.append(parseInlineValue(rest))
            }
        }

        return .sequence(items)
    }

    private static func parseInlineValue(_ raw: String) -> YAMLNode {
        let trimmed = raw.trimmingCharacters(in: .whitespaces)
        if trimmed.hasPrefix("["), trimmed.hasSuffix("]"), trimmed.count >= 2 {
            let inner = String(trimmed.dropFirst().dropLast())
            let elements = splitFlowItems(inner).map { parseScalarNode($0) }
            return .sequence(elements)
        }
        return parseScalarNode(trimmed)
    }

    private static func parseScalarNode(_ raw: String) -> YAMLNode {
        .scalar(unquoteYAML(raw.trimmingCharacters(in: .whitespaces)))
    }

    private static func isSequenceItem(_ text: String) -> Bool {
        text == "-" || text.hasPrefix("- ") || text.hasPrefix("-\t")
    }

    private static func splitKeyValue(_ text: String) -> (String, String)? {
        var inSingle = false
        var inDouble = false
        var escaped = false

        for idx in text.indices {
            let ch = text[idx]
            if inDouble {
                if escaped {
                    escaped = false
                } else if ch == "\\" {
                    escaped = true
                } else if ch == "\"" {
                    inDouble = false
                }
                continue
            }
            if inSingle {
                if ch == "'" {
                    let nextIdx = text.index(after: idx)
                    if nextIdx < text.endIndex && text[nextIdx] == "'" {
                        continue
                    }
                    inSingle = false
                }
                continue
            }
            if ch == "\"" {
                inDouble = true
                continue
            }
            if ch == "'" {
                inSingle = true
                continue
            }
            if ch == ":" {
                let nextIdx = text.index(after: idx)
                if nextIdx == text.endIndex || text[nextIdx] == " " || text[nextIdx] == "\t" {
                    let key = String(text[..<idx]).trimmingCharacters(in: .whitespaces)
                    let val = String(text[nextIdx...]).trimmingCharacters(in: .whitespaces)
                    return key.isEmpty ? nil : (key, val)
                }
            }
        }
        return nil
    }

    private static func stripCommentOutsideQuotes(_ line: String) -> String {
        var inSingle = false
        var inDouble = false
        var escaped = false
        var prev: Character = " "

        var idx = line.startIndex
        while idx < line.endIndex {
            let ch = line[idx]
            if inDouble {
                if escaped {
                    escaped = false
                } else if ch == "\\" {
                    escaped = true
                } else if ch == "\"" {
                    inDouble = false
                }
            } else if inSingle {
                if ch == "'" {
                    let nextIdx = line.index(after: idx)
                    if nextIdx < line.endIndex && line[nextIdx] == "'" {
                        idx = line.index(after: nextIdx)
                        prev = "'"
                        continue
                    }
                    inSingle = false
                }
            } else {
                if ch == "\"" {
                    inDouble = true
                } else if ch == "'" {
                    inSingle = true
                } else if ch == "#" && (prev == " " || prev == "\t" || idx == line.startIndex) {
                    return String(line[..<idx])
                }
            }
            prev = ch
            idx = line.index(after: idx)
        }
        return line
    }

    private static func splitFlowItems(_ input: String) -> [String] {
        var items: [String] = []
        var current = ""
        var inSingle = false
        var inDouble = false
        var escaped = false

        var idx = input.startIndex
        while idx < input.endIndex {
            let ch = input[idx]
            if inDouble {
                current.append(ch)
                if escaped {
                    escaped = false
                } else if ch == "\\" {
                    escaped = true
                } else if ch == "\"" {
                    inDouble = false
                }
            } else if inSingle {
                current.append(ch)
                if ch == "'" {
                    let nextIdx = input.index(after: idx)
                    if nextIdx < input.endIndex && input[nextIdx] == "'" {
                        current.append("'")
                        idx = input.index(after: nextIdx)
                        continue
                    }
                    inSingle = false
                }
            } else {
                if ch == "\"" {
                    inDouble = true
                    current.append(ch)
                } else if ch == "'" {
                    inSingle = true
                    current.append(ch)
                } else if ch == "," {
                    let trimmed = current.trimmingCharacters(in: .whitespaces)
                    if !trimmed.isEmpty { items.append(trimmed) }
                    current = ""
                } else {
                    current.append(ch)
                }
            }
            idx = input.index(after: idx)
        }
        let tail = current.trimmingCharacters(in: .whitespaces)
        if !tail.isEmpty { items.append(tail) }
        return items
    }

    private static func unquoteYAML(_ s: String) -> String {
        if s.hasPrefix("'"), s.hasSuffix("'"), s.count >= 2 {
            return String(s.dropFirst().dropLast()).replacingOccurrences(of: "''", with: "'")
        }
        if s.hasPrefix("\""), s.hasSuffix("\""), s.count >= 2 {
            let inner = String(s.dropFirst().dropLast())
            var out = ""
            var escaped = false
            for ch in inner {
                if escaped {
                    switch ch {
                    case "n": out.append("\n")
                    case "r": out.append("\r")
                    case "t": out.append("\t")
                    case "\\": out.append("\\")
                    case "\"": out.append("\"")
                    default:
                        out.append("\\")
                        out.append(ch)
                    }
                    escaped = false
                } else if ch == "\\" {
                    escaped = true
                } else {
                    out.append(ch)
                }
            }
            if escaped { out.append("\\") }
            return out
        }
        return s
    }
}
