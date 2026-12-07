import Foundation

// MARK: - Module Format & Source

public enum AdBlockModuleFormat: Int, Codable, CaseIterable, Sendable {
    case auto = 0
    case surge = 1

    public init(from decoder: Decoder) throws {
        let raw = try decoder.singleValueContainer().decode(Int.self)
        self = AdBlockModuleFormat(rawValue: raw) ?? .surge
    }

    public var displayName: String {
        switch self {
        case .auto:
            return String(localized: "Auto Detect")
        case .surge:
            return "Surge"
        }
    }
}

public enum AdBlockModuleSourceType: Int, Codable, Sendable {
    case local = 0
    case remote = 1
}

// MARK: - Parsed Unified IR

public struct ParsedAdBlockModule: Codable, Equatable, Sendable {
    public var name: String
    public var description: String
    public var author: String?
    public var homepage: String?
    public var category: String?
    public var format: AdBlockModuleFormat
    public var defaultArguments: [String: String]

    public var rules: [AdBlockRuleEntry]
    public var hosts: [AdBlockHostEntry]
    public var urlRewrites: [AdBlockURLRewriteRule]
    public var headerRewrites: [AdBlockHeaderRewriteRule]
    public var bodyRewrites: [AdBlockBodyRewriteRule]
    public var mapLocals: [AdBlockMapLocalRule]
    public var scripts: [AdBlockScriptRule]
    public var mitmHostnames: [String]
    public var mitmExcludedHostnames: [String]
    public var appHostMap: [String: String]
    public var warnings: [String]

    public init(
        name: String = "",
        description: String = "",
        author: String? = nil,
        homepage: String? = nil,
        category: String? = nil,
        format: AdBlockModuleFormat = .surge,
        defaultArguments: [String: String] = [:],
        rules: [AdBlockRuleEntry] = [],
        hosts: [AdBlockHostEntry] = [],
        urlRewrites: [AdBlockURLRewriteRule] = [],
        headerRewrites: [AdBlockHeaderRewriteRule] = [],
        bodyRewrites: [AdBlockBodyRewriteRule] = [],
        mapLocals: [AdBlockMapLocalRule] = [],
        scripts: [AdBlockScriptRule] = [],
        mitmHostnames: [String] = [],
        mitmExcludedHostnames: [String] = [],
        appHostMap: [String: String] = [:],
        warnings: [String] = []
    ) {
        self.name = name
        self.description = description
        self.author = author
        self.homepage = homepage
        self.category = category
        self.format = format
        self.defaultArguments = defaultArguments
        self.rules = rules
        self.hosts = hosts
        self.urlRewrites = urlRewrites
        self.headerRewrites = headerRewrites
        self.bodyRewrites = bodyRewrites
        self.mapLocals = mapLocals
        self.scripts = scripts
        self.mitmHostnames = mitmHostnames
        self.mitmExcludedHostnames = mitmExcludedHostnames
        self.appHostMap = appHostMap
        self.warnings = warnings
    }

    private enum CodingKeys: String, CodingKey {
        case name, description, author, homepage, category, format, defaultArguments
        case rules, hosts, urlRewrites, headerRewrites, bodyRewrites, mapLocals, scripts
        case mitmHostnames, mitmExcludedHostnames, appHostMap, warnings
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        description = try c.decodeIfPresent(String.self, forKey: .description) ?? ""
        author = try c.decodeIfPresent(String.self, forKey: .author)
        homepage = try c.decodeIfPresent(String.self, forKey: .homepage)
        category = try c.decodeIfPresent(String.self, forKey: .category)
        format = try c.decodeIfPresent(AdBlockModuleFormat.self, forKey: .format) ?? .surge
        defaultArguments = try c.decodeIfPresent([String: String].self, forKey: .defaultArguments) ?? [:]
        rules = try c.decodeIfPresent([AdBlockRuleEntry].self, forKey: .rules) ?? []
        hosts = try c.decodeIfPresent([AdBlockHostEntry].self, forKey: .hosts) ?? []
        urlRewrites = try c.decodeIfPresent([AdBlockURLRewriteRule].self, forKey: .urlRewrites) ?? []
        headerRewrites = try c.decodeIfPresent([AdBlockHeaderRewriteRule].self, forKey: .headerRewrites) ?? []
        bodyRewrites = try c.decodeIfPresent([AdBlockBodyRewriteRule].self, forKey: .bodyRewrites) ?? []
        mapLocals = try c.decodeIfPresent([AdBlockMapLocalRule].self, forKey: .mapLocals) ?? []
        scripts = try c.decodeIfPresent([AdBlockScriptRule].self, forKey: .scripts) ?? []
        mitmHostnames = try c.decodeIfPresent([String].self, forKey: .mitmHostnames) ?? []
        mitmExcludedHostnames = try c.decodeIfPresent([String].self, forKey: .mitmExcludedHostnames) ?? []
        appHostMap = try c.decodeIfPresent([String: String].self, forKey: .appHostMap) ?? [:]
        warnings = try c.decodeIfPresent([String].self, forKey: .warnings) ?? []
    }

    public var requiresMITM: Bool {
        !mitmHostnames.isEmpty || !urlRewrites.isEmpty || !headerRewrites.isEmpty || !bodyRewrites.isEmpty || !mapLocals.isEmpty || !scripts.isEmpty
    }

    public var totalL1RuleCount: Int {
        rules.count + hosts.count
    }

    public var totalL2RuleCount: Int {
        urlRewrites.count + headerRewrites.count + bodyRewrites.count + mapLocals.count + scripts.count
    }
}

// MARK: - L1 Rules (Sing-box Native Route & DNS)

public enum AdBlockRuleKind: String, Codable, Equatable, Sendable {
    case domain
    case domainSuffix
    case domainKeyword
    case domainRegex
    case ipCIDR
    case ipCIDR6
}

public enum AdBlockRuleAction: String, Codable, Equatable, Sendable {
    case reject
    case rejectDrop
    case direct
}

public struct AdBlockRuleEntry: Codable, Equatable, Hashable, Sendable {
    public var kind: AdBlockRuleKind
    public var value: String
    public var action: AdBlockRuleAction
    public var protocolFilter: String?
    public var portFilter: Int?

    public init(
        kind: AdBlockRuleKind,
        value: String,
        action: AdBlockRuleAction,
        protocolFilter: String? = nil,
        portFilter: Int? = nil
    ) {
        self.kind = kind
        self.value = value
        self.action = action
        self.protocolFilter = protocolFilter
        self.portFilter = portFilter
    }
}

public struct AdBlockHostEntry: Codable, Equatable, Hashable, Sendable {
    public var pattern: String
    public var value: String

    public init(pattern: String, value: String) {
        self.pattern = pattern
        self.value = value
    }
}

// MARK: - L2 Rules (MITM HTTP/HTTPS Rewrite & Script)

public enum AdBlockURLRewriteAction: String, Codable, Equatable, Sendable {
    case reject
    case reject200
    case rejectImg
    case rejectDict
    case rejectArray
    case redirect302
    case redirect307
    case header
}

public struct AdBlockURLRewriteRule: Codable, Equatable, Sendable {
    public var pattern: String
    public var replacement: String?
    public var action: AdBlockURLRewriteAction

    public init(pattern: String, replacement: String? = nil, action: AdBlockURLRewriteAction) {
        self.pattern = pattern
        self.replacement = replacement
        self.action = action
    }
}

public enum AdBlockRewriteDirection: String, Codable, Equatable, Sendable {
    case request
    case response
}

public enum AdBlockHeaderOperation: String, Codable, Equatable, Sendable {
    case add
    case replace
    case replaceRegex
    case delete
}

public struct AdBlockHeaderRewriteRule: Codable, Equatable, Sendable {
    public var direction: AdBlockRewriteDirection
    public var urlPattern: String
    public var operation: AdBlockHeaderOperation
    public var headerName: String
    public var value: String?
    public var matchPattern: String?

    public init(
        direction: AdBlockRewriteDirection,
        urlPattern: String,
        operation: AdBlockHeaderOperation,
        headerName: String,
        value: String? = nil,
        matchPattern: String? = nil
    ) {
        self.direction = direction
        self.urlPattern = urlPattern
        self.operation = operation
        self.headerName = headerName
        self.value = value
        self.matchPattern = matchPattern
    }
}

public struct AdBlockBodyRewriteRule: Codable, Equatable, Sendable {
    public var direction: AdBlockRewriteDirection
    public var urlPattern: String
    public var matchPattern: String
    public var replacement: String
    public var isJQ: Bool

    public init(
        direction: AdBlockRewriteDirection,
        urlPattern: String,
        matchPattern: String,
        replacement: String,
        isJQ: Bool = false
    ) {
        self.direction = direction
        self.urlPattern = urlPattern
        self.matchPattern = matchPattern
        self.replacement = replacement
        self.isJQ = isJQ
    }
}

public enum AdBlockMapLocalDataType: String, Codable, Equatable, Sendable {
    case text
    case base64
    case tinyGif
}

public struct AdBlockMapLocalRule: Codable, Equatable, Sendable {
    public var urlPattern: String
    public var dataType: AdBlockMapLocalDataType
    public var data: String
    public var statusCode: Int
    public var headers: [String: String]

    public init(
        urlPattern: String,
        dataType: AdBlockMapLocalDataType,
        data: String,
        statusCode: Int = 200,
        headers: [String: String] = [:]
    ) {
        self.urlPattern = urlPattern
        self.dataType = dataType
        self.data = data
        self.statusCode = statusCode
        self.headers = headers
    }
}

public enum AdBlockScriptType: String, Codable, Equatable, Sendable {
    case httpRequest
    case httpResponse
}

public struct AdBlockScriptRule: Codable, Equatable, Sendable {
    public var name: String
    public var type: AdBlockScriptType
    public var urlPattern: String
    public var scriptURL: String
    public var requiresBody: Bool
    public var binaryBodyMode: Bool
    public var maxSize: Int?
    public var timeoutSeconds: Double
    public var argument: String?

    public init(
        name: String,
        type: AdBlockScriptType,
        urlPattern: String,
        scriptURL: String,
        requiresBody: Bool = false,
        binaryBodyMode: Bool = false,
        maxSize: Int? = nil,
        timeoutSeconds: Double = 5.0,
        argument: String? = nil
    ) {
        self.name = name
        self.type = type
        self.urlPattern = urlPattern
        self.scriptURL = scriptURL
        self.requiresBody = requiresBody
        self.binaryBodyMode = binaryBodyMode
        self.maxSize = maxSize
        self.timeoutSeconds = timeoutSeconds
        self.argument = argument
    }
}

// MARK: - Immutable Runtime Bundle (App -> Extension)

public struct MITMCACredentials: Codable, Equatable, Sendable {
    public var certificateDER: Data
    public var privateKeyRaw: Data
    public var leafPrivateKeyRaw: Data
    public var commonName: String
    public var fingerprintSHA256: String

    public init(
        certificateDER: Data,
        privateKeyRaw: Data,
        leafPrivateKeyRaw: Data,
        commonName: String,
        fingerprintSHA256: String
    ) {
        self.certificateDER = certificateDER
        self.privateKeyRaw = privateKeyRaw
        self.leafPrivateKeyRaw = leafPrivateKeyRaw
        self.commonName = commonName
        self.fingerprintSHA256 = fingerprintSHA256
    }
}

public enum AdBlockLoadBalanceStrategy: String, Codable, CaseIterable, Sendable {
    case consistentHashing = "consistent-hashing"
    case roundRobin = "round-robin"
    case stickySessions = "sticky-sessions"

    public var displayName: String {
        switch self {
        case .consistentHashing:
            return String(localized: "Consistent Hashing")
        case .roundRobin:
            return String(localized: "Round Robin")
        case .stickySessions:
            return String(localized: "Sticky Sessions")
        }
    }
}

public struct ModuleRuntimeBundle: Codable, Equatable, Sendable {
    public static let startOptionsKey = "adblockRuntimeBundle"

    public var adblockEnabled: Bool
    public var mitmEnabled: Bool
    public var blockHTTPDNSEnabled: Bool
    public var loadBalanceEnabled: Bool
    public var loadBalanceStrategy: AdBlockLoadBalanceStrategy
    public var rules: [AdBlockRuleEntry]
    public var hosts: [AdBlockHostEntry]
    public var urlRewrites: [AdBlockURLRewriteRule]
    public var headerRewrites: [AdBlockHeaderRewriteRule]
    public var bodyRewrites: [AdBlockBodyRewriteRule]
    public var mapLocals: [AdBlockMapLocalRule]
    public var scripts: [AdBlockScriptRule]
    /// Keyed by scriptURL -> JavaScript source code cached by the App process.
    public var scriptSources: [String: String]
    public var mitmHostnames: [String]
    public var mitmExcludedHostnames: [String]
    public var appHostMap: [String: String]
    public var caCredentials: MITMCACredentials?

    public init(
        adblockEnabled: Bool = false,
        mitmEnabled: Bool = false,
        blockHTTPDNSEnabled: Bool = true,
        loadBalanceEnabled: Bool = false,
        loadBalanceStrategy: AdBlockLoadBalanceStrategy = .consistentHashing,
        rules: [AdBlockRuleEntry] = [],
        hosts: [AdBlockHostEntry] = [],
        urlRewrites: [AdBlockURLRewriteRule] = [],
        headerRewrites: [AdBlockHeaderRewriteRule] = [],
        bodyRewrites: [AdBlockBodyRewriteRule] = [],
        mapLocals: [AdBlockMapLocalRule] = [],
        scripts: [AdBlockScriptRule] = [],
        scriptSources: [String: String] = [:],
        mitmHostnames: [String] = [],
        mitmExcludedHostnames: [String] = [],
        appHostMap: [String: String] = [:],
        caCredentials: MITMCACredentials? = nil
    ) {
        self.adblockEnabled = adblockEnabled
        self.mitmEnabled = mitmEnabled
        self.blockHTTPDNSEnabled = blockHTTPDNSEnabled
        self.loadBalanceEnabled = loadBalanceEnabled
        self.loadBalanceStrategy = loadBalanceStrategy
        self.rules = rules
        self.hosts = hosts
        self.urlRewrites = urlRewrites
        self.headerRewrites = headerRewrites
        self.bodyRewrites = bodyRewrites
        self.mapLocals = mapLocals
        self.scripts = scripts
        self.scriptSources = scriptSources
        self.mitmHostnames = mitmHostnames
        self.mitmExcludedHostnames = mitmExcludedHostnames
        self.appHostMap = appHostMap
        self.caCredentials = caCredentials
    }

    private enum CodingKeys: String, CodingKey {
        case adblockEnabled
        case mitmEnabled
        case blockHTTPDNSEnabled
        case loadBalanceEnabled
        case loadBalanceStrategy
        case rules
        case hosts
        case urlRewrites
        case headerRewrites
        case bodyRewrites
        case mapLocals
        case scripts
        case scriptSources
        case mitmHostnames
        case mitmExcludedHostnames
        case appHostMap
        case caCredentials
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        adblockEnabled = try container.decodeIfPresent(Bool.self, forKey: .adblockEnabled) ?? false
        mitmEnabled = try container.decodeIfPresent(Bool.self, forKey: .mitmEnabled) ?? false
        blockHTTPDNSEnabled = try container.decodeIfPresent(Bool.self, forKey: .blockHTTPDNSEnabled) ?? true
        loadBalanceEnabled = try container.decodeIfPresent(Bool.self, forKey: .loadBalanceEnabled) ?? false
        loadBalanceStrategy = try container.decodeIfPresent(AdBlockLoadBalanceStrategy.self, forKey: .loadBalanceStrategy) ?? .consistentHashing
        rules = try container.decodeIfPresent([AdBlockRuleEntry].self, forKey: .rules) ?? []
        hosts = try container.decodeIfPresent([AdBlockHostEntry].self, forKey: .hosts) ?? []
        urlRewrites = try container.decodeIfPresent([AdBlockURLRewriteRule].self, forKey: .urlRewrites) ?? []
        headerRewrites = try container.decodeIfPresent([AdBlockHeaderRewriteRule].self, forKey: .headerRewrites) ?? []
        bodyRewrites = try container.decodeIfPresent([AdBlockBodyRewriteRule].self, forKey: .bodyRewrites) ?? []
        mapLocals = try container.decodeIfPresent([AdBlockMapLocalRule].self, forKey: .mapLocals) ?? []
        scripts = try container.decodeIfPresent([AdBlockScriptRule].self, forKey: .scripts) ?? []
        scriptSources = try container.decodeIfPresent([String: String].self, forKey: .scriptSources) ?? [:]
        mitmHostnames = try container.decodeIfPresent([String].self, forKey: .mitmHostnames) ?? []
        mitmExcludedHostnames = try container.decodeIfPresent([String].self, forKey: .mitmExcludedHostnames) ?? []
        appHostMap = try container.decodeIfPresent([String: String].self, forKey: .appHostMap) ?? [:]
        caCredentials = try container.decodeIfPresent(MITMCACredentials.self, forKey: .caCredentials)
    }

    public var hasL1Content: Bool {
        adblockEnabled && (!rules.isEmpty || !hosts.isEmpty || blockHTTPDNSEnabled)
    }

    public var hasActiveMITM: Bool {
        adblockEnabled && mitmEnabled && caCredentials != nil && !mitmHostnames.isEmpty
            && (!urlRewrites.isEmpty || !headerRewrites.isEmpty || !bodyRewrites.isEmpty || !mapLocals.isEmpty || !scripts.isEmpty)
    }

    public var isEffectivelyEmpty: Bool {
        !hasL1Content && !hasActiveMITM && !loadBalanceEnabled
    }

    public func encodeData() throws -> Data {
        try JSONEncoder().encode(self)
    }

    public static func decodeData(_ data: Data) throws -> ModuleRuntimeBundle {
        try JSONDecoder().decode(ModuleRuntimeBundle.self, from: data)
    }
}

// MARK: - Live Runtime Status (Extension -> App)

public enum MITMCATrustStatus: Int, Codable, Equatable, Sendable {
    case notGenerated = 0
    case notTrusted = 1
    case trusted = 2
}

public enum AdBlockRuntimeState: String, Codable, Equatable, Sendable {
    case inactive
    case l1Only
    case active
    case degraded
}

public struct AdBlockHitEvent: Codable, Equatable, Identifiable, Sendable {
    public var id: UUID
    public var timestamp: Date
    public var host: String
    public var url: String
    public var action: String

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        host: String,
        url: String,
        action: String
    ) {
        self.id = id
        self.timestamp = timestamp
        self.host = host
        self.url = url
        self.action = action
    }
}

public struct AdBlockAppRecord: Codable, Equatable, Identifiable, Sendable {
    public var id: String { appName }
    public var appName: String
    public var hitCount: Int
    public var lastHitAt: Date
    public var recentEvents: [AdBlockHitEvent]

    public init(
        appName: String,
        hitCount: Int,
        lastHitAt: Date = Date(),
        recentEvents: [AdBlockHitEvent] = []
    ) {
        self.appName = appName
        self.hitCount = hitCount
        self.lastHitAt = lastHitAt
        self.recentEvents = recentEvents
    }
}

public struct MITMHostDiagnostic: Codable, Equatable, Identifiable, Sendable {
    public var id: String { host }
    public var host: String
    public var status: String
    public var hitCount: Int
    public var lastSeenAt: Date

    public init(
        host: String,
        status: String,
        hitCount: Int = 1,
        lastSeenAt: Date = Date()
    ) {
        self.host = host
        self.status = status
        self.hitCount = hitCount
        self.lastSeenAt = lastSeenAt
    }
}

public struct AdBlockRuntimeStatus: Codable, Equatable, Sendable {
    public static let queryMessageData = Data("GET_ADBLOCK_STATUS".utf8)
    public static let clearRecordsMessageData = Data("CLEAR_ADBLOCK_RECORDS".utf8)

    public var state: AdBlockRuntimeState
    public var mitmActive: Bool
    public var mitmListenPort: Int
    public var appliedL1Rules: Int
    public var mitmHostnameCount: Int
    public var rewriteAndScriptCount: Int
    public var interceptedRequestCount: Int
    public var rewrittenOrBlockedCount: Int
    public var appRecords: [AdBlockAppRecord]
    public var hostDiagnostics: [MITMHostDiagnostic]
    public var degradedReason: String?
    public var updatedAt: Date

    public init(
        state: AdBlockRuntimeState = .inactive,
        mitmActive: Bool = false,
        mitmListenPort: Int = 0,
        appliedL1Rules: Int = 0,
        mitmHostnameCount: Int = 0,
        rewriteAndScriptCount: Int = 0,
        interceptedRequestCount: Int = 0,
        rewrittenOrBlockedCount: Int = 0,
        appRecords: [AdBlockAppRecord] = [],
        hostDiagnostics: [MITMHostDiagnostic] = [],
        degradedReason: String? = nil,
        updatedAt: Date = Date()
    ) {
        self.state = state
        self.mitmActive = mitmActive
        self.mitmListenPort = mitmListenPort
        self.appliedL1Rules = appliedL1Rules
        self.mitmHostnameCount = mitmHostnameCount
        self.rewriteAndScriptCount = rewriteAndScriptCount
        self.interceptedRequestCount = interceptedRequestCount
        self.rewrittenOrBlockedCount = rewrittenOrBlockedCount
        self.appRecords = appRecords
        self.hostDiagnostics = hostDiagnostics
        self.degradedReason = degradedReason
        self.updatedAt = updatedAt
    }

    private enum CodingKeys: String, CodingKey {
        case state
        case mitmActive
        case mitmListenPort
        case appliedL1Rules
        case mitmHostnameCount
        case rewriteAndScriptCount
        case interceptedRequestCount
        case rewrittenOrBlockedCount
        case appRecords
        case hostDiagnostics
        case degradedReason
        case updatedAt
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        state = try c.decodeIfPresent(AdBlockRuntimeState.self, forKey: .state) ?? .inactive
        mitmActive = try c.decodeIfPresent(Bool.self, forKey: .mitmActive) ?? false
        mitmListenPort = try c.decodeIfPresent(Int.self, forKey: .mitmListenPort) ?? 0
        appliedL1Rules = try c.decodeIfPresent(Int.self, forKey: .appliedL1Rules) ?? 0
        mitmHostnameCount = try c.decodeIfPresent(Int.self, forKey: .mitmHostnameCount) ?? 0
        rewriteAndScriptCount = try c.decodeIfPresent(Int.self, forKey: .rewriteAndScriptCount) ?? 0
        interceptedRequestCount = try c.decodeIfPresent(Int.self, forKey: .interceptedRequestCount) ?? 0
        rewrittenOrBlockedCount = try c.decodeIfPresent(Int.self, forKey: .rewrittenOrBlockedCount) ?? 0
        appRecords = try c.decodeIfPresent([AdBlockAppRecord].self, forKey: .appRecords) ?? []
        hostDiagnostics = try c.decodeIfPresent([MITMHostDiagnostic].self, forKey: .hostDiagnostics) ?? []
        degradedReason = try c.decodeIfPresent(String.self, forKey: .degradedReason)
        updatedAt = try c.decodeIfPresent(Date.self, forKey: .updatedAt) ?? Date()
    }

    public func encodeData() throws -> Data {
        try JSONEncoder().encode(self)
    }

    public static func decodeData(_ data: Data) throws -> AdBlockRuntimeStatus {
        try JSONDecoder().decode(AdBlockRuntimeStatus.self, from: data)
    }
}

// MARK: - Unified Parser Dispatcher

public enum AdBlockModuleParser {
    public static func detectFormat(content: String, fileName: String? = nil) -> AdBlockModuleFormat {
        .surge
    }

    public static func parse(
        content: String,
        format: AdBlockModuleFormat = .auto,
        fileName: String? = nil,
        customArguments: [String: String] = [:]
    ) -> ParsedAdBlockModule {
        SurgeModuleParser.parse(content: content, customArguments: customArguments)
    }
}

// MARK: - Wildcard & Domain Utilities

public enum AdBlockPatternUtility {
    public static func wildcardToRegex(_ wildcard: String) -> String {
        var result = "^"
        for ch in wildcard {
            switch ch {
            case "*":
                result.append(".*")
            case "?":
                result.append(".")
            case ".", "+", "(", ")", "[", "]", "{", "}", "^", "$", "|", "\\":
                result.append("\\")
                result.append(ch)
            default:
                result.append(ch)
            }
        }
        result.append("$")
        return result
    }

    /// Parses a MITM hostname token such as `*.example.com`, `-excluded.example.com`, or `api.example.com:8443`.
    public static func splitMITMHostAndPort(_ raw: String) -> (host: String, port: Int?, isExcluded: Bool) {
        var token = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        var isExcluded = false
        if token.hasPrefix("-") {
            isExcluded = true
            token = String(token.dropFirst()).trimmingCharacters(in: .whitespaces)
        }
        token = token.lowercased()
        if let colonIndex = token.lastIndex(of: ":"),
           !token.contains("]"),
           let port = Int(token[token.index(after: colonIndex)...]),
           port > 0, port <= 65535
        {
            let host = String(token[..<colonIndex])
            return (host, port, isExcluded)
        }
        return (token, nil, isExcluded)
    }

    /// Matches a concrete hostname (lowercase, no port) against a Surge/QX MITM hostname pattern.
    public static func matchesMITMHostname(_ host: String, pattern rawPattern: String) -> Bool {
        let normalizedHost = host.lowercased()
        let pattern = splitMITMHostAndPort(rawPattern).host
        if pattern.isEmpty {
            return false
        }
        if pattern == "*" {
            return true
        }
        if !pattern.contains("*") && !pattern.contains("?") {
            return normalizedHost == pattern
        }
        if pattern.hasPrefix("*.") {
            let suffix = String(pattern.dropFirst(2))
            if !suffix.contains("*") && !suffix.contains("?") {
                return normalizedHost == suffix || normalizedHost.hasSuffix(".\(suffix)")
            }
        }
        let regexStr = wildcardToRegex(pattern)
        guard let regex = try? NSRegularExpression(pattern: regexStr, options: [.caseInsensitive]) else {
            return false
        }
        let range = NSRange(normalizedHost.startIndex ..< normalizedHost.endIndex, in: normalizedHost)
        return regex.firstMatch(in: normalizedHost, options: [], range: range) != nil
    }
}
