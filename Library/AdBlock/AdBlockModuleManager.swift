import CryptoKit
import Foundation
import GRDB
import os

public enum AdBlockModuleManager {
    private static let logger = Logger(category: "AdBlockModuleManager")

    public static var modulesDirectory: URL {
        FilePath.sharedDirectory.appendingPathComponent("adblock/modules", isDirectory: true)
    }

    public static var scriptsCacheDirectory: URL {
        FilePath.sharedDirectory.appendingPathComponent("adblock/scripts", isDirectory: true)
    }

    public static var ruleSetsCacheDirectory: URL {
        FilePath.sharedDirectory.appendingPathComponent("adblock/rulesets", isDirectory: true)
    }

    public static let domainRuleSetRelativeFile = "adblock/rulesets/adblock_domain.json"
    public static let ipRuleSetRelativeFile = "adblock/rulesets/adblock_ip.json"

    // MARK: - CRUD

    public nonisolated static func list() async throws -> [AdBlockModule] {
        try await Database.sharedWriter.read { db in
            try AdBlockModule.all().order(Column("order").asc).fetchAll(db)
        }
    }

    public nonisolated static func listEnabled() async throws -> [AdBlockModule] {
        try await Database.sharedWriter.read { db in
            try AdBlockModule.filter(Column("enabled") == true).order(Column("order").asc).fetchAll(db)
        }
    }

    public nonisolated static func get(_ id: Int64) async throws -> AdBlockModule? {
        try await Database.sharedWriter.read { db in
            try AdBlockModule.fetchOne(db, id: id)
        }
    }

    public nonisolated static func create(_ module: AdBlockModule) async throws {
        module.order = try await nextOrder()
        try await Database.sharedWriter.write { db in
            try module.insert(db, onConflict: .fail)
        }
    }

    public nonisolated static func update(_ module: AdBlockModule) async throws {
        _ = try await Database.sharedWriter.write { db in
            try module.updateChanges(db)
        }
    }

    public nonisolated static func setEnabled(_ moduleID: Int64, enabled: Bool) async throws {
        _ = try await Database.sharedWriter.write { db in
            try AdBlockModule.filter(id: moduleID).updateAll(db, Column("enabled").set(to: enabled))
        }
    }

    public nonisolated static func delete(_ module: AdBlockModule) async throws {
        let fileURL = module.fileURL()
        let cacheURL = module.parsedCacheURL()
        _ = try await Database.sharedWriter.write { db in
            try module.delete(db)
        }
        try? FileManager.default.removeItem(at: fileURL)
        try? FileManager.default.removeItem(at: cacheURL)
    }

    private nonisolated static func nextOrder() async throws -> UInt32 {
        try await Database.sharedWriter.read { db in
            try UInt32(AdBlockModule.fetchCount(db))
        }
    }

    // MARK: - Import & Remote Update

    public nonisolated static func importFromContent(
        name: String?,
        content: String,
        format: AdBlockModuleFormat = .auto,
        sourceType: AdBlockModuleSourceType = .local,
        remoteURL: String? = nil
    ) async throws -> AdBlockModule {
        let fileNameHint = remoteURL.flatMap { URL(string: $0)?.lastPathComponent }
        let (resolvedFormat, parsed) = await BlockingIO.run {
            let resolved = format == .auto
                ? AdBlockModuleParser.detectFormat(content: content, fileName: fileNameHint)
                : format
            let result = AdBlockModuleParser.parse(content: content, format: resolved, fileName: fileNameHint)
            return (resolved, result)
        }

        let effectiveName: String
        if let custom = name?.trimmingCharacters(in: .whitespacesAndNewlines), !custom.isEmpty {
            effectiveName = custom
        } else if !parsed.name.isEmpty {
            effectiveName = parsed.name
        } else if let urlName = fileNameHint, !urlName.isEmpty {
            effectiveName = urlName
        } else {
            effectiveName = "Module \(Int(Date().timeIntervalSince1970))"
        }

        let uniqueID = UUID().uuidString.lowercased()
        let ext = "sgmodule"
        let relativePath = "adblock/modules/\(uniqueID).\(ext)"

        let module = AdBlockModule(
            name: effectiveName,
            summary: parsed.description,
            format: resolvedFormat,
            sourceType: sourceType,
            path: relativePath,
            remoteURL: remoteURL,
            enabled: true,
            lastUpdated: Date()
        )

        try await module.writeContentAsync(content)
        try await create(module)

        // Pre-fetch referenced remote JS scripts in the background so large modules finish importing immediately.
        let scripts = parsed.scripts
        if !scripts.isEmpty {
            Task.detached(priority: .utility) {
                await cacheScripts(for: scripts)
            }
        }

        return module
    }

    public nonisolated static func importFromRemoteURL(
        name: String?,
        urlString: String,
        format: AdBlockModuleFormat = .auto
    ) async throws -> AdBlockModule {
        let trimmed = urlString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard URL(string: trimmed) != nil else {
            throw NSError(domain: "AdBlockModuleManager", code: -1, userInfo: [
                NSLocalizedDescriptionKey: "Invalid module URL",
            ])
        }
        let content = try await fetchText(urlString: trimmed)
        return try await importFromContent(
            name: name,
            content: content,
            format: format,
            sourceType: .remote,
            remoteURL: trimmed
        )
    }

    public nonisolated static func updateRemoteModule(_ module: AdBlockModule) async throws {
        guard module.sourceType == .remote, let urlString = module.remoteURL, !urlString.isEmpty else {
            return
        }
        let content = try await fetchText(urlString: urlString)
        let fileNameHint = URL(string: urlString)?.lastPathComponent
        let moduleFormat = module.format
        let parsed = await BlockingIO.run {
            AdBlockModuleParser.parse(content: content, format: moduleFormat, fileName: fileNameHint)
        }

        try await module.writeContentAsync(content)
        await MainActor.run {
            if !parsed.description.isEmpty {
                module.summary = parsed.description
            }
            module.lastUpdated = Date()
        }
        try await update(module)

        let scripts = parsed.scripts
        if !scripts.isEmpty {
            Task.detached(priority: .utility) {
                await cacheScripts(for: scripts, forceRefresh: true)
            }
        }
    }

    public nonisolated static func updateAllRemoteModules() async throws -> Int {
        let modules = try await list().filter { $0.sourceType == .remote }
        var updatedCount = 0
        for module in modules {
            do {
                try await updateRemoteModule(module)
                updatedCount += 1
            } catch {
                logger.warning("update module \(module.name, privacy: .public) failed: \(error.localizedDescription, privacy: .public)")
            }
        }
        return updatedCount
    }

    // MARK: - Script Caching

    private nonisolated static func scriptCacheURL(for scriptURL: String) -> URL {
        let digest = SHA256.hash(data: Data(scriptURL.utf8))
        let hex = digest.map { String(format: "%02x", $0) }.joined()
        return scriptsCacheDirectory.appendingPathComponent("\(hex).js")
    }

    public nonisolated static func cacheScripts(for scripts: [AdBlockScriptRule], forceRefresh: Bool = false) async {
        let uniqueURLs = Array(Set(scripts.map(\.scriptURL))).filter {
            $0.hasPrefix("http://") || $0.hasPrefix("https://")
        }
        guard !uniqueURLs.isEmpty else { return }

        try? FileManager.default.createDirectory(at: scriptsCacheDirectory, withIntermediateDirectories: true)

        let pendingURLs = uniqueURLs.filter { scriptURL in
            if forceRefresh { return true }
            return !FileManager.default.fileExists(atPath: scriptCacheURL(for: scriptURL).path)
        }
        guard !pendingURLs.isEmpty else { return }

        let maxConcurrency = 8
        await withTaskGroup(of: Void.self) { group in
            var iterator = pendingURLs.makeIterator()
            for _ in 0 ..< min(maxConcurrency, pendingURLs.count) {
                guard let url = iterator.next() else { break }
                group.addTask {
                    await downloadAndCacheScript(urlString: url)
                }
            }
            while await group.next() != nil {
                guard let nextURL = iterator.next() else { continue }
                group.addTask {
                    await downloadAndCacheScript(urlString: nextURL)
                }
            }
        }
    }

    private nonisolated static func downloadAndCacheScript(urlString: String) async {
        let cacheFile = scriptCacheURL(for: urlString)
        do {
            let source = try await fetchText(urlString: urlString, timeout: 12, allowLibboxFallback: false)
            try await BlockingIO.run {
                try source.write(to: cacheFile, atomically: true, encoding: .utf8)
            }
        } catch {
            logger.warning("cache script \(urlString, privacy: .public) failed: \(error.localizedDescription, privacy: .public)")
        }
    }

    public nonisolated static func readCachedScript(for scriptURL: String) -> String? {
        let cacheFile = scriptCacheURL(for: scriptURL)
        return try? String(contentsOf: cacheFile, encoding: .utf8)
    }

    // MARK: - Build Immutable Runtime Bundle (App -> Extension)

    public nonisolated static func buildRuntimeBundle() async -> ModuleRuntimeBundle {
        let adblockEnabled = await SharedPreferences.adblockEnabled.get()
        let mitmEnabled = await SharedPreferences.mitmEnabled.get()
        let blockHTTPDNSEnabled = await SharedPreferences.blockHTTPDNSEnabled.get()
        let awAvenueEnabled = await SharedPreferences.awAvenueEnabled.get()
        let loadBalanceEnabled = await SharedPreferences.loadBalanceEnabled.get()
        let loadBalanceStrategy = AdBlockLoadBalanceStrategy(rawValue: await SharedPreferences.loadBalanceStrategy.get()) ?? .consistentHashing

        guard adblockEnabled else {
            return ModuleRuntimeBundle(
                adblockEnabled: false,
                mitmEnabled: false,
                blockHTTPDNSEnabled: false,
                awAvenueEnabled: false,
                loadBalanceEnabled: loadBalanceEnabled,
                loadBalanceStrategy: loadBalanceStrategy
            )
        }

        let enabledModules: [AdBlockModule]
        do {
            enabledModules = try await listEnabled()
        } catch {
            logger.error("load enabled modules failed: \(error.localizedDescription, privacy: .public)")
            return ModuleRuntimeBundle(
                adblockEnabled: false,
                mitmEnabled: false,
                blockHTTPDNSEnabled: false,
                awAvenueEnabled: false,
                loadBalanceEnabled: loadBalanceEnabled,
                loadBalanceStrategy: loadBalanceStrategy
            )
        }

        var bundle = ModuleRuntimeBundle(
            adblockEnabled: true,
            mitmEnabled: mitmEnabled,
            blockHTTPDNSEnabled: blockHTTPDNSEnabled,
            awAvenueEnabled: awAvenueEnabled,
            loadBalanceEnabled: loadBalanceEnabled,
            loadBalanceStrategy: loadBalanceStrategy
        )
        var seenRuleSet = Set<AdBlockRuleEntry>()
        var seenHostSet = Set<AdBlockHostEntry>()
        var seenMITMHost = Set<String>()
        var seenMITMExcluded = Set<String>()

        for module in enabledModules {
            do {
                let parsed = try await module.parseContentAsync()
                for rule in parsed.rules where seenRuleSet.insert(rule).inserted {
                    bundle.rules.append(rule)
                }
                for host in parsed.hosts where seenHostSet.insert(host).inserted {
                    bundle.hosts.append(host)
                }
                bundle.urlRewrites.append(contentsOf: parsed.urlRewrites)
                bundle.headerRewrites.append(contentsOf: parsed.headerRewrites)
                bundle.bodyRewrites.append(contentsOf: parsed.bodyRewrites)
                bundle.mapLocals.append(contentsOf: parsed.mapLocals)
                bundle.scripts.append(contentsOf: parsed.scripts)

                for host in parsed.mitmHostnames
                    where AdBlockPatternUtility.isValidMITMHostnamePattern(host)
                    && !AdBlockPatternUtility.isNeverMITMHost(host)
                    && seenMITMHost.insert(host).inserted
                {
                    bundle.mitmHostnames.append(host)
                }
                for excluded in parsed.mitmExcludedHostnames
                    where AdBlockPatternUtility.isValidMITMHostnamePattern(excluded)
                    && seenMITMExcluded.insert(excluded).inserted
                {
                    bundle.mitmExcludedHostnames.append(excluded)
                }
            } catch {
                logger.warning("skip unreadable module \(module.name, privacy: .public): \(error.localizedDescription, privacy: .public)")
            }
        }

        // Promote whole-host URL reject rules (e.g. `^https?://ad\.example\.com(?:/.*)?$ reject`) to zero-TLS L1 domain rejects!
        promoteWholeHostURLRejectsToL1(in: &bundle, seenRules: &seenRuleSet)

        if mitmEnabled {
            if !bundle.mitmHostnames.isEmpty {
                pruneUnmatchedMITMHostnames(in: &bundle)
            }
            #if !os(tvOS)
                bundle.caCredentials = CertificateAuthorityStore.loadCredentials()
                // Note: scripts are loaded lazily on demand inside Extension from the shared App Group cache,
                // keeping startOptions tiny and VPN startup fast even with 200+ remote JS scripts.
            #endif
        } else {
            bundle.mitmHostnames.removeAll()
        }

        // Precompile simple L1 reject rules + block-type [Host] entries into shared local sing-box rule-sets on disk
        // so DNS and Route share a single rule-set instance in Go (cutting rule-matcher memory in half and shrinking compiled config by ~150KB).
        writeSharedL1RuleSets(for: &bundle)

        return bundle
    }

    /// Loads `host -> appName` mappings on demand in the main app process so the 50 MB NetworkExtension
    /// does not need to keep thousands of UI-only label entries resident in memory.
    public nonisolated static func loadAppHostMap() async -> [String: String] {
        guard let enabledModules = try? await listEnabled() else {
            return [:]
        }
        var map: [String: String] = [:]
        for module in enabledModules {
            if let parsed = try? await module.parseContentAsync() {
                for (host, appLabel) in parsed.appHostMap where map[host] == nil {
                    map[host] = appLabel
                }
            }
        }
        return map
    }

    /// Detects whole-host URL reject rules (`^https?://ad\.host\.com(?:/.*)?$` with `reject` / `reject-200` / `reject-img` / `reject-dict` / `reject-array`),
    /// promotes hosts that have NO path-specific L2 rules into L1 domain rejects, and removes those redundant whole-host URL rewrites
    /// so they are blocked at DNS/Route level with zero TLS handshake overhead.
    private nonisolated static func promoteWholeHostURLRejectsToL1(
        in bundle: inout ModuleRuntimeBundle,
        seenRules: inout Set<AdBlockRuleEntry>
    ) {
        guard !bundle.urlRewrites.isEmpty else { return }

        var wholeHostRejectIndices: [Int] = []
        var candidateHostByIndex: [Int: String] = [:]

        for (idx, rule) in bundle.urlRewrites.enumerated() {
            switch rule.action {
            case .reject, .reject200, .rejectImg, .rejectDict, .rejectArray:
                if let host = extractWholeHostOnlyPattern(rule.pattern) {
                    wholeHostRejectIndices.append(idx)
                    candidateHostByIndex[idx] = host
                }
            case .redirect302, .redirect307, .header:
                break
            }
        }
        guard !wholeHostRejectIndices.isEmpty else { return }

        // Check if any non-whole-host L2 rule targets a candidate host (if so, keep it in L2 so specific paths still run).
        let otherPatterns: [String] = bundle.urlRewrites.enumerated().compactMap { idx, r in
            candidateHostByIndex[idx] == nil ? r.pattern : nil
        }
            + bundle.headerRewrites.map(\.urlPattern)
            + bundle.bodyRewrites.map(\.urlPattern)
            + bundle.mapLocals.map(\.urlPattern)
            + bundle.scripts.map(\.urlPattern)

        var otherHostMatchers: [NSRegularExpression] = []
        for pat in otherPatterns {
            if let hostRgx = extractHostRegexString(fromURLPattern: pat),
               let compiled = try? NSRegularExpression(pattern: "^(?:\(hostRgx))(?::\\d+)?$", options: [.caseInsensitive])
            {
                otherHostMatchers.append(compiled)
            }
        }

        var removeIndexSet = Set<Int>()
        var promotedCount = 0

        for idx in wholeHostRejectIndices {
            guard let host = candidateHostByIndex[idx] else { continue }
            let range = NSRange(host.startIndex ..< host.endIndex, in: host)
            let hasOtherL2Rule = otherHostMatchers.contains { $0.firstMatch(in: host, options: [], range: range) != nil }
            if hasOtherL2Rule {
                continue
            }
            removeIndexSet.insert(idx)
            let entry = AdBlockRuleEntry(kind: .domain, value: host, action: .reject)
            if seenRules.insert(entry).inserted {
                bundle.rules.append(entry)
                promotedCount += 1
            }
        }

        if !removeIndexSet.isEmpty {
            bundle.urlRewrites = bundle.urlRewrites.enumerated().compactMap { idx, r in
                removeIndexSet.contains(idx) ? nil : r
            }
            logger.info("promoted \(promotedCount) whole-host URL reject rules to L1 DNS/route blocking")
        }
    }

    /// Matches URL regex patterns that cover an entire literal host with no path restriction, e.g.:
    /// `^https?://ad\.example\.com/?$`, `^https?:\/\/ad\.example\.com(?:\/.*)?$`, `^https?://ad\.example\.com/`
    private nonisolated static func extractWholeHostOnlyPattern(_ rawPattern: String) -> String? {
        let trimmed = rawPattern.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix("^"), let prefixRegex = schemePrefixRegex else { return nil }
        let fullRange = NSRange(trimmed.startIndex ..< trimmed.endIndex, in: trimmed)
        guard let prefixMatch = prefixRegex.firstMatch(in: trimmed, options: [], range: fullRange),
              let swiftPrefixRange = Range(prefixMatch.range, in: trimmed)
        else {
            return nil
        }

        let rest = String(trimmed[swiftPrefixRange.upperBound...])
        var host = ""
        var idx = rest.startIndex
        let allowedHostChars = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-")

        while idx < rest.endIndex {
            let ch = rest[idx]
            if ch == "\\" {
                let nextIdx = rest.index(after: idx)
                guard nextIdx < rest.endIndex else { return nil }
                let nextCh = rest[nextIdx]
                if nextCh == "." {
                    host.append(".")
                    idx = rest.index(after: nextIdx)
                    continue
                } else if nextCh == "/" {
                    break
                } else {
                    return nil
                }
            }
            if ch == "/" || ch == "$" || ch == "(" || ch == "?" {
                break
            }
            guard ch.unicodeScalars.allSatisfy({ allowedHostChars.contains($0) }) else {
                return nil
            }
            host.append(ch)
            idx = rest.index(after: idx)
        }

        let lowerHost = host.lowercased()
        guard !lowerHost.isEmpty, lowerHost.contains("."), !lowerHost.hasPrefix("."), !lowerHost.hasSuffix(".") else {
            return nil
        }

        let tail = String(rest[idx...])
            .replacingOccurrences(of: "\\/", with: "/")
        let allowedWholeHostTails: Set<String> = [
            "", "$", "/", "/?", "/?$", "/.*", "/.*$", "(?:/.*)?", "(?:/.*)?$", "(/.*)?", "(/.*)?$", ".*", ".*$",
        ]
        return allowedWholeHostTails.contains(tail) ? lowerHost : nil
    }

    private nonisolated static func writeSharedL1RuleSets(for bundle: inout ModuleRuntimeBundle) {
        var effectiveRules = bundle.rules
        if bundle.adblockEnabled && bundle.blockHTTPDNSEnabled {
            var seen = Set(effectiveRules)
            var httpdnsRules: [AdBlockRuleEntry] = []
            for domain in ProfileModuleCompiler.defaultHTTPDNSDomains {
                let entry = AdBlockRuleEntry(kind: .domain, value: domain, action: .reject)
                if seen.insert(entry).inserted {
                    httpdnsRules.append(entry)
                }
            }
            for cidr in ProfileModuleCompiler.defaultHTTPDNSIPCIDRs {
                let entry = AdBlockRuleEntry(kind: .ipCIDR, value: cidr, action: .reject)
                if seen.insert(entry).inserted {
                    httpdnsRules.append(entry)
                }
            }
            effectiveRules = httpdnsRules + effectiveRules
        }

        // Separate Direct exceptions, Drop rules, and Scoped rules (kept inline because they are tiny and ordered),
        // while pooling all simple `.reject` domain/suffix/keyword/regex + block-type `[Host]` entries into one shared rule-set!
        var directDomains = Set<String>()
        var directSuffixes = Set<String>()
        for entry in effectiveRules where entry.action == .direct && entry.protocolFilter == nil && entry.portFilter == nil {
            switch entry.kind {
            case .domain: directDomains.insert(entry.value.lowercased())
            case .domainSuffix: directSuffixes.insert(entry.value.lowercased())
            default: break
            }
        }

        func isExcludedByDirect(_ domain: String, isSuffix: Bool = false) -> Bool {
            let lower = domain.lowercased()
            if directDomains.contains(lower) || directSuffixes.contains(lower) {
                return true
            }
            if !isSuffix {
                for suffix in directSuffixes where lower == suffix || lower.hasSuffix(".\(suffix)") {
                    return true
                }
            }
            return false
        }

        var rejectDomains: [String] = []
        var rejectSuffixes: [String] = []
        var rejectKeywords: [String] = []
        var guardedRejectRegexes: [String] = []
        var guardedRejectSuffixes: [String] = []
        var unguardedRejectRegexes: [String] = []
        var rejectCIDRs: [String] = []
        var seenDom = Set<String>()
        var seenSfx = Set<String>()
        var seenKw = Set<String>()
        var seenRgx = Set<String>()
        var seenGuardedSfx = Set<String>()
        var seenCidr = Set<String>()

        func appendRejectRegex(_ regex: String, wildcardHost: String? = nil) {
            guard !regex.isEmpty, seenRgx.insert(regex).inserted else { return }
            let parentSuffix = wildcardHost.flatMap { AdBlockPatternUtility.staticParentSuffix(ofWildcardHost: $0) }
                ?? AdBlockPatternUtility.staticParentSuffix(ofDomainRegex: regex)
            if let parentSuffix {
                guardedRejectRegexes.append(regex)
                if seenGuardedSfx.insert(parentSuffix).inserted {
                    guardedRejectSuffixes.append(parentSuffix)
                }
            } else {
                unguardedRejectRegexes.append(regex)
            }
            precompiledCount += 1
        }

        var remainingInlineRules: [AdBlockRuleEntry] = []
        var precompiledCount = 0

        for entry in effectiveRules {
            if entry.protocolFilter != nil || entry.portFilter != nil || entry.action != .reject {
                remainingInlineRules.append(entry)
                continue
            }
            switch entry.kind {
            case .domain:
                let v = entry.value.lowercased()
                if !v.isEmpty, !isExcludedByDirect(v), seenDom.insert(v).inserted {
                    rejectDomains.append(v)
                    precompiledCount += 1
                }
            case .domainSuffix:
                let v = entry.value.lowercased()
                if !v.isEmpty, !isExcludedByDirect(v, isSuffix: true), seenSfx.insert(v).inserted {
                    rejectSuffixes.append(v)
                    precompiledCount += 1
                }
            case .domainKeyword:
                let v = entry.value.lowercased()
                // Convert suffix-like keywords (e.g. `.doubleclick.net` or `adservice.google.com`) when safe, else keep keyword
                if v.hasPrefix("."), !v.dropFirst().contains("/"), v.dropFirst().contains(".") {
                    let sfx = String(v.dropFirst())
                    if !isExcludedByDirect(sfx, isSuffix: true), seenSfx.insert(sfx).inserted {
                        rejectSuffixes.append(sfx)
                        precompiledCount += 1
                    }
                } else if !v.isEmpty, seenKw.insert(v).inserted {
                    rejectKeywords.append(v)
                    precompiledCount += 1
                }
            case .domainRegex:
                appendRejectRegex(entry.value)
            case .ipCIDR, .ipCIDR6:
                if !entry.value.isEmpty, seenCidr.insert(entry.value).inserted {
                    rejectCIDRs.append(entry.value)
                    precompiledCount += 1
                }
            }
        }

        // Fold block-type `[Host]` entries (`0.0.0.0`, `127.0.0.1`, `::`, `::0`) into the shared domain rule-set,
        // keeping only custom static-IP `[Host]` mappings in `bundle.hosts`.
        var remainingStaticHosts: [AdBlockHostEntry] = []
        for host in bundle.hosts {
            let pattern = host.pattern.lowercased()
            let val = host.value.trimmingCharacters(in: .whitespaces)
            let isBlock = (val == "0.0.0.0" || val == "::" || val == "::0" || val == "127.0.0.1")
            if isBlock {
                if !pattern.contains("*") && !pattern.contains("?") {
                    if !isExcludedByDirect(pattern), seenDom.insert(pattern).inserted {
                        rejectDomains.append(pattern)
                        precompiledCount += 1
                    }
                } else if pattern.hasPrefix("*.") {
                    let rest = String(pattern.dropFirst(2))
                    if !rest.isEmpty && !rest.contains("*") && !rest.contains("?") {
                        if !isExcludedByDirect(rest, isSuffix: true), seenSfx.insert(rest).inserted {
                            rejectSuffixes.append(rest)
                            precompiledCount += 1
                        }
                    } else {
                        let rgx = AdBlockPatternUtility.wildcardToRegex(pattern)
                        appendRejectRegex(rgx, wildcardHost: pattern)
                    }
                } else {
                    let rgx = AdBlockPatternUtility.wildcardToRegex(pattern)
                    appendRejectRegex(rgx, wildcardHost: pattern)
                }
            } else {
                remainingStaticHosts.append(host)
            }
        }

        try? FileManager.default.createDirectory(at: ruleSetsCacheDirectory, withIntermediateDirectories: true)

        var domainRules: [[String: Any]] = []
        var domainHeadlessRule: [String: Any] = [:]
        if !rejectDomains.isEmpty { domainHeadlessRule["domain"] = rejectDomains }
        if !rejectSuffixes.isEmpty { domainHeadlessRule["domain_suffix"] = rejectSuffixes }
        if !rejectKeywords.isEmpty { domainHeadlessRule["domain_keyword"] = rejectKeywords }
        if !unguardedRejectRegexes.isEmpty { domainHeadlessRule["domain_regex"] = unguardedRejectRegexes }
        if !domainHeadlessRule.isEmpty {
            domainRules.append(domainHeadlessRule)
        }
        if !guardedRejectRegexes.isEmpty, !guardedRejectSuffixes.isEmpty {
            domainRules.append([
                "type": "logical",
                "mode": "and",
                "rules": [
                    ["domain_suffix": guardedRejectSuffixes],
                    ["domain_regex": guardedRejectRegexes],
                ],
            ])
        }

        if !domainRules.isEmpty {
            let domainRuleSetObj: [String: Any] = [
                "version": 3,
                "rules": domainRules,
            ]
            let fileURL = FilePath.sharedDirectory.appendingPathComponent(domainRuleSetRelativeFile)
            if let data = try? JSONSerialization.data(withJSONObject: domainRuleSetObj, options: []) {
                do {
                    try data.write(to: fileURL, options: [.atomic])
                    bundle.domainRuleSetRelativePath = domainRuleSetRelativeFile
                } catch {
                    logger.warning("write shared domain rule-set failed, keeping inline: \(error.localizedDescription, privacy: .public)")
                    return
                }
            }
        }

        if !rejectCIDRs.isEmpty {
            let ipRuleSetObj: [String: Any] = [
                "version": 3,
                "rules": [["ip_cidr": rejectCIDRs]],
            ]
            let fileURL = FilePath.sharedDirectory.appendingPathComponent(ipRuleSetRelativeFile)
            if let data = try? JSONSerialization.data(withJSONObject: ipRuleSetObj, options: []) {
                do {
                    try data.write(to: fileURL, options: [.atomic])
                    bundle.ipRuleSetRelativePath = ipRuleSetRelativeFile
                } catch {
                    logger.warning("write shared ip rule-set failed, keeping inline: \(error.localizedDescription, privacy: .public)")
                    bundle.domainRuleSetRelativePath = nil
                    return
                }
            }
        }

        if bundle.domainRuleSetRelativePath != nil || bundle.ipRuleSetRelativePath != nil {
            bundle.rules = remainingInlineRules
            bundle.hosts = remainingStaticHosts
            bundle.precompiledL1RuleCount = precompiledCount
        }
    }

    private nonisolated static func pruneUnmatchedMITMHostnames(in bundle: inout ModuleRuntimeBundle) {
        let beforeCount = bundle.mitmHostnames.count
        let urlPatterns = bundle.urlRewrites.map(\.pattern)
            + bundle.headerRewrites.map(\.urlPattern)
            + bundle.bodyRewrites.map(\.urlPattern)
            + bundle.mapLocals.map(\.urlPattern)
            + bundle.scripts.map(\.urlPattern)

        guard !urlPatterns.isEmpty else {
            bundle.mitmHostnames.removeAll()
            logger.info("pruned MITM hostnames: \(beforeCount) -> 0 (no active rewrite/script rules)")
            return
        }

        struct HostMatcher {
            let regex: NSRegularExpression
            let unescapedRaw: String
        }

        var seenPatterns = Set<String>()
        var matchers: [HostMatcher] = []
        let sentinelHost = "__okbox_probe_nomatch__.invalid"
        var skippedWildcardRules = 0

        // Instead of aborting pruning completely when one rule lacks an explicit host prefix (which previously left
        // 900+ unused hostnames active!), skip hostless rules while building positive host matchers, and intersect
        // against declared MITM hostnames minus the never-MITM safety list.
        for rawPattern in urlPatterns {
            guard let hostRegexString = extractHostRegexString(fromURLPattern: rawPattern) else {
                skippedWildcardRules += 1
                continue
            }
            guard seenPatterns.insert(hostRegexString).inserted else { continue }
            guard let compiled = try? NSRegularExpression(
                pattern: "^(?:\(hostRegexString))(?::\\d+)?$",
                options: [.caseInsensitive]
            ) else {
                continue
            }
            let sentinelRange = NSRange(sentinelHost.startIndex ..< sentinelHost.endIndex, in: sentinelHost)
            if compiled.firstMatch(in: sentinelHost, options: [], range: sentinelRange) != nil {
                skippedWildcardRules += 1
                continue
            }
            let unescaped = hostRegexString.replacingOccurrences(of: "\\.", with: ".").lowercased()
            matchers.append(HostMatcher(regex: compiled, unescapedRaw: unescaped))
        }

        guard !matchers.isEmpty else {
            // Only remove never-MITM & invalid entries if every single rule was hostless
            bundle.mitmHostnames = bundle.mitmHostnames.filter {
                AdBlockPatternUtility.isValidMITMHostnamePattern($0) && !AdBlockPatternUtility.isNeverMITMHost($0)
            }
            return
        }

        let filtered = bundle.mitmHostnames.filter { rawHost in
            let trimmed = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !trimmed.isEmpty,
                  AdBlockPatternUtility.isValidMITMHostnamePattern(trimmed),
                  !AdBlockPatternUtility.isNeverMITMHost(trimmed)
            else {
                return false
            }
            if trimmed == "*" || trimmed.hasPrefix("*:") {
                return skippedWildcardRules > 0
            }
            let hostOnly = AdBlockPatternUtility.splitMITMHostAndPort(trimmed).host

            if hostOnly.contains("*") || hostOnly.contains("?") {
                var probes: [String] = []
                if hostOnly.hasPrefix("*.") {
                    let suffix = String(hostOnly.dropFirst(2))
                    probes.append("api.\(suffix)")
                    probes.append("app.\(suffix)")
                    probes.append(suffix)
                    if !suffix.isEmpty, matchers.contains(where: { $0.unescapedRaw.contains(suffix) }) {
                        return true
                    }
                } else {
                    probes.append(hostOnly.replacingOccurrences(of: "*", with: "api").replacingOccurrences(of: "?", with: "0"))
                    probes.append(hostOnly.replacingOccurrences(of: "*", with: "").replacingOccurrences(of: "?", with: "0"))
                    let literalFragments = hostOnly.split(separator: "*").map(String.init).filter { $0.contains(".") }
                    if literalFragments.contains(where: { frag in matchers.contains { $0.unescapedRaw.contains(frag) } }) {
                        return true
                    }
                }
                for probe in probes where !probe.isEmpty {
                    let range = NSRange(probe.startIndex ..< probe.endIndex, in: probe)
                    if matchers.contains(where: { $0.regex.firstMatch(in: probe, options: [], range: range) != nil }) {
                        return true
                    }
                }
                return false
            }

            let range = NSRange(hostOnly.startIndex ..< hostOnly.endIndex, in: hostOnly)
            return matchers.contains { $0.regex.firstMatch(in: hostOnly, options: [], range: range) != nil }
        }

        bundle.mitmHostnames = filtered
        logger.info("pruned MITM hostnames: \(beforeCount) -> \(filtered.count) (hostless rules: \(skippedWildcardRules))")
    }

    private nonisolated static let schemePrefixRegex = try? NSRegularExpression(
        pattern: "^(?:\\(\\?[a-z]+\\))?\\^?(\\(?)?(?:\\(\\?:https\\?\\)|https?\\??)(?::|\\\\:)(?://|\\\\/\\\\/)",
        options: [.caseInsensitive]
    )

    private nonisolated static func extractHostRegexString(fromURLPattern pattern: String) -> String? {
        let trimmed = pattern.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let prefixRegex = schemePrefixRegex else { return nil }
        let fullRange = NSRange(trimmed.startIndex ..< trimmed.endIndex, in: trimmed)
        guard let prefixMatch = prefixRegex.firstMatch(in: trimmed, options: [], range: fullRange),
              let swiftPrefixRange = Range(prefixMatch.range, in: trimmed)
        else {
            return nil
        }

        var openedBeforeScheme = false
        if prefixMatch.numberOfRanges > 1,
           let groupRange = Range(prefixMatch.range(at: 1), in: trimmed),
           !groupRange.isEmpty
        {
            openedBeforeScheme = true
        }

        let rest = String(trimmed[swiftPrefixRange.upperBound...])
        var hostChars: [Character] = []
        var bracketDepth = 0
        var parenDepth = 0
        var escaped = false

        for ch in rest {
            if escaped {
                if bracketDepth == 0 && parenDepth == 0 && ch == "/" {
                    if hostChars.last == "\\" {
                        hostChars.removeLast()
                    }
                    break
                }
                hostChars.append(ch)
                escaped = false
                continue
            }
            if ch == "\\" {
                hostChars.append(ch)
                escaped = true
                continue
            }
            if bracketDepth == 0 {
                if ch == "[" {
                    bracketDepth += 1
                    hostChars.append(ch)
                    continue
                }
                if ch == "(" {
                    parenDepth += 1
                    hostChars.append(ch)
                    continue
                }
                if ch == ")" {
                    if parenDepth == 0 {
                        if openedBeforeScheme {
                            openedBeforeScheme = false
                            continue
                        }
                        return nil
                    }
                    parenDepth -= 1
                    hostChars.append(ch)
                    continue
                }
                if parenDepth == 0 && (ch == "/" || ch == "?" || ch == "$") {
                    break
                }
            } else if ch == "]" {
                bracketDepth -= 1
            }
            hostChars.append(ch)
        }

        guard bracketDepth == 0, parenDepth == 0 else { return nil }
        let hostPattern = String(hostChars).trimmingCharacters(in: .whitespacesAndNewlines)
        return hostPattern.isEmpty ? nil : hostPattern
    }

    // MARK: - Networking Helper

    private static let moduleURLSession: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 15
        config.timeoutIntervalForResource = 25
        config.httpMaximumConnectionsPerHost = 8
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        return URLSession(configuration: config)
    }()

    private nonisolated static func fetchText(
        urlString: String,
        timeout: TimeInterval = 20,
        allowLibboxFallback: Bool = true
    ) async throws -> String {
        guard let url = URL(string: urlString) else {
            throw NSError(domain: "AdBlockModuleManager", code: -1, userInfo: [
                NSLocalizedDescriptionKey: "Invalid URL: \(urlString)",
            ])
        }

        do {
            var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: timeout)
            request.setValue(Variant.applicationName, forHTTPHeaderField: "User-Agent")
            let (data, response) = try await moduleURLSession.data(for: request)
            if let http = response as? HTTPURLResponse, !(200 ... 299).contains(http.statusCode) {
                throw NSError(domain: "AdBlockModuleManager", code: http.statusCode, userInfo: [
                    NSLocalizedDescriptionKey: "HTTP \(http.statusCode) while fetching \(urlString)",
                ])
            }
            guard let text = String(data: data, encoding: .utf8) else {
                throw NSError(domain: "AdBlockModuleManager", code: -2, userInfo: [
                    NSLocalizedDescriptionKey: "Response is not valid UTF-8 text",
                ])
            }
            return text
        } catch {
            if error is CancellationError || !allowLibboxFallback {
                throw error
            }
            // Fall back to Libbox HTTPClient when URLSession fails (e.g., proxy-only tunnel path)
            return try await HTTPClient.getStringAsync(urlString)
        }
    }
}
