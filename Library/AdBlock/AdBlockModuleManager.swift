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
        let loadBalanceEnabled = await SharedPreferences.loadBalanceEnabled.get()
        let loadBalanceStrategy = AdBlockLoadBalanceStrategy(rawValue: await SharedPreferences.loadBalanceStrategy.get()) ?? .consistentHashing

        guard adblockEnabled else {
            return ModuleRuntimeBundle(
                adblockEnabled: false,
                mitmEnabled: false,
                blockHTTPDNSEnabled: false,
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
                loadBalanceEnabled: loadBalanceEnabled,
                loadBalanceStrategy: loadBalanceStrategy
            )
        }

        guard !enabledModules.isEmpty else {
            return ModuleRuntimeBundle(
                adblockEnabled: true,
                mitmEnabled: mitmEnabled,
                blockHTTPDNSEnabled: blockHTTPDNSEnabled,
                loadBalanceEnabled: loadBalanceEnabled,
                loadBalanceStrategy: loadBalanceStrategy
            )
        }

        var bundle = ModuleRuntimeBundle(
            adblockEnabled: true,
            mitmEnabled: mitmEnabled,
            blockHTTPDNSEnabled: blockHTTPDNSEnabled,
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

                for host in parsed.mitmHostnames where seenMITMHost.insert(host).inserted {
                    bundle.mitmHostnames.append(host)
                }
                for excluded in parsed.mitmExcludedHostnames where seenMITMExcluded.insert(excluded).inserted {
                    bundle.mitmExcludedHostnames.append(excluded)
                }
            } catch {
                logger.warning("skip unreadable module \(module.name, privacy: .public): \(error.localizedDescription, privacy: .public)")
            }
        }

        if mitmEnabled {
            if !bundle.mitmHostnames.isEmpty {
                pruneUnmatchedMITMHostnames(in: &bundle)
            }
            #if !os(tvOS)
                bundle.caCredentials = CertificateAuthorityStore.loadCredentials()
                // Note: scripts are loaded lazily on demand inside Extension from the shared App Group cache,
                // keeping startOptions tiny and VPN startup fast even with 200+ remote JS scripts.
            #endif
        }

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

        for rawPattern in urlPatterns {
            guard let hostRegexString = extractHostRegexString(fromURLPattern: rawPattern) else {
                logger.info("skip MITM hostname pruning: rule pattern without explicit host prefix")
                return
            }
            guard seenPatterns.insert(hostRegexString).inserted else { continue }
            guard let compiled = try? NSRegularExpression(
                pattern: "^(?:\(hostRegexString))(?::\\d+)?$",
                options: [.caseInsensitive]
            ) else {
                logger.info("skip MITM hostname pruning: failed to compile host regex")
                return
            }
            let sentinelRange = NSRange(sentinelHost.startIndex ..< sentinelHost.endIndex, in: sentinelHost)
            if compiled.firstMatch(in: sentinelHost, options: [], range: sentinelRange) != nil {
                logger.info("skip MITM hostname pruning: catch-all host regex detected")
                return
            }
            let unescaped = hostRegexString.replacingOccurrences(of: "\\.", with: ".").lowercased()
            matchers.append(HostMatcher(regex: compiled, unescapedRaw: unescaped))
        }

        let filtered = bundle.mitmHostnames.filter { rawHost in
            let trimmed = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !trimmed.isEmpty else { return false }
            if trimmed == "*" || trimmed.hasPrefix("*:") {
                return true
            }
            let hostOnly: String
            if let colon = trimmed.lastIndex(of: ":"), !trimmed[trimmed.index(after: colon)...].contains("]") {
                let portPart = trimmed[trimmed.index(after: colon)...]
                if portPart.allSatisfy(\.isNumber) {
                    hostOnly = String(trimmed[..<colon])
                } else {
                    hostOnly = trimmed
                }
            } else {
                hostOnly = trimmed
            }

            if hostOnly.contains("*") {
                var probes: [String] = []
                if hostOnly.hasPrefix("*.") {
                    let suffix = String(hostOnly.dropFirst(2))
                    probes.append("sub.\(suffix)")
                    probes.append(suffix)
                    if !suffix.isEmpty, matchers.contains(where: { $0.unescapedRaw.contains(suffix) }) {
                        return true
                    }
                } else {
                    probes.append(hostOnly.replacingOccurrences(of: "*", with: "sub"))
                    probes.append(hostOnly.replacingOccurrences(of: "*", with: ""))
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
        logger.info("pruned MITM hostnames: \(beforeCount) -> \(filtered.count)")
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
