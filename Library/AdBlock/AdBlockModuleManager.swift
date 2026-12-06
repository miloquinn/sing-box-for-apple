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
        _ = try await Database.sharedWriter.write { db in
            try module.delete(db)
        }
        try? FileManager.default.removeItem(at: fileURL)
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
        let resolvedFormat = format == .auto
            ? AdBlockModuleParser.detectFormat(content: content, fileName: fileNameHint)
            : format
        let parsed = AdBlockModuleParser.parse(content: content, format: resolvedFormat, fileName: fileNameHint)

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
        let ext = resolvedFormat == .quantumultX ? "conf" : "sgmodule"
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

        // Pre-fetch referenced remote JS scripts in the background (best-effort so import never fails on a single flaky script).
        await cacheScripts(for: parsed.scripts)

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
        let parsed = AdBlockModuleParser.parse(content: content, format: module.format, fileName: fileNameHint)

        try await module.writeContentAsync(content)
        await MainActor.run {
            if !parsed.description.isEmpty {
                module.summary = parsed.description
            }
            module.lastUpdated = Date()
        }
        try await update(module)
        await cacheScripts(for: parsed.scripts, forceRefresh: true)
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
        let uniqueURLs = Array(Set(scripts.map(\.scriptURL))).filter { !$0.isEmpty }
        guard !uniqueURLs.isEmpty else { return }

        try? FileManager.default.createDirectory(at: scriptsCacheDirectory, withIntermediateDirectories: true)

        for scriptURL in uniqueURLs {
            let cacheFile = scriptCacheURL(for: scriptURL)
            if !forceRefresh, FileManager.default.fileExists(atPath: cacheFile.path) {
                continue
            }
            guard scriptURL.hasPrefix("http://") || scriptURL.hasPrefix("https://") else { continue }
            do {
                let source = try await fetchText(urlString: scriptURL)
                try await BlockingIO.run {
                    try source.write(to: cacheFile, atomically: true, encoding: .utf8)
                }
            } catch {
                logger.warning("cache script \(scriptURL, privacy: .public) failed: \(error.localizedDescription, privacy: .public)")
            }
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
        let loadBalanceEnabled = await SharedPreferences.loadBalanceEnabled.get()
        let loadBalanceStrategy = AdBlockLoadBalanceStrategy(rawValue: await SharedPreferences.loadBalanceStrategy.get()) ?? .consistentHashing

        guard adblockEnabled else {
            return ModuleRuntimeBundle(
                adblockEnabled: false,
                mitmEnabled: false,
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
                loadBalanceEnabled: loadBalanceEnabled,
                loadBalanceStrategy: loadBalanceStrategy
            )
        }

        guard !enabledModules.isEmpty else {
            return ModuleRuntimeBundle(
                adblockEnabled: true,
                mitmEnabled: mitmEnabled,
                loadBalanceEnabled: loadBalanceEnabled,
                loadBalanceStrategy: loadBalanceStrategy
            )
        }

        var bundle = ModuleRuntimeBundle(
            adblockEnabled: true,
            mitmEnabled: mitmEnabled,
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
            #if !os(tvOS)
                bundle.caCredentials = CertificateAuthorityStore.loadCredentials()
                // Ensure any missing cached scripts are read into the self-contained snapshot
                for script in bundle.scripts {
                    if bundle.scriptSources[script.scriptURL] == nil,
                       let source = readCachedScript(for: script.scriptURL)
                    {
                        bundle.scriptSources[script.scriptURL] = source
                    }
                }
            #endif
        }

        return bundle
    }

    // MARK: - Networking Helper

    private nonisolated static func fetchText(urlString: String) async throws -> String {
        do {
            return try await HTTPClient.getStringAsync(urlString)
        } catch {
            // Fallback to URLSession when Libbox HTTPClient is unavailable or direct system proxy is preferred
            guard let url = URL(string: urlString) else {
                throw error
            }
            var request = URLRequest(url: url, timeoutInterval: 20)
            request.setValue("sing-box-for-apple", forHTTPHeaderField: "User-Agent")
            let (data, response) = try await URLSession.shared.data(for: request)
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
        }
    }
}
