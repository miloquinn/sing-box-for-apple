import Foundation
import GRDB
import Libbox

public extension Profile {
    nonisolated func updateRemoteProfile() async throws {
        if type != .remote {
            return
        }
        let url = remoteURL
        let remoteContent = try await HTTPClient.getStringAsync(url)
        try await BlockingIO.run {
            var error: NSError?
            LibboxCheckConfig(remoteContent, &error)
            if let error {
                throw error
            }
        }
        await MainActor.run {
            lastUpdated = Date()
        }
        try await ProfileManager.update(self)
        do {
            let oldContent = try await readAsync()
            if Self.isSemanticallyEquivalentConfig(oldContent, remoteContent) {
                return
            }
        } catch {}
        try await writeAsync(remoteContent)
        try await onProfileUpdated()
    }

    nonisolated func onProfileUpdated() async throws {
        if await SharedPreferences.selectedProfileID.get() == id {
            if let profile = try? await ExtensionProfile.load() {
                if await profile.status == .connected {
                    try await profile.reloadService()
                }
            }
        }
    }
}

public extension Profile {
    static let minAutoUpdateInterval: TimeInterval = 15 * 60
    #if os(iOS)
        static let defaultAutoUpdateInterval: TimeInterval = 12 * 60 * 60
    #else
        static let defaultAutoUpdateInterval: TimeInterval = 60 * 60
    #endif

    var autoUpdateIntervalOrDefault: TimeInterval {
        if autoUpdateInterval > 0 {
            return max(TimeInterval(autoUpdateInterval) * 60, Profile.minAutoUpdateInterval)
        } else {
            return Profile.defaultAutoUpdateInterval
        }
    }

    /// Compares two sing-box JSON/JSON5 configurations after normalizing insignificant ordering differences
    /// (such as upstream panels shuffling selector/urltest member order or leaf outbound array positions while
    /// keeping the exact same node definitions and membership sets) so harmless hourly upstream shuffles do not
    /// trigger disruptive NetworkExtension tunnel reloads.
    nonisolated static func isSemanticallyEquivalentConfig(_ lhs: String, _ rhs: String) -> Bool {
        if lhs == rhs {
            return true
        }
        guard let lhsDigest = canonicalConfigDigest(lhs),
              let rhsDigest = canonicalConfigDigest(rhs)
        else {
            return false
        }
        return lhsDigest == rhsDigest
    }

    private nonisolated static func canonicalConfigDigest(_ raw: String) -> Data? {
        guard let data = raw.data(using: .utf8),
              let parsed = try? JSONSerialization.jsonObject(with: data, options: [.json5Allowed]),
              var root = parsed as? [String: Any]
        else {
            return nil
        }

        if let outbounds = root["outbounds"] as? [[String: Any]] {
            var normalizedOutbounds: [[String: Any]] = outbounds.map { ob in
                var copy = ob
                let obType = (copy["type"] as? String) ?? ""
                if obType == "selector" || obType == "urltest" || obType == "loadbalance" {
                    if let members = copy["outbounds"] as? [String] {
                        copy["outbounds"] = members.sorted()
                    }
                }
                return copy
            }
            normalizedOutbounds.sort { a, b in
                let ta = (a["tag"] as? String) ?? ""
                let tb = (b["tag"] as? String) ?? ""
                return ta < tb
            }
            root["outbounds"] = normalizedOutbounds
        }

        return try? JSONSerialization.data(withJSONObject: root, options: [.sortedKeys])
    }
}
