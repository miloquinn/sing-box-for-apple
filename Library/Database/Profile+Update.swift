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

    static var defaultAutoUpdateIntervalMinutes: Int32 {
        Int32(defaultAutoUpdateInterval / 60)
    }

    var autoUpdateIntervalOrDefault: TimeInterval {
        if autoUpdateInterval > 0 {
            return max(TimeInterval(autoUpdateInterval) * 60, Profile.minAutoUpdateInterval)
        } else {
            return Profile.defaultAutoUpdateInterval
        }
    }

    /// Compares two sing-box JSON/JSON5 configurations after normalizing insignificant ordering differences
    /// (such as upstream panels shuffling selector/urltest member order or leaf outbound array positions while
    /// keeping the exact same node definitions and membership sets) and cosmetic traffic/expiry status node tags
    /// (e.g. `专线 130.1/240G · 24日`) so harmless upstream refreshes do not trigger disruptive NetworkExtension
    /// tunnel reloads.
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

    private nonisolated static let statusBannerRegex = try? NSRegularExpression(
        pattern: #"(?:\d+(?:\.\d+)?\s*/\s*\d+(?:\.\d+)?\s*[KMGTkmgt]i?[Bb]?|剩余流量|已用流量|套餐到期|到期时间|距离下次重置|重置剩余|Traffic|Expire|Remaining)"#,
        options: [.caseInsensitive]
    )

    private nonisolated static let statusBannerNumberRegex = try? NSRegularExpression(
        pattern: #"\d+(?:\.\d+)?"#,
        options: []
    )

    /// Normalizes dynamic numeric counters inside cosmetic subscription status/quota banner tags
    /// (e.g. `专线 130.1/240G · 24日` -> `专线 #/#G · #日`) so routine traffic consumption does not look
    /// like a structural config change. Non-banner tags are returned unchanged.
    private nonisolated static func canonicalOutboundTag(_ tag: String) -> String {
        guard let bannerRegex = statusBannerRegex,
              let numRegex = statusBannerNumberRegex
        else {
            return tag
        }
        let fullRange = NSRange(tag.startIndex ..< tag.endIndex, in: tag)
        guard bannerRegex.firstMatch(in: tag, options: [], range: fullRange) != nil else {
            return tag
        }
        return numRegex.stringByReplacingMatches(in: tag, options: [], range: fullRange, withTemplate: "#")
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
                if let tag = copy["tag"] as? String {
                    copy["tag"] = canonicalOutboundTag(tag)
                }
                let obType = (copy["type"] as? String) ?? ""
                if obType == "selector" || obType == "urltest" || obType == "loadbalance" {
                    if let members = copy["outbounds"] as? [String] {
                        copy["outbounds"] = members.map(canonicalOutboundTag).sorted()
                    }
                    if let defaultTag = copy["default"] as? String {
                        copy["default"] = canonicalOutboundTag(defaultTag)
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
