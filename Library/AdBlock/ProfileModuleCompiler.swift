import Foundation

/// Pure, non-invasive sing-box JSON5 configuration compiler.
/// Takes the user's original sing-box config string and an immutable `ModuleRuntimeBundle`,
/// returning a new JSON string with L1 ad-block rules and (optionally) loop-proof L2 MITM routing injected.
/// When `bundle.isEffectivelyEmpty` is true, returns the original config string untouched byte-for-byte.
public enum ProfileModuleCompiler {
    public static let mitmOutboundTag = "__sba_mitm_out"
    public static let mitmUpstreamInboundTag = "__sba_mitm_upstream_in"
    public static let sharedDomainRuleSetTag = "__sba_adblock_domain"
    public static let sharedIPRuleSetTag = "__sba_adblock_ip"
    public static let awAvenueRuleSetTag = "__sba_awavenue_ads"
    public static let awAvenueRemoteURL = "https://testingcf.jsdelivr.net/gh/TG-Twilight/AWAvenue-Ads-Rule@main/Filters/AWAvenue-Ads-Rule-Singbox.json"

    public static let defaultHTTPDNSDomains: [String] = [
        "httpsdns.baidu.com",
        "httpdns.baidu.com",
        "httpdns.baidubce.com",
        "httpdns.bcelive.com",
        "httpdns.alicdn.com",
        "httpdns-api.aliyuncs.com",
        "httpdns-sc.aliyuncs.com",
        "httpdns.danuoyi.tbcache.com",
        "httpdns.c.cdnhwc2.com",
        "dns.weixin.qq.com",
        "dns.weixin.qq.com.cn",
        "httpdns.n.netease.com",
        "httpdns.music.163.com",
        "httpdns.bilivideo.com",
        "httpdns.meituan.com",
        "httpdns.push.oppomobile.com",
        "httpdns.ocloud.oppomobile.com",
        "httpdns.zybang.com",
        "httpdns.calorietech.com",
        // ByteDance / Volcengine HTTPDNS (`httpdns.volcengineapi.com`) intentionally excluded
        // to match singbox-sub-worker so iOS Doubao IME TTNet does not fail.
        "hdns.ksyun.com",
    ]

    /// Built-in L1 allow-list exempting critical ByteDance / Doubao IME infrastructure domains
    /// that third-party ad lists (such as AWAvenue) over-block at DNS/Route level.
    public static let defaultAdBlockAllowDomains: [String] = [
        "scs.openspeech.cn",
        "mssdk.volces.com",
        "mssdk.zijieapi.com",
        "abtest-ch.snssdk.com",
        "open.snssdk.com",
        "tnc0-bjlgy.zijieapi.com",
        "tnc3-aliec1.toutiaoapi.com",
        "tnc3-aliec2.bytedance.com",
        "tnc3-aliec2.snssdk.com",
        "tnc3-aliec2.toutiaoapi.com",
        "tnc3-alisc1.bytedance.com",
        "tnc3-alisc1.snssdk.com",
        "tnc3-alisc1.toutiaoapi.com",
        "tnc3-bjlgy.bytedance.com",
        "tnc3-bjlgy.snssdk.com",
        "tnc3-bjlgy.toutiaoapi.com",
    ]

    public static let defaultHTTPDNSIPCIDRs: [String] = [
        "119.29.29.29/32",
        "119.29.29.98/32",
        "119.29.29.99/32",
        "180.76.76.200/32",
        "203.107.1.0/24",
        "101.226.103.106/32",
        "101.226.212.27/32",
        "182.254.116.116/32",
        "182.254.118.118/32",
    ]

    public struct CompilationResult: Sendable {
        public let configContent: String
        public let didModify: Bool
        public let appliedL1Rules: Int
        public let appliedMITMRouting: Bool

        public init(configContent: String, didModify: Bool, appliedL1Rules: Int, appliedMITMRouting: Bool) {
            self.configContent = configContent
            self.didModify = didModify
            self.appliedL1Rules = appliedL1Rules
            self.appliedMITMRouting = appliedMITMRouting
        }
    }

    public static func compile(
        rawConfig: String,
        bundle: ModuleRuntimeBundle,
        mitmListenPort: Int? = nil,
        mitmUpstreamPort: Int? = nil
    ) throws -> CompilationResult {
        guard !bundle.isEffectivelyEmpty else {
            return CompilationResult(configContent: rawConfig, didModify: false, appliedL1Rules: 0, appliedMITMRouting: false)
        }

        let enableMITMRouting = bundle.hasActiveMITM && mitmListenPort != nil && mitmUpstreamPort != nil
        let enableLoadBalance = bundle.loadBalanceEnabled
        guard bundle.hasL1Content || enableMITMRouting || enableLoadBalance else {
            return CompilationResult(configContent: rawConfig, didModify: false, appliedL1Rules: 0, appliedMITMRouting: false)
        }

        guard let data = rawConfig.data(using: .utf8) else {
            throw NSError(domain: "ProfileModuleCompiler", code: -1, userInfo: [
                NSLocalizedDescriptionKey: "Profile config is not valid UTF-8",
            ])
        }

        let parsedAny = try JSONSerialization.jsonObject(with: data, options: [.mutableContainers, .json5Allowed])
        guard var root = parsedAny as? [String: Any] else {
            throw NSError(domain: "ProfileModuleCompiler", code: -2, userInfo: [
                NSLocalizedDescriptionKey: "Profile root must be a JSON object",
            ])
        }

        var didModify = false
        var appliedL1Count = 0
        var appliedMITM = false

        if bundle.hasL1Content || enableMITMRouting {
            didModify = true
            let hasPrecompiledRuleSets = (bundle.domainRuleSetRelativePath != nil || bundle.ipRuleSetRelativePath != nil)
            var effectiveRules = bundle.rules
            if bundle.adblockEnabled && bundle.blockHTTPDNSEnabled && !hasPrecompiledRuleSets {
                var seen = Set(effectiveRules)
                var httpdnsRules: [AdBlockRuleEntry] = []
                for domain in defaultHTTPDNSDomains {
                    let entry = AdBlockRuleEntry(kind: .domain, value: domain, action: .reject)
                    if seen.insert(entry).inserted {
                        httpdnsRules.append(entry)
                    }
                }
                for cidr in defaultHTTPDNSIPCIDRs {
                    let entry = AdBlockRuleEntry(kind: .ipCIDR, value: cidr, action: .reject)
                    if seen.insert(entry).inserted {
                        httpdnsRules.append(entry)
                    }
                }
                effectiveRules = httpdnsRules + effectiveRules
            }
            let directOutboundTag = findDirectOutboundTag(in: root)
            let proxyDetourTag = findPreferredDownloadDetourTag(in: root)
            var route = (root["route"] as? [String: Any]) ?? [:]
            var existingRouteRules = (route["rules"] as? [[String: Any]]) ?? []
            var routeRuleSets = (route["rule_set"] as? [[String: Any]]) ?? []
            routeRuleSets.removeAll { rs in
                guard let tag = rs["tag"] as? String else { return false }
                return tag == sharedDomainRuleSetTag || tag == sharedIPRuleSetTag || tag == awAvenueRuleSetTag
            }

            var activeSharedRejectRuleSetTags: [String] = []
            var activeSharedDNSRuleSetTags: [String] = []

            if bundle.adblockEnabled {
                if let relDomainPath = bundle.domainRuleSetRelativePath {
                    let fullPath = FilePath.sharedDirectory.appendingPathComponent(relDomainPath).path
                    if FileManager.default.fileExists(atPath: fullPath) {
                        routeRuleSets.append([
                            "tag": sharedDomainRuleSetTag,
                            "type": "local",
                            "format": "source",
                            "path": fullPath,
                        ])
                        activeSharedRejectRuleSetTags.append(sharedDomainRuleSetTag)
                        activeSharedDNSRuleSetTags.append(sharedDomainRuleSetTag)
                    }
                }
                if let relIPPath = bundle.ipRuleSetRelativePath {
                    let fullPath = FilePath.sharedDirectory.appendingPathComponent(relIPPath).path
                    if FileManager.default.fileExists(atPath: fullPath) {
                        routeRuleSets.append([
                            "tag": sharedIPRuleSetTag,
                            "type": "local",
                            "format": "source",
                            "path": fullPath,
                        ])
                        activeSharedRejectRuleSetTags.append(sharedIPRuleSetTag)
                    }
                }
                if bundle.awAvenueEnabled {
                    var awEntry: [String: Any] = [
                        "tag": awAvenueRuleSetTag,
                        "type": "remote",
                        "format": "source",
                        "url": awAvenueRemoteURL,
                        "update_interval": "24h",
                    ]
                    if let existingHttpClientTag = findExistingRulesetHTTPClientTag(in: root) {
                        awEntry["http_client"] = existingHttpClientTag
                    } else if let proxyDetourTag {
                        awEntry["download_detour"] = proxyDetourTag
                    }
                    routeRuleSets.append(awEntry)
                    activeSharedRejectRuleSetTags.append(awAvenueRuleSetTag)
                    activeSharedDNSRuleSetTags.append(awAvenueRuleSetTag)
                }
            }
            if !routeRuleSets.isEmpty {
                route["rule_set"] = routeRuleSets
            }
            appliedL1Count = bundle.precompiledL1RuleCount + effectiveRules.count + bundle.hosts.count + (bundle.adblockEnabled && bundle.awAvenueEnabled ? 997 : 0)

            // Preserve any leading DNS hijack / sniff rules at the very front so DNS resolution is never disturbed.
            var leadingPrefixRules: [[String: Any]] = []
            var hasEarlySniff = false
            while let first = existingRouteRules.first, isLeadingBootstrapRule(first) {
                if (first["action"] as? String) == "sniff" {
                    hasEarlySniff = true
                }
                leadingPrefixRules.append(existingRouteRules.removeFirst())
            }

            var injectedRouteRules: [[String: Any]] = []
            if !hasEarlySniff {
                injectedRouteRules.append(["action": "sniff"])
            }

            // 1. L1 Module Rules (Direct exceptions first, then built-in allow-list, then shared rule-set rejects, then remaining inline/scoped rejects)
            let (directRouteRules, rejectRouteRules) = buildL1RouteRulesSplit(from: effectiveRules, directOutboundTag: directOutboundTag)
            injectedRouteRules.append(contentsOf: directRouteRules)
            if bundle.adblockEnabled && !activeSharedRejectRuleSetTags.isEmpty,
               let directTag = directOutboundTag,
               !defaultAdBlockAllowDomains.isEmpty
            {
                injectedRouteRules.append([
                    "domain": defaultAdBlockAllowDomains,
                    "outbound": directTag,
                ])
            }
            if !activeSharedRejectRuleSetTags.isEmpty {
                injectedRouteRules.append([
                    "rule_set": activeSharedRejectRuleSetTags,
                    "action": "reject",
                ])
            }
            injectedRouteRules.append(contentsOf: rejectRouteRules)

            // 2. L1 DNS Rules ([Host] entries + built-in allow-list + shared domain rule-sets + inline domain rejects for fast DNS-level NXDOMAIN blocking)
            if !bundle.hosts.isEmpty || !effectiveRules.isEmpty || !activeSharedDNSRuleSetTags.isEmpty {
                var dns = (root["dns"] as? [String: Any]) ?? [:]
                var existingDNSRules = (dns["rules"] as? [[String: Any]]) ?? []
                var l1DNSRules: [[String: Any]] = []
                if bundle.adblockEnabled && !activeSharedDNSRuleSetTags.isEmpty,
                   let localDNSTag = findLocalDNSServerTag(in: root),
                   !defaultAdBlockAllowDomains.isEmpty
                {
                    l1DNSRules.append([
                        "domain": defaultAdBlockAllowDomains,
                        "server": localDNSTag,
                    ])
                }
                if !activeSharedDNSRuleSetTags.isEmpty {
                    l1DNSRules.append([
                        "rule_set": activeSharedDNSRuleSetTags,
                        "action": "predefined",
                        "rcode": "NXDOMAIN",
                    ])
                }
                l1DNSRules.append(contentsOf: buildL1DNSRules(hosts: bundle.hosts, rules: effectiveRules))
                if !l1DNSRules.isEmpty {
                    existingDNSRules.insert(contentsOf: l1DNSRules, at: 0)
                    dns["rules"] = existingDNSRules
                    root["dns"] = dns
                }
            }

            // 3. L2 MITM Routing (Loop-Proof + QUIC fallback for MITM hostnames only)
            if enableMITMRouting, let mitmPort = mitmListenPort, let upstreamPort = mitmUpstreamPort {
                let (hostMatchRule, excludedRule, targetPorts) = buildMITMHostMatchers(
                    hostnames: bundle.mitmHostnames,
                    excludedHostnames: bundle.mitmExcludedHostnames
                )

                if !hostMatchRule.isEmpty {
                    // Inject internal upstream SOCKS5 inbound (used by MITM engine to send traffic back through user's original route rules)
                    var inbounds = (root["inbounds"] as? [[String: Any]]) ?? []
                    inbounds.removeAll { ($0["tag"] as? String) == mitmUpstreamInboundTag }
                    inbounds.append([
                        "type": "socks",
                        "tag": mitmUpstreamInboundTag,
                        "listen": "127.0.0.1",
                        "listen_port": upstreamPort,
                    ])
                    root["inbounds"] = inbounds

                    // Inject internal HTTP CONNECT outbound pointing to our in-process MITM proxy
                    var outbounds = (root["outbounds"] as? [[String: Any]]) ?? []
                    outbounds.removeAll { ($0["tag"] as? String) == mitmOutboundTag }
                    outbounds.append([
                        "type": "http",
                        "tag": mitmOutboundTag,
                        "server": "127.0.0.1",
                        "server_port": mitmPort,
                    ])
                    root["outbounds"] = outbounds

                    // 3a. Reject UDP/443 QUIC ONLY for MITM hostnames so apps fall back cleanly to TCP/443 HTTPS.
                    var quicSubRules: [[String: Any]] = [
                        ["inbound": [mitmUpstreamInboundTag], "invert": true],
                        ["network": "udp", "port": [443]],
                        hostMatchRule,
                    ]
                    if let excludedRule {
                        quicSubRules.append(excludedRule)
                    }
                    injectedRouteRules.append([
                        "type": "logical",
                        "mode": "and",
                        "rules": quicSubRules,
                        "action": "reject",
                    ])

                    // 3b. Redirect TCP traffic for MITM hostnames on target ports to `__sba_mitm_out` (excluding our own upstream inbound!).
                    var tcpSubRules: [[String: Any]] = [
                        ["inbound": [mitmUpstreamInboundTag], "invert": true],
                        ["network": "tcp", "port": Array(targetPorts).sorted()],
                        hostMatchRule,
                    ]
                    if let excludedRule {
                        tcpSubRules.append(excludedRule)
                    }
                    injectedRouteRules.append([
                        "type": "logical",
                        "mode": "and",
                        "rules": tcpSubRules,
                        "outbound": mitmOutboundTag,
                    ])

                    appliedMITM = true
                }
            }

            route["rules"] = leadingPrefixRules + injectedRouteRules + existingRouteRules
            root["route"] = route
        }

        // 4. Optional FlClash-style Load Balance transformation (urltest -> loadbalance)
        if enableLoadBalance, var outbounds = root["outbounds"] as? [[String: Any]] {
            var convertedCount = 0
            for idx in outbounds.indices {
                if (outbounds[idx]["type"] as? String) == "urltest" {
                    outbounds[idx]["type"] = "loadbalance"
                    outbounds[idx]["strategy"] = bundle.loadBalanceStrategy.rawValue
                    convertedCount += 1
                }
            }
            if convertedCount > 0 {
                root["outbounds"] = outbounds
                didModify = true
            }
        }

        guard didModify else {
            return CompilationResult(configContent: rawConfig, didModify: false, appliedL1Rules: 0, appliedMITMRouting: false)
        }

        // Compact JSON output (omit `.prettyPrinted` to cut compiled config size & Extension serialization peak by ~35%)
        let outputData = try JSONSerialization.data(withJSONObject: root, options: [])
        guard let outputString = String(data: outputData, encoding: .utf8) else {
            throw NSError(domain: "ProfileModuleCompiler", code: -3, userInfo: [
                NSLocalizedDescriptionKey: "Failed to serialize compiled profile JSON",
            ])
        }

        return CompilationResult(
            configContent: outputString,
            didModify: true,
            appliedL1Rules: appliedL1Count,
            appliedMITMRouting: appliedMITM
        )
    }

    // MARK: - Helpers

    private static func isLeadingBootstrapRule(_ rule: [String: Any]) -> Bool {
        guard let action = rule["action"] as? String else { return false }
        return action == "sniff" || action == "hijack-dns"
    }

    private static func findDirectOutboundTag(in root: [String: Any]) -> String? {
        guard let outbounds = root["outbounds"] as? [[String: Any]] else { return nil }
        for outbound in outbounds {
            if (outbound["type"] as? String) == "direct", let tag = outbound["tag"] as? String, !tag.isEmpty {
                return tag
            }
        }
        return nil
    }

    private static func findLocalDNSServerTag(in root: [String: Any]) -> String? {
        guard let dns = root["dns"] as? [String: Any],
              let servers = dns["servers"] as? [[String: Any]]
        else {
            return nil
        }
        for server in servers {
            if let tag = server["tag"] as? String, tag == "local" {
                return tag
            }
        }
        for server in servers {
            let type = (server["type"] as? String) ?? ""
            if type != "fakeip", let tag = server["tag"] as? String, tag != "remote", !tag.isEmpty {
                return tag
            }
        }
        return nil
    }

    private static func findExistingRulesetHTTPClientTag(in root: [String: Any]) -> String? {
        guard let clients = root["http_clients"] as? [[String: Any]] else { return nil }
        for client in clients {
            if let tag = client["tag"] as? String, !tag.isEmpty {
                return tag
            }
        }
        return nil
    }

    private static func findPreferredDownloadDetourTag(in root: [String: Any]) -> String? {
        guard let outbounds = root["outbounds"] as? [[String: Any]] else { return nil }
        let tags = Set(outbounds.compactMap { $0["tag"] as? String })
        for candidate in ["美国专线", "节点选择", "Proxy", "proxy"] where tags.contains(candidate) {
            return candidate
        }
        for outbound in outbounds {
            let type = (outbound["type"] as? String) ?? ""
            if (type == "selector" || type == "urltest" || type == "loadbalance"),
               let tag = outbound["tag"] as? String, !tag.isEmpty
            {
                return tag
            }
        }
        return nil
    }

    private static func buildL1RouteRulesSplit(
        from entries: [AdBlockRuleEntry],
        directOutboundTag: String?
    ) -> (directRules: [[String: Any]], rejectRules: [[String: Any]]) {
        var directResult: [[String: Any]] = []
        var rejectResult: [[String: Any]] = []

        // Group simple (no protocol/port filter) entries by action to keep JSON compact and fast in sing-box.
        var directDomains: [String] = []
        var directSuffixes: [String] = []
        var directKeywords: [String] = []
        var directRegexes: [String] = []
        var directCIDRs: [String] = []

        var rejectDomains: [String] = []
        var rejectSuffixes: [String] = []
        var rejectKeywords: [String] = []
        var rejectRegexes: [String] = []
        var rejectCIDRs: [String] = []

        var dropDomains: [String] = []
        var dropSuffixes: [String] = []
        var dropKeywords: [String] = []
        var dropRegexes: [String] = []
        var dropCIDRs: [String] = []

        var scopedEntries: [AdBlockRuleEntry] = []

        for entry in entries {
            if entry.protocolFilter != nil || entry.portFilter != nil {
                scopedEntries.append(entry)
                continue
            }
            switch entry.action {
            case .direct:
                appendMatcher(entry, domains: &directDomains, suffixes: &directSuffixes, keywords: &directKeywords, regexes: &directRegexes, cidrs: &directCIDRs)
            case .reject:
                appendMatcher(entry, domains: &rejectDomains, suffixes: &rejectSuffixes, keywords: &rejectKeywords, regexes: &rejectRegexes, cidrs: &rejectCIDRs)
            case .rejectDrop:
                appendMatcher(entry, domains: &dropDomains, suffixes: &dropSuffixes, keywords: &dropKeywords, regexes: &dropRegexes, cidrs: &dropCIDRs)
            }
        }

        // Direct exceptions take precedence over reject rules inside modules
        if let directTag = directOutboundTag {
            if let rule = makeDomainRule(domains: directDomains, suffixes: directSuffixes, keywords: directKeywords, regexes: directRegexes) {
                var r = rule
                r["outbound"] = directTag
                directResult.append(r)
            }
            if !directCIDRs.isEmpty {
                directResult.append(["ip_cidr": directCIDRs, "outbound": directTag])
            }
        }

        if let rule = makeDomainRule(domains: rejectDomains, suffixes: rejectSuffixes, keywords: rejectKeywords, regexes: rejectRegexes) {
            var r = rule
            r["action"] = "reject"
            rejectResult.append(r)
        }
        if !rejectCIDRs.isEmpty {
            rejectResult.append(["ip_cidr": rejectCIDRs, "action": "reject"])
        }

        if let rule = makeDomainRule(domains: dropDomains, suffixes: dropSuffixes, keywords: dropKeywords, regexes: dropRegexes) {
            var r = rule
            r["action"] = "reject"
            r["method"] = "drop"
            rejectResult.append(r)
        }
        if !dropCIDRs.isEmpty {
            rejectResult.append(["ip_cidr": dropCIDRs, "action": "reject", "method": "drop"])
        }

        // Scoped rules (e.g., AND,((DOMAIN-SUFFIX,foo.com),(PROTOCOL,UDP)),REJECT)
        for entry in scopedEntries {
            var rule: [String: Any] = [:]
            switch entry.kind {
            case .domain:
                rule["domain"] = [entry.value]
            case .domainSuffix:
                rule["domain_suffix"] = [entry.value]
            case .domainKeyword:
                rule["domain_keyword"] = [entry.value]
            case .domainRegex:
                rule["domain_regex"] = [entry.value]
            case .ipCIDR, .ipCIDR6:
                rule["ip_cidr"] = [entry.value]
            }
            if let proto = entry.protocolFilter {
                if proto == "quic" {
                    rule["protocol"] = ["quic"]
                } else {
                    rule["network"] = proto
                }
            }
            if let port = entry.portFilter {
                rule["port"] = [port]
            }
            switch entry.action {
            case .direct:
                if let directTag = directOutboundTag {
                    rule["outbound"] = directTag
                    directResult.append(rule)
                }
            case .reject:
                rule["action"] = "reject"
                rejectResult.append(rule)
            case .rejectDrop:
                rule["action"] = "reject"
                rule["method"] = "drop"
                rejectResult.append(rule)
            }
        }

        return (directResult, rejectResult)
    }

    private static func appendMatcher(
        _ entry: AdBlockRuleEntry,
        domains: inout [String],
        suffixes: inout [String],
        keywords: inout [String],
        regexes: inout [String],
        cidrs: inout [String]
    ) {
        switch entry.kind {
        case .domain:
            domains.append(entry.value)
        case .domainSuffix:
            suffixes.append(entry.value)
        case .domainKeyword:
            keywords.append(entry.value)
        case .domainRegex:
            regexes.append(entry.value)
        case .ipCIDR, .ipCIDR6:
            cidrs.append(entry.value)
        }
    }

    private static func makeDomainRule(
        domains: [String],
        suffixes: [String],
        keywords: [String],
        regexes: [String]
    ) -> [String: Any]? {
        var rule: [String: Any] = [:]
        if !domains.isEmpty { rule["domain"] = domains }
        if !suffixes.isEmpty { rule["domain_suffix"] = suffixes }
        if !keywords.isEmpty { rule["domain_keyword"] = keywords }
        if !regexes.isEmpty { rule["domain_regex"] = regexes }
        return rule.isEmpty ? nil : rule
    }

    private static func buildL1DNSRules(hosts: [AdBlockHostEntry], rules: [AdBlockRuleEntry]) -> [[String: Any]] {
        var directDomains = Set<String>()
        var directSuffixes = Set<String>()
        for entry in rules where entry.action == .direct && entry.protocolFilter == nil && entry.portFilter == nil {
            switch entry.kind {
            case .domain:
                directDomains.insert(entry.value.lowercased())
            case .domainSuffix:
                directSuffixes.insert(entry.value.lowercased())
            case .domainKeyword, .domainRegex, .ipCIDR, .ipCIDR6:
                break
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

        var nxDomains: [String] = []
        var nxSuffixes: [String] = []
        var nxRegexes: [String] = []
        var seenDomains = Set<String>()
        var seenSuffixes = Set<String>()
        var seenRegexes = Set<String>()
        var staticRules: [[String: Any]] = []

        func addNXDomain(_ value: String) {
            let lower = value.lowercased()
            guard !lower.isEmpty, !isExcludedByDirect(lower), seenDomains.insert(lower).inserted else { return }
            nxDomains.append(lower)
        }

        func addNXSuffix(_ value: String) {
            let lower = value.lowercased()
            guard !lower.isEmpty, !isExcludedByDirect(lower, isSuffix: true), seenSuffixes.insert(lower).inserted else { return }
            nxSuffixes.append(lower)
        }

        func addNXRegex(_ value: String) {
            guard !value.isEmpty, seenRegexes.insert(value).inserted else { return }
            nxRegexes.append(value)
        }

        for entry in rules where (entry.action == .reject || entry.action == .rejectDrop) && entry.protocolFilter == nil && entry.portFilter == nil {
            switch entry.kind {
            case .domain:
                addNXDomain(entry.value)
            case .domainSuffix:
                addNXSuffix(entry.value)
            case .domainRegex:
                addNXRegex(entry.value)
            case .domainKeyword, .ipCIDR, .ipCIDR6:
                break
            }
        }

        for host in hosts {
            let pattern = host.pattern.lowercased()
            let val = host.value.trimmingCharacters(in: .whitespaces)
            let isBlock = (val == "0.0.0.0" || val == "::" || val == "::0" || val == "127.0.0.1")

            if isBlock {
                var exact: [String] = []
                var suffix: [String] = []
                var regex: [String] = []
                classifyDomainPattern(pattern, exact: &exact, suffix: &suffix, regex: &regex)
                exact.forEach(addNXDomain)
                suffix.forEach(addNXSuffix)
                regex.forEach(addNXRegex)
            } else if !pattern.contains("*") && !pattern.contains("?") {
                // Static A / AAAA record for exact domain
                let recordType = val.contains(":") ? "AAAA" : "A"
                let fqdn = pattern.hasSuffix(".") ? pattern : "\(pattern)."
                staticRules.append([
                    "domain": [pattern],
                    "query_type": recordType,
                    "action": "predefined",
                    "rcode": "NOERROR",
                    "answer": ["\(fqdn) IN \(recordType) \(val)"],
                ])
            }
        }

        var dnsRules: [[String: Any]] = []
        var guardedNXRegexes: [String] = []
        var guardedNXSuffixes: [String] = []
        var seenGuardedNXSuffixes = Set<String>()
        var unguardedNXRegexes: [String] = []
        for rgx in nxRegexes {
            if let parentSuffix = AdBlockPatternUtility.staticParentSuffix(ofDomainRegex: rgx) {
                guardedNXRegexes.append(rgx)
                if seenGuardedNXSuffixes.insert(parentSuffix).inserted {
                    guardedNXSuffixes.append(parentSuffix)
                }
            } else {
                unguardedNXRegexes.append(rgx)
            }
        }
        if let nxRule = makeDomainRule(domains: nxDomains, suffixes: nxSuffixes, keywords: [], regexes: unguardedNXRegexes) {
            var r = nxRule
            r["action"] = "predefined"
            r["rcode"] = "NXDOMAIN"
            dnsRules.append(r)
        }
        if !guardedNXRegexes.isEmpty, !guardedNXSuffixes.isEmpty {
            dnsRules.append([
                "type": "logical",
                "mode": "and",
                "rules": [
                    ["domain_suffix": guardedNXSuffixes],
                    ["domain_regex": guardedNXRegexes],
                ],
                "action": "predefined",
                "rcode": "NXDOMAIN",
            ])
        }
        dnsRules.append(contentsOf: staticRules)
        return dnsRules
    }

    private static func buildMITMHostMatchers(
        hostnames: [String],
        excludedHostnames: [String]
    ) -> (matchRule: [String: Any], excludedRule: [String: Any]?, ports: Set<Int>) {
        var exact: [String] = []
        var suffix: [String] = []
        var guardedRegex: [String] = []
        var guardedSuffixes: [String] = []
        var seenGuardedSuffixes = Set<String>()
        var unguardedRegex: [String] = []
        var ports: Set<Int> = [80, 443]
        var matchAll = false

        for raw in hostnames {
            let parsed = AdBlockPatternUtility.splitMITMHostAndPort(raw)
            if parsed.isExcluded { continue }
            // Never route invalid patterns or high-bandwidth CDNs / banking / gov / Apple hosts into MITM loop.
            // Note: `grpc.*` hosts ARE now allowed because MITMProxyServer supports end-to-end HTTP/2 + gRPC trailers!
            if !AdBlockPatternUtility.isValidMITMHostnamePattern(parsed.host) { continue }
            if AdBlockPatternUtility.isNeverMITMHost(parsed.host) { continue }
            if let port = parsed.port {
                ports.insert(port)
            }
            if parsed.host == "*" {
                matchAll = true
            } else {
                var patternRegex: [String] = []
                classifyDomainPattern(parsed.host, exact: &exact, suffix: &suffix, regex: &patternRegex)
                if let compiledRegex = patternRegex.first {
                    if let parentSuffix = AdBlockPatternUtility.staticParentSuffix(ofWildcardHost: parsed.host) {
                        guardedRegex.append(compiledRegex)
                        if seenGuardedSuffixes.insert(parentSuffix).inserted {
                            guardedSuffixes.append(parentSuffix)
                        }
                    } else {
                        unguardedRegex.append(compiledRegex)
                    }
                }
            }
        }

        var matchRule: [String: Any] = [:]
        if matchAll {
            matchRule["domain_regex"] = [".+"]
        } else {
            var directRule: [String: Any] = [:]
            if !exact.isEmpty { directRule["domain"] = exact }
            if !suffix.isEmpty { directRule["domain_suffix"] = suffix }
            if !unguardedRegex.isEmpty { directRule["domain_regex"] = unguardedRegex }

            var guardedRule: [String: Any]?
            if !guardedRegex.isEmpty, !guardedSuffixes.isEmpty {
                guardedRule = [
                    "type": "logical",
                    "mode": "and",
                    "rules": [
                        ["domain_suffix": guardedSuffixes],
                        ["domain_regex": guardedRegex],
                    ],
                ]
            }

            if !directRule.isEmpty, let guardedRule {
                matchRule = [
                    "type": "logical",
                    "mode": "or",
                    "rules": [directRule, guardedRule],
                ]
            } else if !directRule.isEmpty {
                matchRule = directRule
            } else if let guardedRule {
                matchRule = guardedRule
            }
        }

        var exExact: [String] = []
        var exSuffix: [String] = []
        var exRegex: [String] = []
        for raw in excludedHostnames {
            let parsed = AdBlockPatternUtility.splitMITMHostAndPort(raw)
            classifyDomainPattern(parsed.host, exact: &exExact, suffix: &exSuffix, regex: &exRegex)
        }

        var excludedRule: [String: Any]?
        if var ex = makeDomainRule(domains: exExact, suffixes: exSuffix, keywords: [], regexes: exRegex) {
            ex["invert"] = true
            excludedRule = ex
        }

        return (matchRule, excludedRule, ports)
    }

    private static func classifyDomainPattern(
        _ pattern: String,
        exact: inout [String],
        suffix: inout [String],
        regex: inout [String]
    ) {
        guard !pattern.isEmpty else { return }
        if !pattern.contains("*") && !pattern.contains("?") {
            exact.append(pattern)
        } else if pattern.hasPrefix("*.") {
            let rest = String(pattern.dropFirst(2))
            if !rest.isEmpty && !rest.contains("*") && !rest.contains("?") {
                suffix.append(rest)
            } else {
                regex.append(AdBlockPatternUtility.wildcardToRegex(pattern))
            }
        } else {
            regex.append(AdBlockPatternUtility.wildcardToRegex(pattern))
        }
    }
}
