import Library
import SwiftUI

@MainActor
public struct ModuleListView: View {
    @EnvironmentObject private var environments: ExtensionEnvironments
    @Environment(\.scenePhase) private var scenePhase

    @State private var isLoading = true
    @State private var isUpdatingAll = false
    @State private var adblockEnabled = true
    @State private var mitmEnabled = false
    @State private var blockHTTPDNSEnabled = true
    @State private var awAvenueEnabled = true
    @State private var loadBalanceEnabled = false
    @State private var loadBalanceStrategy: AdBlockLoadBalanceStrategy = .consistentHashing
    #if !os(tvOS)
        @State private var caTrustStatus: MITMCATrustStatus = .notGenerated
    #endif
    @State private var runtimeStatus: AdBlockRuntimeStatus?
    @State private var appHostMap: [String: String] = [:]
    @State private var modules: [AdBlockModule] = []
    @State private var showImportSheet = false
    @State private var alert: AlertState?

    public init() {}

    public var body: some View {
        Group {
            if isLoading {
                ProgressView().onAppear {
                    Task { await reloadData() }
                }
            } else {
                FormView {
                    statusSection
                    controlsSection
                    #if !os(tvOS)
                        recordsSection
                    #endif
                    modulesSection
                }
                #if !os(tvOS)
                .refreshable {
                    await reloadData()
                }
                #endif
            }
        }
        .navigationTitle("Modules")
        .alert($alert)
        #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
        #endif
            .onChangeCompat(of: scenePhase) { newPhase in
                if newPhase == .active, !isLoading {
                    Task { await refreshStatusOnly() }
                }
            }
            .toolbar {
                ToolbarItemGroup(placement: .automatic) {
                    if modules.contains(where: { $0.sourceType == .remote }) {
                        Button {
                            Task { await updateAllModules() }
                        } label: {
                            if isUpdatingAll {
                                ProgressView()
                            } else {
                                Label("Update All", systemImage: "arrow.clockwise")
                            }
                        }
                        .disabled(isUpdatingAll)
                    }
                    Button {
                        showImportSheet = true
                    } label: {
                        Label("Import", systemImage: "plus")
                    }
                }
            }
            .platformSheet(isPresented: $showImportSheet) {
                ImportModuleView {
                    Task {
                        await reloadData()
                        await reloadServiceIfConnected()
                    }
                }
            }
    }

    // MARK: - Section 1: Clean Status Summary

    private var statusSection: some View {
        let presentation = resolvedStatusPresentation
        return Section {
            HStack(spacing: 14) {
                ZStack {
                    Circle()
                        .fill(presentation.tint.opacity(0.14))
                        .frame(width: 40, height: 40)
                    Image(systemName: presentation.icon)
                        .font(.system(size: 18, weight: .semibold))
                        .foregroundStyle(presentation.tint)
                }

                VStack(alignment: .leading, spacing: 3) {
                    Text(presentation.title)
                        .font(.headline)
                    Text(presentation.subtitle)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Spacer(minLength: 4)
            }
            .padding(.vertical, 4)

            #if !os(tvOS)
                if adblockEnabled && mitmEnabled && caTrustStatus != .trusted {
                    FormNavigationLink {
                        MITMCertificateView {
                            Task { await refreshStatusOnly() }
                        }
                    } label: {
                        HStack(spacing: 8) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(.orange)
                            Text(caTrustStatus == .notGenerated
                                ? String(localized: "Generate and trust Root CA to decrypt HTTPS")
                                : String(localized: "Root CA not trusted yet — tap to finish setup"))
                                .font(.subheadline)
                                .foregroundStyle(.primary)
                        }
                    }
                }
            #endif
        }
    }

    // MARK: - Section 2: Unified Controls

    private var controlsSection: some View {
        Section {
            Toggle(isOn: $adblockEnabled) {
                Label("Enable Modules", systemImage: "shield")
            }
            .onChangeCompat(of: adblockEnabled) { newValue in
                Task {
                    await SharedPreferences.adblockEnabled.set(newValue)
                    await reloadServiceIfConnected()
                    await refreshStatusOnly()
                }
            }

            #if !os(tvOS)
                Toggle(isOn: $mitmEnabled) {
                    Label("HTTPS MITM Decryption", systemImage: "lock.open")
                }
                .disabled(!adblockEnabled)
                .onChangeCompat(of: mitmEnabled) { newValue in
                    Task { await handleMITMToggle(newValue) }
                }

                FormNavigationLink {
                    MITMCertificateView {
                        Task { await refreshStatusOnly() }
                    }
                } label: {
                    HStack {
                        Label("MITM Root Certificate", systemImage: "checkmark.shield")
                        Spacer()
                        caTrustBadge
                    }
                }
            #endif

            Toggle(isOn: $blockHTTPDNSEnabled) {
                Label("Block HTTPDNS", systemImage: "network.slash")
            }
            .disabled(!adblockEnabled)
            .onChangeCompat(of: blockHTTPDNSEnabled) { newValue in
                Task {
                    await SharedPreferences.blockHTTPDNSEnabled.set(newValue)
                    await reloadServiceIfConnected()
                    await refreshStatusOnly()
                }
            }

            Toggle(isOn: $awAvenueEnabled) {
                Label("AWAvenue App Ads Rule", systemImage: "checkmark.shield.fill")
            }
            .disabled(!adblockEnabled)
            .onChangeCompat(of: awAvenueEnabled) { newValue in
                Task {
                    await SharedPreferences.awAvenueEnabled.set(newValue)
                    await reloadServiceIfConnected()
                    await refreshStatusOnly()
                }
            }

            Toggle(isOn: $loadBalanceEnabled) {
                Label("Load Balance", systemImage: "arrow.triangle.branch")
            }
            .onChangeCompat(of: loadBalanceEnabled) { newValue in
                Task {
                    await SharedPreferences.loadBalanceEnabled.set(newValue)
                    await reloadServiceIfConnected()
                    await refreshStatusOnly()
                }
            }

            if loadBalanceEnabled {
                FormPicker(
                    String(localized: "Strategy"),
                    options: AdBlockLoadBalanceStrategy.allCases.map { FormPickerOption($0, $0.displayName) },
                    selection: $loadBalanceStrategy
                )
                .onChangeCompat(of: loadBalanceStrategy) { newValue in
                    Task {
                        await SharedPreferences.loadBalanceStrategy.set(newValue.rawValue)
                        await reloadServiceIfConnected()
                        await refreshStatusOnly()
                    }
                }
            }
        }
    }

    #if !os(tvOS)
        @ViewBuilder
        private var caTrustBadge: some View {
            switch caTrustStatus {
            case .trusted:
                HStack(spacing: 4) {
                    Image(systemName: "checkmark.circle.fill")
                        .font(.caption)
                    Text("Trusted")
                        .font(.subheadline)
                }
                .foregroundStyle(.green)
            case .notTrusted:
                HStack(spacing: 4) {
                    Image(systemName: "exclamationmark.circle.fill")
                        .font(.caption)
                    Text("Not Trusted")
                        .font(.subheadline)
                }
                .foregroundStyle(.orange)
            case .notGenerated:
                Text("Not Generated")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        }
    #endif

    #if !os(tvOS)
        // MARK: - Section 2.5: Swipt-style Per-App Blocking Records

        private var recordsSection: some View {
            let records = resolvedAppRecords(from: runtimeStatus?.appRecords ?? [])
            let diagnostics = runtimeStatus?.hostDiagnostics ?? []
            return Section {
                if !diagnostics.isEmpty {
                    FormNavigationLink {
                        MITMDiagnosticsView(diagnostics: diagnostics)
                    } label: {
                        HStack {
                            Label("MITM Diagnostics", systemImage: "waveform.path.ecg")
                            Spacer()
                            Text("\(diagnostics.count)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                if records.isEmpty {
                    HStack(spacing: 10) {
                        Image(systemName: "tray")
                            .foregroundStyle(.secondary)
                        if isTunnelConnected && runtimeStatus?.state == .active {
                            Text("No ads blocked yet (\(runtimeStatus?.interceptedRequestCount ?? 0) HTTPS requests inspected). Pull to refresh.")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        } else {
                            Text("Connect VPN with MITM active to record blocked ads by app.")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 6)
                } else {
                    ForEach(records) { record in
                        FormNavigationLink {
                            AdBlockAppRecordDetailView(record: record)
                        } label: {
                            HStack(spacing: 12) {
                                AppRecordMonogramIcon(name: record.appName)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(record.appName)
                                        .font(.body.weight(.medium))
                                        .lineLimit(1)
                                    Text("Blocked \(record.hitCount) times · \(record.lastHitAt.formatted(date: .omitted, time: .shortened))")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .padding(.vertical, 2)
                        }
                    }
                }
            } header: {
                HStack {
                    Text("Blocking Records")
                    Spacer()
                    if !records.isEmpty {
                        let totalHits = records.reduce(0) { $0 + $1.hitCount }
                        Text("\(records.count) · \(totalHits)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Button("Clear") {
                            Task {
                                if let profile = environments.extensionProfile, profile.status == .connected {
                                    runtimeStatus = await profile.clearAdBlockRecords()
                                }
                            }
                        }
                        .font(.caption)
                        .textCase(.none)
                    }
                }
            }
        }
    #endif

    // MARK: - Section 3: Installed Modules

    private var modulesSection: some View {
        Section {
            if modules.isEmpty {
                VStack(spacing: 12) {
                    Image(systemName: "square.stack.3d.up")
                        .font(.system(size: 26))
                        .foregroundStyle(.secondary)
                    Text("No Modules Installed")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    Button {
                        showImportSheet = true
                    } label: {
                        Label("Import Module", systemImage: "plus")
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 22)
            } else {
                ForEach(modules) { module in
                    ModuleRowView(
                        module: module,
                        onToggle: { enabled in
                            await toggleModule(module, enabled: enabled)
                        },
                        onUpdate: {
                            await updateSingleModule(module)
                        },
                        onDelete: {
                            await deleteModule(module)
                        }
                    )
                }
            }
        } header: {
            HStack {
                Text("Installed Modules")
                if !modules.isEmpty {
                    Spacer()
                    let activeCount = modules.filter(\.enabled).count
                    Text("\(activeCount)/\(modules.count)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    // MARK: - Status Presentation Logic

    private struct StatusPresentation {
        let icon: String
        let tint: Color
        let title: String
        let subtitle: String
    }

    private var isTunnelConnected: Bool {
        environments.extensionProfile?.status == .connected
    }

    private var resolvedStatusPresentation: StatusPresentation {
        guard adblockEnabled else {
            return StatusPresentation(
                icon: "shield.slash",
                tint: .secondary,
                title: String(localized: "Modules Disabled"),
                subtitle: String(localized: "Original profile runs untouched with zero overhead.")
            )
        }

        let enabledCount = modules.filter(\.enabled).count
        guard enabledCount > 0 else {
            return StatusPresentation(
                icon: "shield",
                tint: .secondary,
                title: String(localized: "Ready"),
                subtitle: String(localized: "Import and enable a Surge module to begin.")
            )
        }

        guard isTunnelConnected else {
            return StatusPresentation(
                icon: "pause.circle.fill",
                tint: .secondary,
                title: String(localized: "Waiting for Tunnel"),
                subtitle: String(localized: "Connect proxy to activate \(enabledCount) enabled module(s).")
            )
        }

        if let runtime = runtimeStatus {
            switch runtime.state {
            case .active:
                #if !os(tvOS)
                    if caTrustStatus != .trusted {
                        return StatusPresentation(
                            icon: "exclamationmark.shield.fill",
                            tint: .orange,
                            title: String(localized: "Certificate Not Trusted"),
                            subtitle: String(localized: "MITM proxy is listening, but iOS will reject HTTPS until the Root CA is trusted.")
                        )
                    }
                #endif
                let subtitle = String(
                    localized: "\(runtime.mitmHostnameCount) MITM hosts · \(runtime.interceptedRequestCount) decrypted · \(runtime.rewrittenOrBlockedCount) blocked"
                )
                return StatusPresentation(
                    icon: "checkmark.shield.fill",
                    tint: .green,
                    title: String(localized: "MITM Active"),
                    subtitle: subtitle
                )

            case .l1Only:
                if mitmEnabled {
                    return StatusPresentation(
                        icon: "shield.fill",
                        tint: .accentColor,
                        title: String(localized: "Domain Blocking Active"),
                        subtitle: String(localized: "\(runtime.appliedL1Rules) rules active · enabled modules contain no MITM rewrites")
                    )
                }
                return StatusPresentation(
                    icon: "checkmark.shield.fill",
                    tint: .accentColor,
                    title: String(localized: "Domain Blocking Active"),
                    subtitle: String(localized: "\(runtime.appliedL1Rules) rules active (HTTPS MITM is off)")
                )

            case .degraded:
                let reason = runtime.degradedReason ?? String(localized: "Unknown error")
                return StatusPresentation(
                    icon: "exclamationmark.triangle.fill",
                    tint: .orange,
                    title: String(localized: "Fallback to Original Profile"),
                    subtitle: reason
                )

            case .inactive:
                return StatusPresentation(
                    icon: "shield",
                    tint: .secondary,
                    title: String(localized: "No Active Rules"),
                    subtitle: String(localized: "Enabled modules did not match any supported rules.")
                )
            }
        }

        return StatusPresentation(
            icon: "arrow.triangle.2.circlepath",
            tint: .secondary,
            title: String(localized: "Checking Status"),
            subtitle: String(localized: "Pull down to refresh tunnel runtime status.")
        )
    }

    // MARK: - Data & Actions

    private func reloadData() async {
        adblockEnabled = await SharedPreferences.adblockEnabled.get()
        mitmEnabled = await SharedPreferences.mitmEnabled.get()
        blockHTTPDNSEnabled = await SharedPreferences.blockHTTPDNSEnabled.get()
        awAvenueEnabled = await SharedPreferences.awAvenueEnabled.get()
        loadBalanceEnabled = await SharedPreferences.loadBalanceEnabled.get()
        loadBalanceStrategy = AdBlockLoadBalanceStrategy(rawValue: await SharedPreferences.loadBalanceStrategy.get()) ?? .consistentHashing
        do {
            modules = try await AdBlockModuleManager.list()
        } catch {
            alert = AlertState(action: "load modules", error: error)
        }
        appHostMap = await AdBlockModuleManager.loadAppHostMap()
        await refreshStatusOnly()
        isLoading = false
    }

    private func refreshStatusOnly() async {
        #if !os(tvOS)
            caTrustStatus = await BlockingIO.run {
                CertificateAuthorityStore.trustStatus()
            }
        #endif
        if let profile = environments.extensionProfile, profile.status == .connected {
            runtimeStatus = await profile.fetchAdBlockRuntimeStatus()
        } else {
            runtimeStatus = nil
        }
    }

    #if !os(tvOS)
        private func handleMITMToggle(_ newValue: Bool) async {
            if newValue && !CertificateAuthorityStore.hasCredentials() {
                do {
                    _ = try CertificateAuthorityStore.ensureCredentials()
                } catch {
                    mitmEnabled = false
                    alert = AlertState(action: "generate MITM Root CA", error: error)
                    return
                }
            }
            await SharedPreferences.mitmEnabled.set(newValue)
            await reloadServiceIfConnected()
            await refreshStatusOnly()
        }
    #endif

    private func toggleModule(_ module: AdBlockModule, enabled: Bool) async {
        guard let id = module.id else { return }
        do {
            try await AdBlockModuleManager.setEnabled(id, enabled: enabled)
            module.enabled = enabled
            await reloadServiceIfConnected()
            await refreshStatusOnly()
        } catch {
            alert = AlertState(action: "toggle module", error: error)
        }
    }

    private func updateSingleModule(_ module: AdBlockModule) async {
        do {
            try await AdBlockModuleManager.updateRemoteModule(module)
            await reloadData()
            await reloadServiceIfConnected()
            await refreshStatusOnly()
        } catch {
            alert = AlertState(action: "update module", error: error)
        }
    }

    private func updateAllModules() async {
        isUpdatingAll = true
        defer { isUpdatingAll = false }
        do {
            _ = try await AdBlockModuleManager.updateAllRemoteModules()
            await reloadData()
            await reloadServiceIfConnected()
            await refreshStatusOnly()
        } catch {
            alert = AlertState(action: "update modules", error: error)
        }
    }

    private func deleteModule(_ module: AdBlockModule) async {
        do {
            try await AdBlockModuleManager.delete(module)
            await reloadData()
            await reloadServiceIfConnected()
            await refreshStatusOnly()
        } catch {
            alert = AlertState(action: "delete module", error: error)
        }
    }

    #if !os(tvOS)
        private func lookupAppHostMap(_ rawHost: String) -> String? {
            let host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !host.isEmpty else { return nil }
            if let exact = appHostMap[host] {
                return exact
            }
            var candidate = host
            while let dot = candidate.firstIndex(of: ".") {
                candidate = String(candidate[candidate.index(after: dot)...])
                if !candidate.contains(".") { break }
                if let mapped = appHostMap[candidate] {
                    return mapped
                }
            }
            return nil
        }

        private func resolvedAppRecords(from rawRecords: [AdBlockAppRecord]) -> [AdBlockAppRecord] {
            guard !rawRecords.isEmpty, !appHostMap.isEmpty else {
                return rawRecords
            }
            var merged: [String: AdBlockAppRecord] = [:]
            for record in rawRecords {
                let resolvedName = lookupAppHostMap(record.appName)
                    ?? record.recentEvents.lazy.compactMap { lookupAppHostMap($0.host) }.first
                    ?? record.appName
                if var existing = merged[resolvedName] {
                    existing.hitCount += record.hitCount
                    if record.lastHitAt > existing.lastHitAt {
                        existing.lastHitAt = record.lastHitAt
                    }
                    existing.recentEvents.append(contentsOf: record.recentEvents)
                    existing.recentEvents.sort { $0.timestamp > $1.timestamp }
                    if existing.recentEvents.count > 20 {
                        existing.recentEvents = Array(existing.recentEvents.prefix(20))
                    }
                    merged[resolvedName] = existing
                } else {
                    var copy = record
                    copy.appName = resolvedName
                    merged[resolvedName] = copy
                }
            }
            return merged.values.sorted {
                if $0.hitCount != $1.hitCount {
                    return $0.hitCount > $1.hitCount
                }
                return $0.lastHitAt > $1.lastHitAt
            }
        }
    #endif

    private func reloadServiceIfConnected() async {
        guard let profile = environments.extensionProfile, profile.status.isConnected else {
            return
        }
        do {
            try await profile.reloadService()
        } catch {
            alert = AlertState(action: "reload service", error: error)
        }
    }
}

private struct MITMDiagnosticsView: View {
    let diagnostics: [MITMHostDiagnostic]

    private func label(for status: String) -> (text: String, color: Color) {
        switch status {
        case "rewritten":
            return (String(localized: "Rewritten"), .green)
        case "h2Bypass":
            return (String(localized: "H2 Bypass"), .orange)
        case "tlsPinBypass":
            return (String(localized: "TLS Pin Bypass"), .red)
        default:
            return (String(localized: "No Rule Hit"), .secondary)
        }
    }

    var body: some View {
        FormView {
            Section("Recent MITM Hosts") {
                ForEach(diagnostics) { item in
                    let badge = label(for: item.status)
                    HStack(spacing: 10) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(item.host)
                                .font(.system(.subheadline, design: .monospaced))
                                .lineLimit(1)
                            Text("\(item.hitCount) hits · \(item.lastSeenAt.formatted(date: .omitted, time: .standard))")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Text(badge.text)
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 7)
                            .padding(.vertical, 3)
                            .background(badge.color.opacity(0.14))
                            .foregroundStyle(badge.color)
                            .clipShape(Capsule())
                    }
                    .padding(.vertical, 2)
                }
            }
        }
        .navigationTitle("MITM Diagnostics")
        #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
        #endif
    }
}

private struct AppRecordMonogramIcon: View {
    let name: String

    private static let palette: [Color] = [
        .blue, .pink, .orange, .purple, .teal, .indigo, .green, .red,
    ]

    private var tint: Color {
        var hash = 0
        for scalar in name.unicodeScalars {
            hash = (hash &* 31 &+ Int(scalar.value)) & 0x7FFF_FFFF
        }
        return Self.palette[hash % Self.palette.count]
    }

    private var glyph: String {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let first = trimmed.first else { return "?" }
        return String(first).uppercased()
    }

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .fill(tint)
                .frame(width: 34, height: 34)
            Text(glyph)
                .font(.system(size: 16, weight: .bold, design: .rounded))
                .foregroundStyle(.white)
        }
    }
}

private struct AdBlockAppRecordDetailView: View {
    let record: AdBlockAppRecord

    var body: some View {
        FormView {
            Section("Summary") {
                FormTextItem("App", record.appName)
                FormTextItem("Blocked Count", "\(record.hitCount)")
                FormTextItem("Last Intercepted", record.lastHitAt.formatted(date: .abbreviated, time: .standard))
            }

            Section("Recent Intercepted Requests") {
                ForEach(record.recentEvents) { event in
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 6) {
                            Text(event.action)
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.accentColor.opacity(0.14))
                                .foregroundStyle(Color.accentColor)
                                .clipShape(Capsule())
                            Text(event.host)
                                .font(.caption.weight(.medium))
                                .lineLimit(1)
                            Spacer()
                            Text(event.timestamp.formatted(date: .omitted, time: .standard))
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        Text(event.url)
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                    }
                    .padding(.vertical, 2)
                }
            }
        }
        .navigationTitle(record.appName)
        #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
        #endif
    }
}

private struct ModuleRowView: View {
    @ObservedObject var module: AdBlockModule
    let onToggle: (Bool) async -> Void
    let onUpdate: () async -> Void
    let onDelete: () async -> Void

    var body: some View {
        HStack(spacing: 12) {
            FormNavigationLink {
                ModuleDetailView(
                    module: module,
                    onUpdate: onUpdate,
                    onDelete: onDelete
                )
            } label: {
                VStack(alignment: .leading, spacing: 3) {
                    Text(module.name)
                        .lineLimit(1)
                    HStack(spacing: 6) {
                        Text(module.format.displayName)
                        if !module.summary.isEmpty {
                            Text("·")
                            Text(module.summary)
                                .lineLimit(1)
                        }
                    }
                    .font(.caption)
                    .foregroundStyle(.secondary)
                }
                .padding(.vertical, 2)
            }

            Toggle("", isOn: Binding(
                get: { module.enabled },
                set: { newValue in
                    Task { await onToggle(newValue) }
                }
            ))
            .labelsHidden()
            .fixedSize()
        }
        #if !os(tvOS)
        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
            Button(role: .destructive) {
                Task { await onDelete() }
            } label: {
                Label("Delete", systemImage: "trash")
            }
            if module.sourceType == .remote {
                Button {
                    Task { await onUpdate() }
                } label: {
                    Label("Update", systemImage: "arrow.clockwise")
                }
                .tint(.accentColor)
            }
        }
        .contextMenu {
            if module.sourceType == .remote {
                Button {
                    Task { await onUpdate() }
                } label: {
                    Label("Update Module", systemImage: "arrow.clockwise")
                }
            }
            Button(role: .destructive) {
                Task { await onDelete() }
            } label: {
                Label("Delete Module", systemImage: "trash")
            }
        }
        #endif
    }
}
