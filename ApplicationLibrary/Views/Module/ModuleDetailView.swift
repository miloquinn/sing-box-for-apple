import Library
import SwiftUI

@MainActor
public struct ModuleDetailView: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject private var module: AdBlockModule

    private let onUpdate: () async -> Void
    private let onDelete: () async -> Void

    @State private var isLoading = true
    @State private var isUpdating = false
    @State private var isRefreshingScripts = false
    @State private var parsed: ParsedAdBlockModule?
    @State private var rawContent = ""
    @State private var alert: AlertState?

    public init(
        module: AdBlockModule,
        onUpdate: @escaping () async -> Void,
        onDelete: @escaping () async -> Void
    ) {
        self.module = module
        self.onUpdate = onUpdate
        self.onDelete = onDelete
    }

    public var body: some View {
        Group {
            if isLoading {
                ProgressView().onAppear {
                    Task { await loadDetails() }
                }
            } else {
                FormView {
                    Section("Overview") {
                        FormTextItem("Name", module.name)
                        FormTextItem("Format", module.format.displayName)
                        if let author = parsed?.author, !author.isEmpty {
                            FormTextItem("Author", author)
                        }
                        if let url = module.remoteURL, !url.isEmpty {
                            FormTextItem("URL", url)
                        }
                        if let updated = module.lastUpdated {
                            FormTextItem("Last Updated", updated.formatted(date: .abbreviated, time: .shortened))
                        }
                    }

                    if let parsed {
                        Section("Parsed Rules") {
                            if parsed.rules.count > 0 {
                                FormTextItem("Domain / IP Rules", "\(parsed.rules.count)")
                            }
                            if parsed.hosts.count > 0 {
                                FormTextItem("DNS Host Entries", "\(parsed.hosts.count)")
                            }
                            if parsed.urlRewrites.count > 0 {
                                FormTextItem("URL Rewrites", "\(parsed.urlRewrites.count)")
                            }
                            if parsed.headerRewrites.count + parsed.bodyRewrites.count > 0 {
                                FormTextItem("Header / Body Rewrites", "\(parsed.headerRewrites.count + parsed.bodyRewrites.count)")
                            }
                            if parsed.mapLocals.count > 0 {
                                FormTextItem("Map Local", "\(parsed.mapLocals.count)")
                            }
                            if parsed.scripts.count > 0 {
                                let cachedCount = parsed.scripts.filter {
                                    AdBlockModuleManager.readCachedScript(for: $0.scriptURL) != nil
                                }.count
                                FormTextItem("JS Scripts", "\(cachedCount) / \(parsed.scripts.count) cached")
                            }
                            if parsed.mitmHostnames.count > 0 {
                                FormTextItem("MITM Hostnames", "\(parsed.mitmHostnames.count)")
                            }
                            if parsed.totalL1RuleCount == 0 && parsed.totalL2RuleCount == 0 && parsed.mitmHostnames.isEmpty {
                                Text("No supported rules found")
                                    .foregroundStyle(.secondary)
                            }
                        }

                        if !parsed.mitmHostnames.isEmpty {
                            Section("MITM Hostnames") {
                                ForEach(parsed.mitmHostnames.prefix(30), id: \.self) { host in
                                    Text(host)
                                        .font(.system(.caption, design: .monospaced))
                                }
                                if parsed.mitmHostnames.count > 30 {
                                    Text("and \(parsed.mitmHostnames.count - 30) more...")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                        }

                        if !parsed.scripts.isEmpty {
                            Section("Scripts") {
                                let hasMissingScript = parsed.scripts.contains {
                                    AdBlockModuleManager.readCachedScript(for: $0.scriptURL) == nil
                                }
                                if hasMissingScript {
                                    FormButton {
                                        Task { await refreshMissingScripts(parsed.scripts) }
                                    } label: {
                                        if isRefreshingScripts {
                                            HStack(spacing: 8) {
                                                ProgressView()
                                                Text("Downloading Scripts...")
                                            }
                                        } else {
                                            Label("Download Missing Scripts", systemImage: "arrow.down.circle")
                                        }
                                    }
                                    .disabled(isRefreshingScripts)
                                }

                                ForEach(Array(parsed.scripts.enumerated()), id: \.offset) { _, script in
                                    VStack(alignment: .leading, spacing: 3) {
                                        HStack {
                                            Text(script.name)
                                                .font(.subheadline)
                                            Spacer()
                                            let cached = AdBlockModuleManager.readCachedScript(for: script.scriptURL) != nil
                                            Text(cached ? String(localized: "Cached") : String(localized: "Missing"))
                                                .font(.caption)
                                                .foregroundStyle(cached ? Color.secondary : Color.orange)
                                        }
                                        Text(script.scriptURL)
                                            .font(.system(.caption2, design: .monospaced))
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                    }
                                    .padding(.vertical, 2)
                                }
                            }
                        }
                    }

                    Section("Actions") {
                        if module.sourceType == .remote {
                            FormButton {
                                Task {
                                    isUpdating = true
                                    defer { isUpdating = false }
                                    await onUpdate()
                                    await loadDetails()
                                }
                            } label: {
                                if isUpdating {
                                    HStack(spacing: 8) {
                                        ProgressView()
                                        Text("Updating...")
                                    }
                                } else {
                                    Label("Update Module", systemImage: "arrow.clockwise")
                                }
                            }
                            .disabled(isUpdating)
                        }

                        FormNavigationLink {
                            PlainTextView(content: rawContent)
                                .navigationTitle("Source")
                        } label: {
                            Label("View Raw Source", systemImage: "doc.text")
                        }

                        DeleteButton {
                            await onDelete()
                            dismiss()
                        } label: {
                            Label("Delete Module", systemImage: "trash")
                        }
                    }
                }
            }
        }
        .navigationTitle(module.name)
        .alert($alert)
        #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
        #endif
    }

    private func loadDetails() async {
        do {
            rawContent = try await module.readContentAsync()
            let fileNameHint = module.remoteURL.flatMap { URL(string: $0)?.lastPathComponent }
            parsed = AdBlockModuleParser.parse(content: rawContent, format: module.format, fileName: fileNameHint)
        } catch {
            alert = AlertState(action: "read module", error: error)
        }
        isLoading = false
    }

    private func refreshMissingScripts(_ scripts: [AdBlockScriptRule]) async {
        isRefreshingScripts = true
        defer { isRefreshingScripts = false }
        await AdBlockModuleManager.cacheScripts(for: scripts, forceRefresh: true)
        await loadDetails()
    }
}
