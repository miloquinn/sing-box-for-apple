import Library
import SwiftUI
import UniformTypeIdentifiers
#if canImport(UIKit)
    import UIKit
#elseif canImport(AppKit)
    import AppKit
#endif

@MainActor
public struct ImportModuleView: View {
    private enum ImportSource: Int, CaseIterable, Identifiable {
        case remoteURL = 0
        case localText = 1

        var id: Int { rawValue }

        var title: String {
            switch self {
            case .remoteURL: return String(localized: "Remote URL")
            case .localText: return String(localized: "Local / Paste")
            }
        }
    }

    @Environment(\.dismiss) private var dismiss

    private let onImported: () -> Void

    @State private var source: ImportSource = .remoteURL
    @State private var name = ""
    @State private var urlString = ""
    @State private var contentText = ""
    @State private var isImporting = false
    @State private var importTask: Task<Void, Never>?
    @State private var showFileImporter = false
    @State private var alert: AlertState?

    private struct CuratedPreset: Identifiable {
        let id: String
        let name: String
        let subtitle: String
        let url: String
    }

    private static let curatedPresets: [CuratedPreset] = [
        CuratedPreset(
            id: "bilibili-app2smile",
            name: "Bilibili 去广告 (app2smile)",
            subtitle: "开屏 / 推荐流 / 动态 / 视频页 Protobuf + JSON (HTTP/2)",
            url: "https://raw.githubusercontent.com/app2smile/rules/master/module/bilibili.sgmodule"
        ),
        CuratedPreset(
            id: "bilibili-maasea",
            name: "Bilibili Helper (Maasea)",
            subtitle: "去除互动弹幕 / 青少年弹窗 / 广告 / 禁用 PCDN (HTTP/2)",
            url: "https://raw.githubusercontent.com/Maasea/sgmodule/master/Bilibili.Helper.sgmodule"
        ),
        CuratedPreset(
            id: "youtube-maasea",
            name: "YouTube Enhance (Maasea)",
            subtitle: "YouTube & YouTube Music Protobuf 去广告 + 后台播放 (HTTP/2)",
            url: "https://raw.githubusercontent.com/Maasea/sgmodule/master/YouTube.Enhance.sgmodule"
        ),
        CuratedPreset(
            id: "zhihu-app2smile",
            name: "知乎 去广告 (app2smile)",
            subtitle: "开屏 / 推荐流 / 回答底部广告清理",
            url: "https://raw.githubusercontent.com/app2smile/rules/master/module/zhihu.sgmodule"
        ),
        CuratedPreset(
            id: "tieba-app2smile",
            name: "百度贴吧 去广告 (app2smile)",
            subtitle: "开屏 / 帖子列表与详情页广告清理",
            url: "https://raw.githubusercontent.com/app2smile/rules/master/module/tieba.sgmodule"
        ),
        CuratedPreset(
            id: "qqnews-app2smile",
            name: "腾讯新闻 去广告 (app2smile)",
            subtitle: "开屏 / 信息流广告清理",
            url: "https://raw.githubusercontent.com/app2smile/rules/master/module/qqnews.sgmodule"
        ),
    ]

    public init(onImported: @escaping () -> Void) {
        self.onImported = onImported
    }

    public var body: some View {
        FormView {
            Section {
                #if !os(tvOS)
                    Picker(String(localized: "Source"), selection: $source) {
                        ForEach(ImportSource.allCases) { item in
                            Text(item.title).tag(item)
                        }
                    }
                    .pickerStyle(.segmented)
                    .listRowBackground(Color.clear)
                    .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
                #else
                    FormPicker(
                        String(localized: "Source"),
                        options: ImportSource.allCases.map { FormPickerOption($0, $0.title) },
                        selection: $source
                    )
                #endif
            }

            if source == .remoteURL {
                Section {
                    HStack(spacing: 8) {
                        TextField("https://example.com/adblock.sgmodule", text: $urlString)
                        #if os(iOS)
                            .keyboardType(.URL)
                            .textInputAutocapitalization(.never)
                        #endif
                            .autocorrectionDisabled()
                        #if !os(tvOS)
                            Button {
                                pasteClipboard(into: \.urlString)
                            } label: {
                                Image(systemName: "doc.on.clipboard")
                            }
                            .buttonStyle(.borderless)
                            .accessibilityLabel("Paste")
                        #endif
                    }
                } header: {
                    Text("Module URL")
                } footer: {
                    Text("Supports Surge (.sgmodule / .module) URLs. Referenced JS scripts will be cached automatically.")
                }

                Section {
                    ForEach(Self.curatedPresets) { preset in
                        Button {
                            name = preset.name
                            urlString = preset.url
                        } label: {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(preset.name)
                                    .font(.subheadline.weight(.medium))
                                    .foregroundStyle(.primary)
                                Text(preset.subtitle)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            .padding(.vertical, 2)
                        }
                    }
                } header: {
                    Text("Recommended Per-App Modules")
                } footer: {
                    Text("Prefer lightweight per-app HTTP/2 modules over mega all-in-one bundles.")
                }
            } else {
                Section {
                    #if !os(tvOS)
                        HStack(spacing: 16) {
                            FormButton {
                                showFileImporter = true
                            } label: {
                                Label("Choose File", systemImage: "doc")
                            }
                            Spacer()
                            FormButton {
                                pasteClipboard(into: \.contentText)
                            } label: {
                                Label("Paste", systemImage: "doc.on.clipboard")
                            }
                        }
                        TextEditor(text: $contentText)
                            .font(.system(.caption, design: .monospaced))
                            .frame(minHeight: 180)
                    #else
                        TextField(String(localized: "Paste module content"), text: $contentText)
                    #endif
                } header: {
                    Text("Module Content")
                }
            }

            Section("Options") {
                FormItem(String(localized: "Name")) {
                    TextField(String(localized: "Optional (reads #!name)"), text: $name)
                        .multilineTextAlignment(.trailing)
                }
            }
        }
        .navigationTitle("Import Module")
        .alert($alert)
        #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
        #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
                        importTask?.cancel()
                        importTask = nil
                        dismiss()
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    if isImporting {
                        ProgressView()
                    } else {
                        Button("Import") {
                            importTask = Task { await performImport() }
                        }
                        .disabled(!canImport)
                    }
                }
            }
        #if !os(tvOS)
            .fileImporter(
                isPresented: $showFileImporter,
                allowedContentTypes: [.plainText, .text, .data],
                allowsMultipleSelection: false
            ) { result in
                switch result {
                case let .success(urls):
                    guard let url = urls.first else { return }
                    let accessed = url.startAccessingSecurityScopedResource()
                    defer {
                        if accessed { url.stopAccessingSecurityScopedResource() }
                    }
                    do {
                        contentText = try String(contentsOf: url, encoding: .utf8)
                        if name.isEmpty {
                            name = url.deletingPathExtension().lastPathComponent
                        }
                    } catch {
                        alert = AlertState(action: "read file", error: error)
                    }
                case let .failure(error):
                    alert = AlertState(action: "open file", error: error)
                }
            }
        #endif
    }

    private var canImport: Bool {
        switch source {
        case .remoteURL:
            return !urlString.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        case .localText:
            return !contentText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
    }

    #if !os(tvOS)
        private func readClipboardText() -> String? {
            #if canImport(UIKit)
                return UIPasteboard.general.string
            #elseif canImport(AppKit)
                return NSPasteboard.general.string(forType: .string)
            #else
                return nil
            #endif
        }

        private func pasteClipboard(into target: WritableKeyPath<Self, String>) {
            guard let text = readClipboardText()?.trimmingCharacters(in: .whitespacesAndNewlines), !text.isEmpty else {
                return
            }
            if target == \.urlString {
                urlString = text
            } else if target == \.contentText {
                contentText = text
            }
        }
    #endif

    private func performImport() async {
        isImporting = true
        defer {
            isImporting = false
            importTask = nil
        }

        do {
            switch source {
            case .remoteURL:
                _ = try await AdBlockModuleManager.importFromRemoteURL(
                    name: name.isEmpty ? nil : name,
                    urlString: urlString,
                    format: .surge
                )
            case .localText:
                _ = try await AdBlockModuleManager.importFromContent(
                    name: name.isEmpty ? nil : name,
                    content: contentText,
                    format: .surge,
                    sourceType: .local
                )
            }
            onImported()
            dismiss()
        } catch is CancellationError {
            return
        } catch {
            if Task.isCancelled { return }
            alert = AlertState(action: "import module", error: error)
        }
    }
}
