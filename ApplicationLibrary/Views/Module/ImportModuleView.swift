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
    @State private var format: AdBlockModuleFormat = .auto
    @State private var name = ""
    @State private var urlString = ""
    @State private var contentText = ""
    @State private var isImporting = false
    @State private var importTask: Task<Void, Never>?
    @State private var showFileImporter = false
    @State private var alert: AlertState?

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
                    Text("Supports Surge (.sgmodule) and Quantumult X rewrite/filter URLs. Referenced JS scripts will be cached automatically.")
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
                FormPicker(
                    String(localized: "Format"),
                    options: AdBlockModuleFormat.allCases.map { FormPickerOption($0, $0.displayName) },
                    selection: $format
                )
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
                    format: format
                )
            case .localText:
                _ = try await AdBlockModuleManager.importFromContent(
                    name: name.isEmpty ? nil : name,
                    content: contentText,
                    format: format,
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
