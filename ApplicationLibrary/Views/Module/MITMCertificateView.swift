#if !os(tvOS)
    import Library
    import SwiftUI
    #if canImport(UIKit)
        import UIKit
    #elseif canImport(AppKit)
        import AppKit
    #endif

    @MainActor
    public struct MITMCertificateView: View {
        @EnvironmentObject private var environments: ExtensionEnvironments
        @Environment(\.scenePhase) private var scenePhase
        private let onChange: () -> Void

        @State private var credentials: MITMCACredentials?
        @State private var trustStatus: MITMCATrustStatus = .notGenerated
        @State private var isCheckingTrust = false
        @State private var copiedFingerprint = false
        @State private var showInstructions = false
        @State private var alert: AlertState?

        public init(onChange: @escaping () -> Void = {}) {
            self.onChange = onChange
        }

        public var body: some View {
            FormView {
                // Hero Trust Status Card
                Section {
                    VStack(spacing: 10) {
                        ZStack {
                            Circle()
                                .fill(statusColor.opacity(0.14))
                                .frame(width: 54, height: 54)
                            Image(systemName: statusIcon)
                                .font(.system(size: 26, weight: .semibold))
                                .foregroundStyle(statusColor)
                        }

                        Text(statusTitle)
                            .font(.headline)

                        Text(statusSubtitle)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)

                        if trustStatus == .notGenerated {
                            Button {
                                generateCA()
                            } label: {
                                Label("Generate Root CA", systemImage: "key.fill")
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.regular)
                            .padding(.top, 4)
                        } else if trustStatus == .notTrusted {
                            Button {
                                Task { await refreshTrustStatus() }
                            } label: {
                                if isCheckingTrust {
                                    ProgressView()
                                } else {
                                    Label("Re-check Trust Status", systemImage: "arrow.clockwise")
                                }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .padding(.top, 4)
                        }
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 14)
                }

                if let credentials {
                    // Export Actions
                    Section("Install & Export") {
                        #if os(iOS)
                            ShareButtonCompat($alert) {
                                Label("Export Install Profile (.mobileconfig)", systemImage: "square.and.arrow.up")
                            } itemURL: {
                                try CertificateAuthorityStore.exportMobileConfigFile()
                            }
                        #endif

                        ShareButtonCompat($alert) {
                            Label("Export Certificate (.cer)", systemImage: "doc.badge.arrow.up")
                        } itemURL: {
                            try CertificateAuthorityStore.exportDERFile()
                        }

                        #if os(macOS)
                            ShareButtonCompat($alert) {
                                Label("Export Certificate (.pem)", systemImage: "doc.plaintext")
                            } itemURL: {
                                try CertificateAuthorityStore.exportPEMFile()
                            }
                        #endif
                    }

                    // Trust Guide: expanded when untrusted, neatly collapsed once trusted
                    Section("Trust Instructions") {
                        if trustStatus == .trusted {
                            DisclosureGroup("View Setup Steps", isExpanded: $showInstructions) {
                                instructionsList
                            }
                        } else {
                            instructionsList
                        }
                    }

                    // Certificate Details
                    Section("Certificate Details") {
                        FormTextItem("Common Name", credentials.commonName)
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text("SHA-256")
                                Spacer()
                                Button {
                                    copyFingerprint(credentials.fingerprintSHA256)
                                } label: {
                                    Text(copiedFingerprint ? String(localized: "Copied") : String(localized: "Copy"))
                                        .font(.caption)
                                }
                                .buttonStyle(.borderless)
                            }
                            Text(credentials.fingerprintSHA256)
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                        }
                        .padding(.vertical, 2)
                    }

                    Section {
                        FormButton(role: .destructive) {
                            confirmRegenerateCA()
                        } label: {
                            Label("Regenerate Root CA", systemImage: "arrow.triangle.2.circlepath")
                        }
                    }
                }
            }
            .navigationTitle("MITM Root Certificate")
            .alert($alert)
            #if os(iOS)
                .navigationBarTitleDisplayMode(.inline)
            #endif
                .refreshable {
                    await refreshTrustStatus()
                }
                .onAppear {
                    Task { await refreshTrustStatus() }
                }
                .onChangeCompat(of: scenePhase) { newPhase in
                    if newPhase == .active {
                        Task { await refreshTrustStatus() }
                    }
                }
        }

        // MARK: - Subviews

        private var instructionsList: some View {
            VStack(alignment: .leading, spacing: 10) {
                #if os(iOS)
                    Text("1. Export the .mobileconfig profile and save or AirDrop it to install.")
                    Text("2. Open Settings → General → VPN & Device Management to install the profile.")
                    Text("3. Open Settings → General → About → Certificate Trust Settings and enable full trust for Origo-B MITM Root CA.")
                #elseif os(macOS)
                    Text("1. Export the .cer certificate and double-click to add it to Keychain Access.")
                    Text("2. Open Keychain Access, double-click 'Origo-B MITM Root CA', expand Trust, and set 'When using this certificate' to Always Trust.")
                #endif
            }
            .font(.subheadline)
            .foregroundStyle(.secondary)
            .padding(.vertical, 4)
        }

        private var statusIcon: String {
            switch trustStatus {
            case .trusted:
                return "checkmark.seal.fill"
            case .notTrusted:
                return "exclamationmark.shield.fill"
            case .notGenerated:
                return "shield"
            }
        }

        private var statusColor: Color {
            switch trustStatus {
            case .trusted:
                return .green
            case .notTrusted:
                return .orange
            case .notGenerated:
                return .secondary
            }
        }

        private var statusTitle: String {
            switch trustStatus {
            case .trusted:
                return String(localized: "Certificate Trusted")
            case .notTrusted:
                return String(localized: "Certificate Not Trusted")
            case .notGenerated:
                return String(localized: "No Root CA Generated")
            }
        }

        private var statusSubtitle: String {
            switch trustStatus {
            case .trusted:
                return String(localized: "System trust verified. HTTPS MITM decryption is ready.")
            case .notTrusted:
                return String(localized: "Install the profile and enable full trust in system settings.")
            case .notGenerated:
                return String(localized: "Generate a device-local Root CA to enable HTTPS MITM.")
            }
        }

        // MARK: - Actions

        private func refreshTrustStatus() async {
            isCheckingTrust = true
            defer { isCheckingTrust = false }
            let loaded = CertificateAuthorityStore.loadCredentials()
            let evaluated = await BlockingIO.run {
                CertificateAuthorityStore.trustStatus()
            }
            credentials = loaded
            trustStatus = evaluated
            onChange()
        }

        private func generateCA() {
            do {
                credentials = try CertificateAuthorityStore.ensureCredentials()
                Task { await refreshTrustStatus() }
            } catch {
                alert = AlertState(action: "generate Root CA", error: error)
            }
        }

        private func confirmRegenerateCA() {
            alert = AlertState(
                title: String(localized: "Regenerate Root CA"),
                message: String(localized: "Regenerating replaces the current Root CA. You will need to reinstall and trust the new certificate on this device."),
                primaryButton: .destructive(String(localized: "Regenerate")) {
                    regenerateCA()
                },
                secondaryButton: .cancel()
            )
        }

        private func regenerateCA() {
            do {
                credentials = try CertificateAuthorityStore.regenerateCredentials()
                Task {
                    await refreshTrustStatus()
                    if let profile = environments.extensionProfile, profile.status.isConnected {
                        try? await profile.reloadService()
                    }
                }
            } catch {
                alert = AlertState(action: "regenerate Root CA", error: error)
            }
        }

        private func copyFingerprint(_ text: String) {
            #if canImport(UIKit)
                UIPasteboard.general.string = text
            #elseif canImport(AppKit)
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(text, forType: .string)
            #endif
            copiedFingerprint = true
            Task {
                try? await Task.sleep(nanoseconds: 1_500_000_000)
                copiedFingerprint = false
            }
        }
    }
#endif
