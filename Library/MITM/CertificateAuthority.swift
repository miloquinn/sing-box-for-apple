#if !os(tvOS)
    import CryptoKit
    import Foundation
    import Network
    import Security

    /// Manages persistent storage, export, and system trust evaluation of the local MITM Root CA on the App side.
    public enum CertificateAuthorityStore {
        public static var caDirectory: URL {
            FilePath.sharedDirectory.appendingPathComponent("adblock/ca", isDirectory: true)
        }

        private static var credentialsURL: URL {
            caDirectory.appendingPathComponent("ca_credentials.json")
        }

        public static func hasCredentials() -> Bool {
            FileManager.default.fileExists(atPath: credentialsURL.path)
        }

        public static func loadCredentials() -> MITMCACredentials? {
            guard let data = try? Data(contentsOf: credentialsURL) else {
                return nil
            }
            return try? JSONDecoder().decode(MITMCACredentials.self, from: data)
        }

        @discardableResult
        public static func ensureCredentials(commonName: String = "OKbox MITM Root CA") throws -> MITMCACredentials {
            if let existing = loadCredentials() {
                if existing.commonName.localizedCaseInsensitiveContains("Origo-B"),
                   !evaluateSystemTrust(for: existing)
                {
                    return try regenerateCredentials(commonName: commonName)
                }
                return existing
            }
            return try regenerateCredentials(commonName: commonName)
        }

        @discardableResult
        public static func regenerateCredentials(commonName: String = "OKbox MITM Root CA") throws -> MITMCACredentials {
            let credentials = try X509CertificateBuilder.createRootCA(commonName: commonName)
            try saveCredentials(credentials)
            return credentials
        }

        public static func saveCredentials(_ credentials: MITMCACredentials) throws {
            try FileManager.default.createDirectory(at: caDirectory, withIntermediateDirectories: true)
            var dirURL = caDirectory
            var dirValues = URLResourceValues()
            dirValues.isExcludedFromBackup = true
            try? dirURL.setResourceValues(dirValues)

            let data = try JSONEncoder().encode(credentials)
            try data.write(to: credentialsURL, options: .atomic)

            var fileURL = credentialsURL
            var fileValues = URLResourceValues()
            fileValues.isExcludedFromBackup = true
            try? fileURL.setResourceValues(fileValues)

            #if os(iOS)
                try? FileManager.default.setAttributes([
                    .posixPermissions: 0o600,
                    .protectionKey: FileProtectionType.completeUntilFirstUserAuthentication,
                ], ofItemAtPath: credentialsURL.path)
            #else
                try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: credentialsURL.path)
            #endif
        }

        public static func deleteCredentials() throws {
            if FileManager.default.fileExists(atPath: credentialsURL.path) {
                try FileManager.default.removeItem(at: credentialsURL)
            }
        }

        /// Evaluates against the real OS trust store whether the local Root CA has been installed
        /// and granted full SSL trust by the user (iOS Certificate Trust Settings / macOS Keychain).
        public static func trustStatus() -> MITMCATrustStatus {
            guard let credentials = loadCredentials() else {
                return .notGenerated
            }
            return evaluateSystemTrust(for: credentials) ? .trusted : .notTrusted
        }

        public static func evaluateSystemTrust(for credentials: MITMCACredentials) -> Bool {
            do {
                let testHost = "trust-check.okbox.local"
                let caKey = try P256.Signing.PrivateKey(rawRepresentation: credentials.privateKeyRaw)
                let leafKey = try P256.Signing.PrivateKey(rawRepresentation: credentials.leafPrivateKeyRaw)
                let (leafDER, _) = try X509CertificateBuilder.createLeafCertificate(
                    hostname: testHost,
                    leafPublicKey: leafKey.publicKey,
                    caCertDER: [UInt8](credentials.certificateDER),
                    caCommonName: credentials.commonName,
                    caPrivateKey: caKey
                )
                guard let leafCert = SecCertificateCreateWithData(nil, Data(leafDER) as CFData),
                      let caCert = SecCertificateCreateWithData(nil, credentials.certificateDER as CFData)
                else {
                    return false
                }
                let policy = SecPolicyCreateSSL(true, testHost as CFString)
                var trust: SecTrust?
                let createStatus = SecTrustCreateWithCertificates([leafCert, caCert] as CFArray, policy, &trust)
                guard createStatus == errSecSuccess, let trust else {
                    return false
                }
                var error: CFError?
                return SecTrustEvaluateWithError(trust, &error)
            } catch {
                return false
            }
        }

        public static func exportDERFile() throws -> URL {
            let creds = try ensureCredentials()
            let exportURL = FilePath.cacheDirectory.appendingPathComponent("OKbox-MITM-CA.cer")
            try FileManager.default.createDirectory(at: FilePath.cacheDirectory, withIntermediateDirectories: true)
            try creds.certificateDER.write(to: exportURL, options: .atomic)
            return exportURL
        }

        public static func exportPEMFile() throws -> URL {
            let creds = try ensureCredentials()
            let pem = X509CertificateBuilder.pemEncodeCertificate(creds.certificateDER)
            let exportURL = FilePath.cacheDirectory.appendingPathComponent("OKbox-MITM-CA.pem")
            try FileManager.default.createDirectory(at: FilePath.cacheDirectory, withIntermediateDirectories: true)
            try Data(pem.utf8).write(to: exportURL, options: .atomic)
            return exportURL
        }

        public static func mobileConfigData() throws -> Data {
            var creds = try ensureCredentials()
            if creds.commonName.localizedCaseInsensitiveContains("Origo-B") {
                creds = try regenerateCredentials()
            }
            return X509CertificateBuilder.generateMobileConfig(
                caCertDER: creds.certificateDER,
                displayName: creds.commonName
            )
        }

        public static func exportMobileConfigFile() throws -> URL {
            let profileData = try mobileConfigData()
            let exportURL = FilePath.cacheDirectory.appendingPathComponent("OKbox-MITM-CA.mobileconfig")
            try FileManager.default.createDirectory(at: FilePath.cacheDirectory, withIntermediateDirectories: true)
            try profileData.write(to: exportURL, options: .atomic)
            return exportURL
        }
    }

    /// Ephemeral loopback HTTP server used on iOS to serve `.mobileconfig` directly to Safari
    /// so users can download and install the MITM Root CA without saving through the Files app.
    public final class MITMCertificateInstallServer: @unchecked Sendable {
        public static let shared = MITMCertificateInstallServer()

        private let queue = DispatchQueue(label: "com.origo.singbox.mitm.cert-server")
        private var listener: NWListener?
        private var stopWorkItem: DispatchWorkItem?

        private init() {}

        public func start(
            mobileConfigData: Data,
            filename: String = "OKbox-MITM-CA.mobileconfig",
            idleTimeout: TimeInterval = 30
        ) async throws -> URL {
            let safeFilename = filename.replacingOccurrences(of: "\"", with: "")
            return try await withCheckedThrowingContinuation { continuation in
                queue.async {
                    self.stopLocked()

                    let parameters = NWParameters.tcp
                    parameters.allowLocalEndpointReuse = true
                    parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)

                    let newListener: NWListener
                    do {
                        newListener = try NWListener(using: parameters)
                    } catch {
                        continuation.resume(throwing: error)
                        return
                    }

                    var resumed = false
                    self.listener = newListener

                    newListener.newConnectionHandler = { [weak self] connection in
                        self?.handleConnection(connection, data: mobileConfigData, filename: safeFilename)
                    }

                    newListener.stateUpdateHandler = { [weak self] state in
                        guard let self else { return }
                        switch state {
                        case .ready:
                            guard !resumed else { return }
                            if let port = newListener.port?.rawValue, port != 0,
                               let url = URL(string: "http://127.0.0.1:\(port)/\(safeFilename)")
                            {
                                resumed = true
                                self.scheduleStopLocked(after: idleTimeout)
                                continuation.resume(returning: url)
                            } else {
                                resumed = true
                                self.stopLocked()
                                continuation.resume(throwing: NSError(
                                    domain: "MITMCertificateInstallServer",
                                    code: -1,
                                    userInfo: [NSLocalizedDescriptionKey: "Local certificate server failed to bind an ephemeral port."]
                                ))
                            }
                        case .failed(let error):
                            guard !resumed else { return }
                            resumed = true
                            self.stopLocked()
                            continuation.resume(throwing: error)
                        case .cancelled:
                            guard !resumed else { return }
                            resumed = true
                            continuation.resume(throwing: CancellationError())
                        default:
                            break
                        }
                    }

                    newListener.start(queue: self.queue)
                }
            }
        }

        public func stop() {
            queue.async {
                self.stopLocked()
            }
        }

        private func scheduleStopLocked(after delay: TimeInterval) {
            stopWorkItem?.cancel()
            let item = DispatchWorkItem { [weak self] in
                self?.stopLocked()
            }
            stopWorkItem = item
            queue.asyncAfter(deadline: .now() + max(5, delay), execute: item)
        }

        private func stopLocked() {
            stopWorkItem?.cancel()
            stopWorkItem = nil
            listener?.stateUpdateHandler = nil
            listener?.newConnectionHandler = nil
            listener?.cancel()
            listener = nil
        }

        private func handleConnection(_ connection: NWConnection, data: Data, filename: String) {
            connection.start(queue: queue)
            connection.receive(minimumIncompleteLength: 1, maximumLength: 8192) { content, _, _, error in
                if error != nil {
                    connection.cancel()
                    return
                }

                let requestText = content.flatMap { String(data: $0, encoding: .utf8) } ?? ""
                let firstLine = requestText.components(separatedBy: "\r\n").first ?? ""
                let parts = firstLine.split(separator: " ", omittingEmptySubsequences: true)
                let method = parts.first.map(String.init)?.uppercased() ?? "GET"
                let path = parts.dropFirst().first.map(String.init) ?? "/"

                let response: Data
                if path == "/favicon.ico" {
                    let header = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    response = Data(header.utf8)
                } else {
                    let header = [
                        "HTTP/1.1 200 OK",
                        "Content-Type: application/x-apple-aspen-config",
                        "Content-Disposition: attachment; filename=\"\(filename)\"",
                        "Content-Length: \(data.count)",
                        "Cache-Control: no-store, no-cache, must-revalidate",
                        "Connection: close",
                        "",
                        "",
                    ].joined(separator: "\r\n")
                    var packet = Data(header.utf8)
                    if method != "HEAD" {
                        packet.append(data)
                    }
                    response = packet
                }

                connection.send(content: response, completion: .contentProcessed { _ in
                    connection.cancel()
                })
            }
        }
    }

    /// Thread-safe, LRU-bounded in-memory leaf certificate minter used inside `ExtensionProvider`.
    public final class DynamicCertificateAuthority: @unchecked Sendable {
        public struct LeafIdentity {
            public let leafCertDER: [UInt8]
            public let caCertDER: [UInt8]
            public let leafPrivateKeyPKCS8DER: [UInt8]
        }

        private struct CachedEntry {
            let certDER: [UInt8]
            let expiresAt: Date
        }

        private let caCertDER: [UInt8]
        private let caCommonName: String
        private let caPrivateKey: P256.Signing.PrivateKey
        private let leafPrivateKey: P256.Signing.PrivateKey
        private let leafPrivateKeyPKCS8DER: [UInt8]
        private let maxCacheSize: Int

        private let lock = NSLock()
        private var cache: [String: CachedEntry] = [:]
        private var lruOrder: [String] = []

        public init(credentials: MITMCACredentials, maxCacheSize: Int = 128) throws {
            caCertDER = [UInt8](credentials.certificateDER)
            caCommonName = credentials.commonName
            caPrivateKey = try P256.Signing.PrivateKey(rawRepresentation: credentials.privateKeyRaw)
            leafPrivateKey = try P256.Signing.PrivateKey(rawRepresentation: credentials.leafPrivateKeyRaw)
            leafPrivateKeyPKCS8DER = [UInt8](leafPrivateKey.derRepresentation)
            self.maxCacheSize = max(4, maxCacheSize)
        }

        public func clearCache() {
            lock.lock()
            cache.removeAll(keepingCapacity: false)
            lruOrder.removeAll(keepingCapacity: false)
            lock.unlock()
        }


        public func identity(for hostname: String) throws -> LeafIdentity {
            let normalized = hostname.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let now = Date()

            lock.lock()
            if let existing = cache[normalized], existing.expiresAt > now.addingTimeInterval(3600) {
                if let idx = lruOrder.firstIndex(of: normalized) {
                    lruOrder.remove(at: idx)
                    lruOrder.append(normalized)
                }
                lock.unlock()
                return LeafIdentity(
                    leafCertDER: existing.certDER,
                    caCertDER: caCertDER,
                    leafPrivateKeyPKCS8DER: leafPrivateKeyPKCS8DER
                )
            }
            lock.unlock()

            let (leafDER, notAfter) = try X509CertificateBuilder.createLeafCertificate(
                hostname: normalized,
                leafPublicKey: leafPrivateKey.publicKey,
                caCertDER: caCertDER,
                caCommonName: caCommonName,
                caPrivateKey: caPrivateKey
            )

            lock.lock()
            cache[normalized] = CachedEntry(certDER: leafDER, expiresAt: notAfter)
            if let idx = lruOrder.firstIndex(of: normalized) {
                lruOrder.remove(at: idx)
            }
            lruOrder.append(normalized)
            while lruOrder.count > maxCacheSize {
                let evicted = lruOrder.removeFirst()
                cache.removeValue(forKey: evicted)
            }
            lock.unlock()

            return LeafIdentity(
                leafCertDER: leafDER,
                caCertDER: caCertDER,
                leafPrivateKeyPKCS8DER: leafPrivateKeyPKCS8DER
            )
        }
    }
#endif
