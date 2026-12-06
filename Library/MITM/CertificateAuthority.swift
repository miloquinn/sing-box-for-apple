#if !os(tvOS)
    import CryptoKit
    import Foundation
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
        public static func ensureCredentials(commonName: String = "Origo-B MITM Root CA") throws -> MITMCACredentials {
            if let existing = loadCredentials() {
                return existing
            }
            return try regenerateCredentials(commonName: commonName)
        }

        @discardableResult
        public static func regenerateCredentials(commonName: String = "Origo-B MITM Root CA") throws -> MITMCACredentials {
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
                let testHost = "trust-check.origo-b.local"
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
            let exportURL = FilePath.cacheDirectory.appendingPathComponent("Origo-B-MITM-CA.cer")
            try FileManager.default.createDirectory(at: FilePath.cacheDirectory, withIntermediateDirectories: true)
            try creds.certificateDER.write(to: exportURL, options: .atomic)
            return exportURL
        }

        public static func exportPEMFile() throws -> URL {
            let creds = try ensureCredentials()
            let pem = X509CertificateBuilder.pemEncodeCertificate(creds.certificateDER)
            let exportURL = FilePath.cacheDirectory.appendingPathComponent("Origo-B-MITM-CA.pem")
            try FileManager.default.createDirectory(at: FilePath.cacheDirectory, withIntermediateDirectories: true)
            try Data(pem.utf8).write(to: exportURL, options: .atomic)
            return exportURL
        }

        public static func exportMobileConfigFile() throws -> URL {
            let creds = try ensureCredentials()
            let profileData = X509CertificateBuilder.generateMobileConfig(
                caCertDER: creds.certificateDER,
                displayName: creds.commonName
            )
            let exportURL = FilePath.cacheDirectory.appendingPathComponent("Origo-B-MITM-CA.mobileconfig")
            try FileManager.default.createDirectory(at: FilePath.cacheDirectory, withIntermediateDirectories: true)
            try profileData.write(to: exportURL, options: .atomic)
            return exportURL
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
            self.maxCacheSize = max(16, maxCacheSize)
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
