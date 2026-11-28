#if !os(tvOS)
    import CryptoKit
    import Foundation

    /// Minimal, zero-dependency RFC 5280 X.509 v3 DER certificate builder powered by Apple CryptoKit (P-256 ECDSA).
    /// Compliant with Apple's TLS certificate trust requirements (validity <= 398 days, EKU serverAuth, SAN extension).
    public enum X509CertificateBuilder {
        // MARK: - OIDs

        private static let oidECDSAWithSHA256: [UInt] = [1, 2, 840, 10045, 4, 3, 2]
        private static let oidECPublicKey: [UInt] = [1, 2, 840, 10045, 2, 1]
        private static let oidPrime256v1: [UInt] = [1, 2, 840, 10045, 3, 1, 7]

        private static let oidCommonName: [UInt] = [2, 5, 4, 3]
        private static let oidOrganization: [UInt] = [2, 5, 4, 10]

        private static let oidSubjectKeyIdentifier: [UInt] = [2, 5, 29, 14]
        private static let oidKeyUsage: [UInt] = [2, 5, 29, 15]
        private static let oidSubjectAltName: [UInt] = [2, 5, 29, 17]
        private static let oidBasicConstraints: [UInt] = [2, 5, 29, 19]
        private static let oidAuthorityKeyIdentifier: [UInt] = [2, 5, 29, 35]
        private static let oidExtKeyUsage: [UInt] = [2, 5, 29, 37]
        private static let oidServerAuth: [UInt] = [1, 3, 6, 1, 5, 5, 7, 3, 1]

        // MARK: - Public Builders

        public static func createRootCA(
            commonName: String = "Origo-B MITM Root CA",
            organization: String = "Origo-B",
            validityYears: Int = 10
        ) throws -> MITMCACredentials {
            let caKey = P256.Signing.PrivateKey()
            let leafKey = P256.Signing.PrivateKey()
            let now = Date()
            let notBefore = now.addingTimeInterval(-86400)
            let notAfter = now.addingTimeInterval(TimeInterval(validityYears) * 365 * 86400)

            let subject = encodeName(commonName: commonName, organization: organization)
            let spki = encodeP256SubjectPublicKeyInfo(caKey.publicKey)
            let skiBytes = keyIdentifier(for: caKey.publicKey)

            let extBasicConstraints = encodeExtension(
                oid: oidBasicConstraints,
                critical: true,
                value: encodeSequence([encodeBoolean(true)])
            )
            let extKeyUsage = encodeExtension(
                oid: oidKeyUsage,
                critical: true,
                // keyCertSign (bit 5) | cRLSign (bit 6) => 0b00000110 = 0x06, 1 unused bit
                value: encodeBitString([0x06], unusedBits: 1)
            )
            let extSKI = encodeExtension(
                oid: oidSubjectKeyIdentifier,
                critical: false,
                value: encodeOctetString(skiBytes)
            )

            let tbs = encodeTBSCertificate(
                serial: randomSerialNumber(),
                issuer: subject,
                notBefore: notBefore,
                notAfter: notAfter,
                subject: subject,
                subjectPublicKeyInfo: spki,
                extensions: [extBasicConstraints, extKeyUsage, extSKI]
            )

            let certDER = try signTBSCertificate(tbs, signingKey: caKey)
            let digest = SHA256.hash(data: certDER)
            let fingerprint = digest.map { String(format: "%02X", $0) }.joined(separator: ":")

            return MITMCACredentials(
                certificateDER: certDER,
                privateKeyRaw: caKey.rawRepresentation,
                leafPrivateKeyRaw: leafKey.rawRepresentation,
                commonName: commonName,
                fingerprintSHA256: fingerprint
            )
        }

        public static func createLeafCertificate(
            hostname: String,
            leafPublicKey: P256.Signing.PublicKey,
            caCertDER: [UInt8]? = nil,
            caCommonName: String,
            caOrganization: String = "Origo-B",
            caPrivateKey: P256.Signing.PrivateKey
        ) throws -> (certificateDER: [UInt8], notAfter: Date) {
            let cleanHost = hostname.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let now = Date()
            let notBefore = now.addingTimeInterval(-86400)
            // Apple requires leaf certificates to be valid for <= 398 days.
            let notAfter = now.addingTimeInterval(365 * 86400)

            let issuer = caCertDER.flatMap { extractSubjectDER(fromCertificateDER: $0) }
                ?? encodeName(commonName: caCommonName, organization: caOrganization)
            let subject = encodeName(commonName: cleanHost, organization: nil)
            let spki = encodeP256SubjectPublicKeyInfo(leafPublicKey)
            let caKeyID = keyIdentifier(for: caPrivateKey.publicKey)

            let extBasicConstraints = encodeExtension(
                oid: oidBasicConstraints,
                critical: true,
                value: encodeSequence([])
            )
            let extKeyUsage = encodeExtension(
                oid: oidKeyUsage,
                critical: true,
                // digitalSignature (bit 0) => 0x80, 7 unused bits
                value: encodeBitString([0x80], unusedBits: 7)
            )
            let extEKU = encodeExtension(
                oid: oidExtKeyUsage,
                critical: false,
                value: encodeSequence([encodeOID(oidServerAuth)])
            )
            let extSAN = encodeExtension(
                oid: oidSubjectAltName,
                critical: false,
                value: encodeSAN(hostname: cleanHost)
            )
            let extAKI = encodeExtension(
                oid: oidAuthorityKeyIdentifier,
                critical: false,
                value: encodeSequence([encodeTag(0x80, content: caKeyID)])
            )

            let tbs = encodeTBSCertificate(
                serial: randomSerialNumber(),
                issuer: issuer,
                notBefore: notBefore,
                notAfter: notAfter,
                subject: subject,
                subjectPublicKeyInfo: spki,
                extensions: [extBasicConstraints, extKeyUsage, extEKU, extSAN, extAKI]
            )

            let certDER = try signTBSCertificate(tbs, signingKey: caPrivateKey)
            return ([UInt8](certDER), notAfter)
        }

        public static func pemEncodeCertificate(_ der: Data) -> String {
            let b64 = der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
            return "-----BEGIN CERTIFICATE-----\n\(b64)\n-----END CERTIFICATE-----\n"
        }

        public static func generateMobileConfig(caCertDER: Data, displayName: String) -> Data {
            let certBase64 = caCertDER.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
            let rootUUID = UUID().uuidString.uppercased()
            let certUUID = UUID().uuidString.uppercased()
            let escapedName = xmlEscape(displayName)

            let xml = """
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0">
            <dict>
                <key>PayloadContent</key>
                <array>
                    <dict>
                        <key>PayloadCertificateFileName</key>
                        <string>origo-b-mitm-ca.cer</string>
                        <key>PayloadContent</key>
                        <data>
            \(certBase64)
                        </data>
                        <key>PayloadDescription</key>
                        <string>Root CA certificate for local HTTPS MITM ad-blocking in Origo-B.</string>
                        <key>PayloadDisplayName</key>
                        <string>\(escapedName)</string>
                        <key>PayloadIdentifier</key>
                        <string>com.origo.singbox.mitm.ca.\(certUUID)</string>
                        <key>PayloadType</key>
                        <string>com.apple.security.root</string>
                        <key>PayloadUUID</key>
                        <string>\(certUUID)</string>
                        <key>PayloadVersion</key>
                        <integer>1</integer>
                    </dict>
                </array>
                <key>PayloadDescription</key>
                <string>Installs the locally generated Origo-B MITM Root CA. After installing, enable full trust in Settings &gt; General &gt; About &gt; Certificate Trust Settings.</string>
                <key>PayloadDisplayName</key>
                <string>\(escapedName)</string>
                <key>PayloadIdentifier</key>
                <string>com.origo.singbox.mitm.profile.\(rootUUID)</string>
                <key>PayloadRemovalDisallowed</key>
                <false/>
                <key>PayloadType</key>
                <string>Configuration</string>
                <key>PayloadUUID</key>
                <string>\(rootUUID)</string>
                <key>PayloadVersion</key>
                <integer>1</integer>
            </dict>
            </plist>
            """
            return Data(xml.utf8)
        }

        // MARK: - TBS & Signing

        private static func encodeTBSCertificate(
            serial: [UInt8],
            issuer: [UInt8],
            notBefore: Date,
            notAfter: Date,
            subject: [UInt8],
            subjectPublicKeyInfo: [UInt8],
            extensions: [[UInt8]]
        ) -> [UInt8] {
            let version = encodeExplicitTag(0, content: encodeInteger([0x02])) // v3
            let serialEncoded = encodeInteger(serial)
            let sigAlg = encodeSequence([encodeOID(oidECDSAWithSHA256)])
            let validity = encodeSequence([encodeTime(notBefore), encodeTime(notAfter)])
            let extSeq = encodeExplicitTag(3, content: encodeSequence(extensions))

            return encodeSequence([
                version,
                serialEncoded,
                sigAlg,
                issuer,
                validity,
                subject,
                subjectPublicKeyInfo,
                extSeq,
            ])
        }

        private static func signTBSCertificate(_ tbs: [UInt8], signingKey: P256.Signing.PrivateKey) throws -> Data {
            let signature = try signingKey.signature(for: Data(tbs))
            let sigAlg = encodeSequence([encodeOID(oidECDSAWithSHA256)])
            let sigBitString = encodeBitString([UInt8](signature.derRepresentation), unusedBits: 0)
            let fullCert = encodeSequence([tbs, sigAlg, sigBitString])
            return Data(fullCert)
        }

        private static func keyIdentifier(for publicKey: P256.Signing.PublicKey) -> [UInt8] {
            let digest = SHA256.hash(data: publicKey.x963Representation)
            return Array(digest.prefix(20))
        }

        private static func randomSerialNumber() -> [UInt8] {
            var bytes = [UInt8](repeating: 0, count: 16)
            for i in 0 ..< bytes.count {
                bytes[i] = UInt8.random(in: 0 ... 255)
            }
            // Ensure strictly positive non-zero MSB
            bytes[0] = (bytes[0] & 0x7F) | 0x01
            return bytes
        }

        private static func encodeName(commonName: String, organization: String?) -> [UInt8] {
            var rdns: [[UInt8]] = []
            if let org = organization, !org.isEmpty {
                let attr = encodeSequence([encodeOID(oidOrganization), encodeUTF8String(org)])
                rdns.append(encodeSet([attr]))
            }
            let cnAttr = encodeSequence([encodeOID(oidCommonName), encodeUTF8String(commonName)])
            rdns.append(encodeSet([cnAttr]))
            return encodeSequence(rdns)
        }

        private static func encodeP256SubjectPublicKeyInfo(_ publicKey: P256.Signing.PublicKey) -> [UInt8] {
            let algID = encodeSequence([encodeOID(oidECPublicKey), encodeOID(oidPrime256v1)])
            let keyBits = encodeBitString([UInt8](publicKey.x963Representation), unusedBits: 0)
            return encodeSequence([algID, keyBits])
        }

        private static func encodeExtension(oid: [UInt], critical: Bool, value: [UInt8]) -> [UInt8] {
            var items: [[UInt8]] = [encodeOID(oid)]
            if critical {
                items.append(encodeBoolean(true))
            }
            items.append(encodeOctetString(value))
            return encodeSequence(items)
        }

        private static func encodeSAN(hostname: String) -> [UInt8] {
            if let ipBytes = parseIPAddressBytes(hostname) {
                // GeneralName [7] iPAddress IMPLICIT OCTET STRING
                return encodeSequence([encodeTag(0x87, content: ipBytes)])
            }
            // GeneralName [2] dNSName IMPLICIT IA5String
            var names: [[UInt8]] = [encodeTag(0x82, content: [UInt8](hostname.utf8))]
            if hostname.hasPrefix("*.") {
                let apex = String(hostname.dropFirst(2))
                if !apex.isEmpty {
                    names.append(encodeTag(0x82, content: [UInt8](apex.utf8)))
                }
            }
            return encodeSequence(names)
        }

        private static func parseIPAddressBytes(_ host: String) -> [UInt8]? {
            var addr4 = in_addr()
            if host.withCString({ inet_pton(AF_INET, $0, &addr4) }) == 1 {
                return withUnsafeBytes(of: addr4) { Array($0) }
            }
            var addr6 = in6_addr()
            let stripped = host.hasPrefix("[") && host.hasSuffix("]")
                ? String(host.dropFirst().dropLast())
                : host
            if stripped.withCString({ inet_pton(AF_INET6, $0, &addr6) }) == 1 {
                return withUnsafeBytes(of: addr6) { Array($0) }
            }
            return nil
        }

        // MARK: - X.509 DER Subject Extraction

        /// Extracts the exact ASN.1 DER `subject` Name TLV from a DER-encoded X.509 certificate
        /// so minted leaf certificates always have a byte-identical `issuer` DN matching the CA.
        public static func extractSubjectDER(fromCertificateDER certDER: [UInt8]) -> [UInt8]? {
            guard let (_, certBodyStart, certBodyEnd) = readASN1TLV(in: certDER, at: 0),
                  let (_, tbsBodyStart, tbsBodyEnd) = readASN1TLV(in: certDER, at: certBodyStart),
                  tbsBodyEnd <= certBodyEnd
            else {
                return nil
            }

            var cursor = tbsBodyStart
            // Optional [0] EXPLICIT version
            if cursor < tbsBodyEnd, certDER[cursor] == 0xA0 {
                guard let (_, _, next) = readASN1TLV(in: certDER, at: cursor) else { return nil }
                cursor = next
            }
            // Skip serialNumber, signature, issuer, validity (4 mandatory fields)
            for _ in 0 ..< 4 {
                guard cursor < tbsBodyEnd, let (_, _, next) = readASN1TLV(in: certDER, at: cursor) else {
                    return nil
                }
                cursor = next
            }
            // Field 5: subject Name TLV
            guard cursor < tbsBodyEnd, let (tag, _, subjectEnd) = readASN1TLV(in: certDER, at: cursor), tag == 0x30 else {
                return nil
            }
            return Array(certDER[cursor ..< subjectEnd])
        }

        private static func readASN1TLV(in bytes: [UInt8], at offset: Int) -> (tag: UInt8, valueStart: Int, end: Int)? {
            guard offset + 2 <= bytes.count else { return nil }
            let tag = bytes[offset]
            let lenByte = bytes[offset + 1]
            let valueStart: Int
            let length: Int

            if (lenByte & 0x80) == 0 {
                length = Int(lenByte)
                valueStart = offset + 2
            } else {
                let numOctets = Int(lenByte & 0x7F)
                guard numOctets > 0, numOctets <= 4, offset + 2 + numOctets <= bytes.count else { return nil }
                var acc = 0
                for i in 0 ..< numOctets {
                    acc = (acc << 8) | Int(bytes[offset + 2 + i])
                }
                length = acc
                valueStart = offset + 2 + numOctets
            }

            let end = valueStart + length
            guard end <= bytes.count else { return nil }
            return (tag, valueStart, end)
        }

        // MARK: - Low-Level ASN.1 DER Primitives

        private static func encodeLength(_ length: Int) -> [UInt8] {
            if length < 0x80 {
                return [UInt8(length)]
            }
            var temp = length
            var bytes: [UInt8] = []
            while temp > 0 {
                bytes.insert(UInt8(temp & 0xFF), at: 0)
                temp >>= 8
            }
            return [0x80 | UInt8(bytes.count)] + bytes
        }

        private static func encodeTag(_ tag: UInt8, content: [UInt8]) -> [UInt8] {
            [tag] + encodeLength(content.count) + content
        }

        private static func encodeExplicitTag(_ number: UInt8, content: [UInt8]) -> [UInt8] {
            encodeTag(0xA0 | number, content: content)
        }

        private static func encodeSequence(_ elements: [[UInt8]]) -> [UInt8] {
            let body = elements.reduce(into: [UInt8]()) { $0.append(contentsOf: $1) }
            return encodeTag(0x30, content: body)
        }

        private static func encodeSet(_ elements: [[UInt8]]) -> [UInt8] {
            let body = elements.reduce(into: [UInt8]()) { $0.append(contentsOf: $1) }
            return encodeTag(0x31, content: body)
        }

        private static func encodeBoolean(_ value: Bool) -> [UInt8] {
            encodeTag(0x01, content: [value ? 0xFF : 0x00])
        }

        private static func encodeInteger(_ rawBytes: [UInt8]) -> [UInt8] {
            var bytes = rawBytes
            while bytes.count > 1 && bytes[0] == 0x00 && (bytes[1] & 0x80) == 0 {
                bytes.removeFirst()
            }
            if let first = bytes.first, (first & 0x80) != 0 {
                bytes.insert(0x00, at: 0)
            }
            if bytes.isEmpty {
                bytes = [0x00]
            }
            return encodeTag(0x02, content: bytes)
        }

        private static func encodeBitString(_ bytes: [UInt8], unusedBits: UInt8) -> [UInt8] {
            encodeTag(0x03, content: [unusedBits] + bytes)
        }

        private static func encodeOctetString(_ bytes: [UInt8]) -> [UInt8] {
            encodeTag(0x04, content: bytes)
        }

        private static func encodeUTF8String(_ string: String) -> [UInt8] {
            encodeTag(0x0C, content: [UInt8](string.utf8))
        }

        private static func encodeOID(_ components: [UInt]) -> [UInt8] {
            guard components.count >= 2 else { return encodeTag(0x06, content: []) }
            var body: [UInt8] = [UInt8(components[0] * 40 + components[1])]
            for comp in components.dropFirst(2) {
                if comp == 0 {
                    body.append(0)
                } else {
                    var stack: [UInt8] = []
                    var v = comp
                    while v > 0 {
                        stack.append(UInt8(v & 0x7F))
                        v >>= 7
                    }
                    for i in stride(from: stack.count - 1, through: 0, by: -1) {
                        let byte = i == 0 ? stack[i] : (stack[i] | 0x80)
                        body.append(byte)
                    }
                }
            }
            return encodeTag(0x06, content: body)
        }

        private static func encodeTime(_ date: Date) -> [UInt8] {
            var calendar = Calendar(identifier: .gregorian)
            calendar.timeZone = TimeZone(secondsFromGMT: 0)!
            let comps = calendar.dateComponents([.year, .month, .day, .hour, .minute, .second], from: date)
            let year = comps.year ?? 2026
            let month = comps.month ?? 1
            let day = comps.day ?? 1
            let hour = comps.hour ?? 0
            let minute = comps.minute ?? 0
            let second = comps.second ?? 0

            // RFC 5280: UTCTime for 1950..2049, GeneralizedTime for >= 2050
            if year >= 1950 && year <= 2049 {
                let str = String(format: "%02d%02d%02d%02d%02d%02dZ", year % 100, month, day, hour, minute, second)
                return encodeTag(0x17, content: [UInt8](str.utf8))
            } else {
                let str = String(format: "%04d%02d%02d%02d%02d%02dZ", year, month, day, hour, minute, second)
                return encodeTag(0x18, content: [UInt8](str.utf8))
            }
        }

        private static func xmlEscape(_ str: String) -> String {
            str.replacingOccurrences(of: "&", with: "&amp;")
                .replacingOccurrences(of: "<", with: "&lt;")
                .replacingOccurrences(of: ">", with: "&gt;")
                .replacingOccurrences(of: "\"", with: "&quot;")
                .replacingOccurrences(of: "'", with: "&apos;")
        }
    }
#endif
