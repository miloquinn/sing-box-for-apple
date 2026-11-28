#if !os(tvOS)
    import Compression
    import Foundation

    /// Lightweight HTTP Content-Encoding decompressor supporting `gzip`, `deflate`, and `br` (Brotli)
    /// using Apple's native `Compression` framework with strict output-size protection against zip bombs.
    public enum HTTPCompression {
        public static func decompress(
            _ data: Data,
            contentEncoding: String?,
            maxOutputBytes: Int
        ) -> Data? {
            guard !data.isEmpty else { return data }
            guard let encoding = contentEncoding?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
                  !encoding.isEmpty,
                  encoding != "identity"
            else {
                return data
            }

            if encoding.contains("gzip") || encoding.contains("x-gzip") {
                return decompressGzip(data, maxOutputBytes: maxOutputBytes)
            }
            if encoding.contains("br") {
                return decompressStream(data, algorithm: COMPRESSION_BROTLI, maxOutputBytes: maxOutputBytes)
            }
            if encoding.contains("deflate") {
                // RFC 1950 zlib-wrapped deflate has a 2-byte header (0x78 ...)
                if data.count > 2, data[data.startIndex] == 0x78 {
                    if let decompressed = decompressStream(data.dropFirst(2), algorithm: COMPRESSION_ZLIB, maxOutputBytes: maxOutputBytes) {
                        return decompressed
                    }
                }
                return decompressStream(data, algorithm: COMPRESSION_ZLIB, maxOutputBytes: maxOutputBytes)
            }
            return nil
        }

        /// Parses RFC 1952 gzip header and feeds the raw deflate stream to `COMPRESSION_ZLIB`.
        private static func decompressGzip(_ data: Data, maxOutputBytes: Int) -> Data? {
            let bytes = [UInt8](data)
            guard bytes.count >= 18, bytes[0] == 0x1F, bytes[1] == 0x8B, bytes[2] == 0x08 else {
                return nil
            }
            let flags = bytes[3]
            var offset = 10

            // FEXTRA
            if (flags & 0x04) != 0 {
                guard offset + 2 <= bytes.count else { return nil }
                let xlen = Int(bytes[offset]) | (Int(bytes[offset + 1]) << 8)
                offset += 2 + xlen
            }
            // FNAME (null-terminated)
            if (flags & 0x08) != 0 {
                while offset < bytes.count && bytes[offset] != 0 {
                    offset += 1
                }
                offset += 1
            }
            // FCOMMENT (null-terminated)
            if (flags & 0x10) != 0 {
                while offset < bytes.count && bytes[offset] != 0 {
                    offset += 1
                }
                offset += 1
            }
            // FHCRC
            if (flags & 0x02) != 0 {
                offset += 2
            }

            guard offset < bytes.count - 8 else { return nil }
            let deflateSlice = data.subdata(in: offset ..< (bytes.count - 8))
            return decompressStream(deflateSlice, algorithm: COMPRESSION_ZLIB, maxOutputBytes: maxOutputBytes)
        }

        private static func decompressStream(
            _ input: Data,
            algorithm: compression_algorithm,
            maxOutputBytes: Int
        ) -> Data? {
            guard !input.isEmpty else { return Data() }

            var stream = compression_stream(
                dst_ptr: UnsafeMutablePointer<UInt8>.allocate(capacity: 1),
                dst_size: 0,
                src_ptr: UnsafePointer<UInt8>(bitPattern: 1)!,
                src_size: 0,
                state: nil
            )
            let dummyDst = stream.dst_ptr
            defer { dummyDst.deallocate() }

            let initStatus = compression_stream_init(&stream, COMPRESSION_STREAM_DECODE, algorithm)
            guard initStatus == COMPRESSION_STATUS_OK else { return nil }
            defer { compression_stream_destroy(&stream) }

            let chunkSize = 16 * 1024
            let outBuf = UnsafeMutablePointer<UInt8>.allocate(capacity: chunkSize)
            defer { outBuf.deallocate() }

            var output = Data()

            let success = input.withUnsafeBytes { rawBuffer -> Bool in
                guard let baseAddress = rawBuffer.bindMemory(to: UInt8.self).baseAddress else {
                    return false
                }
                stream.src_ptr = baseAddress
                stream.src_size = rawBuffer.count

                while true {
                    stream.dst_ptr = outBuf
                    stream.dst_size = chunkSize
                    let status = compression_stream_process(&stream, Int32(COMPRESSION_STREAM_FINALIZE.rawValue))
                    let produced = chunkSize - stream.dst_size
                    if produced > 0 {
                        if output.count + produced > maxOutputBytes {
                            return false
                        }
                        output.append(outBuf, count: produced)
                    }
                    switch status {
                    case COMPRESSION_STATUS_OK:
                        if produced == 0 && stream.src_size == 0 {
                            return true
                        }
                    case COMPRESSION_STATUS_END:
                        return true
                    default:
                        return false
                    }
                }
            }

            return success ? output : nil
        }
    }
#endif
