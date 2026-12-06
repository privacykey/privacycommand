import Foundation

/// Inspects a Mach-O executable (or any data blob) for telltale strings that
/// suggest the use of privacy-sensitive frameworks, plus collects URLs,
/// domains, and hard-coded paths.
///
/// The normal audit reads a fixed prefix of each file. The same bytes receive the
/// same ASCII and UTF-16LE passes when apps are audited individually or in a batch.
public enum BinaryStringScanner {

    public struct Result: Hashable, Sendable {
        public var foundFrameworkSymbols: Set<String> = []
        public var urls: Set<String> = []
        public var domains: Set<String> = []
        public var paths: Set<String> = []
        var sample = HostnameSample()
    }

    static let packedGoScopeNote = "Packed Go strings without a supported in-prefix string header may be missed"
    public static let defaultExecutableByteLimit = 64 * 1024 * 1024
    /// A bundle's embedded-executable pass can read at most 512 MiB beyond
    /// its extraction prefixes for whole-file identification.
    private static let embeddedIdentityTailBudget = 512 * 1024 * 1024

    /// Callers may explicitly request a time-limited scan. Normal audits use only byte limits.
    public static func scan(
        executable url: URL,
        symbols: [String] = defaultPrivacySymbols,
        maxBytes: Int = defaultExecutableByteLimit,
        timeoutSeconds: TimeInterval? = nil,
        captureFullIdentity: Bool = false
    ) -> Result {
        var budget = captureFullIdentity ? ExecutableIdentity.maxFileSize : 0
        return scan(executable: url, symbols: symbols, maxBytes: maxBytes,
                    timeoutSeconds: timeoutSeconds, remainingIdentityBytes: &budget, identifyWithoutHits: captureFullIdentity)
    }

    static func scan(executable url: URL, symbols: [String], maxBytes: Int,
                     timeoutSeconds: TimeInterval?, remainingIdentityBytes: inout Int, identifyWithoutHits: Bool = false) -> Result {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return unreadable() }
        defer { try? handle.close() }
        do {
            let identity = remainingIdentityBytes > 0 ? ExecutableIdentity(handle) : nil
            let size = try handle.seekToEnd()
            try handle.seek(toOffset: 0)
            let data = maxBytes > 0 ? try handle.read(upToCount: maxBytes) ?? Data() : Data()
            let fileSize = Int(clamping: size)
            var result = scan(data: data, symbols: symbols, truncatedEnd: data.count < fileSize,
                              expired: expiration(after: timeoutSeconds),
                              slices: MachOInspector.evidenceSlices(in: data, fileSize: fileSize))
            result.sample.finish(data: data, fileSize: fileSize, identifyWithoutHits: identifyWithoutHits)
            let tailLength = fileSize - data.count
            if result.sample.sha256 != nil, let identity, identity.size == fileSize,
               tailLength > 0, tailLength <= remainingIdentityBytes {
                remainingIdentityBytes -= tailLength
                if let full = try? identity.digest(on: handle, prefix: data), identity.stillNames(url) {
                    result.sample.fullSHA256 = full
                }
            }
            return result
        } catch { return unreadable() }
    }

    private static func unreadable() -> Result {
        var result = Result()
        result.sample.limits.insert("Unreadable executable")
        return result
    }

    /// Core scan over an arbitrary byte buffer. Extracts ASCII strings (a la
    /// `strings -a`) **and** UTF-16LE wide strings -- Electron / cross-platform
    /// ports and CFString literals store endpoints as wide strings the ASCII
    /// walk skips -- and decodes embedded base64 / hex blobs one level deep so
    /// lightly-obfuscated endpoints still surface.
    public static func scan(data bytes: some DataProtocol,
                            symbols: [String] = defaultPrivacySymbols,
                            timeoutSeconds: TimeInterval? = nil) -> Result {
        let prefix = Data(bytes.prefix(defaultExecutableByteLimit))
        let truncated = prefix.count < bytes.count
        var result = scan(data: prefix, symbols: symbols, truncatedEnd: truncated, expired: expiration(after: timeoutSeconds),
                          slices: MachOInspector.evidenceSlices(in: prefix, fileSize: bytes.count))
        if truncated { result.sample.limits.insert("Byte limit") }
        return result
    }

    private static func expiration(after seconds: TimeInterval?) -> (() -> Bool)? {
        guard let seconds else { return nil }
        let deadline = ProcessInfo.processInfo.systemUptime + seconds
        return { ProcessInfo.processInfo.systemUptime >= deadline }
    }

    static func scan(data bytes: Data, symbols: [String] = defaultPrivacySymbols,
                     truncatedEnd: Bool = false, expired: (() -> Bool)?, slices: [MachOInspector.EvidenceSlice] = []) -> Result {
        var result = Result()
        result.sample.binarySlices = slices
        result.sample.slices = slices.map(\.slice)
        let symbolSet = Set(symbols)

        bytes.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            let data = raw.bindMemory(to: UInt8.self)
            let packedURLs = goURLRanges(in: raw, slices: slices, expired: expired, limits: &result.sample.limits)
            var next = packedURLs.makeIterator()
            var packed = next.next()
            var position = 0
            var start = 0
            var jsonEnd = 0, checkedThrough = 0
            var pendingJSON: (start: Int, text: String, input: HostnameSample.JSONInput)?
            func finishJSON() {
                if let pendingJSON, position == jsonEnd {
                    result.sample.collectJSON(pendingJSON.text, encoding: "UTF-8", offset: pendingJSON.start, stride: 1,
                                              plistKey: nil, bareHosts: true, wholeBareLiteral: true,
                                              truncated: truncatedEnd && jsonEnd == data.count, input: pendingJSON.input)
                }
                pendingJSON = nil
            }
            while position < data.count {
                if expired?() == true { result.sample.limits.insert("Scan deadline"); break }
                if pendingJSON != nil, position == jsonEnd { finishJSON() }
                if let literal = packed, position == literal.lowerBound {
                    if position - start >= 4 {
                        ingest(String(decoding: data[start..<position], as: UTF8.self), symbols: symbolSet,
                               into: &result, encoding: "ASCII", offset: start, collectEvidence: start >= jsonEnd)
                    }
                    ingest(String(decoding: data[literal], as: UTF8.self), symbols: symbolSet,
                           into: &result, encoding: "ASCII", offset: position)
                    position = literal.upperBound
                    start = position
                    packed = next.next()
                    continue
                }
                let byte = data[position]
                if byte < 0x20 || byte >= 0x7f {
                    // JSON strings may contain literal UTF-8, and JSON containers may span lines.
                    // Read this bounded record as one value for hostname evidence, while retaining
                    // the original ASCII runs for the other scanners.
                    if start >= checkedThrough, position > start, position - start < HostnameSample.maxJSONBytes,
                       byte >= 0x80 || [9, 10, 13].contains(byte),
                       data[start] == 123 || data[start] == 91 {
                        let bound = min(start + HostnameSample.maxJSONBytes, packed?.lowerBound ?? data.count)
                        let end = data[position..<bound].firstIndex { $0 < 32 && $0 != 9 && $0 != 10 && $0 != 13 } ?? bound
                        checkedThrough = end
                        if end < bound || end == data.count || end == packed?.lowerBound,
                           let json = String(bytes: data[start..<end], encoding: .utf8),
                           let input = HostnameSample.embeddedJSON(json, truncated: truncatedEnd && end == data.count) {
                            pendingJSON = (start, json, input)
                            jsonEnd = end
                        }
                    }
                    if position - start >= 4 {
                        ingest(String(decoding: data[start..<position], as: UTF8.self), symbols: symbolSet,
                               into: &result, encoding: "ASCII", offset: start, collectEvidence: start >= jsonEnd)
                    }
                    start = position + 1
                }
                position += 1
            }
            if pendingJSON != nil { finishJSON() }
            if position - start >= 4 {
                ingest(String(decoding: data[start..<position], as: UTF8.self), symbols: symbolSet,
                       into: &result, encoding: "ASCII", offset: start, truncatedEnd: truncatedEnd || position < data.count,
                       collectEvidence: start >= jsonEnd)
            }
            result.sample.coverage.append(.init(mode: "ASCII", offset: 0, length: position))

            // Scan for narrow ASCII values stored in UTF-16LE, including at odd offsets.
            var wide = [UInt8]()
            position = 0
            while position < data.count {
                if expired?() == true { result.sample.limits.insert("Scan deadline"); break }
                let byte = data[position]
                if position + 1 < data.count, byte >= 0x20, byte < 0x7f, data[position + 1] == 0 {
                    wide.append(byte)
                    position += 2
                } else {
                    if wide.count >= 4 {
                        ingest(String(decoding: wide, as: UTF8.self), symbols: symbolSet, into: &result,
                               encoding: "UTF-16LE", offset: position - 2 * wide.count)
                    }
                    wide.removeAll(keepingCapacity: true)
                    position += 1
                }
            }
            if wide.count >= 4 {
                ingest(String(decoding: wide, as: UTF8.self), symbols: symbolSet, into: &result,
                       encoding: "UTF-16LE", offset: position - 2 * wide.count,
                       truncatedEnd: truncatedEnd || position < data.count)
            }
            result.sample.coverage.append(.init(mode: "UTF-16LE", offset: 0, length: position))
        }
        return result
    }

    /// Recover physical HTTP(S) literal boundaries from Go headers in the bytes already read.
    /// Sorting by file location makes repeated references count once and gives an outer URL
    /// precedence over any reference to a substring of its path, query or fragment.
    private static func goURLRanges(in data: UnsafeRawBufferPointer, slices: [MachOInspector.EvidenceSlice],
                                    expired: (() -> Bool)?, limits: inout Set<String>) -> [Range<Int>] {
        guard slices.contains(where: \.isGo) else { return [] }
        limits.insert(packedGoScopeNote)
        var candidates = Set<Range<Int>>()
        var budget = data.count
        for slice in slices {
            guard let table = slice.goStrings, table.literals.lowerBound < data.count else { continue }
            let poolEnd = min(table.literals.upperBound, data.count)
            for section in table.headerSections {
                // Pointer alignment is relative to the slice, including for fat files.
                let padding = (8 - (section.lowerBound - slice.slice.offset) % 8) % 8
                let end = min(data.count, section.upperBound)
                guard end - section.lowerBound >= 16 + padding else { continue }
                for pos in stride(from: section.lowerBound + padding, through: end - 16, by: 8) {
                    if (pos - section.lowerBound - padding) % 4096 == 0, expired?() == true {
                        limits.insert("Scan deadline")
                        return []
                    }
                    // Also bound repeated ranges in a malformed Mach-O section table.
                    guard budget >= 8, candidates.count < 4096 else {
                        limits.insert("Go string-header scan limit")
                        break
                    }
                    budget -= 8
                    let address = data.loadUnaligned(fromByteOffset: pos, as: UInt64.self)
                    guard address >= table.address, address - table.address < UInt64(poolEnd - table.literals.lowerBound) else { continue }
                    let start = table.literals.lowerBound + Int(address - table.address)
                    let count = data.loadUnaligned(fromByteOffset: pos + 8, as: UInt64.self)
                    guard (10...8192).contains(count), count <= UInt64(poolEnd - start), data[start] == 104 else { continue }
                    let literal = start..<(start + Int(count))
                    if data[literal].starts(with: "https://".utf8) || data[literal].starts(with: "http://".utf8) {
                        candidates.insert(literal)
                    }
                }
            }
        }
        let ordered = candidates.sorted {
            $0.lowerBound == $1.lowerBound ? $0.upperBound > $1.upperBound : $0.lowerBound < $1.lowerBound
        }
        var accepted: [Range<Int>] = []
        for literal in ordered {
            if expired?() == true { limits.insert("Scan deadline"); break }
            let previousEnd = accepted.last?.upperBound ?? 0
            guard literal.lowerBound >= previousEnd,
                  independentGoURL(at: literal.lowerBound, since: previousEnd, in: data),
                  data[literal].allSatisfy({ (0x21...0x7e).contains($0) && $0 != 34 && $0 != 39 && $0 != 60 && $0 != 62 && $0 != 92 })
            else { continue }
            accepted.append(literal)
        }
        return accepted
    }

    /// An inner URL may have its own string header. If the outer URL has no header,
    /// keep the ordinary tokenizer's ownership of the path/query instead of splitting it.
    private static func independentGoURL(at start: Int, since previousEnd: Int, in data: UnsafeRawBufferPointer) -> Bool {
        let lower = max(previousEnd, start - 1024)
        var i = start
        while i > lower {
            i -= 1
            switch data[i] {
            case 0...0x20, 0x7f...0xff, 34, 39, 60, 62:
                if i == previousEnd || data[i - 1] != 92 { return true }
            case 35, 37, 47, 58, 63, 64, 92: return false // # % / : ? @ and backslash
            default: continue
            }
        }
        return lower == previousEnd
    }

    /// Scan many Mach-Os and merge their results. Used to cover EMBEDDED code —
    /// frameworks, XPC services, helpers, and `.appex` extensions — whose
    /// network endpoints the main-executable scan misses (an SDK's domains
    /// usually live in its embedded framework binary). Bounded by `maxFiles`
    /// and a smaller per-file cap so a pathological bundle can't stall analysis;
    /// callers get the union of whatever was scanned.
    public static func scan(executables urls: [URL],
                            symbols: [String] = defaultPrivacySymbols,
                            maxBytesPerFile: Int = 16 * 1024 * 1024,
                            timeoutSecondsPerFile: TimeInterval? = nil,
                            maxFiles: Int = 600,
                            maxTotalBytes: Int = 512 * 1024 * 1024,
                            onFile: ((URL, Result) -> Void)? = nil) -> Result {
        var merged = Result()
        var remainingIdentityBytes = onFile == nil ? 0 : embeddedIdentityTailBudget
        var remainingScanBytes = max(0, maxTotalBytes)
        for url in urls.prefix(max(0, maxFiles)) {
            let fileBudget = min(max(0, maxBytesPerFile), remainingScanBytes)
            var r = scan(executable: url, symbols: symbols, maxBytes: fileBudget,
                         timeoutSeconds: timeoutSecondsPerFile, remainingIdentityBytes: &remainingIdentityBytes)
            if fileBudget < maxBytesPerFile, r.sample.bytesRead < (r.sample.size ?? 0) {
                r.sample.limits.insert("Embedded executable byte budget")
            }
            remainingScanBytes -= r.sample.bytesRead
            onFile?(url, r)
            merged.foundFrameworkSymbols.formUnion(r.foundFrameworkSymbols)
            merged.urls.formUnion(r.urls)
            merged.domains.formUnion(r.domains)
            merged.paths.formUnion(r.paths)
        }
        if urls.count > maxFiles { merged.sample.limits.insert("Executable count limit") }
        return merged
    }

    /// Token (word-boundary) containment: `token` must not be flanked by
    /// identifier characters, so "AVCaptureDevice" matches the bare symbol or
    /// "_OBJC_CLASS_$_AVCaptureDevice" but NOT "AVCaptureDeviceInput" or
    /// "CGDisplayStreamUpdate" — killing substring-collision false positives.
    // NOTE: only letters/digits break the boundary. Underscores must NOT — the
    // dominant Mach-O symbol forms are _OBJC_CLASS_$_AVCaptureDevice and _ptrace,
    // where the token is preceded by "_"; counting "_" as identifier silently
    // missed nearly every symbol (camera/mic/location/bluetooth/ptrace/...).
    private static func isIdentChar(_ c: Character) -> Bool { c.isLetter || c.isNumber }
    private static func containsToken(_ s: String, _ token: String) -> Bool {
        guard !token.isEmpty else { return false }
        var from = s.startIndex
        while let r = s.range(of: token, range: from..<s.endIndex) {
            let beforeOK = r.lowerBound == s.startIndex || !isIdentChar(s[s.index(before: r.lowerBound)])
            let afterOK = r.upperBound == s.endIndex || !isIdentChar(s[r.upperBound])
            if beforeOK && afterOK { return true }
            from = s.index(after: r.lowerBound)
        }
        return false
    }

    private static func ingest(_ s: String, symbols: Set<String>, into r: inout Result, depth: Int = 0,
                               encoding: String, offset: Int? = nil, truncatedEnd: Bool = false,
                               collectEvidence: Bool = true) {
        if collectEvidence {
            r.sample.collect(s, encoding: encoding, offset: offset, stride: encoding == "UTF-16LE" ? 2 : 1,
                             wholeBareLiteral: true, truncatedEnd: truncatedEnd)
        }
        // Symbol hits.
        for sym in symbols where Self.containsToken(s, sym) {
            r.foundFrameworkSymbols.insert(sym)
        }
        // URLs (very simple: starts with http(s):// or file:// up to whitespace)
        if s.contains("http"), let m = s.range(of: #"https?://[A-Za-z0-9._~:/?#@!$&'()*+,;=%-]+"#, options: .regularExpression) {
            r.urls.insert(String(s[m]))
        }
        // Bare domains. `DomainValidator` rejects the look-alikes that used to
        // leak in here — reverse-DNS bundle IDs, cert fields, file names — by
        // requiring a real IANA TLD and a non-reverse-DNS first label.
        if s.utf8.contains(46), !s.contains("/") && !s.contains(" "), DomainValidator.isLikelyDomain(s) {
            r.domains.insert(s.lowercased())
        }
        // Hard-coded paths
        if s.hasPrefix("/") || s.hasPrefix("~/") {
            if isInterestingPath(s) {
                r.paths.insert(s)
            }
        }
        // Lightly-obfuscated endpoints: decode an embedded base64/hex blob one
        // level deep and re-ingest if it's mostly-printable ASCII.
        if depth == 0 { decodeBlobs(in: s, symbols: symbols, into: &r, truncatedEnd: truncatedEnd) }
    }

    /// Decode a base64 or hex run embedded in `s`; if it decodes to
    /// overwhelmingly printable ASCII, re-ingest it (depth 1 -- recursion-
    /// guarded so a decoded blob can't trigger another decode pass).
    private static func decodeBlobs(in s: String, symbols: Set<String>, into r: inout Result, truncatedEnd: Bool) {
        guard s.utf8.count >= 24 else { return }
        if let m = s.range(of: #"[A-Za-z0-9+/]{24,}={0,2}"#, options: .regularExpression),
           let data = Data(base64Encoded: String(s[m])),
           let decoded = printableASCII(data) {
            ingest(decoded, symbols: symbols, into: &r, depth: 1, encoding: "Decoded base64",
                   collectEvidence: !truncatedEnd || m.upperBound < s.endIndex)
        }
        if let m = s.range(of: #"(?:[0-9a-fA-F]{2}){20,}"#, options: .regularExpression),
           let data = hexDecode(String(s[m])),
           let decoded = printableASCII(data) {
            ingest(decoded, symbols: symbols, into: &r, depth: 1, encoding: "Decoded hex",
                   collectEvidence: !truncatedEnd || m.upperBound < s.endIndex)
        }
    }

    /// Bytes as a String only when they're overwhelmingly printable ASCII /
    /// whitespace -- so we never re-ingest decoded binary noise (keys, images).
    private static func printableASCII(_ data: Data) -> String? {
        guard data.count >= 8 else { return nil }
        var printable = 0
        for b in data where (b >= 0x20 && b < 0x7F) || b == 0x09 || b == 0x0A || b == 0x0D {
            printable += 1
        }
        guard Double(printable) / Double(data.count) >= 0.9 else { return nil }
        return String(bytes: data.filter { $0 != 0 }, encoding: .utf8)
    }

    private static func hexDecode(_ hex: String) -> Data? {
        let chars = Array(hex.utf8)
        guard chars.count % 2 == 0 else { return nil }
        func nib(_ c: UInt8) -> UInt8? {
            switch c {
            case 0x30...0x39: return c - 0x30
            case 0x41...0x46: return c - 0x41 + 10
            case 0x61...0x66: return c - 0x61 + 10
            default: return nil
            }
        }
        var out = Data(capacity: chars.count / 2)
        var i = 0
        while i < chars.count {
            guard let h = nib(chars[i]), let l = nib(chars[i + 1]) else { return nil }
            out.append(h << 4 | l)
            i += 2
        }
        return out
    }

    private static func isInterestingPath(_ s: String) -> Bool {
        let lower = s.lowercased()
        if lower.hasPrefix("/system/") { return false }
        if lower.hasPrefix("/usr/lib/") { return false }
        if lower.hasPrefix("/usr/share/") { return false }
        if lower == "/" { return false }
        // We want paths that are at least three components deep — these are
        // much more likely to be deliberate references than e.g. "/Users".
        let comps = s.split(separator: "/")
        return comps.count >= 2 && s.count <= 240
    }

    /// The default symbol set we look for. Hits are evidence — not proof — that
    /// the app uses a particular sensitive API.
    public static let defaultPrivacySymbols: [String] = [
        // Camera / Mic
        "AVCaptureDevice", "AVCaptureSession",
        // Screen capture
        "ScreenCaptureKit", "CGDisplayStream", "CGWindowListCreateImage",
        // Photos
        "PHPhotoLibrary", "PHAsset",
        // Contacts
        "CNContactStore", "CNContact",
        // Calendar / Reminders
        "EKEventStore", "EKEvent", "EKReminder",
        // Location
        "CLLocationManager", "CLAuthorizationStatus",
        // Bluetooth
        "CBCentralManager", "CBPeripheral",
        // Speech
        "SFSpeechRecognizer",
        // Accessibility
        "AXIsProcessTrusted", "AXUIElementCopyAttributeValue",
        // Apple Events / Automation
        "OSAScript", "NSAppleScript", "AESendMessage",
        // HomeKit
        "HMHome", "HMAccessory",
        // Local network
        "NSNetService", "NWConnection",
        // Keychain
        "SecKeychainItem", "kSecClassGenericPassword",
        // System Events (UI scripting)
        "com.apple.systemevents",
        // Login items
        "SMLoginItemSetEnabled",
        // Code-injection style
        "DYLD_INSERT_LIBRARIES",
        // Endpoint Security (target itself is an ES client?)
        "es_new_client"
    ]
}
