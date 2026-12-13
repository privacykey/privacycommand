import CryptoKit
import Darwin
import Foundation
import MachO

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
        fileprivate var replayRuns: [UpgradeScanCache.Run]?
        fileprivate var legacyCount: Int { foundFrameworkSymbols.count + urls.count + domains.count + paths.count }
    }

    static let packedGoScopeNote = "Packed Go strings without a supported in-prefix string header may be missed"
    static let chainedGoScopeNote = "Packed Go string pointers may be missed because chained fixups extend beyond the scanned prefix"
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
                     timeoutSeconds: TimeInterval?, remainingIdentityBytes: inout Int, identifyWithoutHits: Bool = false,
                     upgradeCache: UpgradeScanCache? = nil, onFullDigest: ((ExecutableIdentity, String) -> Void)? = nil) -> Result {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return unreadable() }
        defer { try? handle.close() }
        do {
            let identity = remainingIdentityBytes > 0 || upgradeCache != nil ? ExecutableIdentity(handle) : nil
            let size = try handle.seekToEnd()
            try handle.seek(toOffset: 0)
            let data = maxBytes > 0 ? try handle.read(upToCount: maxBytes) ?? Data() : Data()
            let fileSize = Int(clamping: size)
            let slices = MachOInspector.evidenceSlices(in: data, fileSize: fileSize)
            let tailLength = fileSize - data.count
            let eligible = upgradeCache != nil && timeoutSeconds == nil && tailLength >= 0 &&
                tailLength <= remainingIdentityBytes && identity?.size == fileSize &&
                identity == ExecutableIdentity(handle) && identity?.stillNames(url.resolvingSymlinksInPath()) == true
            var prefixHasher: SHA256?
            let prefixDigest: String?
            if eligible {
                var h = SHA256()
                h.update(data: data)
                prefixHasher = h
                prefixDigest = h.finalize().map { String(format: "%02x", $0) }.joined()
            } else {
                prefixDigest = nil
            }
            // Prefix and file length select a candidate. Only the whole-file digest authorizes replay.
            let key = prefixDigest.flatMap { upgradeCache?.key(digest: $0, size: fileSize, limit: maxBytes, symbols: symbols) }
            let loadedCandidate = key.flatMap { upgradeCache?.load($0) }
            let candidate = loadedCandidate?.facts
            var tailAttempted = false
            var fullDigest = tailLength == 0 ? prefixDigest : nil
            func identifyTail() {
                guard !tailAttempted, tailLength > 0, tailLength <= remainingIdentityBytes,
                      let identity, identity.size == fileSize else { return }
                tailAttempted = true
                remainingIdentityBytes -= tailLength
                if let digest = try? identity.digest(on: handle, prefix: data, prefixHasher: prefixHasher), identity.stillNames(url) {
                    fullDigest = digest
                }
            }
            if let candidate, identifyWithoutHits || !candidate.hits.isEmpty {
                identifyTail()
            }
            var result: Result
            if let candidate, candidate.fullDigest == fullDigest, let restored = replay(candidate, data: data, symbols: symbols) {
                loadedCandidate?.touch()
                result = restored
                result.sample.binarySlices = slices
                result.sample.slices = slices.map(\.slice)
                upgradeCache?.onHit?(url)
            } else {
                result = scan(data: data, symbols: symbols, truncatedEnd: data.count < fileSize,
                              expired: expiration(after: timeoutSeconds), slices: slices, captureRuns: key != nil)
            }
            result.sample.finish(data: data, fileSize: fileSize, identifyWithoutHits: identifyWithoutHits, digest: prefixDigest)
            if result.sample.sha256 != nil, tailLength > 0 {
                identifyTail()
                result.sample.fullSHA256 = fullDigest
            }
            if let key, let fullDigest, let runs = result.replayRuns {
                upgradeCache?.save(key, fullDigest: fullDigest, sample: result.sample, runs: runs)
            }
            result.replayRuns = nil
            // Bind the digest to the opened file. Only a complete, unchanged
            // file qualifies; the consumer rechecks the path before reuse.
            if let onFullDigest, let identity, identity == ExecutableIdentity(handle),
               identity.size == fileSize,
               let digest = data.count == fileSize ? result.sample.sha256 : result.sample.fullSHA256 {
                onFullDigest(identity, digest)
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
                     truncatedEnd: Bool = false, expired: (() -> Bool)?, slices: [MachOInspector.EvidenceSlice] = [],
                     captureRuns: Bool = false) -> Result {
        var result = Result()
        if captureRuns { result.replayRuns = [] }
        result.sample.binarySlices = slices
        result.sample.slices = slices.map(\.slice)
        let symbolMatcher = SymbolMatcher(symbols)

        bytes.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            let data = raw.bindMemory(to: UInt8.self)
            let packedURLs = goURLRanges(in: raw, slices: slices, expired: expired, limits: &result.sample.limits)
            var next = packedURLs.makeIterator()
            var packed = next.next()
            var position = 0
            var start = 0
            var utf8End = 0, checkedThrough = 0
            let machO = slices.contains { $0.slice.headerRead == true }
            let goPools = slices.compactMap { $0.goStrings?.literals }
            func boundedString(_ begin: Int, _ end: Int, stride: Int = 1) -> Bool {
                guard machO else { return false }
                let begins = begin == 0 || (begin >= stride && data[begin - 1] == 0 && data[begin - stride] == 0)
                let ends = (end == data.count && !truncatedEnd) ||
                    (end <= data.count - stride && data[end] == 0 && data[end + stride - 1] == 0)
                return begins && ends
            }
            var pendingUTF8: (start: Int, text: String, json: HostnameSample.JSONInput?)?
            func finishUTF8() {
                if let pendingUTF8, position == utf8End {
                    if let input = pendingUTF8.json {
                        result.sample.collectJSON(pendingUTF8.text, encoding: "UTF-8", offset: pendingUTF8.start, stride: 1,
                                                  plistKey: nil, bareHosts: true, wholeBareLiteral: true,
                                                  truncated: truncatedEnd && utf8End == data.count, input: input)
                    } else {
                        result.sample.collect(pendingUTF8.text, encoding: "UTF-8", offset: pendingUTF8.start,
                                              wholeBareLiteral: true, boundedURL: true)
                    }
                }
                pendingUTF8 = nil
            }
            while position < data.count {
                if expired?() == true { result.sample.limits.insert("Scan deadline"); break }
                if pendingUTF8 != nil, position == utf8End { finishUTF8() }
                if let literal = packed, position == literal.lowerBound {
                    if position - start >= 4 {
                        ingest(String(decoding: data[start..<position], as: UTF8.self), symbols: symbolMatcher,
                               into: &result, encoding: "ASCII", offset: start, collectEvidence: start >= utf8End)
                    }
                    ingest(String(decoding: data[literal], as: UTF8.self), symbols: symbolMatcher,
                           into: &result, encoding: "ASCII", offset: position, boundedURL: true)
                    position = literal.upperBound
                    start = position
                    packed = next.next()
                    continue
                }
                let byte = data[position]
                if byte < 0x20 || byte >= 0x7f {
                    // A JSON document or NUL-delimited URL can contain UTF-8 or whitespace.
                    // Keep its full bounds for evidence, and its ASCII runs for the other scanners.
                    if start >= checkedThrough, position > start, position - start < HostnameSample.maxJSONBytes,
                       byte >= 0x80 || byte == 9 || byte == 10 || byte == 13 {
                        let opensContainer = data[start] == 123 || data[start] == 91
                        let goPool = opensContainer ? goPools.first { $0.contains(start) } : nil
                        let bound = min(start + HostnameSample.maxJSONBytes, packed?.lowerBound ?? data.count,
                                        goPool?.upperBound ?? data.count, data.count)
                        let isJSON = opensContainer && (goPool == nil || Self.startsJSONContainer(data[start..<bound]))
                        let prefix = data[start..<min(position, start + 260)]
                        let isURL = !isJSON && machO && (start == 0 || data[start - 1] == 0) &&
                            (prefix.contains(47) || prefix.contains(37)) &&
                            HostnameSample.startsWithURL(String(decoding: prefix, as: UTF8.self))
                        if (isJSON || isURL) && position < bound {
                            let remaining = data[position..<bound]
                            let jsonEnd = isJSON && goPool != nil ? Self.goJSONLineEnd(data[start..<bound]) : nil
                            let end = jsonEnd ?? (isURL ? remaining.firstIndex(of: 0) :
                                remaining.firstIndex { $0 < 32 && $0 != 9 && $0 != 10 && $0 != 13 }) ?? bound
                            checkedThrough = end
                            if end > position, end < bound || end == data.count || end == packed?.lowerBound || end == goPool?.upperBound,
                               let text = String(bytes: data[start..<end], encoding: .utf8) {
                                let input = isJSON ? HostnameSample.embeddedJSON(text, truncated: truncatedEnd && end == data.count) : nil
                                if input != nil || (isURL && boundedString(start, end)) {
                                    pendingUTF8 = (start, text, input)
                                    utf8End = end
                                }
                            }
                        }
                    }
                    if position - start >= 4 {
                        ingest(String(decoding: data[start..<position], as: UTF8.self), symbols: symbolMatcher,
                               into: &result, encoding: "ASCII", offset: start, collectEvidence: start >= utf8End,
                               boundedURL: boundedString(start, position))
                    }
                    start = position + 1
                }
                position += 1
            }
            if pendingUTF8 != nil { finishUTF8() }
            if position - start >= 4 {
                ingest(String(decoding: data[start..<position], as: UTF8.self), symbols: symbolMatcher,
                       into: &result, encoding: "ASCII", offset: start, truncatedEnd: truncatedEnd || position < data.count,
                       collectEvidence: start >= utf8End, boundedURL: boundedString(start, position))
            }
            result.sample.coverage.append(.init(mode: "ASCII", offset: 0, length: position))

            // Scan for narrow ASCII values stored in UTF-16LE, including at odd offsets.
            var wide = [UInt8]()
            var wideEnd = 0
            var pendingWide: (start: Int, text: String)?
            position = 0
            func finishWide() {
                if let record = pendingWide, position >= wideEnd {
                    result.sample.collect(record.text, encoding: "UTF-16LE", offset: record.start, stride: 2,
                                          wholeBareLiteral: true, boundedURL: true)
                    pendingWide = nil
                }
            }
            while position < data.count {
                if expired?() == true { result.sample.limits.insert("Scan deadline"); break }
                if pendingWide != nil { finishWide() }
                let byte = data[position]
                if position + 1 < data.count, byte >= 0x20, byte < 0x7f, data[position + 1] == 0 {
                    wide.append(byte)
                    position += 2
                } else {
                    if wide.count >= 4 {
                        let begin = position - 2 * wide.count
                        let ascii = String(decoding: wide, as: UTF8.self)
                        if machO, begin >= wideEnd, begin == 0 || (begin >= 2 && data[begin-1] == 0 && data[begin-2] == 0),
                           position + 1 < data.count, data[position] != 0 || data[position + 1] != 0,
                           (wide.contains(47) || wide.contains(37)), HostnameSample.startsWithURL(ascii) {
                            let bound = min(data.count, begin + HostnameSample.maxJSONBytes)
                            var end = position
                            while end + 1 < bound, data[end] != 0 || data[end + 1] != 0 { end += 2 }
                            if end > position, boundedString(begin, end, stride: 2),
                               let full = String(bytes: data[begin..<end], encoding: .utf16LittleEndian) {
                                pendingWide = (begin, full)
                                wideEnd = end
                            }
                        }
                        ingest(ascii, symbols: symbolMatcher, into: &result, encoding: "UTF-16LE", offset: begin,
                               collectEvidence: begin >= wideEnd, boundedURL: boundedString(begin, position, stride: 2))
                    }
                    if !wide.isEmpty { wide.removeAll(keepingCapacity: true) }
                    position += 1
                }
            }
            if pendingWide != nil { finishWide() }
            if wide.count >= 4 {
                ingest(String(decoding: wide, as: UTF8.self), symbols: symbolMatcher, into: &result,
                       encoding: "UTF-16LE", offset: position - 2 * wide.count,
                       truncatedEnd: truncatedEnd || position < data.count,
                       collectEvidence: position - 2 * wide.count >= wideEnd,
                       boundedURL: boundedString(position - 2 * wide.count, position, stride: 2))
            }
            result.sample.coverage.append(.init(mode: "UTF-16LE", offset: 0, length: position))
        }
        return result
    }

    /// Before joining lines in a packed pool, check the JSON opener. Go templates,
    /// Markdown links and terminal escapes such as `[38;2;…` can otherwise claim
    /// unrelated strings up to the next NUL when anything in that span has a backslash.
    private static func startsJSONContainer(_ bytes: Slice<UnsafeBufferPointer<UInt8>>) -> Bool {
        func whitespace(_ byte: UInt8) -> Bool { byte == 32 || (9...10).contains(byte) || byte == 13 }
        let item = bytes.dropFirst().drop(while: whitespace)
        guard let next = item.first else { return false }
        if bytes.first == 123 { return next == 34 || next == 125 }
        switch next {
        case 34, 91, 93, 123: return true
        case 45, 48...57, 102, 110, 116:
            let rest = item.drop(while: { (48...57).contains($0) || (97...122).contains($0) || [43, 45, 46, 69].contains($0) })
                .drop(while: whitespace)
            return rest.isEmpty || rest.first == 44 || rest.first == 93
        default: return false
        }
    }

    /// A JSON example in Go help text can be followed by unrelated lines in the same
    /// pool. Keep the closing line (including any trailing garbage) for validation.
    private static func goJSONLineEnd(_ bytes: Slice<UnsafeBufferPointer<UInt8>>) -> Int? {
        var closers = [UInt8](), quoted = false, escaped = false
        for i in bytes.indices {
            let byte = bytes[i]
            if byte < 32 && byte != 9 && byte != 10 && byte != 13 { return nil }
            if quoted {
                if escaped { escaped = false }
                else if byte == 92 { escaped = true }
                else if byte == 34 { quoted = false }
                continue
            }
            switch byte {
            case 34: quoted = true
            case 91: closers.append(93)
            case 123: closers.append(125)
            case 93, 125:
                guard closers.popLast() == byte else { return nil }
                if closers.isEmpty {
                    return bytes[(i + 1)...].firstIndex { $0 < 32 && $0 != 9 } ?? bytes.endIndex
                }
            default: break
            }
        }
        return nil
    }

    /// Recover physical HTTP(S) literal boundaries from Go headers in the bytes already read.
    /// Sorting by file location makes repeated references count once and gives an outer URL
    /// precedence over any reference to a substring of its path, query or fragment.
    private static func goURLRanges(in data: UnsafeRawBufferPointer, slices: [MachOInspector.EvidenceSlice],
                                    expired: (() -> Bool)?, limits: inout Set<String>) -> [Range<Int>] {
        guard slices.contains(where: \.isGo) else { return [] }
        limits.insert(packedGoScopeNote)
        if slices.contains(where: { $0.isGo && $0.chainedFixupsOutsidePrefix }) {
            limits.insert(chainedGoScopeNote)
        }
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
                            upgradeCache: UpgradeScanCache? = nil,
                            onFile: ((URL, Result) -> Void)? = nil) -> Result {
        var merged = Result()
        let limited = Array(urls.prefix(max(0, maxFiles)))
        let identityEnabled = onFile != nil

        // Pre-compute each file's byte budget and tail size from stat() so we
        // can scan embedded Mach-Os in parallel without changing byte-budget
        // allocation or file ordering.
        var plans: [(url: URL, budget: Int, tailBytes: Int)] = []
        plans.reserveCapacity(limited.count)
        var remainingScanBytes = max(0, maxTotalBytes)
        var totalTailBytes = 0
        var statFailed = false
        for url in limited {
            let fileBudget = min(max(0, maxBytesPerFile), remainingScanBytes)
            var info = stat()
            if stat(url.path, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG {
                let fileSize = Int(clamping: info.st_size)
                let expectedRead = min(fileSize, fileBudget)
                remainingScanBytes -= expectedRead
                let tail = max(0, fileSize - expectedRead)
                totalTailBytes += tail
                plans.append((url, fileBudget, tail))
            } else {
                statFailed = true
                plans.append((url, fileBudget, 0))
            }
        }

        // Parallelize when there are multiple embedded Mach-Os and either tail
        // identity is disabled or total tails fit cleanly inside the 512 MiB
        // budget (guaranteeing identical tail-digest decisions to serial order).
        let canParallelize = plans.count > 1
            && !statFailed
            && remainingScanBytes > 0
            && (!identityEnabled || totalTailBytes <= embeddedIdentityTailBudget)

        if canParallelize {
            final class Slots: @unchecked Sendable {
                var results: [Result?]
                let lock = NSLock()
                var nextIndex = 0
                init(count: Int) { results = Array(repeating: nil, count: count) }
            }
            let slots = Slots(count: plans.count)
            let workerCount = min(4, plans.count)
            DispatchQueue.concurrentPerform(iterations: workerCount) { _ in
                while true {
                    let idx: Int? = slots.lock.withLock {
                        guard slots.nextIndex < plans.count else { return nil }
                        let i = slots.nextIndex
                        slots.nextIndex += 1
                        return i
                    }
                    guard let idx else { break }
                    let plan = plans[idx]
                    let r: Result = autoreleasepool {
                        var localIdentity = identityEnabled ? plan.tailBytes : 0
                        var scanned = scan(executable: plan.url, symbols: symbols, maxBytes: plan.budget,
                                           timeoutSeconds: timeoutSecondsPerFile,
                                           remainingIdentityBytes: &localIdentity,
                                           upgradeCache: upgradeCache)
                        if plan.budget < maxBytesPerFile, scanned.sample.bytesRead < (scanned.sample.size ?? 0) {
                            scanned.sample.limits.insert("Embedded executable byte budget")
                        }
                        return scanned
                    }
                    slots.lock.withLock { slots.results[idx] = r }
                }
            }
            for idx in 0..<plans.count {
                guard let r = slots.results[idx] else { continue }
                onFile?(plans[idx].url, r)
                merged.foundFrameworkSymbols.formUnion(r.foundFrameworkSymbols)
                merged.urls.formUnion(r.urls)
                merged.domains.formUnion(r.domains)
                merged.paths.formUnion(r.paths)
            }
        } else {
            var remainingIdentityBytes = identityEnabled ? embeddedIdentityTailBudget : 0
            var remainingBytes = max(0, maxTotalBytes)
            for url in limited {
                let fileBudget = min(max(0, maxBytesPerFile), remainingBytes)
                let r: Result = autoreleasepool {
                    var scanned = scan(executable: url, symbols: symbols, maxBytes: fileBudget,
                                       timeoutSeconds: timeoutSecondsPerFile, remainingIdentityBytes: &remainingIdentityBytes,
                                       upgradeCache: upgradeCache)
                    if fileBudget < maxBytesPerFile, scanned.sample.bytesRead < (scanned.sample.size ?? 0) {
                        scanned.sample.limits.insert("Embedded executable byte budget")
                    }
                    return scanned
                }
                remainingBytes -= r.sample.bytesRead
                onFile?(url, r)
                merged.foundFrameworkSymbols.formUnion(r.foundFrameworkSymbols)
                merged.urls.formUnion(r.urls)
                merged.domains.formUnion(r.domains)
                merged.paths.formUnion(r.paths)
            }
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

    private struct SymbolMatcher {
        let symbols: Set<String>
        let byFirstByte: [UInt8: [(name: String, bytes: [UInt8])]]
        let allASCII: Bool

        init(_ names: [String]) {
            symbols = Set(names.filter { !$0.isEmpty })
            allASCII = symbols.allSatisfy { $0.utf8.allSatisfy { $0 < 128 } }
            byFirstByte = Dictionary(grouping: symbols.map { (name: $0, bytes: Array($0.utf8)) },
                                     by: { $0.bytes[0] })
        }

        private func isIdentifierByte(_ byte: UInt8) -> Bool {
            (65...90).contains(byte) || (97...122).contains(byte) || (48...57).contains(byte)
        }

        func collect(in text: String, into hits: inout Set<String>) {
            guard !symbols.isEmpty else { return }
            // Non-ASCII strings retain Foundation's canonical matching and
            // Character-based boundaries. Binary string runs are usually ASCII.
            if allASCII, text.utf8.withContiguousStorageIfAvailable({ bytes in
                // A CR/LF pair is a single Swift Character.
                guard bytes.allSatisfy({ $0 < 128 && $0 != 13 }) else { return false }
                for index in bytes.indices where index == 0 || !isIdentifierByte(bytes[index - 1]) {
                    guard let candidates = byFirstByte[bytes[index]] else { continue }
                    for candidate in candidates {
                        let end = index + candidate.bytes.count
                        guard end <= bytes.count, end == bytes.count || !isIdentifierByte(bytes[end]),
                              bytes[index..<end].elementsEqual(candidate.bytes) else { continue }
                        hits.insert(candidate.name)
                    }
                }
                return true
            }) == true { return }
            for symbol in symbols where BinaryStringScanner.containsToken(text, symbol) {
                hits.insert(symbol)
            }
        }
    }

    private static let legacyHTTPURLRegex = try! NSRegularExpression(
        pattern: #"https?://[A-Za-z0-9._~:/?#@!$&'()*+,;=%-]+"#)

    @inline(__always)
    private static func containsASCIIHTTP(_ s: String) -> Bool {
        s.utf8.withContiguousStorageIfAvailable { buf -> Bool in
            guard buf.count >= 7, let base = buf.baseAddress else { return false }
            return memmem(base, buf.count, "http", 4) != nil
        } ?? s.contains("http")
    }

    private static func ingest(_ s: String, symbols: SymbolMatcher, into r: inout Result, depth: Int = 0,
                               encoding: String, offset: Int? = nil, truncatedEnd: Bool = false,
                               collectEvidence: Bool = true, boundedURL: Bool = false) {
        if collectEvidence {
            r.sample.collect(s, encoding: encoding, offset: offset, stride: encoding == "UTF-16LE" ? 2 : 1,
                             wholeBareLiteral: true, truncatedEnd: truncatedEnd, boundedURL: boundedURL)
        }
        let before = r.replayRuns != nil && depth == 0 ? r.legacyCount : nil
        // Symbol hits.
        symbols.collect(in: s, into: &r.foundFrameworkSymbols)
        // Single fast byte pass for legacy URL / domain / path pre-gates (avoids
        // Foundation's Unicode-canonical StringProtocol.contains on every ASCII run).
        var hasDot = false
        var hasSlash = false
        var hasSpace = false
        var hasColon = false
        var firstByte: UInt8 = 0
        var secondByte: UInt8 = 0
        let utf8Count = s.utf8.count
        _ = s.utf8.withContiguousStorageIfAvailable { bytes -> Bool in
            if !bytes.isEmpty { firstByte = bytes[0] }
            if bytes.count >= 2 { secondByte = bytes[1] }
            for b in bytes {
                if b == 46 { hasDot = true }
                else if b == 47 { hasSlash = true }
                else if b == 32 { hasSpace = true }
                else if b == 58 { hasColon = true }
            }
            return true
        } ?? {
            var idx = 0
            for b in s.utf8 {
                if idx == 0 { firstByte = b }
                else if idx == 1 { secondByte = b }
                if b == 46 { hasDot = true }
                else if b == 47 { hasSlash = true }
                else if b == 32 { hasSpace = true }
                else if b == 58 { hasColon = true }
                idx += 1
            }
            return true
        }()
        // URLs (starts with http(s):// up to whitespace)
        if hasColon && hasSlash && containsASCIIHTTP(s) {
            let range = NSRange(location: 0, length: s.utf16.count)
            if let m = legacyHTTPURLRegex.firstMatch(in: s, range: range),
               let swiftRange = Range(m.range, in: s) {
                r.urls.insert(String(s[swiftRange]))
            }
        }
        // Bare domains. `DomainValidator` rejects the look-alikes that used to
        // leak in here — reverse-DNS bundle IDs, cert fields, file names — by
        // requiring a real IANA TLD and a non-reverse-DNS first label.
        if hasDot && !hasSlash && !hasSpace && DomainValidator.isLikelyDomain(s) {
            r.domains.insert(s.lowercased())
        }
        // Hard-coded paths
        if firstByte == 47 || (firstByte == 126 && secondByte == 47) {
            if isInterestingPath(s) {
                r.paths.insert(s)
            }
        }
        // Lightly-obfuscated endpoints: decode an embedded base64/hex blob one
        // level deep and re-ingest if it's mostly-printable ASCII.
        if depth == 0 && utf8Count >= 24 { decodeBlobs(in: s, symbols: symbols, into: &r, truncatedEnd: truncatedEnd) }
        // Record the source run for any new legacy value, including a decoded blob.
        // Replaying those runs recreates URLs, paths and symbols without storing their text.
        if let before, before != r.legacyCount, let offset {
            if (r.replayRuns?.count ?? 0) < UpgradeScanCache.maxRuns {
                r.replayRuns?.append(.init(offset: offset, length: utf8Count, wide: encoding == "UTF-16LE"))
            } else {
                r.replayRuns = nil
            }
        }
    }

    // ICU returns the first qualifying run even if decoding it later fails.
    // Hex consumes pairs and base64 accepts at most two trailing padding bytes.
    static func encodedBlobRanges(in text: String) -> (base64: Range<String.Index>?, hex: Range<String.Index>?) {
        if let ranges = text.utf8.withContiguousStorageIfAvailable({ bytes -> (Range<Int>?, Range<Int>?)? in
            guard bytes.allSatisfy({ $0 < 128 }) else { return nil }
            var base64: Range<Int>?, hex: Range<Int>?
            var base64Length = 0, hexLength = 0
            // A sentinel ends a qualifying run at EOF just like a delimiter.
            for index in 0...bytes.count {
                let byte = index < bytes.count ? bytes[index] : 0
                let digit = (48...57).contains(byte)
                if base64 == nil {
                    if digit || (65...90).contains(byte) || (97...122).contains(byte) || byte == 43 || byte == 47 {
                        base64Length += 1
                    } else {
                        if base64Length >= 24 {
                            var end = index
                            while end < bytes.count, end - index < 2, bytes[end] == 61 { end += 1 }
                            base64 = (index - base64Length)..<end
                        }
                        base64Length = 0
                    }
                }
                if hex == nil {
                    if digit || (65...70).contains(byte) || (97...102).contains(byte) {
                        hexLength += 1
                    } else {
                        if hexLength >= 40 { hex = (index - hexLength)..<(index - hexLength % 2) }
                        hexLength = 0
                    }
                }
                if base64 != nil && hex != nil { break }
            }
            return (base64, hex)
        }) ?? nil {
            func indices(_ range: Range<Int>) -> Range<String.Index> {
                text.utf8.index(text.startIndex, offsetBy: range.lowerBound)..<text.utf8.index(text.startIndex, offsetBy: range.upperBound)
            }
            return (ranges.0.map(indices), ranges.1.map(indices))
        }
        // Foundation adjusts regex ranges that cut a Unicode grapheme cluster.
        return (text.range(of: #"[A-Za-z0-9+/]{24,}={0,2}"#, options: .regularExpression),
                text.range(of: #"(?:[0-9a-fA-F]{2}){20,}"#, options: .regularExpression))
    }

    /// Decode a base64 or hex run embedded in `s`; if it decodes to
    /// overwhelmingly printable ASCII, re-ingest it (depth 1 -- recursion-
    /// guarded so a decoded blob can't trigger another decode pass).
    private static func decodeBlobs(in s: String, symbols: SymbolMatcher, into r: inout Result, truncatedEnd: Bool) {
        guard s.utf8.count >= 24 else { return }
        let ranges = encodedBlobRanges(in: s)
        if let m = ranges.base64,
           let data = Data(base64Encoded: String(s[m])),
           let decoded = printableASCII(data) {
            ingest(decoded, symbols: symbols, into: &r, depth: 1, encoding: "Decoded base64",
                   collectEvidence: !truncatedEnd || m.upperBound < s.endIndex)
        }
        if let m = ranges.hex,
           let data = hexDecode(String(s[m])),
           let decoded = printableASCII(data) {
            ingest(decoded, symbols: symbols, into: &r, depth: 1, encoding: "Decoded hex",
                   collectEvidence: !truncatedEnd || m.upperBound < s.endIndex)
        }
    }

    private static func replay(_ facts: UpgradeScanCache.Facts, data: Data, symbols: [String]) -> Result? {
        guard facts.runs.count <= UpgradeScanCache.maxRuns else { return nil }
        let matcher = SymbolMatcher(symbols)
        var result = Result()
        for run in facts.runs {
            let stride = run.wide ? 2 : 1
            guard run.offset >= 0, run.offset <= data.count, run.length > 0,
                  run.length <= (data.count - run.offset) / stride else { return nil }
            let bytes = data[run.offset..<(run.offset + run.length * stride)]
            guard let text = String(data: bytes, encoding: run.wide ? .utf16LittleEndian : .ascii) else { return nil }
            ingest(text, symbols: matcher, into: &result, encoding: run.wide ? "UTF-16LE" : "ASCII", collectEvidence: false)
        }
        result.sample.hits = facts.hits
        result.sample.coverage = facts.coverage
        result.sample.limits = facts.limits
        return result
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

/// Private cache for the upgrade CLI's deterministic string scan of digest-verified executables.
/// Signing, policy, resources, component names, provenance and file identities stay live.
/// One slot per leading 3 hex characters (4,096 slots, max 512 KiB each), bounded to 128 MiB
/// total on disk via LRU/mtime eviction.
public final class UpgradeScanCache: @unchecked Sendable {
    fileprivate static let maxRuns = 8192
    private static let maxEntry = 512 * 1024
    static let defaultMaxTotalBytes = 128 * 1024 * 1024
    private let directoryHandle: FileHandle
    private let revision: String
    private let allowRead: Bool
    private let maxTotalBytes: Int
    fileprivate let onHit: ((URL) -> Void)?

    fileprivate struct Run: Codable, Hashable, Sendable {
        let offset: Int
        let length: Int
        let wide: Bool
    }

    fileprivate struct Facts: Codable {
        let key: String
        let fullDigest: String
        let hits: [String: HostnameEvidence.Match]
        let coverage: [HostnameEvidence.Coverage]
        let limits: Set<String>
        let runs: [Run]
    }

    public static func forCLI(allowRead: Bool, onHit: ((URL) -> Void)? = nil) -> UpgradeScanCache? {
        let directory: URL
        if let override = ProcessInfo.processInfo.environment["PRIVACYCOMMAND_UPGRADE_CACHE_DIR"] {
            guard override.hasPrefix("/") else { return nil }
            directory = URL(fileURLWithPath: override, isDirectory: true)
        } else {
            guard let base = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first else { return nil }
            directory = base.appendingPathComponent("privacycommand/upgrade-audit", isDirectory: true)
        }
        guard let build = analyzerBuild else { return nil }
        return UpgradeScanCache(directory: directory, revision: build, allowRead: allowRead, onHit: onHit)
    }

    // The CLI statically links Core. Its loaded Mach-O UUID changes with the build,
    // including development builds without a marketing version.
    private static let analyzerBuild: String? = {
        guard let header = _dyld_get_image_header(0), header.pointee.magic == MH_MAGIC_64 else { return nil }
        var address = UnsafeRawPointer(header).advanced(by: MemoryLayout<mach_header_64>.size)
        for _ in 0..<header.pointee.ncmds {
            let command = address.load(as: load_command.self)
            if command.cmd == LC_UUID {
                let uuid = UUID(uuid: address.load(as: uuid_command.self).uuid)
                return "\(uuid)-\(ProcessInfo.processInfo.operatingSystemVersionString)-\(HostnameEvidence.currentScannerRevision)"
            }
            address = address.advanced(by: Int(command.cmdsize))
        }
        return nil
    }()

    init?(directory: URL, revision: String, allowRead: Bool = true,
          maxTotalBytes: Int = UpgradeScanCache.defaultMaxTotalBytes,
          onHit: ((URL) -> Void)? = nil) {
        let parent = directory.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        let parentFD = open(parent.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard parentFD >= 0 else { return nil }
        defer { close(parentFD) }
        // FileManager applies custom attributes after creating the directory. Other
        // workers can observe the default mode in between. Publish it private at mkdir.
        let name = directory.lastPathComponent
        guard mkdirat(parentFD, name, 0o700) == 0 || errno == EEXIST else { return nil }
        let fd = openat(parentFD, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_uid == geteuid(),
              info.st_mode & S_IFMT == S_IFDIR, info.st_mode & 0o777 == 0o700 else { return nil }
        self.directoryHandle = handle
        self.revision = revision
        self.allowRead = allowRead
        self.maxTotalBytes = max(0, maxTotalBytes)
        self.onHit = onHit
    }

    fileprivate static func digest(_ bytes: Data) -> String {
        SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
    }

    fileprivate func key(digest: String, size: Int, limit: Int, symbols: [String]) -> String? {
        let parts = ["upgrade-string-scan-v2", revision, digest, String(size), String(limit)] + Set(symbols).sorted()
        return (try? JSONEncoder().encode(parts)).map(Self.digest)
    }

    private func slot(_ key: String) -> String {
        // 4,096 slots (3 hex chars) prevent severe birthday-paradox self-eviction
        // across multi-binary apps while keeping cache file count bounded.
        "privacycommand-upgrade-" + key.prefix(3) + ".scan"
    }

    fileprivate struct LoadedFacts {
        let facts: Facts
        private let handle: FileHandle

        init(facts: Facts, handle: FileHandle) {
            self.facts = facts
            self.handle = handle
        }

        /// Refresh mtime on the already-validated file descriptor only after
        /// whole-file digest verification and replay succeed.
        func touch() {
            withExtendedLifetime(handle) {
                _ = futimens(handle.fileDescriptor, nil)
            }
        }
    }

    fileprivate func load(_ key: String) -> LoadedFacts? {
        guard allowRead else { return nil }
        let fd = openat(directoryHandle.fileDescriptor, slot(key), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == geteuid(),
              info.st_mode & 0o777 == 0o600, (33...Self.maxEntry).contains(Int(info.st_size)),
              let data = try? handle.read(upToCount: Int(info.st_size)), data.count == info.st_size else { return nil }
        let payload = data.dropFirst(32)
        guard data.prefix(32).elementsEqual(SHA256.hash(data: payload)),
              let facts = try? JSONDecoder().decode(Facts.self, from: payload), facts.key == key else { return nil }
        return LoadedFacts(facts: facts, handle: handle)
    }

    fileprivate func save(_ key: String, fullDigest: String, sample: HostnameSample, runs: [Run]) {
        // A structured field name may itself contain arbitrary private text.
        guard !sample.hits.values.contains(where: { $0.plistKey != nil }) else { return }
        let facts = Facts(key: key, fullDigest: fullDigest, hits: sample.hits, coverage: sample.coverage, limits: sample.limits, runs: runs)
        guard let payload = try? JSONEncoder().encode(facts), payload.count <= Self.maxEntry - 32 else { return }
        let target = slot(key)
        // One staging name bounds temporary storage, even after process death.
        // flock on the directory serializes the brief publish step across CLI processes.
        let dirFD = openat(directoryHandle.fileDescriptor, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard dirFD >= 0 else { return }
        defer { close(dirFD) }
        guard flock(dirFD, LOCK_EX) == 0 else { return }
        let temporary = ".privacycommand-upgrade-pending"
        unlinkat(dirFD, temporary, 0)
        let fd = openat(dirFD, temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { unlinkat(dirFD, temporary, 0) }
        do {
            try handle.write(contentsOf: Data(SHA256.hash(data: payload)))
            try handle.write(contentsOf: payload)
            try handle.close()
            _ = renameat(dirFD, temporary, dirFD, target)
            pruneDirectory(dirFD: dirFD, keeping: target)
        } catch { return }
    }

    /// Enforce the total disk budget (128 MiB by default) under the directory
    /// `flock`, cleaning up legacy 2-hex-char slot files and evicting the oldest
    /// `.scan` files by `st_mtimespec` until within budget.
    private func pruneDirectory(dirFD: Int32, keeping target: String) {
        let scanFD = dup(dirFD)
        guard scanFD >= 0 else { return }
        _ = fcntl(scanFD, F_SETFD, FD_CLOEXEC)
        guard let dir = fdopendir(scanFD) else {
            close(scanFD)
            return
        }
        defer { closedir(dir) }

        let prefix = "privacycommand-upgrade-"
        let suffix = ".scan"
        struct Entry {
            let name: String
            let size: Int
            let mtimeSec: Int
            let mtimeNsec: Int
        }
        var entries: [Entry] = []
        var totalBytes = 0

        let dNameOffset = MemoryLayout<dirent>.offset(of: \.d_name)!
        while let ent = readdir(dir) {
            let recLen = Int(ent.pointee.d_reclen)
            let nameLen = Int(ent.pointee.d_namlen)
            guard recLen > dNameOffset, nameLen > 0, dNameOffset + nameLen <= recLen else { continue }
            let rawNamePtr = UnsafeRawPointer(ent).advanced(by: dNameOffset).assumingMemoryBound(to: UInt8.self)
            let buf = UnsafeBufferPointer(start: rawNamePtr, count: nameLen)
            let trimmedLen = buf.firstIndex(of: 0) ?? nameLen
            guard trimmedLen > 0,
                  let name = String(bytes: UnsafeBufferPointer(start: rawNamePtr, count: trimmedLen), encoding: .utf8) else {
                continue
            }
            guard name.hasPrefix(prefix), name.hasSuffix(suffix) else { continue }
            let middleCount = name.count - prefix.count - suffix.count
            if middleCount == 2 {
                let start = name.index(name.startIndex, offsetBy: prefix.count)
                let end = name.index(start, offsetBy: 2)
                let hex = name[start..<end]
                if hex.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) || (65...70).contains($0) }) {
                    unlinkat(dirFD, name, 0)
                    continue
                }
            }
            var st = stat()
            guard fstatat(dirFD, name, &st, AT_SYMLINK_NOFOLLOW) == 0,
                  st.st_mode & S_IFMT == S_IFREG else { continue }
            let size = Int(max(0, st.st_size))
            totalBytes += size
            entries.append(Entry(
                name: name,
                size: size,
                mtimeSec: st.st_mtimespec.tv_sec,
                mtimeNsec: st.st_mtimespec.tv_nsec
            ))
        }

        guard totalBytes > maxTotalBytes else { return }
        let candidates = entries
            .filter { $0.name != target }
            .sorted { a, b in
                if a.mtimeSec != b.mtimeSec { return a.mtimeSec < b.mtimeSec }
                if a.mtimeNsec != b.mtimeNsec { return a.mtimeNsec < b.mtimeNsec }
                return a.name < b.name
            }
        for entry in candidates {
            guard totalBytes > maxTotalBytes else { break }
            if unlinkat(dirFD, entry.name, 0) == 0 {
                totalBytes -= entry.size
            }
        }
    }
}
