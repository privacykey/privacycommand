import Foundation

/// Reads architecture slices out of a Mach-O / fat-binary file. Pure-Foundation,
/// no `MachO.framework` linkage required.
///
/// Just enough for the static analyzer to report architectures; we don't try to
/// implement a full disassembler.
public enum MachOInspector {

    /// A subset of the load-command information we extract from each
    /// Mach-O slice. Used by RPathAuditor / AntiAnalysisDetector / etc.
    public struct LoadCommandsSummary: Sendable, Hashable, Codable {
        public var rpaths: [String]
        public var dylibs: [String]
        /// True if any LC_ENCRYPTION_INFO[_64] command has cryptid != 0,
        /// meaning at least one segment is encrypted at rest. Real on
        /// Mac App Store apps; impossible to disassemble until decrypted.
        public var hasEncryptedSegment: Bool
        /// True if the binary appears to have been stripped (no __LINKEDIT
        /// symbol table strings). Heuristic.
        public var isStripped: Bool
        /// Linker-stated minimum OS (LC_BUILD_VERSION.minos or an
        /// LC_VERSION_MIN_* command) -- the binary's own floor, which can
        /// differ from Info.plist's LSMinimumSystemVersion.
        public var minOSVersion: String?
        /// SDK the binary was built against (LC_BUILD_VERSION.sdk).
        public var sdkVersion: String?
        /// Build platform: "macOS", "macCatalyst", "iOS", ... (nil if unknown).
        public var buildPlatform: String?
        /// How many Mach-O arch slices we actually parsed (1 for a thin
        /// binary; >1 means we covered every slice of a fat binary, not just
        /// the first -- load commands can differ between slices).
        public var sliceCount: Int

        public static let empty = LoadCommandsSummary(rpaths: [], dylibs: [],
                                                      hasEncryptedSegment: false,
                                                      isStripped: false,
                                                      minOSVersion: nil, sdkVersion: nil,
                                                      buildPlatform: nil, sliceCount: 0)
    }

    /// Read up to `count` bytes from `handle` starting at `offset`.
    private static func readRange(_ handle: FileHandle, offset: UInt64, count: Int) -> Data? {
        guard count > 0 else { return Data() }
        do {
            try handle.seek(toOffset: offset)
            return try handle.read(upToCount: count)
        } catch {
            return nil
        }
    }

    /// Parse fat/thin slice offsets and declared sizes from a file's leading
    /// header without mapping the entire binary into memory (critical on
    /// mounted DMGs where `.mappedIfSafe` copies the whole file into RAM).
    private static func enumerateSliceHeaders(handle: FileHandle, fileSize: UInt64) -> [(offset: UInt64, size: UInt64, is64: Bool, headerData: Data)] {
        guard fileSize >= 28,
              let head = readRange(handle, offset: 0, count: Int(min(fileSize, 64 * 1024))),
              head.count >= 28 else { return [] }

        let magic = head.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }
        func loadThinSlice(at sliceOffset: UInt64, sliceSize: UInt64) -> (offset: UInt64, size: UInt64, is64: Bool, headerData: Data)? {
            guard sliceSize >= 28, sliceOffset <= fileSize, sliceSize <= fileSize - sliceOffset else { return nil }
            let probe: Data
            let headSize = UInt64(head.count)
            let maxProbe = min(sliceSize, 64 * 1024)
            if headSize >= 32, sliceOffset <= headSize - 32, headSize - sliceOffset >= min(sliceSize, 32) {
                let probeLen = min(headSize - sliceOffset, maxProbe)
                probe = head.subdata(in: Int(sliceOffset)..<Int(sliceOffset + probeLen))
            } else {
                guard let read = readRange(handle, offset: sliceOffset, count: Int(maxProbe)),
                      read.count >= 28 else { return nil }
                probe = read
            }
            let sliceMagic = probe.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }
            let sliceIs64 = sliceMagic == mh_magic_64 || sliceMagic == mh_cigam_64
            guard sliceIs64 || sliceMagic == mh_magic || sliceMagic == mh_cigam else { return nil }
            let headerSize = sliceIs64 ? 32 : 28
            guard probe.count >= headerSize, sliceSize >= UInt64(headerSize) else { return nil }
            let swap = sliceMagic == mh_cigam || sliceMagic == mh_cigam_64
            let rawCmdsSize = probe.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: 20, as: UInt32.self) }
            let cmdsSize = Int(swap ? rawCmdsSize.byteSwapped : rawCmdsSize)
            let needed = min(headerSize + min(cmdsSize, 16 * 1024 * 1024), Int(min(sliceSize, 16 * 1024 * 1024 + 32)))
            if probe.count >= needed {
                return (sliceOffset, sliceSize, sliceIs64, probe.count == needed ? probe : probe.prefix(needed))
            }
            guard let fullHeader = readRange(handle, offset: sliceOffset, count: needed) else { return nil }
            return (sliceOffset, sliceSize, sliceIs64, fullHeader)
        }

        if magic == mh_magic || magic == mh_cigam || magic == mh_magic_64 || magic == mh_cigam_64 {
            return loadThinSlice(at: 0, sliceSize: fileSize).map { [$0] } ?? []
        }

        let isFat = magic == fatMagic || magic == fatMagicSwapped
            || magic == fat64Magic || magic == fat64MagicSwapped
        guard isFat, head.count >= 8 else { return [] }
        let swapped = magic == fatMagicSwapped || magic == fat64MagicSwapped
        let is64 = magic == fat64Magic || magic == fat64MagicSwapped
        var nfat = head.withUnsafeBytes {
            $0.baseAddress!.advanced(by: 4).loadUnaligned(as: UInt32.self)
        }
        if swapped { nfat = nfat.byteSwapped }
        guard nfat >= 1, nfat <= 32 else { return [] }
        let archSize = is64 ? 32 : 20
        var out: [(offset: UInt64, size: UInt64, is64: Bool, headerData: Data)] = []
        var acceptedRanges: [(start: UInt64, end: UInt64)] = []
        for i in 0..<Int(nfat) {
            let archStart = 8 + i * archSize
            guard head.count >= archStart + archSize else { break }
            let offset: UInt64
            let size: UInt64
            if is64 {
                let rawOff = head.withUnsafeBytes { $0.baseAddress!.advanced(by: archStart + 8).loadUnaligned(as: UInt64.self) }
                let rawSize = head.withUnsafeBytes { $0.baseAddress!.advanced(by: archStart + 16).loadUnaligned(as: UInt64.self) }
                offset = swapped ? rawOff.byteSwapped : rawOff
                size = swapped ? rawSize.byteSwapped : rawSize
            } else {
                let rawOff = head.withUnsafeBytes { $0.baseAddress!.advanced(by: archStart + 8).loadUnaligned(as: UInt32.self) }
                let rawSize = head.withUnsafeBytes { $0.baseAddress!.advanced(by: archStart + 12).loadUnaligned(as: UInt32.self) }
                offset = UInt64(swapped ? rawOff.byteSwapped : rawOff)
                size = UInt64(swapped ? rawSize.byteSwapped : rawSize)
            }
            guard size > 0, offset <= fileSize, size <= fileSize - offset else { continue }
            let end = offset + size
            // Reject overlapping fat slices so a malformed universal binary
            // cannot alias one slice over another to spoof cross-slice data.
            if acceptedRanges.contains(where: { offset < $0.end && end > $0.start }) { continue }
            if let slice = loadThinSlice(at: offset, sliceSize: size) {
                acceptedRanges.append((offset, end))
                out.append(slice)
            }
        }
        return out
    }

    /// Best-effort parse of every arch slice for the load-command details we
    /// care about. Returns `.empty` for unrecognised formats rather than
    /// throwing — this is a soft analysis, not a load-bearing parser.
    public static func loadCommands(of url: URL) -> LoadCommandsSummary {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return .empty }
        defer { try? handle.close() }
        guard let fileSize = try? handle.seekToEnd(), fileSize >= 32 else { return .empty }
        // Parse EVERY arch slice, not just the first -- a fat binary's second
        // slice can carry dylibs/rpaths/encryption the first slice doesn't, and
        // inspecting only slice 1 lets that linkage hide from analysis.
        let slices = enumerateSliceHeaders(handle: handle, fileSize: fileSize)
        guard !slices.isEmpty else { return .empty }

        var rpaths = Set<String>(), dylibs = Set<String>()
        var encrypted = false
        var strippedAll = true
        var minOS: String?, sdk: String?, platform: String?
        var parsed = 0
        for (_, _, is64, headerData) in slices {
            let s = parseThinLoadCommands(in: headerData, at: 0, is64: is64)
            guard s.sliceCount > 0 else { continue }
            parsed += 1
            rpaths.formUnion(s.rpaths)
            dylibs.formUnion(s.dylibs)
            encrypted = encrypted || s.hasEncryptedSegment
            strippedAll = strippedAll && s.isStripped
            if minOS == nil { minOS = s.minOSVersion }
            if sdk == nil { sdk = s.sdkVersion }
            if platform == nil { platform = s.buildPlatform }
        }
        guard parsed > 0 else { return .empty }
        return LoadCommandsSummary(
            rpaths: rpaths.sorted(), dylibs: dylibs.sorted(),
            hasEncryptedSegment: encrypted, isStripped: strippedAll,
            minOSVersion: minOS, sdkVersion: sdk, buildPlatform: platform,
            sliceCount: parsed)
    }

    /// Go's 64-bit string headers pair an unslid virtual address with a byte count.
    struct GoStringTable: Hashable, Sendable {
        let literals: Range<Int>
        let address: UInt64
        let headerSections: [Range<Int>]
    }

    struct EvidenceSlice: Hashable, Sendable {
        let slice: HostnameEvidence.Slice
        let signatureRange: Range<Int>?
        var cmsRange: Range<Int>? = nil
        var entitlementRanges: [Range<Int>] = []
        /// Nil for inputs without a usable section table. A known empty list contains no static string data.
        var bareStringRanges: [Range<Int>]? = nil
        var isGo = false
        var chainedFixupsOutsidePrefix = false
        var goStrings: GoStringTable? = nil
    }

    /// Coordinates from the prefix already read by the string scanner.
    /// A fat entry needs a readable, matching thin header before attribution.
    static func evidenceSlices(in data: Data, fileSize: Int, readSignature: Bool = true) -> [EvidenceSlice] {
        guard data.count >= 4, fileSize >= data.count else { return [] }
        return data.withUnsafeBytes { bytes in
            func word(_ offset: Int) -> UInt32 {
                bytes.loadUnaligned(fromByteOffset: offset, as: UInt32.self)
            }
            func thin(_ start: Int, _ size: Int) -> EvidenceSlice? {
                guard size >= 28, data.count - start >= 28 else { return nil }
                let magic = word(start)
                let is64 = magic == mh_magic_64 || magic == mh_cigam_64
                let headerSize = is64 ? 32 : 28
                guard is64 || magic == mh_magic || magic == mh_cigam,
                      size >= headerSize, data.count - start >= headerSize else { return nil }
                let swap = magic == mh_cigam || magic == mh_cigam_64
                func u32(_ offset: Int) -> Int {
                    let value = word(offset)
                    return Int(swap ? value.byteSwapped : value)
                }
                let cpu = UInt32(u32(start + 4))
                let subtype = UInt32(u32(start + 8))
                let slice = HostnameEvidence.Slice(architecture: archName(cpu, subtype),
                                                   cpuType: cpu, cpuSubtype: subtype,
                                                   offset: start, length: size, headerRead: true)
                guard readSignature else { return EvidenceSlice(slice: slice, signatureRange: nil) }
                var cursor = start + headerSize
                let commandsSize = u32(start + 20)
                guard commandsSize <= min(size, data.count - start) - headerSize else {
                    return EvidenceSlice(slice: slice, signatureRange: nil)
                }
                let end = cursor + commandsSize
                var signature: Range<Int>?
                var stringRanges: [Range<Int>]? = nil
                var isGo = false
                var unreadChainedFixups: Range<Int>?
                var linkedit: Range<Int>?
                var goLiterals: [(range: Range<Int>, address: UInt64)] = []
                var goHeaders: [Range<Int>] = []
                func width(_ offset: Int, wide: Bool) -> UInt64 {
                    if !wide { return UInt64(u32(offset)) }
                    let value = bytes.loadUnaligned(fromByteOffset: offset, as: UInt64.self)
                    return swap ? value.byteSwapped : value
                }
                func name(at offset: Int) -> String {
                    String(decoding: bytes[offset..<(offset + 16)].prefix(while: { $0 != 0 }), as: UTF8.self)
                }
                for _ in 0..<min(u32(start + 16), commandsSize / 8) {
                    guard end - cursor >= 8 else { break }
                    let length = u32(cursor + 4)
                    guard length >= 8, length <= end - cursor else { break }
                    let command = u32(cursor)
                    if (command == 0x1d && length >= 16) || (command == 0x80000034 && length == 16) {
                        let offset = u32(cursor + 8)
                        let count = u32(cursor + 12)
                        if offset >= headerSize + commandsSize, offset <= size, count > 0, count <= size - offset {
                            let range = (start + offset)..<(start + offset + count)
                            if command == 0x1d {
                                signature = range
                            } else if count >= 28, range.upperBound > data.count {
                                // LC_DYLD_CHAINED_FIXUPS declares at least a dyld_chained_fixups_header.
                                unreadChainedFixups = range
                            }
                        }
                    }
                    if command == (is64 ? 0x19 : 0x1) {
                        let fixed = is64 ? 72 : 56
                        let stride = is64 ? 80 : 68
                        if length >= fixed {
                            let count = u32(cursor + (is64 ? 64 : 48))
                            let segment = name(at: cursor + 8)
                            let fileOffset = width(cursor + (is64 ? 40 : 32), wide: is64)
                            let fileLength = width(cursor + (is64 ? 48 : 36), wide: is64)
                            let inSlice = fileOffset <= UInt64(size) && fileLength <= UInt64(size) - fileOffset
                            if segment == "__LINKEDIT", inSlice {
                                linkedit = (start + Int(fileOffset))..<(start + Int(fileOffset + fileLength))
                            }
                            if count > 0, count <= (length - fixed) / stride, inSlice {
                                if stringRanges == nil { stringRanges = [] }
                                for index in 0..<count {
                                    let section = cursor + fixed + index * stride
                                    let sectionName = name(at: section)
                                    let flags = u32(section + (is64 ? 64 : 56))
                                    let offset = UInt64(u32(section + (is64 ? 48 : 40)))
                                    let span = width(section + (is64 ? 40 : 36), wide: is64)
                                    let type = flags & 0xff
                                    let stringStorage = type == 2 || ["__const", "__data", "__rodata", "__ustring", "__swift5_reflstr"].contains(sectionName)
                                        || (type == 0 && (segment == "__DATA" || segment == "__DATA_CONST"))
                                    guard name(at: section + 16) == segment, flags & 0x80000400 == 0,
                                          offset >= fileOffset, offset <= fileOffset + fileLength,
                                          span > 0, span <= fileOffset + fileLength - offset else { continue }
                                    let range = (start + Int(offset))..<(start + Int(offset + span))
                                    if stringStorage { stringRanges?.append(range) }
                                    if sectionName == "__gopclntab" || sectionName == "__go_buildinfo" { isGo = true }
                                    guard is64, !swap, type == 0 else { continue }
                                    if segment == "__TEXT", sectionName == "__rodata" {
                                        let address = width(section + 32, wide: true)
                                        let segmentAddress = width(cursor + 24, wide: true)
                                        guard address >= segmentAddress, address - segmentAddress == offset - fileOffset else { continue }
                                        goLiterals.append((range, address))
                                    } else if (segment == "__DATA_CONST" && sectionName == "__rodata")
                                                || (segment == "__DATA" && ["__data", "__noptrdata"].contains(sectionName)) {
                                        goHeaders.append(range)
                                    }
                                }
                            }
                        }
                    }
                    cursor += length
                }
                var result = EvidenceSlice(slice: slice, signatureRange: signature)
                result.bareStringRanges = stringRanges
                result.isGo = isGo
                if let linkedit, let unreadChainedFixups {
                    result.chainedFixupsOutsidePrefix = unreadChainedFixups.clamped(to: linkedit) == unreadChainedFixups
                }
                if isGo, goLiterals.count == 1, let pool = goLiterals.first {
                    result.goStrings = GoStringTable(literals: pool.range, address: pool.address, headerSections: goHeaders)
                }
                // Embedded-signature superblob indices and subblob lengths are big-endian.
                // Entitlements share the signature command but are application configuration.
                if let range = signature, range.count >= 12, range.upperBound <= data.count {
                    func big(_ i: Int) -> Int { Int(UInt32(bigEndian: word(i))) }
                    let base = range.lowerBound, length = big(base + 4), count = big(base + 8)
                    if big(base) == 0xfade0cc0, length >= 12, length <= range.count, count <= (length - 12) / 8 {
                        for i in 0..<count {
                            let index = base + 12 + 8 * i
                            let offset = big(index + 4)
                            guard offset >= 12 + 8 * count, offset <= length - 8 else { continue }
                            let size = big(base + offset + 4)
                            guard size >= 8, size <= length - offset else { continue }
                            let payload = (base + offset + 8)..<(base + offset + size)
                            switch (big(index), big(base + offset)) {
                            case (0x10000, 0xfade0b01): result.cmsRange = payload
                            case (5, 0xfade7171), (7, 0xfade7172): result.entitlementRanges.append(payload)
                            default: break
                            }
                        }
                    }
                }
                return result
            }
            let magic = word(0)
            let fat64 = magic == fat64Magic || magic == fat64MagicSwapped
            guard fat64 || magic == fatMagic || magic == fatMagicSwapped else {
                return thin(0, fileSize).map { [$0] } ?? []
            }
            guard data.count >= 8 else { return [] }
            let swap = magic == fatMagicSwapped || magic == fat64MagicSwapped
            func u32(_ offset: Int) -> UInt32 {
                let value = word(offset)
                return swap ? value.byteSwapped : value
            }
            func width(_ offset: Int) -> UInt64 {
                guard fat64 else { return UInt64(u32(offset)) }
                let value = bytes.loadUnaligned(fromByteOffset: offset, as: UInt64.self)
                return swap ? value.byteSwapped : value
            }
            let count = Int(u32(4))
            let stride = fat64 ? 32 : 20
            guard (1...32).contains(count), count <= (data.count - 8) / stride else { return [] }
            let headerEnd = 8 + count * stride
            return (0..<count).compactMap { index in
                let entry = 8 + index * stride
                let start = width(entry + 8)
                let size = width(entry + (fat64 ? 16 : 12))
                guard start >= UInt64(headerEnd), start <= UInt64(fileSize),
                      size >= 28, size <= UInt64(fileSize) - start else { return nil }
                let cpu = u32(entry)
                let subtype = u32(entry + 4)
                if start + 28 <= UInt64(data.count), let candidate = thin(Int(start), Int(size)),
                   candidate.slice.cpuType == cpu, candidate.slice.cpuSubtype == subtype {
                    return candidate
                }
                let declared = HostnameEvidence.Slice(architecture: archName(cpu, subtype),
                                                      cpuType: cpu, cpuSubtype: subtype, offset: Int(start),
                                                      length: Int(size), headerRead: false)
                return EvidenceSlice(slice: declared, signatureRange: nil)
            }
        }
    }

    /// The undefined **external** symbols a Mach-O imports — i.e. the
    /// functions it calls in shared libraries (`_connect`, `_dlopen`,
    /// `_SecItemCopyMatching`, …). These are the *capabilities* the binary
    /// references and are the robust, instant answer to "what is this binary
    /// asking the OS to do?" — far more reliable than parsing a full text
    /// disassembly, and readable even on encrypted App Store binaries (the
    /// `__LINKEDIT` symbol table is not encrypted).
    ///
    /// Parses `LC_SYMTAB` in EVERY arch slice directly — no `nm`/`objdump`
    /// dependency, so it works even without Xcode Command Line Tools. Slices
    /// of a universal binary can import different symbols (and x86_64 slices
    /// spell some libc imports differently, e.g. `_stat$INODE64`), so the
    /// result is the de-duplicated union across all slices: a symbol imported
    /// by only one slice is still reported.
    /// Leading underscores are preserved (Mach-O convention). Returns at most
    /// `limit` symbols. Returns `[]` (never throws) for unparseable inputs.
    public static func importedSymbols(of url: URL, limit: Int = 8000) -> [String] {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return [] }
        defer { try? handle.close() }
        guard let fileSize = try? handle.seekToEnd(), fileSize >= 32 else { return [] }
        var out: [String] = []
        var seen = Set<String>()
        for (sliceOffset, sliceSize, is64, headerData) in enumerateSliceHeaders(handle: handle, fileSize: fileSize) {
            guard out.count < limit else { break }
            for name in parseImportedSymbols(handle: handle, sliceOffset: sliceOffset,
                                             sliceSize: sliceSize, headerData: headerData,
                                             is64: is64, limit: limit) {
                guard out.count < limit else { break }
                if seen.insert(name).inserted { out.append(name) }
            }
        }
        return out
    }

    public static func architectures(of url: URL) throws -> [String] {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        let size = try handle.seekToEnd()
        try handle.seek(toOffset: 0)
        let prefix = try handle.read(upToCount: Int(min(size, 64 * 1024))) ?? Data()
        return evidenceSlices(in: prefix, fileSize: Int(clamping: size), readSignature: false).map { $0.slice.architecture }
    }

    // MARK: - Internals

    private static let fatMagic:        UInt32 = 0xCAFEBABE
    private static let fatMagicSwapped: UInt32 = 0xBEBAFECA
    private static let fat64Magic:        UInt32 = 0xCAFEBABF
    private static let fat64MagicSwapped: UInt32 = 0xBFBAFECA

    private static let mh_magic:    UInt32 = 0xFEEDFACE
    private static let mh_cigam:    UInt32 = 0xCEFAEDFE
    private static let mh_magic_64: UInt32 = 0xFEEDFACF
    private static let mh_cigam_64: UInt32 = 0xCFFAEDFE

    // MARK: - Load command parsing

    /// Decode a Mach-O nibble-packed version (X.Y.Z in bits xxxx.yy.zz).
    static func decodeVersion(_ v: UInt32) -> String {
        let x = (v >> 16) & 0xFFFF, y = (v >> 8) & 0xFF, z = v & 0xFF
        return z == 0 ? "\(x).\(y)" : "\(x).\(y).\(z)"
    }

    /// LC_BUILD_VERSION platform id -> name.
    static func platformName(_ p: UInt32) -> String? {
        switch p {
        case 1: return "macOS"
        case 2: return "iOS"
        case 3: return "tvOS"
        case 4: return "watchOS"
        case 5: return "bridgeOS"
        case 6: return "macCatalyst"
        case 7: return "iOS Simulator"
        case 8: return "tvOS Simulator"
        case 9: return "watchOS Simulator"
        case 10: return "DriverKit"
        default: return nil
        }
    }

    private static func parseThinLoadCommands(in data: Data, at sliceOffset: Int, is64: Bool) -> LoadCommandsSummary {
        // mach_header(_64): magic(4) cputype(4) cpusubtype(4) filetype(4)
        //                   ncmds(4) sizeofcmds(4) flags(4) [reserved(4) for 64]
        let headerSize = is64 ? 32 : 28
        guard data.count >= sliceOffset + headerSize else { return .empty }

        let magic = data.withUnsafeBytes {
            $0.baseAddress!.advanced(by: sliceOffset).loadUnaligned(as: UInt32.self)
        }
        let swap = magic == mh_cigam || magic == mh_cigam_64
        func u32(_ off: Int) -> UInt32 {
            let raw = data.withUnsafeBytes {
                $0.baseAddress!.advanced(by: off).loadUnaligned(as: UInt32.self)
            }
            return swap ? raw.byteSwapped : raw
        }

        let ncmds = u32(sliceOffset + 16)
        let sizeofcmds = Int(u32(sliceOffset + 20))
        let cmdEnd = min(data.count, sliceOffset + headerSize + sizeofcmds)
        var cursor = sliceOffset + headerSize

        // Constants
        let LC_REQ_DYLD: UInt32       = 0x80000000
        let LC_LOAD_DYLIB: UInt32     = 0xC
        let LC_LOAD_WEAK_DYLIB: UInt32 = 0x18 | LC_REQ_DYLD
        let LC_REEXPORT_DYLIB: UInt32 = 0x1f | LC_REQ_DYLD
        let LC_LOAD_UPWARD_DYLIB: UInt32 = 0x23 | LC_REQ_DYLD
        let LC_RPATH: UInt32          = 0x1C | LC_REQ_DYLD
        let LC_ENCRYPTION_INFO: UInt32    = 0x21
        let LC_ENCRYPTION_INFO_64: UInt32 = 0x2C
        let LC_SYMTAB: UInt32         = 0x2
        let LC_VERSION_MIN_MACOSX: UInt32   = 0x24
        let LC_VERSION_MIN_IPHONEOS: UInt32 = 0x25
        let LC_VERSION_MIN_TVOS: UInt32     = 0x2F
        let LC_VERSION_MIN_WATCHOS: UInt32  = 0x30
        let LC_BUILD_VERSION: UInt32        = 0x32

        var rpaths: [String] = []
        var dylibs: [String] = []
        var hasEncryptedSegment = false
        var hasSymtab = false
        var symStringCount: UInt32 = 0
        var minOSVersion: String?
        var sdkVersion: String?
        var buildPlatform: String?

        for _ in 0..<Int(ncmds) {
            guard cmdEnd >= cursor + 8 else { break }
            let cmd = u32(cursor)
            let cmdSize = u32(cursor + 4)
            guard cmdSize >= 8, cmdEnd >= cursor + Int(cmdSize) else { break }

            switch cmd {
            case LC_RPATH:
                // rpath_command: cmd(4) cmdsize(4) path_offset(4) path(...)
                if cmdSize >= 12 {
                    let pathOff = u32(cursor + 8)
                    let strStart = cursor + Int(pathOff)
                    let strEnd = cursor + Int(cmdSize)
                    if strStart >= cursor + 12, strStart < strEnd, strEnd <= data.count {
                        rpaths.append(cString(in: data, from: strStart, until: strEnd))
                    }
                }
            case LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LOAD_UPWARD_DYLIB:
                // dylib_command: cmd cmdsize dylib_struct{name_offset(4) timestamp(4) current_ver(4) compat_ver(4)}
                if cmdSize >= 24 {
                    let nameOff = u32(cursor + 8)
                    let strStart = cursor + Int(nameOff)
                    let strEnd = cursor + Int(cmdSize)
                    if strStart >= cursor + 24, strStart < strEnd, strEnd <= data.count {
                        dylibs.append(cString(in: data, from: strStart, until: strEnd))
                    }
                }
            case LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64:
                // encryption_info_command: cmd cmdsize cryptoff cryptsize cryptid [pad]
                if cmdSize >= 20 {
                    let cryptid = u32(cursor + 16)
                    if cryptid != 0 { hasEncryptedSegment = true }
                }
            case LC_SYMTAB:
                // symtab_command: cmd cmdsize symoff nsyms stroff strsize
                if cmdSize >= 24 {
                    hasSymtab = true
                    symStringCount = u32(cursor + 20)
                }
            case LC_BUILD_VERSION:
                // build_version_command: cmd cmdsize platform(4) minos(4) sdk(4) ntools(4)
                if cmdSize >= 24 {
                    buildPlatform = Self.platformName(u32(cursor + 8))
                    minOSVersion = Self.decodeVersion(u32(cursor + 12))
                    let sdk = u32(cursor + 16)
                    if sdk != 0 { sdkVersion = Self.decodeVersion(sdk) }
                }
            case LC_VERSION_MIN_MACOSX, LC_VERSION_MIN_IPHONEOS,
                 LC_VERSION_MIN_TVOS, LC_VERSION_MIN_WATCHOS:
                // version_min_command: cmd cmdsize version(4) sdk(4) -- older form.
                if cmdSize >= 16, minOSVersion == nil {
                    minOSVersion = Self.decodeVersion(u32(cursor + 8))
                    let sdk = u32(cursor + 12)
                    if sdk != 0 { sdkVersion = Self.decodeVersion(sdk) }
                    switch cmd {
                    case LC_VERSION_MIN_MACOSX:   buildPlatform = buildPlatform ?? "macOS"
                    case LC_VERSION_MIN_IPHONEOS: buildPlatform = buildPlatform ?? "iOS"
                    case LC_VERSION_MIN_TVOS:     buildPlatform = buildPlatform ?? "tvOS"
                    default:                      buildPlatform = buildPlatform ?? "watchOS"
                    }
                }
            default:
                break
            }
            cursor += Int(cmdSize)
        }

        // Stripped heuristic: if there's a SYMTAB but its string table is
        // small relative to expectations, the binary's been stripped of
        // local symbols. <4 KB of strings on a non-trivial binary is a
        // strong signal.
        let isStripped = hasSymtab && symStringCount < 4096

        return LoadCommandsSummary(
            rpaths: rpaths, dylibs: dylibs,
            hasEncryptedSegment: hasEncryptedSegment,
            isStripped: isStripped,
            minOSVersion: minOSVersion, sdkVersion: sdkVersion,
            buildPlatform: buildPlatform, sliceCount: 1)
    }

    /// Locate `LC_SYMTAB` (and `LC_DYSYMTAB`) from the already-read header,
    /// then read only the symbol/string regions within `[sliceOffset ..< sliceEnd]`
    /// so huge DMG binaries aren't copied into RAM and malformed universal
    /// binaries cannot read symbols across into a neighboring slice.
    private static func parseImportedSymbols(handle: FileHandle,
                                             sliceOffset: UInt64, sliceSize: UInt64,
                                             headerData: Data,
                                             is64: Bool, limit: Int) -> [String] {
        let headerSize = is64 ? 32 : 28
        guard headerData.count >= headerSize, sliceSize >= UInt64(headerSize) else { return [] }
        let sliceEnd = sliceOffset + sliceSize

        let magic = headerData.withUnsafeBytes {
            $0.baseAddress!.loadUnaligned(as: UInt32.self)
        }
        let swap = magic == mh_cigam || magic == mh_cigam_64
        func u32(_ off: Int) -> UInt32 {
            guard off >= 0, headerData.count >= off + 4 else { return 0 }
            let raw = headerData.withUnsafeBytes {
                $0.baseAddress!.advanced(by: off).loadUnaligned(as: UInt32.self)
            }
            return swap ? raw.byteSwapped : raw
        }

        let LC_SYMTAB: UInt32   = 0x2
        let LC_DYSYMTAB: UInt32 = 0xB
        let ncmds = u32(16)
        let sizeofcmds = Int(u32(20))
        let cmdEnd = min(headerData.count, headerSize + sizeofcmds)
        var cursor = headerSize

        var symoff: UInt32 = 0, nsyms: UInt32 = 0, stroff: UInt32 = 0, strsize: UInt32 = 0
        var foundSymtab = false
        var ilocalsym: UInt32 = 0, nlocalsym: UInt32 = 0
        var iextdefsym: UInt32 = 0, nextdefsym: UInt32 = 0
        var iundefsym: UInt32 = 0, nundefsym: UInt32 = 0
        var foundDysymtab = false
        for _ in 0..<Int(ncmds) {
            guard cmdEnd >= cursor + 8 else { break }
            let cmd = u32(cursor)
            let cmdSize = u32(cursor + 4)
            guard cmdSize >= 8, cmdEnd >= cursor + Int(cmdSize) else { break }
            if cmd == LC_SYMTAB, cmdSize >= 24 {
                symoff  = u32(cursor + 8)
                nsyms   = u32(cursor + 12)
                stroff  = u32(cursor + 16)
                strsize = u32(cursor + 20)
                foundSymtab = true
            } else if cmd == LC_DYSYMTAB, cmdSize >= 80 {
                // dysymtab_command: cmd(0) cmdsize(4) ilocalsym(8) nlocalsym(12)
                //                   iextdefsym(16) nextdefsym(20) iundefsym(24) nundefsym(28)
                ilocalsym  = u32(cursor + 8)
                nlocalsym  = u32(cursor + 12)
                iextdefsym = u32(cursor + 16)
                nextdefsym = u32(cursor + 20)
                iundefsym  = u32(cursor + 24)
                nundefsym  = u32(cursor + 28)
                foundDysymtab = true
            }
            if foundSymtab && foundDysymtab { break }
            cursor += Int(cmdSize)
        }
        guard foundSymtab, nsyms > 0, strsize > 0 else { return [] }

        let nlistSize = is64 ? 16 : 12
        guard UInt64(symoff) < sliceSize,
              UInt64(stroff) < sliceSize else { return [] }
        let symTableBase = sliceOffset + UInt64(symoff)
        let strBase = sliceOffset + UInt64(stroff)

        let symCapBytes: UInt64 = 32 * 1024 * 1024
        let fullSymBytes = UInt64(nsyms) * UInt64(nlistSize)

        let maxStrBytes = min(UInt64(strsize), sliceEnd - strBase, 64 * 1024 * 1024)
        guard let strData = readRange(handle, offset: strBase, count: Int(maxStrBytes)),
              !strData.isEmpty else { return [] }

        // When the full symbol table exceeds 32 MiB and LC_DYSYMTAB's three
        // contiguous partitions [local | extdef | undef] start at 0 and cover
        // nsyms with nundefsym > 0, seek directly to [iundefsym ..< nsyms].
        // Otherwise walk the full symbol table in bounded 4 MiB chunks (up to
        // 128 MiB) so a crafted nundefsym = 0 or huge unindexed table cannot
        // hide imports past 32 MiB while keeping peak memory strictly bounded.
        let dysymtabConsistent = foundDysymtab
            && nundefsym > 0
            && ilocalsym == 0
            && UInt64(iextdefsym) == UInt64(nlocalsym)
            && UInt64(nlocalsym) + UInt64(nextdefsym) == UInt64(iundefsym)
            && UInt64(iundefsym) + UInt64(nundefsym) == UInt64(nsyms)

        if fullSymBytes > symCapBytes && dysymtabConsistent {
            let startByteOffset = UInt64(iundefsym) * UInt64(nlistSize)
            guard startByteOffset < sliceEnd - symTableBase else { return [] }
            let symBase = symTableBase + startByteOffset
            let maxSymBytes = min(UInt64(nundefsym) * UInt64(nlistSize), sliceEnd - symBase, symCapBytes)
            guard let symData = readRange(handle, offset: symBase, count: Int(maxSymBytes)),
                  !symData.isEmpty else { return [] }
            var out: [String] = []
            var seen = Set<String>()
            safeWalk(symData: symData, strData: strData, swap: swap,
                     nsyms: nundefsym, nlistSize: nlistSize, limit: limit,
                     out: &out, seen: &seen)
            return out
        }

        // Stream full symbol table in bounded 4 MiB chunks (aligned to nlistSize)
        // up to a 128 MiB scan ceiling, exiting early once `limit` is reached.
        let maxFallbackBytes: UInt64 = 128 * 1024 * 1024
        let totalSymBytes = min(fullSymBytes, sliceEnd - symTableBase, maxFallbackBytes)
        let chunkSyms = (4 * 1024 * 1024) / nlistSize
        let chunkBytes = UInt64(chunkSyms * nlistSize)

        var out: [String] = []
        var seen = Set<String>()
        var offsetInTable: UInt64 = 0
        while offsetInTable < totalSymBytes && out.count < limit {
            let remaining = totalSymBytes - offsetInTable
            let toRead = min(chunkBytes, remaining)
            let alignedRead = (toRead / UInt64(nlistSize)) * UInt64(nlistSize)
            guard alignedRead > 0 else { break }
            guard let symData = readRange(handle, offset: symTableBase + offsetInTable, count: Int(alignedRead)),
                  !symData.isEmpty else { break }
            let symsInChunk = UInt32(symData.count / nlistSize)
            safeWalk(symData: symData, strData: strData, swap: swap,
                     nsyms: symsInChunk, nlistSize: nlistSize, limit: limit,
                     out: &out, seen: &seen)
            offsetInTable += UInt64(symData.count)
            if symData.count < Int(alignedRead) { break }
        }
        return out
    }

    private static func safeWalk(symData: Data, strData: Data, swap: Bool,
                                 nsyms: UInt32, nlistSize: Int, limit: Int,
                                 out: inout [String], seen: inout Set<String>) {
        // nlist(_64): n_strx(4) n_type(1) n_sect(1) n_desc(2) n_value(4/8)
        let N_STAB: UInt8 = 0xe0
        let N_TYPE: UInt8 = 0x0e
        let N_EXT:  UInt8 = 0x01
        let N_UNDF: UInt8 = 0x00
        // Cap individual symbol length and require an explicit in-bounds NUL
        // terminator so an adversarial unterminated string table cannot cause
        // quadratic scans or OOM allocations.
        let maxSymbolNameBytes = 4096

        let symCount = min(Int(nsyms), symData.count / nlistSize)
        let strEnd = strData.count
        symData.withUnsafeBytes { symRB in
            guard let symBase = symRB.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            strData.withUnsafeBytes { strRB in
                guard let strBase = strRB.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                func u32at(_ off: Int) -> UInt32 {
                    let v = UnsafeRawPointer(symBase + off).loadUnaligned(as: UInt32.self)
                    return swap ? v.byteSwapped : v
                }
                for i in 0..<symCount {
                    if out.count >= limit { break }
                    let entry = i * nlistSize
                    let nType = symBase[entry + 4]
                    if (nType & N_STAB) != 0 { continue }
                    guard (nType & N_TYPE) == N_UNDF, (nType & N_EXT) != 0 else { continue }
                    let nStrx = Int(u32at(entry))
                    guard nStrx >= 0, nStrx < strEnd else { continue }
                    let scanEnd = min(strEnd, nStrx + maxSymbolNameBytes)
                    var j = nStrx
                    while j < scanEnd, strBase[j] != 0 { j += 1 }
                    guard j > nStrx, j < scanEnd, strBase[j] == 0 else { continue }
                    let bytes = UnsafeBufferPointer(start: strBase + nStrx, count: j - nStrx)
                    if let name = String(bytes: bytes, encoding: .utf8), seen.insert(name).inserted {
                        out.append(name)
                    }
                }
            }
        }
    }

    private static func cString(in data: Data, from start: Int, until end: Int) -> String {
        var bytes = [UInt8]()
        bytes.reserveCapacity(end - start)
        var i = start
        data.withUnsafeBytes { rb in
            let base = rb.baseAddress!.assumingMemoryBound(to: UInt8.self)
            while i < end {
                let b = base[i]
                if b == 0 { return }  // returns from the closure only
                bytes.append(b)
                i += 1
            }
        }
        return String(bytes: bytes, encoding: .utf8) ?? ""
    }

    /// These names also select a specific slice in Apple's objdump/otool. The high
    /// byte of cpusubtype holds capability bits. Keep it in the evidence identity,
    /// but use the base subtype for the tool selector.
    enum DisassemblyArchitecture: String, CaseIterable {
        case arm64, arm64e
        case arm64X1 = "arm64.x1", arm64eX1 = "arm64e.x1"
        case x86_64, x86_64h, i386

        init?(cpu: UInt32, subtype: UInt32) {
            switch (cpu, subtype & 0x00ff_ffff) {
            case (0x0100_000c, 0): self = .arm64
            case (0x0100_000c, 2): self = .arm64e
            case (0x0100_000c, 3): self = .arm64X1
            case (0x0100_000c, 12): self = .arm64eX1
            case (0x0100_0007, 3): self = .x86_64
            case (0x0100_0007, 8): self = .x86_64h
            case (7, 3): self = .i386
            default: return nil
            }
        }
    }

    static func archName(_ cpu: UInt32, _ subtype: UInt32) -> String {
        DisassemblyArchitecture(cpu: cpu, subtype: subtype)?.rawValue ?? legacyArchName(cpu)
    }

    /// Family-only labels written by older hostname evidence reports.
    static func legacyArchName(_ cpu: UInt32) -> String {
        let cputype = Int32(bitPattern: cpu)
        // Subset of <mach/machine.h>
        let CPU_ARCH_ABI64: Int32 = 0x01000000
        let CPU_ARCH_ABI64_32: Int32 = 0x02000000
        let typeOnly = cputype & ~(CPU_ARCH_ABI64 | CPU_ARCH_ABI64_32)
        switch typeOnly {
        case 7:  return (cputype & CPU_ARCH_ABI64) != 0 ? "x86_64" : "i386"
        case 12: return (cputype & CPU_ARCH_ABI64) != 0 ? "arm64"  : "arm"
        case 18: return "ppc"
        default: return "cputype:\(cputype)"
        }
    }
}
