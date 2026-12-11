import Foundation

/// Forensic analysis of `objdump -d` output (or any disassembler that emits
/// AT&T-flavoured listings with Mach-O symbol-stub annotations).
///
/// The goal is **plain-English narrative for non-experts**. Reading raw
/// `mov`/`add`/`bl` instructions is meaningless to most users, so this
/// analyzer extracts the bits a human can actually act on:
///
///   * **External calls** — `bl … ; symbol stub for: _foo` lines tell you
///     what the binary is *asking the operating system to do*. Counting
///     and categorising those reveals capabilities (file I/O, networking,
///     keychain access, `system()` calls, etc).
///   * **String literals** — `; literal pool for: "…"` reveals embedded
///     paths, URLs, error messages, and command lines.
///   * **High-level patterns** — combinations of the above let us infer
///     architectural facts: "this is a stub launcher", "uses Chromium's
///     PartitionAlloc", "hooks malloc", "does C++ exception unwinding",
///     "talks to the keychain".
///
/// The analyzer is **deliberately format-tolerant**: objdump's output
/// changes between LLVM versions, otool's `-tV` looks slightly different,
/// and Apple sometimes annotates symbols with `_<name>` and sometimes
/// without the underscore. We use loose regex matching and treat anything
/// we can't recognise as a no-op rather than failing.
public enum DisassemblyAnalyzer {

    // MARK: - Public types

    public struct Summary: Sendable, Hashable, Codable {
        public var totalLines: Int
        public var totalInstructions: Int
        public var totalFunctions: Int
        public var architecture: String?
        public var externalCalls: [ExternalCall]
        public var stringLiterals: [String]
        public var detectedPatterns: [Pattern]
        /// Functions that contain at least one networking-capable call site.
        /// This is the *static capability* answer to "what code could open an
        /// outbound connection?" — it does **not** prove that any particular
        /// runtime request originated here (the disassembler can't see the
        /// call stack). See `NetworkCallSite`.
        public var networkCallSites: [NetworkCallSite]
        /// One-paragraph plain-English narrative, ready for display.
        public var narrative: String

        public init(totalLines: Int = 0,
                    totalInstructions: Int = 0,
                    totalFunctions: Int = 0,
                    architecture: String? = nil,
                    externalCalls: [ExternalCall] = [],
                    stringLiterals: [String] = [],
                    detectedPatterns: [Pattern] = [],
                    networkCallSites: [NetworkCallSite] = [],
                    narrative: String = "") {
            self.totalLines = totalLines
            self.totalInstructions = totalInstructions
            self.totalFunctions = totalFunctions
            self.architecture = architecture
            self.externalCalls = externalCalls
            self.stringLiterals = stringLiterals
            self.detectedPatterns = detectedPatterns
            self.networkCallSites = networkCallSites
            self.narrative = narrative
        }
    }

    /// A disassembler annotation ties an instruction address to a literal in this slice.
    /// Only the exact selected hostname is queried. Application strings are not retained here.
    public struct HostnameReference: Hashable, Sendable, Codable {
        public let address: UInt64
        public let isObjectiveCString: Bool
        public let inLongerText: Bool
        public let isURLAuthority: Bool
    }

    public struct HostnameReferences: Hashable, Sendable, Codable {
        public let shown: [HostnameReference]
        public let total: Int
    }

    private static let referenceLine = try! NSRegularExpression(
        pattern: #"^\s*([0-9A-Fa-f]{4,16})[:\s]\s*(?:[0-9A-Fa-f]{2}[ \t]+){0,16}[A-Za-z][A-Za-z0-9.]*\s+(?:[^;#]|#(?!#))*(?:;|##)\s*(Objc cfstring ref|literal pool for):\s*@?"(.*)"\s*$"#)

    /// LLVM quotes C literal-pool bytes, including UTF-8 bytes as three-digit octal.
    /// Objective-C constant-string annotations display the original text verbatim.
    private static func instructionLiteral(in line: String) -> (address: UInt64, objc: Bool, display: String, value: String?)? {
        guard line.contains("literal pool for:") || line.contains("Objc cfstring ref:") else { return nil }
        let text = line as NSString
        guard let row = referenceLine.firstMatch(in: line, range: NSRange(location: 0, length: text.length)),
              let address = UInt64(text.substring(with: row.range(at: 1)), radix: 16) else { return nil }
        let objc = text.substring(with: row.range(at: 2)) == "Objc cfstring ref"
        let display = text.substring(with: row.range(at: 3))
        return (address, objc, display, objc ? display : decodedLiteralPool(display))
    }

    private static func decodedLiteralPool(_ display: String) -> String? {
        guard display.utf8.contains(92) else { return display }
        let bytes = Array(display.utf8)
        var decoded = [UInt8]()
        decoded.reserveCapacity(bytes.count)
        var i = 0
        while i < bytes.count {
            let byte = bytes[i]
            i += 1
            guard byte == 92 else { decoded.append(byte); continue }
            guard i < bytes.count else { return nil }
            let escaped = bytes[i]
            i += 1
            switch escaped {
            case 34, 92: decoded.append(escaped)
            case 110: decoded.append(10)
            case 116: decoded.append(9)
            case 48...51:
                guard i + 1 < bytes.count, (48...55).contains(bytes[i]), (48...55).contains(bytes[i + 1]) else { return nil }
                decoded.append((escaped - 48) * 64 + (bytes[i] - 48) * 8 + (bytes[i + 1] - 48))
                i += 2
            default: return nil
            }
        }
        return String(bytes: decoded, encoding: .utf8)
    }

    public static func references(to hostname: String, in listing: String) -> HostnameReferences {
        let host = hostname.lowercased()
        guard DomainValidator.isRegisteredHostname(host) else { return .init(shown: [], total: 0) }
        var shown: [HostnameReference] = []
        var addresses = Set<UInt64>()
        listing.enumerateLines { line, _ in
            // The displayed literal may spell a hostname with percent or JSON escapes.
            // Filter on the annotation type, then apply the same evidence rules as the file scan.
            guard let annotation = instructionLiteral(in: line), let literal = annotation.value else { return }
            var sample = HostnameSample()
            sample.collect(literal, encoding: "Disassembly annotation", wholeBareLiteral: true, boundedURL: true)
            guard let match = sample.hits[host], addresses.insert(annotation.address).inserted else { return }
            if shown.count < 12 {
                shown.append(.init(address: annotation.address, isObjectiveCString: annotation.objc,
                                   inLongerText: literal.contains(where: { $0.isWhitespace }), isURLAuthority: match.inURL == true))
            }
        }
        return .init(shown: shown, total: addresses.count)
    }

    /// One function that contains networking-capable call sites, plus any
    /// host/URL-looking string literals that appear inside its body.
    ///
    /// This is intentionally a *candidate* — the static disassembly tells us
    /// which functions are **capable** of opening a connection, and what
    /// destinations they reference, but not which one actually serviced a
    /// given runtime TCP request. Bridging that gap needs a captured backtrace
    /// at `connect()` time (a future privileged-helper / interposition tier).
    public struct NetworkCallSite: Sendable, Hashable, Codable, Identifiable {
        public var id: String { function }
        /// The enclosing function's symbol name as it appears in the
        /// disassembly, e.g. `_main`, `__ZN3net6Socket7ConnectEv`.
        public let function: String
        /// The function's start address as printed by the disassembler (hex,
        /// no `0x` prefix), e.g. `100003abc`. Lets the decompiler find the
        /// function by address when the name is stripped or renamed. `nil` if
        /// the disassembly didn't expose an address.
        public let address: String?
        /// Networking-category symbols this function calls, with call counts,
        /// ordered most-frequent first.
        public let calls: [ExternalCall]
        /// Host / URL-looking string literals found inside this function's
        /// body — best-effort candidate destinations.
        public let hostHints: [String]
        /// Architecture explicitly requested from the disassembler.
        public var architecture: String? = nil
        public var incompleteBody: Bool? = nil
        /// The disassembly contained multiple labels with this name.
        public let ambiguousSymbol: Bool?

        public init(function: String, address: String? = nil,
                    calls: [ExternalCall], hostHints: [String], ambiguousSymbol: Bool? = nil) {
            self.function = function
            self.address = address
            self.calls = calls
            self.hostHints = hostHints
            self.ambiguousSymbol = ambiguousSymbol
        }

        public var nearbyHostnames: [String] {
            var sample = HostnameSample()
            for literal in hostHints { sample.collect(literal, encoding: "Code hint", wholeBareLiteral: true, boundedURL: true) }
            return sample.hits.keys.sorted()
        }

        /// Total networking call count across all symbols, used for ranking.
        public var totalCallCount: Int { calls.reduce(0) { $0 + $1.callCount } }
    }

    public struct ExternalCall: Sendable, Hashable, Codable, Identifiable {
        public var id: String { symbol }
        /// The mangled / decorated name as it appears in the disassembly,
        /// e.g. `_dlopen`, `_NSGetExecutablePath`, `___stack_chk_fail`.
        public let symbol: String
        /// The category we've assigned this symbol to.
        public let category: Category
        /// How many times the binary called this symbol (across all
        /// functions in the disassembly window we analysed).
        public let callCount: Int
        /// Short human label, e.g. "Open shared library", "Read keychain
        /// item", "Launch shell command".
        public let humanLabel: String
        /// KB article ID if there's a deeper write-up, else nil.
        public let kbArticleID: String?

        public init(symbol: String, category: Category, callCount: Int,
                    humanLabel: String, kbArticleID: String? = nil) {
            self.symbol = symbol
            self.category = category
            self.callCount = callCount
            self.humanLabel = humanLabel
            self.kbArticleID = kbArticleID
        }
    }

    public enum Category: String, Sendable, Hashable, Codable, CaseIterable {
        case fileIO            = "File I/O"
        case process           = "Process control"
        case dynamicLoading    = "Dynamic loading"
        case networking        = "Networking"
        case crypto            = "Cryptography"
        case keychain          = "Keychain"
        case stringOps         = "String / memory ops"
        case memoryAlloc       = "Memory allocation"
        case threading         = "Threading"
        case errorHandling     = "Errors & exceptions"
        case privacy           = "Privacy-sensitive"
        case ipc               = "IPC"
        case shell             = "Shell execution"
        case objc              = "Objective-C runtime"
        case swift             = "Swift runtime"
        case cppRuntime        = "C++ runtime"
        case other             = "Other"
    }

    public struct Pattern: Sendable, Hashable, Codable, Identifiable {
        public var id: String { kind.rawValue }
        public enum Kind: String, Sendable, Hashable, Codable {
            case stubLauncher
            case partitionAlloc
            case mallocInterception
            case cppExceptions
            case keychainAccess
            case shellExecution
            case networkConnection
            case cryptoUse
            case dyldInjectionHooks
            case keyloggerLikely
            case privilegeEscalation
        }
        public let kind: Kind
        public let title: String
        public let summary: String
        public let confidence: Confidence
        /// The symbols / strings that triggered this detection. Lets the UI
        /// show "why we think so" so the user can audit the inference.
        public let evidence: [String]
        public let kbArticleID: String?

        public enum Confidence: String, Sendable, Hashable, Codable {
            case low, medium, high
        }
    }

    // MARK: - Entry point

    /// Analyse a chunk of disassembly text. Designed to be cheap enough to
    /// run on a few hundred kilobytes of objdump output on the main thread
    /// without locking the UI noticeably; for whole-binary dumps the caller
    /// should run this on a background queue.
    public static func analyse(disassembly text: String, maxLines: Int = 200_000, truncated: Bool = false) -> Summary {
        // Hard cap: enormous binaries (Chrome's framework is ~600 MB of
        // text when fully disassembled) would otherwise dominate the run.
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false)
        let cappedLines = lines.prefix(maxLines)

        var totalInstr = 0
        var totalFns = 0
        var arch: String? = nil
        var stubCounts: [String: Int] = [:]
        var literals: [String] = []
        var seenLiterals = Set<String>()

        // Per-function attribution for the network call-site map. We track the
        // function we're currently inside (set whenever a bare `_label:` line
        // appears) and bucket networking-category stub calls + host-looking
        // literals under it.
        var currentFunction: String? = nil
        var seenFunctions = Set<String>(), repeatedFunctions = Set<String>()
        var fnNetCalls: [String: [String: Int]] = [:]   // fn -> symbol -> count
        var fnHostHints: [String: [String]] = [:]       // fn -> ordered hints
        var fnHostSeen: [String: Set<String>] = [:]
        var incompleteLiteralFunctions = Set<String>()      // fn -> dedup set
        var fnOrder: [String] = []                       // first-seen order of net fns
        var fnAddress: [String: String] = [:]            // fn -> start address (hex)
        // After a function label we grab the address off the first following
        // instruction line; this holds the function still awaiting one.
        var awaitingAddressFor: String? = nil

        // Cheap regex objects, compiled once per call.
        // NB: NSRegularExpression is intentionally not stored statically —
        // these patterns are very fast and the analyzer is rarely called.
        // Annotations are introduced by `;` in `otool -tV` output and by `##`
        // in modern LLVM `objdump --macho` output — match either.
        let stubRE = try? NSRegularExpression(
            pattern: #"(?:;|#)+\s*symbol stub for:\s*([A-Za-z0-9_\$\.@:]+)"#,
            options: [])
        let archRE = try? NSRegularExpression(
            pattern: #"(?:file format|architecture)\s+\(?([A-Za-z0-9_.\-]+)"#,
            options: [])
        // Leading address on an instruction line: objdump's "100003abc:" or
        // otool's "0000000100003abc" (then a colon, tab, or space).
        let addrRE = try? NSRegularExpression(
            pattern: #"^\s*([0-9a-fA-F]{4,})[:\s]"#,
            options: [])

        for line in cappedLines {
            guard !line.isEmpty else { continue }
            let s = String(line)
            var cachedRange: NSRange?
            func fullRange() -> NSRange {
                if let r = cachedRange { return r }
                let r = NSRange(s.startIndex..<s.endIndex, in: s)
                cachedRange = r
                return r
            }

            // First instruction line after a function label carries the
            // function's start address.
            if let fn = awaitingAddressFor,
               let m = addrRE?.firstMatch(in: s, range: fullRange()),
               m.numberOfRanges > 1, let rg = Range(m.range(at: 1), in: s) {
                fnAddress[fn] = String(s[rg])
                awaitingAddressFor = nil
            }

            if arch == nil, (s.utf8.contains(102) || s.utf8.contains(97)),
               (s.contains("file format") || s.contains("architecture")),
               let m = archRE?.firstMatch(in: s, range: fullRange()),
               m.numberOfRanges > 1, let rg = Range(m.range(at: 1), in: s) {
                arch = String(s[rg])
            }
            if s.utf8.contains(58), s.contains("symbol stub for:"),
               let m = stubRE?.firstMatch(in: s, range: fullRange()),
               m.numberOfRanges > 1, let rg = Range(m.range(at: 1), in: s) {
                let sym = String(s[rg])
                stubCounts[sym, default: 0] += 1
                // Attribute networking calls to the enclosing function.
                if let fn = currentFunction,
                   SymbolDictionary.lookup(sym).category == .networking {
                    if fnNetCalls[fn] == nil { fnOrder.append(fn) }
                    fnNetCalls[fn, default: [:]][sym, default: 0] += 1
                }
            }
            if s.utf8.contains(58), let annotation = instructionLiteral(in: s) {
                // Keep the disassembly summary's existing displayed C literals.
                if !annotation.objc, !annotation.display.isEmpty, annotation.display.count <= 240,
                   seenLiterals.insert(annotation.display).inserted {
                    literals.append(annotation.display)
                }
                if let fn = currentFunction {
                    if let literal = annotation.value {
                        if isHostLike(literal), fnHostSeen[fn, default: []].insert(literal).inserted {
                            fnHostHints[fn, default: []].append(literal)
                        }
                    } else if annotation.display.contains(".") || annotation.display.contains("%") {
                        incompleteLiteralFunctions.insert(fn)
                    }
                }
            }
            if Self.isFunctionLabel(s) {
                totalFns += 1
                // `s` is a bare `label:` line; drop the trailing colon.
                let name = String(s.trimmingCharacters(in: .whitespaces).dropLast())
                if !seenFunctions.insert(name).inserted { repeatedFunctions.insert(name) }
                currentFunction = name
                awaitingAddressFor = name
            } else if Self.isInstructionLine(s) {
                totalInstr += 1
            }
        }

        // Resolve external calls into the rich form, sorted by frequency.
        let calls: [ExternalCall] = stubCounts
            .map { (sym, count) -> ExternalCall in
                let info = SymbolDictionary.lookup(sym)
                return ExternalCall(symbol: sym,
                                    category: info.category,
                                    callCount: count,
                                    humanLabel: info.label,
                                    kbArticleID: info.kbArticleID)
            }
            .sorted {
                if $0.callCount != $1.callCount { return $0.callCount > $1.callCount }
                return $0.symbol < $1.symbol
            }

        // Build the per-function network call-site map, ranked by how many
        // networking calls each function makes (busiest first).
        let netSites: [NetworkCallSite] = fnOrder.compactMap { fn -> NetworkCallSite? in
            guard let counts = fnNetCalls[fn] else { return nil }
            let fnCalls = counts
                .map { (sym, count) -> ExternalCall in
                    let info = SymbolDictionary.lookup(sym)
                    return ExternalCall(symbol: sym, category: info.category,
                                        callCount: count, humanLabel: info.label,
                                        kbArticleID: info.kbArticleID)
                }
                .sorted {
                    if $0.callCount != $1.callCount { return $0.callCount > $1.callCount }
                    return $0.symbol < $1.symbol
                }
            var hostSample = HostnameSample()
            for hint in fnHostHints[fn] ?? [] {
                hostSample.collect(hint, encoding: "Code hint", wholeBareLiteral: true, boundedURL: true)
            }
            var site = NetworkCallSite(function: fn, address: fnAddress[fn], calls: fnCalls,
                                       hostHints: hostSample.hits.keys.sorted(), ambiguousSymbol: repeatedFunctions.contains(fn) ? true : nil)
            if incompleteLiteralFunctions.contains(fn) || !hostSample.limits.allSatisfy(HostnameEvidence.isTokenScopeNote)
                || ((truncated || lines.count > maxLines) && fn == currentFunction) {
                site.incompleteBody = true
            }
            return site
        }
        .sorted {
            if $0.totalCallCount != $1.totalCallCount { return $0.totalCallCount > $1.totalCallCount }
            return $0.function < $1.function
        }

        let patterns = PatternDetector.detect(calls: calls, literals: literals)
        let narrative = NarrativeBuilder.build(
            totalInstr: totalInstr, totalFns: totalFns,
            architecture: arch, calls: calls, patterns: patterns)

        return Summary(
            totalLines: lines.count,
            totalInstructions: totalInstr,
            totalFunctions: totalFns,
            architecture: arch,
            externalCalls: calls,
            stringLiterals: literals,
            detectedPatterns: patterns,
            networkCallSites: netSites,
            narrative: narrative
        )
    }

    private static func isFunctionLabel(_ s: String) -> Bool {
        let bytes = Array(s.utf8)
        guard !bytes.isEmpty else { return false }
        let first = bytes[0]
        guard first == 95 || (65...90).contains(first) || (97...122).contains(first) else { return false }
        var end = bytes.count
        while end > 0, bytes[end - 1] == 32 || bytes[end - 1] == 9 || bytes[end - 1] == 13 { end -= 1 }
        guard end >= 2, bytes[end - 1] == 58 else { return false }
        for i in 1..<(end - 1) {
            let b = bytes[i]
            guard (65...90).contains(b) || (97...122).contains(b) || (48...57).contains(b)
                    || b == 95 || b == 46 || b == 36 else { return false }
        }
        return true
    }

    private static func isInstructionLine(_ s: String) -> Bool {
        let bytes = Array(s.utf8)
        var i = 0
        while i < bytes.count, bytes[i] == 32 || bytes[i] == 9 { i += 1 }
        let hexStart = i
        @inline(__always) func isHex(_ b: UInt8) -> Bool {
            (48...57).contains(b) || (65...70).contains(b) || (97...102).contains(b)
        }
        while i < bytes.count, isHex(bytes[i]) { i += 1 }
        guard i > hexStart else { return false }
        if i < bytes.count, bytes[i] == 58 { i += 1 }
        let wsStart = i
        while i < bytes.count, bytes[i] == 32 || bytes[i] == 9 { i += 1 }
        guard i > wsStart else { return false }
        // Optional raw instruction hex bytes ("aa bb cc dd ").
        while i + 2 < bytes.count, isHex(bytes[i]), isHex(bytes[i + 1]), bytes[i + 2] == 32 {
            i += 3
        }
        while i < bytes.count, bytes[i] == 32 || bytes[i] == 9 { i += 1 }
        return i < bytes.count && (97...122).contains(bytes[i])
    }

    // MARK: - Disassembling (Core-side tool runner)

    /// Find a disassembler (`objdump` preferred for its symbol annotations,
    /// `otool` as a fallback) and dump `executable`'s text section. Returns the
    /// disassembly text, or nil if no tool is installed or the run produced
    /// nothing. Synchronous — callers on a hot path should gate by binary size
    /// first (`objdump` on a 600 MB framework is not free).
    public static func disassemble(executable: URL,
                                   maxBytes: Int = 4 * 1024 * 1024,
                                   timeout: TimeInterval = 20) -> String? {
        scanDisassembly(executable: executable, maxBytes: maxBytes, timeout: timeout).text
    }

    /// Drain stdout as the tool runs. A full pipe can otherwise stall objdump
    /// before its first useful page of output reaches the report.
    public static func scanDisassembly(executable: URL, architecture: String? = nil, maxBytes: Int = 4 * 1024 * 1024,
                                timeout: TimeInterval = 20) -> (text: String?, limit: String?) {
        let roots = ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin",
                     "/Library/Developer/CommandLineTools/usr/bin"]
        let fm = FileManager.default
        var tool: (path: String, args: [String])? = nil
        for root in roots where tool == nil {
            let p = "\(root)/objdump"
            if fm.isExecutableFile(atPath: p) {
                tool = (p, ["-d", "--no-show-raw-insn", "--macho"] + (architecture.map { ["--arch=" + $0] } ?? []))
            }
        }
        for root in roots where tool == nil {
            let p = "\(root)/otool"
            if fm.isExecutableFile(atPath: p) { tool = (p, ["-tV"] + (architecture.map { ["-arch", $0] } ?? [])) }
        }
        guard let tool else { return (nil, "Disassembler unavailable") }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: tool.path)
        process.arguments = tool.args + [executable.path]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        do { try process.run() } catch { return (nil, "Disassembler failed to launch") }
        let watchdog = DispatchWorkItem {
            if process.isRunning { kill(process.processIdentifier, SIGKILL) }
        }
        let deadline = DispatchTime.now() + timeout
        DispatchQueue.global().asyncAfter(deadline: deadline, execute: watchdog)
        defer { watchdog.cancel() }

        let cap = max(0, maxBytes)
        var bytes = Data(), limit: String?
        while true {
            let chunk = pipe.fileHandleForReading.readData(ofLength: 64 * 1024)
            if chunk.isEmpty { break }
            let room = cap - bytes.count
            bytes.append(chunk.prefix(room))
            if chunk.count > room {
                limit = "Disassembly output limit"
                if process.isRunning { kill(process.processIdentifier, SIGKILL) }
                break
            }
        }
        process.waitUntilExit()
        if limit == nil, process.terminationStatus != 0 {
            limit = DispatchTime.now() >= deadline ? "Disassembly deadline" : "Disassembler exited early"
        }
        if limit != nil {
            // The partial final instruction or symbol is not evidence.
            bytes = bytes.prefix(upTo: bytes.lastIndex(of: 10) ?? bytes.startIndex)
        }
        guard !bytes.isEmpty else { return (nil, limit ?? "No disassembly returned") }
        return (String(decoding: bytes, as: UTF8.self), limit)
    }

    /// True when a string literal looks like a hostname or URL — used to
    /// surface candidate destinations next to a function's network calls.
    /// Deliberately conservative: rejects file paths and anything with spaces.
    static func isHostLike(_ raw: String) -> Bool {
        let s = raw.trimmingCharacters(in: .whitespaces)
        if s.contains("://") || HostnameSample.startsWithURL(s) { return true }
        // Entity-encoded links may have no literal URL prefix or dot. The shared
        // hostname parser validates the tag and extracts only its authority.
        if s.utf8.contains(60), s.utf8.contains(38), s.utf8.contains(61) { return true }
        if s.first == "{" || s.first == "[", HostnameSample.embeddedJSON(s, truncated: false) != nil { return true }
        // Bare domain — share the scanner's validator so a real IANA TLD and a
        // non-reverse-DNS first label are required here too (no bundle IDs /
        // cert fields masquerading as network destinations).
        guard s.count <= 253 else { return false }
        return DomainValidator.isLikelyDomain(s)
    }

    // MARK: - Reusable categorisation (shared with the import-based summary)

    /// Categorise a set of raw imported/called symbols into ranked
    /// `ExternalCall`s. Used by `BinaryCapabilityAnalyzer`, which feeds the
    /// Mach-O **import table** (not a text disassembly) through the same
    /// dictionary the disassembly path uses — so both surfaces speak the
    /// same language. `counts` lets the disassembly path pass real call
    /// counts; the import path passes 1 (presence, not frequency).
    public static func classify(symbols: [String], counts: [String: Int] = [:]) -> [ExternalCall] {
        var seen = Set<String>()
        return symbols.compactMap { sym -> ExternalCall? in
            guard seen.insert(sym).inserted else { return nil }
            let info = SymbolDictionary.lookup(sym)
            return ExternalCall(symbol: sym,
                                category: info.category,
                                callCount: counts[sym] ?? 1,
                                humanLabel: info.label,
                                kbArticleID: info.kbArticleID)
        }
        .sorted {
            if $0.callCount != $1.callCount { return $0.callCount > $1.callCount }
            return $0.symbol < $1.symbol
        }
    }

    /// Run the pattern detector over a set of calls + string literals.
    /// Exposed so the import-based summary reuses the exact same heuristics
    /// (stub launcher, keychain, shell, crypto, keylogger smell, …).
    public static func detectPatterns(calls: [ExternalCall], literals: [String]) -> [Pattern] {
        PatternDetector.detect(calls: calls, literals: literals)
    }

    // MARK: - Symbol dictionary
    //
    // Intentionally pragmatic, not exhaustive. We're not trying to model
    // every libc function — only the ones a non-expert would want flagged
    // because they hint at a *capability*. Anything not listed falls back
    // to a heuristic categorisation by name prefix.

    enum SymbolDictionary {
        struct Info { let category: Category; let label: String; let kbArticleID: String? }

        static func lookup(_ symbol: String) -> Info {
            // Strip leading underscore (Mach-O convention).
            let s = symbol.hasPrefix("_") ? String(symbol.dropFirst()) : symbol
            if let exact = exact[s] { return exact }
            // Heuristic by prefix (alphabetical).
            if s.hasPrefix("AVCapture")               { return .init(category: .privacy, label: "Camera / microphone capture", kbArticleID: "privacy-NSCameraUsageDescription") }
            if s.hasPrefix("AX") && s.contains("Trusted") { return .init(category: .privacy, label: "Accessibility API check", kbArticleID: nil) }
            if s.hasPrefix("CB")                      { return .init(category: .privacy, label: "Bluetooth (CoreBluetooth)", kbArticleID: nil) }
            if s.hasPrefix("CC")                      { return .init(category: .crypto, label: "CommonCrypto primitive", kbArticleID: nil) }
            if s.hasPrefix("CFNetwork") || s.hasPrefix("CFURL") || s.hasPrefix("CFHTTP") {
                return .init(category: .networking, label: "CoreFoundation networking", kbArticleID: nil)
            }
            if s.hasPrefix("nw_") {
                return .init(category: .networking, label: "Network.framework", kbArticleID: nil)
            }
            if s.hasPrefix("CL")                      { return .init(category: .privacy, label: "Location services", kbArticleID: "privacy-NSLocationUsageDescription") }
            if s.hasPrefix("CN")                      { return .init(category: .privacy, label: "Contacts framework", kbArticleID: "privacy-NSContactsUsageDescription") }
            if s.hasPrefix("CGDisplay") || s.hasPrefix("CGWindow") || s.hasPrefix("ScreenCapture") {
                return .init(category: .privacy, label: "Screen capture", kbArticleID: "privacy-NSScreenCaptureUsageDescription")
            }
            if s.hasPrefix("EK")                      { return .init(category: .privacy, label: "Calendar / reminders", kbArticleID: "privacy-NSCalendarsUsageDescription") }
            if s.hasPrefix("PH")                      { return .init(category: .privacy, label: "Photos library", kbArticleID: "privacy-NSPhotoLibraryUsageDescription") }
            if s.hasPrefix("HM")                      { return .init(category: .privacy, label: "HomeKit", kbArticleID: nil) }
            if s.hasPrefix("SecKeychain") || s.hasPrefix("kSecClass") {
                return .init(category: .keychain, label: "Keychain access", kbArticleID: nil)
            }
            if s.hasPrefix("Sec") || s.hasPrefix("SSL") {
                return .init(category: .crypto, label: "Security framework", kbArticleID: nil)
            }
            if s.hasPrefix("__cxa") || s.hasPrefix("_Unwind") || s.hasPrefix("Unwind") {
                return .init(category: .cppRuntime, label: "C++ exception machinery", kbArticleID: "asm-cpp-exceptions")
            }
            if s.hasPrefix("objc_") || s.hasPrefix("_objc_") {
                return .init(category: .objc, label: "Objective-C runtime", kbArticleID: nil)
            }
            if s.hasPrefix("swift_") || s.hasPrefix("_swift_") {
                return .init(category: .swift, label: "Swift runtime", kbArticleID: nil)
            }
            if s.hasPrefix("dispatch_") || s.contains("pthread_") {
                return .init(category: .threading, label: "Threading / dispatch", kbArticleID: nil)
            }
            if s.hasPrefix("xpc_") || s.contains("mach_msg") || s.contains("bootstrap_") {
                return .init(category: .ipc, label: "IPC (XPC / Mach)", kbArticleID: nil)
            }
            if s.contains("malloc") || s.contains("free") || s.contains("calloc") || s.contains("realloc") {
                return .init(category: .memoryAlloc, label: "Memory allocator", kbArticleID: "asm-malloc")
            }
            if s.hasPrefix("str") || s.hasPrefix("mem") || s.hasPrefix("wcs") {
                return .init(category: .stringOps, label: "String / memory operation", kbArticleID: nil)
            }
            return .init(category: .other, label: "External call (\(symbol))", kbArticleID: nil)
        }

        // Exact-match table for well-known APIs. Sorted alphabetically for
        // human review.
        static let exact: [String: Info] = [
            // Dynamic loading -------------------------------------------------
            "dlopen":               .init(category: .dynamicLoading, label: "Open a shared library at runtime", kbArticleID: "asm-dlopen"),
            "dlsym":                .init(category: .dynamicLoading, label: "Resolve a symbol at runtime", kbArticleID: "asm-dlopen"),
            "dlclose":              .init(category: .dynamicLoading, label: "Close a previously opened shared library", kbArticleID: "asm-dlopen"),
            "dlerror":              .init(category: .dynamicLoading, label: "Read the last dynamic-loader error", kbArticleID: "asm-dlopen"),
            "NSGetExecutablePath":  .init(category: .dynamicLoading, label: "Find own executable path on disk", kbArticleID: nil),
            "_dyld_image_count":    .init(category: .dynamicLoading, label: "Enumerate loaded dylibs", kbArticleID: nil),

            // File I/O --------------------------------------------------------
            "open":                 .init(category: .fileIO, label: "Open a file", kbArticleID: nil),
            "openat":               .init(category: .fileIO, label: "Open a file (relative to a directory fd)", kbArticleID: nil),
            "close":                .init(category: .fileIO, label: "Close a file descriptor", kbArticleID: nil),
            "read":                 .init(category: .fileIO, label: "Read from a file / pipe / socket", kbArticleID: nil),
            "write":                .init(category: .fileIO, label: "Write to a file / pipe / socket", kbArticleID: nil),
            "fopen":                .init(category: .fileIO, label: "Open a file (stdio)", kbArticleID: nil),
            "fread":                .init(category: .fileIO, label: "Buffered read", kbArticleID: nil),
            "fwrite":               .init(category: .fileIO, label: "Buffered write", kbArticleID: nil),
            "stat":                 .init(category: .fileIO, label: "Look up file metadata", kbArticleID: nil),
            "lstat":                .init(category: .fileIO, label: "Look up file metadata (no symlink follow)", kbArticleID: nil),
            "unlink":               .init(category: .fileIO, label: "Delete a file", kbArticleID: nil),
            "rename":               .init(category: .fileIO, label: "Rename / move a file", kbArticleID: nil),
            "mmap":                 .init(category: .fileIO, label: "Map a file into memory", kbArticleID: nil),
            "munmap":               .init(category: .fileIO, label: "Unmap memory", kbArticleID: nil),

            // Process / shell -------------------------------------------------
            "fork":                 .init(category: .process, label: "Fork a child process", kbArticleID: nil),
            "vfork":                .init(category: .process, label: "Fork a child process (vfork)", kbArticleID: nil),
            "execv":                .init(category: .process, label: "Replace this process with another binary", kbArticleID: nil),
            "execve":               .init(category: .process, label: "Replace this process with another binary", kbArticleID: nil),
            "execvp":               .init(category: .process, label: "Replace this process with another binary (PATH search)", kbArticleID: nil),
            "posix_spawn":          .init(category: .process, label: "Spawn a child process", kbArticleID: nil),
            "system":               .init(category: .shell, label: "Run a shell command (`system(3)`)", kbArticleID: "asm-shell"),
            "popen":                .init(category: .shell, label: "Run a shell command and capture its output", kbArticleID: "asm-shell"),
            "kill":                 .init(category: .process, label: "Send a signal to another process", kbArticleID: nil),
            "exit":                 .init(category: .process, label: "Terminate this process", kbArticleID: nil),
            "abort":                .init(category: .errorHandling, label: "Abort with SIGABRT", kbArticleID: nil),
            "abort_report_np":      .init(category: .errorHandling, label: "Abort with a structured crash report", kbArticleID: nil),
            "__assert_rtn":         .init(category: .errorHandling, label: "Failed assertion", kbArticleID: nil),
            "__stack_chk_fail":     .init(category: .errorHandling, label: "Stack buffer overflow detected", kbArticleID: nil),

            // Networking ------------------------------------------------------
            "socket":               .init(category: .networking, label: "Open a network socket", kbArticleID: nil),
            "connect":              .init(category: .networking, label: "Connect a socket to a remote endpoint", kbArticleID: nil),
            "bind":                 .init(category: .networking, label: "Bind a socket to a local port", kbArticleID: nil),
            "listen":               .init(category: .networking, label: "Listen for incoming connections", kbArticleID: nil),
            "accept":               .init(category: .networking, label: "Accept an incoming connection", kbArticleID: nil),
            "getaddrinfo":          .init(category: .networking, label: "Resolve a hostname (DNS)", kbArticleID: nil),
            "gethostbyname":        .init(category: .networking, label: "Resolve a hostname (legacy DNS)", kbArticleID: nil),
            "gethostbyname2":       .init(category: .networking, label: "Resolve a hostname (legacy DNS)", kbArticleID: nil),
            "res_query":            .init(category: .networking, label: "Raw DNS query (resolver)", kbArticleID: nil),
            "res_search":           .init(category: .networking, label: "Raw DNS search (resolver)", kbArticleID: nil),
            "send":                 .init(category: .networking, label: "Send data on a socket", kbArticleID: nil),
            "sendto":               .init(category: .networking, label: "Send a datagram to an address", kbArticleID: nil),
            "recv":                 .init(category: .networking, label: "Receive data on a socket", kbArticleID: nil),
            "recvfrom":             .init(category: .networking, label: "Receive a datagram", kbArticleID: nil),
            "connectx":             .init(category: .networking, label: "Connect a socket (extended / multipath)", kbArticleID: nil),
            "CFSocketCreate":       .init(category: .networking, label: "Create a CoreFoundation socket", kbArticleID: nil),
            "CFStreamCreatePairWithSocketToHost": .init(category: .networking, label: "Open a CoreFoundation stream to a host", kbArticleID: nil),
            "nw_connection_create": .init(category: .networking, label: "Create a Network.framework connection", kbArticleID: nil),
            "nw_connection_start":  .init(category: .networking, label: "Start a Network.framework connection", kbArticleID: nil),
            "nw_endpoint_create_host": .init(category: .networking, label: "Create a Network.framework host endpoint", kbArticleID: nil),

            // Crypto ----------------------------------------------------------
            "CCCrypt":              .init(category: .crypto, label: "Symmetric encryption / decryption", kbArticleID: nil),
            "CCHmac":               .init(category: .crypto, label: "Compute an HMAC", kbArticleID: nil),
            "SecRandomCopyBytes":   .init(category: .crypto, label: "Cryptographically-secure random bytes", kbArticleID: nil),

            // Keychain --------------------------------------------------------
            "SecItemCopyMatching":  .init(category: .keychain, label: "Read a keychain item", kbArticleID: "asm-keychain"),
            "SecItemAdd":           .init(category: .keychain, label: "Save a keychain item", kbArticleID: "asm-keychain"),
            "SecItemUpdate":        .init(category: .keychain, label: "Update a keychain item", kbArticleID: "asm-keychain"),
            "SecItemDelete":        .init(category: .keychain, label: "Delete a keychain item", kbArticleID: "asm-keychain"),

            // Memory allocation (Chrome / Chromium specifics) -----------------
            "malloc_get_all_zones":          .init(category: .memoryAlloc, label: "Inspect every malloc zone (Chromium-style allocator hooking)", kbArticleID: "asm-malloc-interception"),
            "malloc_zone_register":          .init(category: .memoryAlloc, label: "Register a custom malloc zone", kbArticleID: "asm-malloc-interception"),
            "malloc_zone_unregister":        .init(category: .memoryAlloc, label: "Unregister a malloc zone", kbArticleID: "asm-malloc-interception"),
            "malloc_default_zone":           .init(category: .memoryAlloc, label: "Get the default malloc zone", kbArticleID: "asm-malloc-interception"),

            // C++ ABI ---------------------------------------------------------
            "__cxa_throw":          .init(category: .cppRuntime, label: "Throw a C++ exception", kbArticleID: "asm-cpp-exceptions"),
            "__cxa_begin_catch":    .init(category: .cppRuntime, label: "Begin a C++ catch handler", kbArticleID: "asm-cpp-exceptions"),
            "__cxa_end_catch":      .init(category: .cppRuntime, label: "End a C++ catch handler", kbArticleID: "asm-cpp-exceptions"),
            "_Unwind_RaiseException": .init(category: .cppRuntime, label: "Raise an exception (C++ unwinder)", kbArticleID: "asm-cpp-exceptions"),
            "_Unwind_Resume":       .init(category: .cppRuntime, label: "Resume unwinding after a finally", kbArticleID: "asm-cpp-exceptions"),

            // String / mem ----------------------------------------------------
            "strcmp":               .init(category: .stringOps, label: "Compare two C strings", kbArticleID: nil),
            "strncmp":              .init(category: .stringOps, label: "Compare two C strings (bounded)", kbArticleID: nil),
            "strlen":               .init(category: .stringOps, label: "Compute string length", kbArticleID: nil),
            "memcpy":               .init(category: .stringOps, label: "Copy memory", kbArticleID: nil),
            "memset":               .init(category: .stringOps, label: "Fill memory", kbArticleID: nil),
            "memcmp":               .init(category: .stringOps, label: "Compare memory", kbArticleID: nil),
            "bzero":                .init(category: .stringOps, label: "Zero memory", kbArticleID: nil),

            // Threading -------------------------------------------------------
            "pthread_create":       .init(category: .threading, label: "Create a thread", kbArticleID: nil),
            "pthread_mutex_lock":   .init(category: .threading, label: "Acquire a mutex", kbArticleID: nil),
            "pthread_mutex_unlock": .init(category: .threading, label: "Release a mutex", kbArticleID: nil),
            "dispatch_async":       .init(category: .threading, label: "Queue work on a GCD queue", kbArticleID: nil),
            "dispatch_sync":        .init(category: .threading, label: "Run work synchronously on a GCD queue", kbArticleID: nil),
            "dispatch_once":        .init(category: .threading, label: "Run work exactly once", kbArticleID: nil),

            // IPC -------------------------------------------------------------
            "xpc_connection_create":  .init(category: .ipc, label: "Open an XPC connection", kbArticleID: nil),
            "xpc_connection_resume":  .init(category: .ipc, label: "Activate an XPC connection", kbArticleID: nil),
            "xpc_connection_send_message": .init(category: .ipc, label: "Send an XPC message", kbArticleID: nil),

            // Privilege -------------------------------------------------------
            "AuthorizationCreate":          .init(category: .privacy, label: "Request an authorization rights set (admin prompt)", kbArticleID: nil),
            "AuthorizationExecuteWithPrivileges": .init(category: .privacy, label: "Run a tool as root (deprecated, dangerous)", kbArticleID: nil),
            "SMJobBless":                    .init(category: .privacy, label: "Install a privileged helper (legacy)", kbArticleID: nil),

            // Misc Apple ------------------------------------------------------
            "getenv":               .init(category: .other, label: "Read an environment variable", kbArticleID: nil),
            "setenv":               .init(category: .other, label: "Set an environment variable", kbArticleID: nil),
            "unsetenv":             .init(category: .other, label: "Clear an environment variable", kbArticleID: nil),
        ]
    }

    // MARK: - Pattern detection

    fileprivate enum PatternDetector {
        static func detect(calls: [ExternalCall], literals: [String]) -> [Pattern] {
            var out: [Pattern] = []
            let symbols = Set(calls.map { $0.symbol.hasPrefix("_") ? String($0.symbol.dropFirst()) : $0.symbol })
            let lowerLiterals = literals.map { $0.lowercased() }

            // Stub launcher: tiny binary that mainly does `dlopen` + `dlsym`
            // + `NSGetExecutablePath` and not much else. Common pattern for
            // app stubs (the Chromium "Helper" binaries, CrashReporter, etc).
            if symbols.contains("dlopen"), symbols.contains("dlsym"),
               symbols.contains("NSGetExecutablePath") || symbols.contains("_NSGetExecutablePath"),
               calls.count < 60 {
                out.append(Pattern(
                    kind: .stubLauncher,
                    title: "Stub launcher",
                    summary: "This binary is small and mostly loads another framework at runtime via `dlopen`/`dlsym`, then jumps into it. Browsers (Chrome/Edge), Electron apps, and CrashReporter helpers all do this so multiple sub-binaries can share the same big framework on disk.",
                    confidence: .high,
                    evidence: ["dlopen", "dlsym", "NSGetExecutablePath"],
                    kbArticleID: "asm-stub-launcher"))
            }

            // Chromium PartitionAlloc — registers itself as the default
            // malloc zone. Distinguishing detail: walks `malloc_get_all_zones`.
            if symbols.contains("malloc_get_all_zones"),
               (symbols.contains("malloc_zone_register") || symbols.contains("malloc_default_zone")) {
                out.append(Pattern(
                    kind: .partitionAlloc,
                    title: "PartitionAlloc-style malloc replacement",
                    summary: "The binary walks every malloc zone and registers its own — the signature of Chromium's PartitionAlloc, Firefox's mozjemalloc, and similar custom allocators. This is a performance / security hardening feature, not a smoking gun.",
                    confidence: .high,
                    evidence: ["malloc_get_all_zones", "malloc_zone_register", "malloc_default_zone"]
                        .filter { symbols.contains($0) },
                    kbArticleID: "asm-partition-alloc"))
            } else if symbols.contains("malloc_zone_register") {
                out.append(Pattern(
                    kind: .mallocInterception,
                    title: "Custom malloc zone",
                    summary: "The binary registers its own malloc zone. This lets it intercept all heap allocations — usually for performance, sometimes for telemetry or anti-debugging.",
                    confidence: .medium,
                    evidence: ["malloc_zone_register"],
                    kbArticleID: "asm-malloc-interception"))
            }

            // C++ exception machinery. High confidence if we see `__cxa_throw`
            // **and** `_Unwind_RaiseException`; medium if just one.
            let cxaSeen = symbols.contains("__cxa_throw") || symbols.contains("__cxa_begin_catch")
            let unwindSeen = symbols.contains("_Unwind_RaiseException") || symbols.contains("_Unwind_Resume")
            if cxaSeen && unwindSeen {
                out.append(Pattern(
                    kind: .cppExceptions,
                    title: "C++ exception handling",
                    summary: "The binary throws and catches C++ exceptions. This is normal for any large native app written in C++; it is **not** an indicator of crashes — it just means the code uses `try`/`catch`.",
                    confidence: .high,
                    evidence: ["__cxa_throw", "_Unwind_RaiseException", "__cxa_begin_catch"]
                        .filter { symbols.contains($0) },
                    kbArticleID: "asm-cpp-exceptions"))
            } else if cxaSeen || unwindSeen {
                out.append(Pattern(
                    kind: .cppExceptions,
                    title: "C++ runtime support",
                    summary: "The binary links the C++ ABI runtime — typical for any C++ code, even if exceptions aren't actively thrown.",
                    confidence: .low,
                    evidence: ["__cxa_*", "_Unwind_*"].filter { _ in cxaSeen || unwindSeen },
                    kbArticleID: "asm-cpp-exceptions"))
            }

            if symbols.contains("SecItemCopyMatching") || symbols.contains("SecItemAdd")
                || symbols.contains("SecItemUpdate") || symbols.contains("SecItemDelete") {
                out.append(Pattern(
                    kind: .keychainAccess,
                    title: "Keychain access",
                    summary: "The binary reads or writes the macOS keychain. Expected in apps that store user credentials (email clients, password managers, browsers); worth noting in apps that have no obvious reason to need credentials.",
                    confidence: .high,
                    evidence: ["SecItemCopyMatching", "SecItemAdd", "SecItemUpdate", "SecItemDelete"]
                        .filter { symbols.contains($0) },
                    kbArticleID: "asm-keychain"))
            }

            if symbols.contains("system") || symbols.contains("popen") {
                out.append(Pattern(
                    kind: .shellExecution,
                    title: "Shell-command execution",
                    summary: "The binary calls `system(3)` or `popen(3)` — i.e. asks `/bin/sh` to run a shell command. Usually fine in installers and developer tools; suspicious in arbitrary apps because the command is often built from runtime-controlled strings.",
                    confidence: .high,
                    evidence: ["system", "popen"].filter { symbols.contains($0) },
                    kbArticleID: "asm-shell"))
            }

            if symbols.contains("connect") || symbols.contains("getaddrinfo") || symbols.contains("CFSocketCreate") {
                out.append(Pattern(
                    kind: .networkConnection,
                    title: "Outbound network capability",
                    summary: "The binary contains direct BSD-socket networking calls (`connect`, `getaddrinfo`, …). Most modern macOS apps use higher-level frameworks; seeing raw socket calls suggests a custom network stack.",
                    confidence: .medium,
                    evidence: ["connect", "getaddrinfo", "CFSocketCreate"].filter { symbols.contains($0) },
                    kbArticleID: nil))
            }

            if symbols.contains("CCCrypt") || symbols.contains("CCHmac") || symbols.contains("SecRandomCopyBytes") {
                out.append(Pattern(
                    kind: .cryptoUse,
                    title: "Uses cryptography",
                    summary: "The binary calls CommonCrypto / Security primitives — typical for apps that encrypt local data, sign requests, or talk TLS.",
                    confidence: .high,
                    evidence: ["CCCrypt", "CCHmac", "SecRandomCopyBytes"].filter { symbols.contains($0) },
                    kbArticleID: nil))
            }

            // DYLD insertion / mach_inject style — very strong signal.
            if lowerLiterals.contains(where: { $0.contains("dyld_insert_libraries") }) {
                out.append(Pattern(
                    kind: .dyldInjectionHooks,
                    title: "DYLD_INSERT_LIBRARIES reference",
                    summary: "The binary mentions `DYLD_INSERT_LIBRARIES` — the macOS environment variable used to inject a dylib into another process at launch. Sometimes legitimate (debuggers, testing tools); often a code-injection technique.",
                    confidence: .high,
                    evidence: ["DYLD_INSERT_LIBRARIES (literal)"],
                    kbArticleID: nil))
            }

            // Privilege escalation hints.
            if symbols.contains("AuthorizationExecuteWithPrivileges") {
                out.append(Pattern(
                    kind: .privilegeEscalation,
                    title: "Runs commands as root (deprecated API)",
                    summary: "Calls `AuthorizationExecuteWithPrivileges`, an Apple-deprecated API for running a tool as root after an admin prompt. Modern apps use `SMJobBless` / `SMAppService` instead. Worth scrutinising what command is being run.",
                    confidence: .high,
                    evidence: ["AuthorizationExecuteWithPrivileges"],
                    kbArticleID: nil))
            }

            // Heuristic: input-tap / keylogger smell — combination of
            // accessibility checks AND CGEvent tap creation strings.
            let accessibilityHit = symbols.contains(where: { $0.contains("AXIsProcessTrusted") || $0.contains("AXUIElementCopyAttributeValue") })
            let eventTapHit = lowerLiterals.contains(where: { $0.contains("cgeventtapcreate") })
            if accessibilityHit && eventTapHit {
                out.append(Pattern(
                    kind: .keyloggerLikely,
                    title: "Keyboard / input monitoring",
                    summary: "Combines an Accessibility-permission check with `CGEventTapCreate` references — the standard technique for system-wide keystroke or mouse monitoring. Legitimate in clipboard managers and macro tools; concerning in anything that doesn't advertise that purpose.",
                    confidence: .high,
                    evidence: ["AXIsProcessTrusted", "CGEventTapCreate"],
                    kbArticleID: nil))
            }

            return out
        }
    }

    // MARK: - Narrative builder

    fileprivate enum NarrativeBuilder {
        static func build(totalInstr: Int,
                          totalFns: Int,
                          architecture: String?,
                          calls: [ExternalCall],
                          patterns: [Pattern]) -> String {
            var sentences: [String] = []

            // Sentence 1: scale + arch.
            let arch = architecture.map { " (\($0))" } ?? ""
            sentences.append(
                "We disassembled \(formatted(totalInstr)) instruction\(totalInstr == 1 ? "" : "s") across \(formatted(totalFns)) function\(totalFns == 1 ? "" : "s")\(arch).")

            // Sentence 2: dominant categories.
            let byCat = Dictionary(grouping: calls, by: \.category)
                .mapValues { $0.reduce(0) { $0 + $1.callCount } }
                .sorted { $0.value > $1.value }
            if !byCat.isEmpty {
                let top = byCat.prefix(3).map { "\($0.key.rawValue.lowercased()) (\($0.value))" }
                sentences.append("Most external calls are in: \(top.joined(separator: ", ")).")
            }

            // Sentence 3+: one line per detected pattern, in confidence
            // order so the loudest signal lands first.
            let ordered = patterns.sorted { lhs, rhs in
                let order: [Pattern.Confidence] = [.high, .medium, .low]
                return (order.firstIndex(of: lhs.confidence) ?? 99)
                    < (order.firstIndex(of: rhs.confidence) ?? 99)
            }
            for p in ordered.prefix(5) {
                sentences.append("• \(p.title): \(p.summary)")
            }

            if patterns.isEmpty && calls.isEmpty {
                sentences.append("No external calls or recognisable patterns were detected — this might be a stripped or static-only fragment of the binary, or the disassembler output didn't include symbol annotations. Try `objdump -d --macho` or `otool -tV` for more detail.")
            }

            return sentences.joined(separator: "\n\n")
        }

        private static func formatted(_ n: Int) -> String {
            let f = NumberFormatter()
            f.numberStyle = .decimal
            return f.string(from: NSNumber(value: n)) ?? String(n)
        }
    }
}
