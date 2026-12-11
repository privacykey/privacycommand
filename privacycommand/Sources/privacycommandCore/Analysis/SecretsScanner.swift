import Foundation

/// Scans an executable's printable strings for hard-coded credentials,
/// API keys, and other secrets.
///
/// Each rule encodes the well-known prefix or shape of a particular kind of
/// credential. Rules that hit are reported as `SecretFinding` objects with
/// the matched string truncated and partially masked, so a screenshot of
/// the report doesn't leak the raw secret to the world. The full match is
/// kept *only* in evidence so power-users can still verify on demand —
/// the UI is responsible for showing the masked form by default.
///
/// **False-positive policy.** We bias toward precision over recall. A rule
/// has to look unmistakably like the thing it's claiming to be, otherwise
/// we omit it. JWTs, for instance, must have three base64 segments
/// separated by dots *and* the middle segment must decode as JSON. AWS
/// keys use the `(AKIA|ASIA)[0-9A-Z]{16}` form. We'd rather miss a few
/// real secrets than alarm the user about every long base64 string in a
/// binary.
public enum SecretsScanner {

    public struct Result: Sendable, Hashable, Codable {
        public var findings: [SecretFinding]
        public init(findings: [SecretFinding] = []) { self.findings = findings }
    }

    /// Scan a Mach-O on disk. Bytes are read through a bounded FileHandle
    /// so DMG-mounted binaries don't load whole files into RAM.
    public static func scan(executable url: URL,
                            maxBytes: Int = 64 * 1024 * 1024,
                            timeoutSeconds: TimeInterval? = 5) -> Result {
        var findings: [SecretFinding] = []
        var seen: Set<String> = []
        var unusedRaw: [String] = []
        scanFile(url, label: url.lastPathComponent, maxBytes: maxBytes,
                 deadline: timeoutSeconds.map { Date().addingTimeInterval($0) },
                 into: &findings, seen: &seen, rawMatches: &unusedRaw)
        return Result(findings: findings)
    }

    /// Scan several Mach-O files in one pass — the main executable plus
    /// embedded frameworks / helpers / XPC services — attributing each finding
    /// to the file (`label`) it came from. A secret that appears in more than
    /// one file is reported once, against the **first** file in `files`, so
    /// pass the main executable first for it to win attribution. Passing
    /// `timeoutSeconds: nil` runs deterministically under `maxBytes` per file.
    public static func scan(files: [(url: URL, label: String)],
                            maxBytes: Int = 64 * 1024 * 1024,
                            timeoutSeconds: TimeInterval? = 15) -> Result {
        if files.count > 1 && timeoutSeconds == nil {
            final class Slots: @unchecked Sendable {
                var perFile: [[(raw: String, finding: SecretFinding)]]
                let lock = NSLock()
                var nextIndex = 0
                init(count: Int) { perFile = Array(repeating: [], count: count) }
            }
            let slots = Slots(count: files.count)
            let workerCount = min(4, files.count)
            DispatchQueue.concurrentPerform(iterations: workerCount) { _ in
                while true {
                    let idx: Int? = slots.lock.withLock {
                        guard slots.nextIndex < files.count else { return nil }
                        let i = slots.nextIndex
                        slots.nextIndex += 1
                        return i
                    }
                    guard let idx else { break }
                    let f = files[idx]
                    let matches: [(raw: String, finding: SecretFinding)] = autoreleasepool {
                        var localFindings: [SecretFinding] = []
                        var localSeen: Set<String> = []
                        var localRaw: [String] = []
                        scanFile(f.url, label: f.label, maxBytes: maxBytes,
                                 deadline: nil, into: &localFindings, seen: &localSeen,
                                 rawMatches: &localRaw)
                        return zip(localRaw, localFindings).map { ($0, $1) }
                    }
                    slots.lock.withLock { slots.perFile[idx] = matches }
                }
            }
            // Merge in exact input order (main executable first), deduplicating
            // on the raw match so attribution and count match serial execution.
            var findings: [SecretFinding] = []
            var seen: Set<String> = []
            for idx in 0..<files.count {
                for (raw, finding) in slots.perFile[idx] {
                    if seen.insert(raw).inserted {
                        findings.append(finding)
                    }
                }
            }
            return Result(findings: findings)
        }

        var findings: [SecretFinding] = []
        var seen: Set<String> = []
        var unusedRaw: [String] = []
        let deadline = timeoutSeconds.map { Date().addingTimeInterval($0) }
        for f in files {
            if let deadline, Date() > deadline { break }
            autoreleasepool {
                scanFile(f.url, label: f.label, maxBytes: maxBytes,
                         deadline: deadline, into: &findings, seen: &seen,
                         rawMatches: &unusedRaw)
            }
        }
        return Result(findings: findings)
    }

    /// Read up to `maxBytes` via FileHandle and scan into the shared accumulator.
    private static func scanFile(_ url: URL, label: String?, maxBytes: Int,
                                 deadline: Date?,
                                 into findings: inout [SecretFinding],
                                 seen: inout Set<String>,
                                 rawMatches: inout [String]) {
        guard maxBytes > 0, let handle = try? FileHandle(forReadingFrom: url) else { return }
        defer { try? handle.close() }
        guard let data = try? handle.read(upToCount: maxBytes), !data.isEmpty else { return }
        scan(data: data, label: label, deadline: deadline,
             into: &findings, seen: &seen, rawMatches: &rawMatches)
    }

    /// Scan a chunk of bytes. Walks null-terminated runs of ASCII printable
    /// bytes (mirroring `strings(1)`) and applies each rule to every run
    /// whose length plausibly matches.
    public static func scan(data: some DataProtocol, timeoutSeconds: TimeInterval? = 5) -> Result {
        var findings: [SecretFinding] = []
        var seen: Set<String> = []
        var unusedRaw: [String] = []
        scan(data: data, label: nil, deadline: timeoutSeconds.map { Date().addingTimeInterval($0) },
             into: &findings, seen: &seen, rawMatches: &unusedRaw)
        return Result(findings: findings)
    }

    /// Workhorse: walk null-terminated printable runs using zero-copy slices
    /// (avoiding per-byte `Array.append` and Swift exclusivity overhead), apply
    /// candidate rules, and accumulate into `findings` / `seen`.
    private static func scan(data: some DataProtocol, label: String?, deadline: Date?,
                             into findings: inout [SecretFinding],
                             seen: inout Set<String>,
                             rawMatches: inout [String]) {
        let maxLength = maxRuleLength
        let masks = pairMasks
        var carry = [UInt8]()
        var carryOverflow = false
        var absOffset = 0
        var runStart = 0

        for region in data.regions {
            let expired = region.withUnsafeBytes { raw -> Bool in
                let bytes = raw.bindMemory(to: UInt8.self)
                let n = bytes.count
                var sliceStart = -1
                var i = 0
                while i < n {
                    if let deadline, (absOffset & 0x3fff) == 0, Date() > deadline { return true }
                    let b = bytes[i]
                    if b >= 0x20 && b < 0x7F {
                        if sliceStart < 0 {
                            if carry.isEmpty && !carryOverflow { runStart = absOffset }
                            sliceStart = i
                        }
                    } else {
                        if sliceStart >= 0 || !carry.isEmpty || carryOverflow {
                            let end = i
                            if !carryOverflow {
                                if carry.isEmpty {
                                    let len = end - sliceStart
                                    if len >= 16 && len <= maxLength {
                                        let sub = bytes[sliceStart..<end]
                                        let candidates = candidateRules(in: sub, masks: masks)
                                        if candidates != 0 && (deadline == nil || Date() <= deadline!) {
                                            let text = String(decoding: sub, as: UTF8.self)
                                            applyRules(to: text, candidates: candidates, offset: runStart,
                                                       label: label, into: &findings, seen: &seen,
                                                       rawMatches: &rawMatches)
                                        }
                                    }
                                } else {
                                    let extra = sliceStart >= 0 ? (end - sliceStart) : 0
                                    if carry.count + extra <= maxLength {
                                        if extra > 0 { carry.append(contentsOf: bytes[sliceStart..<end]) }
                                        if carry.count >= 16 {
                                            let candidates = candidateRules(in: carry, masks: masks)
                                            if candidates != 0 && (deadline == nil || Date() <= deadline!) {
                                                let text = String(decoding: carry, as: UTF8.self)
                                                applyRules(to: text, candidates: candidates, offset: runStart,
                                                           label: label, into: &findings, seen: &seen,
                                                           rawMatches: &rawMatches)
                                            }
                                        }
                                    }
                                }
                            }
                            if !carry.isEmpty { carry.removeAll(keepingCapacity: true) }
                            carryOverflow = false
                            sliceStart = -1
                        }
                    }
                    absOffset += 1
                    i += 1
                }
                if sliceStart >= 0 {
                    let len = n - sliceStart
                    if carryOverflow || carry.count + len > maxLength {
                        carryOverflow = true
                        if !carry.isEmpty { carry.removeAll(keepingCapacity: true) }
                    } else {
                        carry.append(contentsOf: bytes[sliceStart..<n])
                    }
                }
                return false
            }
            if expired { return }
        }
        if !carryOverflow, carry.count >= 16, carry.count <= maxLength {
            let candidates = candidateRules(in: carry, masks: masks)
            if candidates != 0 && (deadline == nil || Date() <= deadline!) {
                let text = String(decoding: carry, as: UTF8.self)
                applyRules(to: text, candidates: candidates, offset: runStart,
                           label: label, into: &findings, seen: &seen,
                           rawMatches: &rawMatches)
            }
        }
    }

    // MARK: - Rules

    private static let maxRuleLength = rules.map(\.maxLength).max() ?? 0

    // Each credential pattern contains one of its listed ASCII pairs. A single
    // byte pass selects rules to run; only the full pattern can produce a finding.
    private static let pairMasks: [UInt16] = {
        precondition(rules.count <= UInt16.bitWidth)
        var masks = [UInt16](repeating: 0, count: 128 * 128)
        for (index, rule) in rules.enumerated() {
            for pair in rule.pairs {
                let bytes = Array(pair.utf8)
                precondition(bytes.count == 2 && bytes.allSatisfy { $0 < 128 })
                masks[Int(bytes[0]) * 128 + Int(bytes[1])] |= 1 << index
            }
        }
        return masks
    }()

    @inline(__always)
    private static func candidateRules<C: Collection>(in bytes: C, masks: [UInt16]) -> UInt16 where C.Element == UInt8 {
        var result: UInt16 = 0
        var iter = bytes.makeIterator()
        guard var previous = iter.next() else { return 0 }
        while let byte = iter.next() {
            result |= masks[Int(previous) * 128 + Int(byte)]
            previous = byte
        }
        return result
    }

    private static func applyRules(to s: String, candidates: UInt16, offset: Int, label: String?,
                                   into findings: inout [SecretFinding],
                                   seen: inout Set<String>,
                                   rawMatches: inout [String]) {
        let length = s.utf8.count // printable ASCII
        var remaining = candidates
        while remaining != 0 {
            let rule = rules[remaining.trailingZeroBitCount]
            remaining &= remaining - 1
            guard length >= rule.minLength, length <= rule.maxLength else { continue }
            guard let m = rule.matcher(s) else { continue }
            if rule.gated, !isPlausibleSecret(m) { continue }
            if seen.insert(m).inserted {
                rawMatches.append(m)
                findings.append(SecretFinding(
                    kind: rule.kind, vendor: rule.vendor,
                    masked: maskSecret(m), rawLength: m.count,
                    confidence: rule.confidence, kbArticleID: rule.kbArticleID,
                    sourceFile: label, byteOffset: offset))
            }
        }
    }

    private struct Rule {
        let kind: SecretFinding.Kind
        let vendor: String
        let confidence: SecretFinding.Confidence
        let kbArticleID: String?
        let minLength: Int
        let maxLength: Int
        let pairs: [String]
        /// When true (default), a match is dropped unless it passes the
        /// placeholder / low-entropy gate. Structural markers (PEM headers)
        /// set this false.
        var gated = true
        /// Returns the matched substring, or nil if no match. Allows rules
        /// to do extra validation beyond regex (JWT json-decode, etc).
        let matcher: @Sendable (String) -> String?
    }

    /// Mask a secret for display: keep the first 4 and last 4 chars, replace
    /// the middle with `…`. Empty / very short secrets show as `[REDACTED]`.
    public static func maskSecret(_ s: String) -> String {
        if s.count <= 8 { return "[REDACTED]" }
        return String(s.prefix(4)) + "…" + String(s.suffix(4))
    }

    /// Reject matches that are obviously example/placeholder tokens or have
    /// implausibly low character variety for a real high-entropy credential —
    /// e.g. `sk_live_xxxx…`, `ghp_0000…`, `AIza…YOUR_KEY_HERE`.
    static func isPlausibleSecret(_ s: String) -> Bool {
        let lower = s.lowercased()
        let placeholders = ["your", "example", "placeholder", "redacted", "changeme",
                            "notreal", "insertkey", "apikeyhere", "yourtoken", "xxxxx"]
        if placeholders.contains(where: { lower.contains($0) }) { return false }
        // No repeated-run check: a real high-entropy credential can legitimately
        // contain a short run (e.g. a Slack token with "...000000..."). Entropy +
        // the placeholder vocabulary already catch all-repeated / worded fakes.
        return shannonEntropyBits(of: s) >= 2.5
    }
    private static func shannonEntropyBits(of s: String) -> Double {
        guard !s.isEmpty else { return 0 }
        var freq: [Character: Int] = [:]
        for c in s { freq[c, default: 0] += 1 }
        let n = Double(s.count)
        return freq.values.reduce(0.0) { acc, c in let p = Double(c)/n; return acc - p * log2(p) }
    }

    // MARK: - Rule table

    // Precompiled regexes eliminate repeated ICU compilation overhead on common
    // English/symbol words that trigger 2-byte pairs ("rk", "sk", "ey", "//").
    private static let awsRegex      = try! NSRegularExpression(pattern: #"\b(?:AKIA|ASIA|AGPA|AROA|AIDA|ANPA|ANVA|ASCA)[0-9A-Z]{16}\b"#)
    private static let githubRegex   = try! NSRegularExpression(pattern: #"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"#)
    private static let stripeSKRegex = try! NSRegularExpression(pattern: #"\bsk_live_[0-9a-zA-Z]{16,}\b"#)
    private static let stripeRKRegex = try! NSRegularExpression(pattern: #"\brk_live_[0-9a-zA-Z]{16,}\b"#)
    private static let slackTokRegex = try! NSRegularExpression(pattern: #"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"#)
    private static let slackWHRegex  = try! NSRegularExpression(pattern: #"https://hooks\.slack\.com/services/[A-Z0-9]+/[A-Z0-9]+/[A-Za-z0-9]{20,}"#)
    private static let discordRegex  = try! NSRegularExpression(pattern: #"https://discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_\-]{40,}"#)
    private static let googleRegex   = try! NSRegularExpression(pattern: #"\bAIza[0-9A-Za-z\-_]{35}(?![0-9A-Za-z\-_])"#)
    private static let sendgridRegex = try! NSRegularExpression(pattern: #"\bSG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}\b"#)
    private static let mailchimpRegex = try! NSRegularExpression(pattern: #"\b[0-9a-f]{32}-us[0-9]{1,2}\b"#)
    private static let pemRegex      = try! NSRegularExpression(pattern: #"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY-----"#)
    private static let jwtRegex      = try! NSRegularExpression(pattern: #"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}\b"#)

    @inline(__always)
    private static func containsASCII(_ haystack: String, _ needle: StaticString) -> Bool {
        let needleLen = needle.utf8CodeUnitCount
        return haystack.utf8.withContiguousStorageIfAvailable { buf -> Bool in
            guard buf.count >= needleLen, let base = buf.baseAddress else { return false }
            return memmem(base, buf.count, needle.utf8Start, needleLen) != nil
        } ?? haystack.contains(needle.description)
    }

    private static let rules: [Rule] = [
        // AWS access key — AKIA / ASIA / AGPA / AROA / AIDA / ANPA / ANVA / ASCA prefix + 16 uppercase alphanumeric.
        Rule(kind: .awsAccessKey, vendor: "Amazon Web Services", confidence: .high,
             kbArticleID: "secret-aws-key", minLength: 20, maxLength: 255, pairs: ["AK", "AS", "AG", "AR", "AI", "AN"]) { s in
            firstMatch(in: s, regex: awsRegex)
        },

        // GitHub PAT — ghp_/gho_/ghu_/ghs_/ghr_ + 36+ alphanumerics.
        Rule(kind: .githubToken, vendor: "GitHub", confidence: .high,
             kbArticleID: "secret-github-token", minLength: 36, maxLength: 255, pairs: ["gh"]) { s in
            guard s.utf8.contains(95) else { return nil } // '_'
            return firstMatch(in: s, regex: githubRegex)
        },

        // Stripe live secret key.
        Rule(kind: .stripeKey, vendor: "Stripe", confidence: .high,
             kbArticleID: "secret-stripe-key", minLength: 20, maxLength: 255, pairs: ["sk"]) { s in
            guard containsASCII(s, "sk_live_") else { return nil }
            return firstMatch(in: s, regex: stripeSKRegex)
        },

        // Stripe restricted key.
        Rule(kind: .stripeKey, vendor: "Stripe (restricted)", confidence: .high,
             kbArticleID: "secret-stripe-key", minLength: 20, maxLength: 255, pairs: ["rk"]) { s in
            guard containsASCII(s, "rk_live_") else { return nil }
            return firstMatch(in: s, regex: stripeRKRegex)
        },

        // Slack token.
        Rule(kind: .slackToken, vendor: "Slack", confidence: .high,
             kbArticleID: "secret-slack-token", minLength: 20, maxLength: 255, pairs: ["xo"]) { s in
            guard containsASCII(s, "xox") else { return nil }
            return firstMatch(in: s, regex: slackTokRegex)
        },

        // Slack incoming webhook URL.
        Rule(kind: .slackWebhook, vendor: "Slack", confidence: .high,
             kbArticleID: "secret-slack-webhook", minLength: 60, maxLength: 255, pairs: ["//"]) { s in
            guard containsASCII(s, "hooks.slack.com/services/") else { return nil }
            return firstMatch(in: s, regex: slackWHRegex)
        },

        // Discord webhook URL.
        Rule(kind: .discordWebhook, vendor: "Discord", confidence: .high,
             kbArticleID: "secret-discord-webhook", minLength: 60, maxLength: 255, pairs: ["//"]) { s in
            guard containsASCII(s, "discord"), containsASCII(s, "/api/webhooks/") else { return nil }
            return firstMatch(in: s, regex: discordRegex)
        },

        // Google API key — AIza + 35 alphanumerics. Frequent in Firebase apps.
        Rule(kind: .googleAPIKey, vendor: "Google", confidence: .high,
             kbArticleID: "secret-google-api-key", minLength: 39, maxLength: 255, pairs: ["AI"]) { s in
            guard containsASCII(s, "AIza") else { return nil }
            return firstMatch(in: s, regex: googleRegex)
        },

        // SendGrid API key.
        Rule(kind: .sendgridKey, vendor: "SendGrid", confidence: .high,
             kbArticleID: "secret-sendgrid-key", minLength: 60, maxLength: 255, pairs: ["SG"]) { s in
            guard containsASCII(s, "SG.") else { return nil }
            return firstMatch(in: s, regex: sendgridRegex)
        },

        // Mailchimp API key — 32 hex + `-us` + 1-2 digits.
        Rule(kind: .mailchimpKey, vendor: "Mailchimp", confidence: .high,
             kbArticleID: "secret-mailchimp", minLength: 36, maxLength: 255, pairs: ["-u"]) { s in
            guard containsASCII(s, "-us") else { return nil }
            return firstMatch(in: s, regex: mailchimpRegex)
        },

        // PEM private key markers — even just the header is enough.
        Rule(kind: .pemPrivateKey, vendor: "PEM private key", confidence: .high,
             kbArticleID: "secret-private-key", minLength: 25, maxLength: 512, pairs: ["--"], gated: false) { s in
            guard containsASCII(s, "PRIVATE KEY-----") else { return nil }
            return firstMatch(in: s, regex: pemRegex)
        },

        // Generic JWT — three base64url segments. We additionally require the
        // header to start with `{"alg":` (after base64-decoding) to keep
        // false-positives down.
        Rule(kind: .jwt, vendor: "JSON Web Token", confidence: .medium,
             kbArticleID: "secret-jwt", minLength: 30, maxLength: 8192, pairs: ["ey"]) { s in
            guard containsASCII(s, "eyJ"), s.utf8.contains(46) else { return nil }
            guard let candidate = firstMatch(in: s, regex: jwtRegex) else {
                return nil
            }
            // Verify it actually decodes as a JWT header.
            let parts = candidate.split(separator: ".")
            guard parts.count == 3 else { return nil }
            let header = String(parts[0])
            let padded = header.padding(toLength: ((header.count + 3) / 4) * 4,
                                        withPad: "=", startingAt: 0)
                .replacingOccurrences(of: "-", with: "+")
                .replacingOccurrences(of: "_", with: "/")
            guard let bytes = Data(base64Encoded: padded),
                  let json = String(data: bytes, encoding: .utf8),
                  json.contains("\"alg\"") else { return nil }
            let payload = String(parts[1])
            let pPad = payload.padding(toLength: ((payload.count + 3) / 4) * 4, withPad: "=", startingAt: 0)
                .replacingOccurrences(of: "-", with: "+")
                .replacingOccurrences(of: "_", with: "/")
            guard let pBytes = Data(base64Encoded: pPad),
                  let pJson = String(data: pBytes, encoding: .utf8),
                  pJson.contains("{") else { return nil }
            return candidate
        }
    ]

    /// First regex match (whole match) in `s` using a precompiled regex.
    private static func firstMatch(in s: String, regex: NSRegularExpression) -> String? {
        let range = NSRange(location: 0, length: s.utf8.count) // printable ASCII
        guard let m = regex.firstMatch(in: s, range: range),
              let r = Range(m.range, in: s) else { return nil }
        return String(s[r])
    }
}

// MARK: - Public types

public struct SecretFinding: Sendable, Hashable, Codable, Identifiable {
    public var id: String { "\(kind.rawValue):\(masked)" }
    public let kind: Kind
    public let vendor: String
    /// Masked form, safe to show in screenshots — e.g. "AKIA…GHIJ".
    public let masked: String
    /// Length of the unmasked secret. Useful sanity-check.
    public let rawLength: Int
    public let confidence: Confidence
    public let kbArticleID: String?
    /// Where the secret was found: the Mach-O it was extracted from, as a path
    /// relative to the .app bundle when known (e.g. "Contents/MacOS/AppName").
    /// Today only the main executable is scanned. `nil` for findings produced
    /// before location tracking (old persisted reports decode it as nil).
    public var sourceFile: String?
    /// Byte offset, within `sourceFile`, of the start of the printable string
    /// the secret was matched in — enough to locate it in a hex/disassembly
    /// view. `nil` when unknown.
    public var byteOffset: Int?

    public enum Kind: String, Sendable, Hashable, Codable {
        case awsAccessKey      = "AWS access key"
        case githubToken       = "GitHub personal access token"
        case stripeKey         = "Stripe API key"
        case slackToken        = "Slack token"
        case slackWebhook      = "Slack incoming webhook"
        case discordWebhook    = "Discord webhook"
        case googleAPIKey      = "Google API key"
        case sendgridKey       = "SendGrid API key"
        case twilioSID         = "Twilio account SID"
        case mailchimpKey      = "Mailchimp API key"
        case pemPrivateKey     = "PEM private key"
        case jwt               = "JSON Web Token"
    }

    public enum Confidence: String, Sendable, Hashable, Codable {
        case high, medium, low
    }

    public init(kind: Kind, vendor: String, masked: String,
                rawLength: Int, confidence: Confidence, kbArticleID: String?,
                sourceFile: String? = nil, byteOffset: Int? = nil) {
        self.kind = kind
        self.vendor = vendor
        self.masked = masked
        self.rawLength = rawLength
        self.confidence = confidence
        self.kbArticleID = kbArticleID
        self.sourceFile = sourceFile
        self.byteOffset = byteOffset
    }
}
