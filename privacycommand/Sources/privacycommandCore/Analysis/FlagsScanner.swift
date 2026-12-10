import Foundation

/// Scans an executable's printable strings for **feature flags,
/// experiment identifiers, trial / licensing state, and debug
/// toggles** — the kinds of switches that turn paid features on or
/// off, gate A/B variants, or unlock developer-only behaviour.
///
/// **Why this is separate from `SecretsScanner` and
/// `SDKFingerprintDetector`.** The other two answer different
/// questions:
///   • *Secrets* ask "what credentials are baked in?".
///   • *SDK fingerprints* ask "is the LaunchDarkly / Optimizely SDK
///     even present?".
///   • *Flags* ask "what specific switches does this binary check at
///     runtime, and what are their names?". An app can ship the
///     LaunchDarkly SDK with zero usage, or ship raw `if isPro {…}`
///     without any third-party SDK at all. The scanner picks up both.
///
/// The scanner is regex-based over the same printable-string stream
/// `BinaryStringScanner` walks. Conservative — we'd rather miss a
/// few unfamiliar patterns than light up every `enable_*` symbol in
/// libstdc++.
public enum FlagsScanner {

    public struct Result: Sendable, Hashable, Codable {
        public var findings: [FlagFinding]
        public init(findings: [FlagFinding] = []) { self.findings = findings }
    }

    /// Convenience: scan a Mach-O on disk using a bounded FileHandle read
    /// (avoids full-file heap loads on mounted DMGs where `.mappedIfSafe` falls back).
    public static func scan(executable url: URL,
                            maxBytes: Int = 64 * 1024 * 1024,
                            timeoutSeconds: TimeInterval? = 5) -> Result {
        guard maxBytes > 0, let handle = try? FileHandle(forReadingFrom: url) else { return Result() }
        defer { try? handle.close() }
        guard let data = try? handle.read(upToCount: maxBytes), !data.isEmpty else { return Result() }
        return scan(data: data, timeoutSeconds: timeoutSeconds)
    }

    /// Scan an arbitrary byte range. Walks null-terminated runs of
    /// ASCII printable bytes (mirroring `strings(1)`) and applies
    /// every rule to every run whose length plausibly matches.
    public static func scan(data: some DataProtocol,
                            timeoutSeconds: TimeInterval? = 5) -> Result {
        let deadline = timeoutSeconds.map { Date().addingTimeInterval($0) }
        var findings: [FlagFinding] = []
        var seen: Set<String> = []
        var candidates: UInt32 = 0
        var runBytes = [UInt8]()
        var previousIsWord = false
        var wordStart: UInt8?
        var checkedBytes = 0

        let masks = prefixMasks
        let maskCount = masks.count

        @inline(__always) func isWordByte(_ b: UInt8) -> Bool {
            let folded = b | 0x20
            return (folded >= 97 && folded <= 122) || (b >= 48 && b <= 57) || b == 95
        }

        func finishRun(_ slice: UnsafeBufferPointer<UInt8>, _ start: Int, _ end: Int) {
            defer { candidates = 0 }
            guard candidates != 0 else { return }
            let count = end - start
            if runBytes.isEmpty {
                guard count >= 5 else { return }
                let s = String(decoding: slice[start..<end], as: UTF8.self)
                applyRules(to: s, candidates: candidates, into: &findings, seen: &seen)
            } else {
                if count > 0 { runBytes.append(contentsOf: slice[start..<end]) }
                defer { runBytes.removeAll(keepingCapacity: true) }
                guard runBytes.count >= 5 else { return }
                let s = String(decoding: runBytes, as: UTF8.self)
                applyRules(to: s, candidates: candidates, into: &findings, seen: &seen)
            }
        }

        for region in data.regions {
            let expired = region.withUnsafeBytes { raw -> Bool in
                let bytes = raw.bindMemory(to: UInt8.self)
                let n = bytes.count
                var runStart = -1
                var i = 0
                while i < n {
                    if let deadline, (checkedBytes & 0x3fff) == 0, Date() > deadline { return true }
                    checkedBytes += 1
                    let b = bytes[i]
                    if b >= 0x20 && b < 0x7F {
                        if runStart < 0 { runStart = i }
                        if let first = wordStart {
                            let idx = Int(first) * 128 + Int(b)
                            if idx < maskCount { candidates |= masks[idx] }
                        }
                        let isWord = isWordByte(b)
                        wordStart = isWord && !previousIsWord ? b : nil
                        previousIsWord = isWord
                    } else {
                        if runStart >= 0 || !runBytes.isEmpty {
                            finishRun(bytes, runStart >= 0 ? runStart : i, i)
                            runStart = -1
                        }
                        previousIsWord = false
                        wordStart = nil
                    }
                    i += 1
                }
                if runStart >= 0 {
                    runBytes.append(contentsOf: bytes[runStart..<n])
                }
                return false
            }
            if expired {
                runBytes.removeAll(keepingCapacity: true)
                candidates = 0
                break
            }
        }
        if candidates != 0, runBytes.count >= 5 {
            let s = String(decoding: runBytes, as: UTF8.self)
            applyRules(to: s, candidates: candidates, into: &findings, seen: &seen)
        }
        return Result(findings: findings)
    }

    // MARK: - Rules

    private static func applyRules(to s: String, candidates: UInt32,
                                   into findings: inout [FlagFinding],
                                   seen: inout Set<String>) {
        var remaining = candidates
        let range = NSRange(location: 0, length: s.utf8.count) // printable ASCII
        while remaining != 0 {
            let rule = rules[remaining.trailingZeroBitCount]
            remaining &= remaining - 1
            guard let match = rule.regex.firstMatch(in: s, range: range),
                  let matched = Range(match.range, in: s) else { continue }
            let m = String(s[matched])
            let key = "\(rule.kind.rawValue):\(m.lowercased())"
            if seen.insert(key).inserted {
                findings.append(FlagFinding(
                    kind: rule.kind,
                    rawMatch: m,
                    category: rule.kind.category,
                    kbArticleID: rule.kbArticleID))
            }
        }
    }

    private struct Rule {
        let kind: FlagFinding.Kind
        let kbArticleID: String?
        let prefixes: [String]
        let regex: NSRegularExpression

        init(kind: FlagFinding.Kind, kbArticleID: String, prefixes: [String], pattern: String) {
            self.kind = kind
            self.kbArticleID = kbArticleID
            self.prefixes = prefixes
            self.regex = try! NSRegularExpression(pattern: pattern)
        }
    }

    private static let prefixMasks: [UInt32] = {
        precondition(rules.count <= UInt32.bitWidth)
        var masks = [UInt32](repeating: 0, count: 128 * 128)
        for (index, rule) in rules.enumerated() {
            for prefix in rule.prefixes {
                let bytes = Array(prefix.utf8)
                precondition(bytes.count == 2 && bytes.allSatisfy { $0 < 128 })
                masks[Int(bytes[0]) * 128 + Int(bytes[1])] |= 1 << index
            }
        }
        return masks
    }()

    // MARK: - Rule table

    private static let rules: [Rule] = [

        // ─── Trial / licensing ─────────────────────────────────────────────

        // Boolean-y trial / pro / premium state. snake_case + camelCase.
        Rule(kind: .trialState, kbArticleID: "flag-trial-state", prefixes: ["is", "ha"],
             pattern: #"\b(?:is[_]?(?:[tT]rial|[pP]ro|[pP]remium|[pP]aid|[fF]ree|[rR]egistered|[aA]ctivated|[eE]xpired)|has[_]?(?:[tT]rial|[pP]remium|[lL]icense))\b"#),
        Rule(kind: .trialState, kbArticleID: "flag-trial-state", prefixes: ["Is"],
             pattern: #"\bIs(?:Trial|Pro|Premium|Paid|Registered|Activated|Expired|InTrial|TrialActive)\b"#),

        // Trial expiry / day counters.
        Rule(kind: .trialExpiry, kbArticleID: "flag-trial-expiry", prefixes: ["tr", "da"],
             pattern: #"\b(?:trial[_]?(?:[dD]ays|[eE]nd|[sS]tart|[eE]xpir(?:y|es|ed|ation)|[rR]emaining)|days[_]?(?:[rR]emaining|[lL]eft)|trialEnd|trialStart|trialExpir\w*)\b"#),

        // Subscription state.
        Rule(kind: .subscription, kbArticleID: "flag-subscription", prefixes: ["su"],
             pattern: #"\bsubscription[_]?(?:[sS]tatus|[sS]tate|[eE]xpir\w*|[rR]enewal|[pP]eriod|[tT]ier|[pP]lan)\b"#),

        // License keys / activation codes (the *names*, not the values —
        // SecretsScanner handles values).
        Rule(kind: .licenseKey, kbArticleID: "flag-license-key", prefixes: ["li", "ac", "re"],
             pattern: #"\b(?:license|activation|registration)[_]?(?:[kK]ey|[cC]ode|[tT]oken|[iI]d|ID)\b"#),

        // Pro / Premium / Tier-related flags.
        Rule(kind: .proPremium, kbArticleID: "flag-pro-premium", prefixes: ["pr", "pa"],
             pattern: #"\b(?:pro[_]?(?:[fF]eature|[mM]ode|[uU]ser|[vV]ersion|[eE]nabled)|premium[_]?(?:[fF]eature|[mM]ode|[uU]ser|[tT]ier|[eE]nabled)|paid[_]?(?:[fF]eature|[uU]ser|[tT]ier))\b"#),

        // ─── Feature flag platforms ────────────────────────────────────────

        Rule(kind: .launchDarkly, kbArticleID: "flag-launchdarkly", prefixes: ["LD", "la", "La", "ld"],
             pattern: #"\b(?:LDClient|launchdarkly|LaunchDarkly|ld_user|LDValue|LDFlagKey)\b"#),
        Rule(kind: .optimizely, kbArticleID: "flag-optimizely", prefixes: ["Op", "op", "OP"],
             pattern: #"\b(?:OptimizelyClient|optimizely|OPTIMIZELY|optly)\b"#),
        Rule(kind: .firebaseRemoteConfig, kbArticleID: "flag-firebase-remote-config", prefixes: ["FI", "fi", "ge"],
             pattern: #"\b(?:FIRRemoteConfig|firebase[_]?remote[_]?config|getRemoteConfig)\b"#),
        Rule(kind: .posthogFlag, kbArticleID: "flag-posthog", prefixes: ["PH", "po"],
             pattern: #"\b(?:PHGPostHog|posthog)\b"#),
        Rule(kind: .statsig, kbArticleID: "flag-statsig", prefixes: ["St", "st", "ch", "ge"],
             pattern: #"\b(?:StatsigClient|statsig|checkGate|getExperiment|getDynamicConfig)\b"#),
        Rule(kind: .unleash, kbArticleID: "flag-unleash", prefixes: ["Un", "ge", "un"],
             pattern: #"\b(?:UnleashClient|getunleash|unleash[_]?(?:toggle|api|context))\b"#),

        // ─── Generic feature flag patterns ─────────────────────────────────

        Rule(kind: .featureFlag, kbArticleID: "flag-generic", prefixes: ["fe", "Fe", "kF", "is", "ge"],
             pattern: #"\b(?:feature[_]?flag(?:s)?|featureFlag(?:s)?|FeatureFlag(?:s)?|feature[_]?toggle|FeatureToggle|kFeature\w+|isFeatureEnabled|getFeatureFlag)\b"#),

        // ─── A/B experiments ───────────────────────────────────────────────

        Rule(kind: .experiment, kbArticleID: "flag-experiment", prefixes: ["ex", "ab", "va", "tr"],
             pattern: #"\b(?:experiment[_]?(?:id|name|variant|key|group)|abtest|ab[_]?test|abTest|variant[_]?(?:id|name|group)|treatment[_]?(?:group|name))\b"#),

        // ─── Debug / dev / internal-only ───────────────────────────────────

        Rule(kind: .debugFlag, kbArticleID: "flag-debug", prefixes: ["DE", "is", "de", "kD"],
             pattern: #"\b(?:DEBUG[_]?(?:MODE|ENABLED|BUILD)|isDebug\w*|debug[_]?(?:[mM]ode|[eE]nabled)|kDebug\w+)\b"#),
        Rule(kind: .internalOnly, kbArticleID: "flag-internal-only", prefixes: ["in", "st", "em"],
             pattern: #"\b(?:internal[_]?(?:only|build|user|tier|feature)|staff[_]?(?:only|user|mode)|employee[_]?(?:only|build))\b"#)
    ]
}

// MARK: - Public types

public struct FlagFinding: Sendable, Hashable, Codable, Identifiable {
    public var id: String { "\(kind.rawValue):\(rawMatch)" }
    public let kind: Kind
    /// The exact substring we matched, preserved so the user can grep
    /// for it inside the binary or search the web for context.
    public let rawMatch: String
    public let category: Category
    public let kbArticleID: String?

    public enum Kind: String, Sendable, Hashable, Codable {
        // Trial & licensing
        case trialState              = "Trial / Pro / Premium state"
        case trialExpiry             = "Trial expiry / day counter"
        case subscription            = "Subscription state"
        case licenseKey              = "License / activation key name"
        case proPremium              = "Pro / Premium feature gate"

        // Feature-flag platforms
        case launchDarkly            = "LaunchDarkly"
        case optimizely              = "Optimizely"
        case firebaseRemoteConfig    = "Firebase Remote Config"
        case posthogFlag             = "PostHog feature flag"
        case statsig                 = "Statsig"
        case unleash                 = "Unleash"

        // Generic / custom
        case featureFlag             = "Feature flag (generic)"
        case experiment              = "A/B experiment"

        // Debug / dev
        case debugFlag               = "Debug / development flag"
        case internalOnly            = "Internal-only / staff-only flag"

        public var category: FlagFinding.Category {
            switch self {
            case .trialState, .trialExpiry, .subscription,
                 .licenseKey, .proPremium:
                return .trialAndLicensing
            case .launchDarkly, .optimizely, .firebaseRemoteConfig,
                 .posthogFlag, .statsig, .unleash, .featureFlag:
                return .featureFlags
            case .experiment:
                return .experiments
            case .debugFlag, .internalOnly:
                return .debugging
            }
        }

        public var icon: String {
            switch self {
            case .trialState, .trialExpiry, .subscription,
                 .licenseKey, .proPremium:
                return "ticket"
            case .launchDarkly, .optimizely, .firebaseRemoteConfig,
                 .posthogFlag, .statsig, .unleash, .featureFlag:
                return "switch.2"
            case .experiment:
                return "flask"
            case .debugFlag, .internalOnly:
                return "ant"
            }
        }
    }

    public enum Category: String, Sendable, Hashable, Codable, CaseIterable {
        case trialAndLicensing = "Trial & licensing"
        case featureFlags      = "Feature flags"
        case experiments       = "A/B experiments"
        case debugging         = "Debug & development"
    }
}
