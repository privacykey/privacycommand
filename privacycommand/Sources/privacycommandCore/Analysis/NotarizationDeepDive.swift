import Foundation

/// Deeper notarization / Gatekeeper checks that complement the basic
/// `NotarizationStatus` already captured in the `StaticReport`.
///
/// What we add over the basic check:
///   * **Stapled ticket validation.** `xcrun stapler validate` reports
///     whether a notarization ticket is **stapled** to the bundle (i.e.
///     embedded so Gatekeeper can verify it offline) versus only available
///     online. Apps shipped via Sparkle frequently lose their stapled
///     ticket if the developer forgets to staple after notarizing.
///   * **Full Gatekeeper verdict.** The text output of `spctl --assess
///     -vvv` for the user to read directly — sometimes the most useful
///     thing.
///   * **SHA-256 of the main executable.** Not a verdict by itself, but
///     the input for any external reputation lookup (VirusTotal, Apple
///     Notary lookup, internal threat-intel).
public enum NotarizationDeepDive {

    public static func analyse(bundle: AppBundle) -> NotarizationDeepDiveReport {
        analyse(bundle: bundle, assessment: nil, scannedDigest: nil)
    }

    static func analyse(bundle: AppBundle, assessment: ProcessRunner.SyncResult?,
                        scannedDigest: (ExecutableIdentity, String)?,
                        stapler: NotarizationDeepDiveReport.ToolOutput? = nil) -> NotarizationDeepDiveReport {
        analyseWithAssessment(bundle: bundle, assessment: assessment, scannedDigest: scannedDigest, stapler: stapler).report
    }

    static func analyseWithAssessment(
        bundle: AppBundle,
        assessment: ProcessRunner.SyncResult?,
        scannedDigest: (ExecutableIdentity, String)?,
        stapler: NotarizationDeepDiveReport.ToolOutput? = nil
    ) -> (report: NotarizationDeepDiveReport, finalAssessment: ProcessRunner.SyncResult) {
        let staplerResult = stapler ?? staplerValidate(bundleURL: bundle.url)
        let (spctl, finalAssessment) = deepAssessmentWithResult(reusing: assessment, bundlePath: bundle.url.path) {
            CodesignWrapper.assessGatekeeper(bundleURL: bundle.url)
        }
        let sha = executableSHA256(at: bundle.executableURL, scannedDigest: scannedDigest)
        let report = NotarizationDeepDiveReport(
            staplerOutput: staplerResult,
            spctlOutput: spctl,
            executableSHA256: sha,
            executableURL: bundle.executableURL)
        return (report, finalAssessment)
    }

    static func staplerValidate(bundleURL: URL) -> NotarizationDeepDiveReport.ToolOutput {
        let path = "/usr/bin/xcrun"
        guard FileManager.default.isExecutableFile(atPath: path) else {
            return .init(rawText: "(xcrun unavailable)", verdict: .unknown)
        }
        let result = ProcessRunner.runSync(
            launchPath: path,
            arguments: ["stapler", "validate", "-q", bundleURL.path],
            timeout: 10)
        let combined = (result.stdout + "\n" + result.stderr).lowercased()
        let verdict = staplerVerdict(combined: combined, exitCode: result.exitCode)
        let raw = (result.stdout + "\n" + result.stderr).trimmingCharacters(in: .whitespacesAndNewlines)
        return .init(rawText: raw.isEmpty ? "(no output)" : raw, verdict: verdict)
    }

    /// Decide the stapler verdict from its (lowercased) combined output + exit
    /// code. Exit-code-based so a literal "65" in the bundle path or a version
    /// string can't be mistaken for stapler's no-ticket exit code 65.
    static func staplerVerdict(combined: String, exitCode: Int32) -> NotarizationDeepDiveReport.Verdict {
        if combined.contains("the validate action worked") || exitCode == 0 { return .ok }
        if combined.contains("does not have a ticket")
            || combined.contains("could not validate")
            || exitCode == 65 {            // stapler's no-ticket exit code
            return .noTicket
        }
        return .failed
    }

    /// A timeout or an inconclusive first assessment leaves the deep check its own attempt.
    static func deepAssessmentWithResult(
        reusing assessment: ProcessRunner.SyncResult?,
        bundlePath: String? = nil,
        assess: () -> ProcessRunner.SyncResult
    ) -> (output: NotarizationDeepDiveReport.ToolOutput, result: ProcessRunner.SyncResult) {
        if let assessment {
            let output = spctlOutput(from: assessment, bundlePath: bundlePath)
            if output.verdict != .unknown { return (output, assessment) }
        }
        let retried = assess()
        return (spctlOutput(from: retried, bundlePath: bundlePath), retried)
    }

    static func deepAssessment(reusing assessment: ProcessRunner.SyncResult?,
                               bundlePath: String? = nil,
                               assess: () -> ProcessRunner.SyncResult) -> NotarizationDeepDiveReport.ToolOutput {
        deepAssessmentWithResult(reusing: assessment, bundlePath: bundlePath, assess: assess).output
    }

    static func spctlOutput(from result: ProcessRunner.SyncResult, bundlePath: String? = nil) -> NotarizationDeepDiveReport.ToolOutput {
        let lines = CodesignWrapper.normalizedSpctlLines(from: result, bundlePath: bundlePath)
        // Ignore `origin=`, `source=`, `override=` metadata lines (a developer cert
        // name such as `origin=Developer ID Application: Unsigned Rejected LLC` must
        // never trigger `.failed`) and inspect only status lines from the final
        // `<path>: accepted|rejected` line onward so newline-injected paths cannot spoof.
        let lastPathStatusIdx = CodesignWrapper.lastSpctlPathStatusIndex(in: lines)
        let statusSlice: ArraySlice<String> = lastPathStatusIdx.map { lines[$0...] } ?? lines[...]
        let statuses = statusSlice.compactMap { line -> String? in
            guard !CodesignWrapper.isSpctlMetadataLine(line) else { return nil }
            return CodesignWrapper.spctlStatusText(of: line)
        }
        let verdict: NotarizationDeepDiveReport.Verdict
        if statuses.contains(where: { $0.hasPrefix("rejected") || $0.contains("rejected") || $0.contains("unsigned") || $0.contains("not signed") }) {
            verdict = .failed
        } else if result.exitCode == 0, statuses.contains(where: { $0.hasPrefix("accepted") || $0 == "accepted" }) {
            verdict = .ok
        } else {
            verdict = .unknown
        }
        let raw = (result.stdout + "\n" + result.stderr).trimmingCharacters(in: .whitespacesAndNewlines)
        return .init(rawText: raw.isEmpty ? "(no output)" : raw, verdict: verdict)
    }

    static func executableSHA256(at url: URL, scannedDigest: (ExecutableIdentity, String)?) -> String? {
        if let (identity, digest) = scannedDigest, identity.stillNames(url) { return digest }
        return try? ProvenanceReader.sha256(of: url)
    }
}

// MARK: - Public types

public struct NotarizationDeepDiveReport: Sendable, Hashable, Codable {
    public let staplerOutput: ToolOutput
    public let spctlOutput: ToolOutput
    public let executableSHA256: String?
    public let executableURL: URL

    public init(staplerOutput: ToolOutput,
                spctlOutput: ToolOutput,
                executableSHA256: String?,
                executableURL: URL) {
        self.staplerOutput = staplerOutput
        self.spctlOutput = spctlOutput
        self.executableSHA256 = executableSHA256
        self.executableURL = executableURL
    }

    public static let empty = NotarizationDeepDiveReport(
        staplerOutput: .init(rawText: "", verdict: .unknown),
        spctlOutput: .init(rawText: "", verdict: .unknown),
        executableSHA256: nil,
        executableURL: URL(fileURLWithPath: "/"))

    public struct ToolOutput: Sendable, Hashable, Codable {
        public let rawText: String
        public let verdict: Verdict
    }

    public enum Verdict: String, Sendable, Hashable, Codable {
        case ok        = "OK"
        case noTicket  = "No ticket"
        case failed    = "Failed"
        case unknown   = "Unknown"
    }

    /// Convenience URLs for external lookup. Built only when we have a
    /// SHA-256.
    public var virusTotalURL: URL? {
        guard let sha = executableSHA256 else { return nil }
        return URL(string: "https://www.virustotal.com/gui/file/\(sha)")
    }
}
