import Foundation

/// Compares the privacy posture of the **installed** app against the
/// **incoming** (about-to-be-installed) build, surfacing what the upgrade would
/// change. Pure — no brew, network, or mounting. It wraps each `StaticReport`
/// in a static-only `RunReport` (mirroring the GUI's
/// `UpdateComparisonSheet.wrap`) so it can reuse the existing `ReportDiffer`.
public enum IncomingCaskComparison {

    public struct IncomingDiff: Sendable {
        /// Noteworthy summary of the incoming build on its own.
        public let incomingSummary: NoteworthySummary
        /// What changed from installed → incoming. In this orientation an
        /// "added" entry is something the upgrade *introduces*.
        public let diff: ReportDiff

        public let installedHostnameEvidence: HostnameEvidence?
        public let incomingHostnameEvidence: HostnameEvidence?
        /// Mandatory security holds independent of numeric risk score
        /// (invalid code signature, unsigned build, Gatekeeper rejection —
        /// including unnotarized Developer ID builds rejected by `spctl` — or
        /// Gatekeeper assessment failure/timeout, Team ID change, and
        /// bundle-signing errors including invalid inner signatures or
        /// mismatched inner Team IDs). Hard-coded credentials contribute to the
        /// numeric risk score rather than triggering an unconditional hold.
        public let hardHoldReasons: [String]

        public init(incomingSummary: NoteworthySummary, diff: ReportDiff,
                    installedHostnameEvidence: HostnameEvidence? = nil,
                    incomingHostnameEvidence: HostnameEvidence? = nil,
                    hardHoldReasons: [String] = []) {
            self.installedHostnameEvidence = installedHostnameEvidence
            self.incomingHostnameEvidence = incomingHostnameEvidence
            self.incomingSummary = incomingSummary
            self.diff = diff
            self.hardHoldReasons = hardHoldReasons
        }

        /// The incoming build's version (its `CFBundleShortVersionString`), as
        /// `ReportDiffer` already recorded it on the right-hand side.
        public var incomingVersion: String? { diff.right.version }
        public var riskScoreDelta: Int { diff.riskScoreDelta }
        public var installedRiskScore: Int { diff.left.riskScore.score }
        public var incomingRiskScore: Int { diff.right.riskScore.score }
    }

    /// Diff installed → incoming. `added` entries are what the upgrade brings in.
    public static func compare(installed: StaticReport, incoming: StaticReport) -> IncomingDiff {
        let left = wrap(installed, label: "installed")
        let right = wrap(incoming, label: "incoming")
        return IncomingDiff(
            incomingSummary: NoteworthySummary.summarize(incoming),
            diff: ReportDiffer().diff(left: left, right: right),
            installedHostnameEvidence: installed.hostnameEvidence,
            incomingHostnameEvidence: incoming.hostnameEvidence,
            hardHoldReasons: Self.hardHoldReasons(installed: installed, incoming: incoming))
    }

    static func hardHoldReasons(installed: StaticReport, incoming: StaticReport) -> [String] {
        var reasons: [String] = []
        let cs = incoming.codeSigning
        if !cs.validates {
            reasons.append("incoming code signature does not validate")
        }
        var gatekeeperRejected = false
        switch incoming.notarization {
        case .unsigned:
            reasons.append("incoming build is unsigned")
        case .rejected:
            gatekeeperRejected = true
            reasons.append("incoming build was rejected by Gatekeeper")
        case .unknown(let detail) where !cs.isPlatformBinary && detail.contains("spctl exit="):
            let exitTag = detail
                .split(whereSeparator: \.isWhitespace)
                .prefix(2)
                .joined(separator: " ")
            reasons.append("Gatekeeper assessment timed out or failed (\(exitTag))")
        default:
            break
        }
        if !gatekeeperRejected, incoming.notarizationDeepDive.spctlOutput.verdict == .failed {
            reasons.append("incoming build was rejected by Gatekeeper")
        }
        if let oldTeam = installed.codeSigning.teamIdentifier, !oldTeam.isEmpty,
           cs.teamIdentifier != oldTeam {
            reasons.append("signing Team ID changed (\(oldTeam) → \(cs.teamIdentifier ?? "none"))")
        }
        for verdict in incoming.bundleSigning.verdicts where verdict.severity == .error {
            reasons.append(verdict.summary)
        }
        return reasons
    }

    /// Static-only `RunReport` wrapper. Kept consistent with the GUI's
    /// `UpdateComparisonSheet.wrap` (`RunReport.currentAuditorVersion`, zeroed
    /// event counts, risk score from `RiskScorer`).
    static func wrap(_ report: StaticReport, label: String) -> RunReport {
        RunReport(
            auditorVersion: RunReport.currentAuditorVersion,
            startedAt: Date(),
            endedAt: Date(),
            bundle: report.bundle,
            staticReport: report,
            events: [],
            summary: RunSummary(
                processCount: 0, fileEventCount: 0, networkEventCount: 0,
                topRemoteHosts: [], topPathCategories: [],
                surprisingEventCount: 0,
                riskScore: RiskScorer().score(staticReport: report)),
            fidelityNotes: ["Static-only — \(label)"])
    }
}
