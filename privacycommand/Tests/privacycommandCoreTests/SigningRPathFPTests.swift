import XCTest
#if SWIFT_PACKAGE
@testable import privacycommandCore
#else
@testable import privacycommand
#endif

/// Wave 7 — signing / RPATH false positives.
final class SigningRPathFPTests: XCTestCase {

    // MARK: - RPath classification

    func testInBundleRPathNotHijackableEvenIfOwnerWritable() {
        let bundle = URL(fileURLWithPath: "/Users/me/Applications/My.app")
        let frameworks = bundle.appendingPathComponent("Contents/Frameworks")
        // Owner-writable, but inside the app's own bundle → not a hijack vector.
        XCTAssertEqual(RPathAuditor.classify(raw: "@executable_path/../Frameworks",
                                             resolved: frameworks, writable: true, bundleRoot: bundle),
                       .relative)
    }

    func testPackagePrefixExternalWhenNotWritableHijackableWhenWritable() {
        for p in ["/opt/homebrew/lib", "/usr/local/lib", "/opt/local/lib"] {
            let u = URL(fileURLWithPath: p)
            XCTAssertEqual(RPathAuditor.classify(raw: p, resolved: u, writable: false, bundleRoot: nil),
                           .absolute, "\(p) when NOT writable is a normal external dependency")
            XCTAssertEqual(RPathAuditor.classify(raw: p, resolved: u, writable: true, bundleRoot: nil),
                           .hijackable, "\(p) when WRITABLE is a genuine dylib-hijack vector and must flag")
        }
    }

    func testGenuinelyWritableExternalPathIsHijackable() {
        let evil = URL(fileURLWithPath: "/Users/Shared/evil")
        XCTAssertEqual(RPathAuditor.classify(raw: "/Users/Shared/evil", resolved: evil,
                                             writable: true, bundleRoot: URL(fileURLWithPath: "/Applications/X.app")),
                       .hijackable)
    }

    func testSystemPathIsSystem() {
        XCTAssertEqual(RPathAuditor.classify(raw: "/usr/lib", resolved: URL(fileURLWithPath: "/usr/lib"),
                                             writable: false, bundleRoot: nil), .system)
    }

    // MARK: - Stapler verdict by exit code, not substring

    func testStaplerVerdictUsesExitCodeNotSubstring() {
        // A "65" in the path/version with exit 0 must read as OK, not no-ticket.
        XCTAssertEqual(NotarizationDeepDive.staplerVerdict(
            combined: "processing: /users/me/app65.app\nthe validate action worked", exitCode: 0), .ok)
        XCTAssertEqual(NotarizationDeepDive.staplerVerdict(
            combined: "version 1.65 build 6500", exitCode: 0), .ok)
        // Real no-ticket: exit code 65.
        XCTAssertEqual(NotarizationDeepDive.staplerVerdict(
            combined: "app does not have a ticket stapled", exitCode: 65), .noTicket)
        XCTAssertEqual(NotarizationDeepDive.staplerVerdict(combined: "some other error", exitCode: 1), .failed)
    }

    func testGatekeeperConsumersKeepTheirSeparateInterpretations() {
        let result = ProcessRunner.SyncResult(exitCode: 3, stdout: "source=Developer ID", stderr: "rejected")
        XCTAssertEqual(CodesignWrapper.notarization(from: result), .developerIDOnly)
        let deep = NotarizationDeepDive.spctlOutput(from: result)
        XCTAssertEqual(deep.verdict, .failed)
        XCTAssertEqual(deep.rawText, "source=Developer ID\nrejected")

        let failure = ProcessRunner.SyncResult(exitCode: -1, stdout: "", stderr: "unavailable")
        XCTAssertEqual(CodesignWrapper.notarization(from: failure), .unknown("spctl exit=-1 stderr=unavailable"))
        XCTAssertEqual(NotarizationDeepDive.spctlOutput(from: failure).verdict, .unknown)
    }

    func testOnlyAnInconclusiveAssessmentNeedsASecondAttempt() {
        var calls = 0
        func assess() -> ProcessRunner.SyncResult {
            calls += 1
            return .init(exitCode: 0, stdout: "accepted", stderr: "")
        }
        let rejected = ProcessRunner.SyncResult(exitCode: 1, stdout: "", stderr: "rejected")
        XCTAssertEqual(NotarizationDeepDive.deepAssessment(reusing: rejected, assess: assess).verdict, .failed)
        XCTAssertEqual(calls, 0)
        let interrupted = ProcessRunner.SyncResult(exitCode: 15, stdout: "", stderr: "")
        XCTAssertEqual(NotarizationDeepDive.deepAssessment(reusing: interrupted, assess: assess).verdict, .ok)
        XCTAssertEqual(calls, 1)
    }

    func testMainDigestReuseRequiresCompleteUnchangedFile() throws {
        let path = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: path) }
        try Data("first binary".utf8).write(to: path)
        var budget = 1
        var cached: (ExecutableIdentity, String)?
        func scan() {
            _ = BinaryStringScanner.scan(executable: path, symbols: [], maxBytes: 3, timeoutSeconds: nil,
                remainingIdentityBytes: &budget, identifyWithoutHits: true, onFullDigest: { cached = ($0, $1) })
        }
        scan()
        XCTAssertNil(cached)
        budget = 100
        scan()
        XCTAssertEqual(try XCTUnwrap(cached).1, try ProvenanceReader.sha256(of: path))
        try Data("other binary".utf8).write(to: path, options: .atomic)
        XCTAssertEqual(NotarizationDeepDive.executableSHA256(at: path, scannedDigest: cached),
                       try ProvenanceReader.sha256(of: path))
    }

    // MARK: - Ad-hoc component verdict

    private func entry(_ name: String, role: BundleSigningAudit.Entry.Role, adhoc: Bool, team: String?) -> BundleSigningAudit.Entry {
        BundleSigningAudit.Entry(url: URL(fileURLWithPath: "/x/\(name)"), role: role, teamID: team,
                                 signingIdentifier: name, hardenedRuntime: true, isAdhocSigned: adhoc,
                                 isPlatformBinary: false, validates: true, validationError: nil)
    }

    func testAdhocFrameworksAndToolsNotFlagged() {
        let audit = BundleSigningAuditor.summarize(entries: [
            entry("My", role: .mainApp, adhoc: false, team: "ABCDE12345"),
            entry("libvk_swiftshader.dylib", role: .framework, adhoc: true, team: nil),  // benign
            entry("swiftpm-tool", role: .other, adhoc: true, team: nil),                 // benign
        ])
        XCTAssertFalse(audit.verdicts.contains { $0.summary.contains("ad-hoc") },
                       "ad-hoc frameworks/dylibs/tools are routine and must not be flagged")
    }

    func testAdhocHelperProcessStillNotedInSignedApp() {
        let audit = BundleSigningAuditor.summarize(entries: [
            entry("My", role: .mainApp, adhoc: false, team: "ABCDE12345"),
            entry("com.x.helper", role: .xpcService, adhoc: true, team: nil),
        ])
        XCTAssertTrue(audit.verdicts.contains { $0.summary.contains("ad-hoc") },
                      "an ad-hoc XPC service in a distributed app is still worth a note")
    }
}
