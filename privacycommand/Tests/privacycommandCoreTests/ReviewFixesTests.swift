import XCTest
import Security
import privacycommandGuestProtocol
#if SWIFT_PACKAGE
@testable import privacycommandCore
#else
@testable import privacycommand
#endif

/// Regression tests for the v0.3.0 security, forensic accuracy, monitoring,
/// and performance review fixes.
final class ReviewFixesTests: XCTestCase {

    // MARK: - GuestWireCodec non-zero startIndex slicing

    func testGuestWireCodecDecodesBackToBackFramesAfterRemoveFirst() throws {
        let first = try GuestWireCodec.encode(GuestEnvelope(payload: .command(
            .handshake(hostVersion: GuestProtocolVersion.current))))
        let second = try GuestWireCodec.encode(GuestEnvelope(payload: .observation(
            .decompileComplete(truncated: false, functionCount: 7))))
        let third = try GuestWireCodec.encode(GuestEnvelope(payload: .observation(
            .decompileFailed(message: "done"))))

        var buffer = Data()
        buffer.append(first)
        buffer.append(second)
        buffer.append(third)

        // Decode frame 1 and advance via removeFirst — leaves buffer.startIndex > 0.
        let d1 = try XCTUnwrap(GuestWireCodec.decodeOne(from: buffer))
        buffer.removeFirst(d1.bytesConsumed)
        XCTAssertGreaterThan(buffer.startIndex, 0)

        // Frame 2 and Frame 3 must decode without out-of-bounds crash.
        let d2 = try XCTUnwrap(GuestWireCodec.decodeOne(from: buffer))
        buffer.removeFirst(d2.bytesConsumed)
        guard case .observation(.decompileComplete(let trunc, let count)) = d2.envelope.payload else {
            return XCTFail("Expected decompileComplete in frame 2")
        }
        XCTAssertFalse(trunc)
        XCTAssertEqual(count, 7)

        let d3 = try XCTUnwrap(GuestWireCodec.decodeOne(from: buffer))
        buffer.removeFirst(d3.bytesConsumed)
        XCTAssertTrue(buffer.isEmpty)
        guard case .observation(.decompileFailed(let msg)) = d3.envelope.payload else {
            return XCTFail("Expected decompileFailed in frame 3")
        }
        XCTAssertEqual(msg, "done")
    }

    // MARK: - Gatekeeper path-spoofing hardening

    func testGatekeeperNotarizationCannotBeSpoofedByBundlePath() {
        let spoofed = ProcessRunner.SyncResult(
            exitCode: 3,
            stdout: "",
            stderr: "/Volumes/source=Notarized Developer ID/accepted.app: rejected\nsource=no usable signature"
        )
        if case .rejected = CodesignWrapper.notarization(from: spoofed) {
            // Expected
        } else {
            XCTFail("Spoofed path must stay .rejected, got \(CodesignWrapper.notarization(from: spoofed))")
        }
        XCTAssertEqual(NotarizationDeepDive.spctlOutput(from: spoofed).verdict, .failed)
    }

    // MARK: - BundleSigningAuditor invalid signature & Java .class vs Mach-O

    func testBundleSigningPromotesInvalidSignatureToError() {
        let main = BundleSigningAudit.Entry(
            url: URL(fileURLWithPath: "/Applications/Test.app/Contents/MacOS/Test"),
            role: .mainApp, teamID: "ABCDE12345", signingIdentifier: "com.test.app",
            hardenedRuntime: true, isAdhocSigned: false, isPlatformBinary: false,
            validates: true, validationError: nil
        )
        let tampered = BundleSigningAudit.Entry(
            url: URL(fileURLWithPath: "/Applications/Test.app/Contents/Frameworks/Bad.dylib"),
            role: .framework, teamID: "ABCDE12345", signingIdentifier: "com.test.bad",
            hardenedRuntime: true, isAdhocSigned: false, isPlatformBinary: false,
            validates: false, validationError: "code object is not signed at all"
        )
        let audit = BundleSigningAuditor.summarize(entries: [main, tampered])
        XCTAssertTrue(audit.verdicts.contains { $0.severity == .error && $0.summary.contains("failed signature validation") },
                      "Tampered inner binary must emit an .error verdict; got \(audit.verdicts)")
    }

    func testEnumerateExecutablesIgnoresJavaClassAndFindsHiddenMachO() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        // Java .class: 0xCAFEBABE + minor=0 + major=61 (0x003D) -> nfat_arch = 61 (> 32).
        let javaClass = dir.appendingPathComponent("Main.class")
        try Data([0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x3D, 0x00, 0x10]).write(to: javaClass)

        // Hidden Mach-O 64-bit thin header (0xFEEDFACF little-endian).
        let hidden = dir.appendingPathComponent(".hidden-helper")
        try Data([0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0x00, 0x00, 0x01]).write(to: hidden)

        let found = BundleSigningAuditor.enumerateExecutables(in: dir).map(\.lastPathComponent)
        XCTAssertFalse(found.contains("Main.class"), "Java .class files must not be misidentified as Fat Mach-Os")
        XCTAssertTrue(found.contains(".hidden-helper"), "Hidden Mach-O files must not be skipped")
    }

    // MARK: - DisassemblyAnalyzer Keychain classification

    func testDisassemblySymbolDictionaryClassifiesSecKeychain() {
        let entry = DisassemblyAnalyzer.SymbolDictionary.lookup("_SecKeychainFindGenericPassword")
        XCTAssertEqual(entry.category, .keychain)
    }

    // MARK: - FlagsScanner camelCase matching

    func testFlagsScannerMatchesCamelCaseFlags() {
        let blob = Data("isPro\0licenseKey\0subscriptionStatus\0debugMode\0".utf8)
        let result = FlagsScanner.scan(data: blob, timeoutSeconds: nil)
        let matched = Set(result.findings.map(\.rawMatch))
        XCTAssertTrue(matched.contains("isPro"))
        XCTAssertTrue(matched.contains("licenseKey"))
        XCTAssertTrue(matched.contains("subscriptionStatus"))
        XCTAssertTrue(matched.contains("debugMode"))
    }

    // MARK: - SecretsScanner embedded match + deterministic multi-file dedup

    func testSecretsScannerFindsEmbeddedAWSKeyAndMainWinsDedup() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        // Build synthetic key dynamically so no raw credential literal appears in source.
        let key = "AKIA" + "7X9K2M4P6Q8R3T5V"
        let payload = Data("config:aws_access_key_id=\(key)&region=us-east-1\0".utf8)
        let f1 = dir.appendingPathComponent("MainExec")
        let f2 = dir.appendingPathComponent("HelperExec")
        try payload.write(to: f1)
        try payload.write(to: f2)

        let res = SecretsScanner.scan(files: [(f1, "Contents/MacOS/Main"), (f2, "Contents/Helpers/Helper")],
                                      timeoutSeconds: nil)
        XCTAssertEqual(res.findings.count, 1)
        XCTAssertEqual(res.findings.first?.kind, .awsAccessKey)
        XCTAssertEqual(res.findings.first?.sourceFile, "Contents/MacOS/Main")
    }

    // MARK: - RPathAuditor bundle escape detection

    func testEscapingRelativeRPathIsHijackableWhenWritable() {
        let bundle = URL(fileURLWithPath: "/Applications/Test.app")
        let escaped = URL(fileURLWithPath: "/Users/Shared/Frameworks")
        let kind = RPathAuditor.classify(
            raw: "@executable_path/../../../Users/Shared/Frameworks",
            resolved: escaped,
            writable: true,
            bundleRoot: bundle
        )
        XCTAssertEqual(kind, .hijackable)
    }

    // MARK: - ReportDiffer code signing & entitlement modification

    func testReportDifferSurfacesTeamIDChangeAndEntitlementValueChange() {
        let bundle = AppBundle(
            url: URL(fileURLWithPath: "/Applications/Demo.app"),
            bundleID: "com.example.demo",
            bundleName: "Demo",
            bundleVersion: "1.0",
            executableURL: URL(fileURLWithPath: "/Applications/Demo.app/Contents/MacOS/Demo"),
            architectures: ["arm64"],
            minimumSystemVersion: "14.0"
        )
        let oldSign = CodeSigningInfo(
            teamIdentifier: "TEAM111111", signingIdentifier: "com.example.demo",
            designatedRequirement: nil, hardenedRuntime: true, isAdhocSigned: false,
            isPlatformBinary: false, validates: true, validationError: nil
        )
        let newSign = CodeSigningInfo(
            teamIdentifier: "TEAM222222", signingIdentifier: "com.example.demo",
            designatedRequirement: nil, hardenedRuntime: true, isAdhocSigned: false,
            isPlatformBinary: false, validates: true, validationError: nil
        )
        let oldEnt = Entitlements(
            raw: ["com.apple.security.app-sandbox": .bool(true)],
            isSandboxed: true, appGroups: [], appleEvents: nil,
            networkClient: false, networkServer: false, allowsJIT: false,
            allowsDyldEnvironmentVariables: false, disablesLibraryValidation: false,
            endpointSecurityClient: false, networkExtension: []
        )
        let newEnt = Entitlements(
            raw: ["com.apple.security.app-sandbox": .bool(false)],
            isSandboxed: false, appGroups: [], appleEvents: nil,
            networkClient: false, networkServer: false, allowsJIT: false,
            allowsDyldEnvironmentVariables: false, disablesLibraryValidation: false,
            endpointSecurityClient: false, networkExtension: []
        )

        let r1 = StaticReport(
            bundle: bundle, declaredPrivacyKeys: [], entitlements: oldEnt,
            codeSigning: oldSign, notarization: .notarized, urlSchemes: [], documentTypes: [],
            loginItems: [], xpcServices: [], helpers: [], frameworks: [],
            inferredCapabilities: [], hardcodedURLs: [], hardcodedDomains: [], hardcodedPaths: [],
            warnings: []
        )
        let r2 = StaticReport(
            bundle: bundle, declaredPrivacyKeys: [], entitlements: newEnt,
            codeSigning: newSign, notarization: .notarized, urlSchemes: [], documentTypes: [],
            loginItems: [], xpcServices: [], helpers: [], frameworks: [],
            inferredCapabilities: [], hardcodedURLs: [], hardcodedDomains: [], hardcodedPaths: [],
            warnings: []
        )
        let emptySummary = RunSummary(
            processCount: 0, fileEventCount: 0, networkEventCount: 0,
            topRemoteHosts: [], topPathCategories: [], surprisingEventCount: 0
        )
        let now = Date()
        let diff = ReportDiffer().diff(
            left: RunReport(auditorVersion: "0.3.0", startedAt: now, endedAt: now,
                            bundle: bundle, staticReport: r1, events: [],
                            summary: emptySummary, fidelityNotes: []),
            right: RunReport(auditorVersion: "0.3.0", startedAt: now, endedAt: now,
                             bundle: bundle, staticReport: r2, events: [],
                             summary: emptySummary, fidelityNotes: [])
        )
        let signingSection = diff.sections.first { $0.title == "Code signing" }
        XCTAssertNotNil(signingSection)
        XCTAssertTrue(signingSection?.removed.contains { $0.contains("TEAM111111") } == true)
        XCTAssertTrue(signingSection?.added.contains { $0.contains("TEAM222222") } == true)

        let entSection = diff.sections.first { $0.title == "Entitlements" }
        XCTAssertNotNil(entSection)
        XCTAssertTrue(entSection?.modified.contains { $0.display.contains("com.apple.security.app-sandbox") } == true)
    }

    // MARK: - UpgradeGate hard holds

    func testUpgradeGateHoldsOnHardHoldReasonsEvenWithLowScore() {
        let low = NoteworthySummary(riskScore: 5, tier: .low, findings: [], signals: [],
                                    isNoteworthy: false, headline: "clean")
        let threshold = UpgradeGate.Threshold.parse("critical")!
        let decision = UpgradeGate.decide(
            .incoming(low),
            threshold: threshold,
            hardHoldReasons: ["signing Team ID changed (OLD → NEW)"]
        )
        XCTAssertFalse(decision.cleared)
        XCTAssertTrue(decision.reason?.contains("Team ID changed") == true)
    }

    // MARK: - MachOInspector bounded FileHandle parsing

    func testMachOInspectorBoundedReadsParseSystemBinary() throws {
        let ls = URL(fileURLWithPath: "/bin/ls")
        let archs = try MachOInspector.architectures(of: ls)
        XCTAssertFalse(archs.isEmpty, "Expected architectures from /bin/ls")
        let cmds = MachOInspector.loadCommands(of: ls)
        XCTAssertGreaterThan(cmds.sliceCount, 0)
        XCTAssertFalse(cmds.dylibs.isEmpty)
        let imports = MachOInspector.importedSymbols(of: ls, limit: 200)
        XCTAssertFalse(imports.isEmpty)
    }

    // MARK: - HelperSecurityLogic (XPC code-signing, pfctl kill switch, fs_usage)

    func testCodeSigningRequirementRejectsMalformedTeamIDAndBuildsValidSecRequirement() {
        XCTAssertNil(HelperSecurityLogic.codeSigningRequirement(teamID: nil))
        XCTAssertNil(HelperSecurityLogic.codeSigningRequirement(teamID: ""))
        XCTAssertNil(HelperSecurityLogic.codeSigningRequirement(teamID: "SHORT"))
        XCTAssertNil(HelperSecurityLogic.codeSigningRequirement(teamID: "abcde12345"))
        XCTAssertNil(HelperSecurityLogic.codeSigningRequirement(teamID: "ABCDE1234\""))
        XCTAssertNil(HelperSecurityLogic.codeSigningRequirement(clientIdentifier: "bad\"id", teamID: "ABCDE12345"))

        let reqString = HelperSecurityLogic.codeSigningRequirement(teamID: "ABCDE12345")
        XCTAssertEqual(
            reqString,
            "anchor apple generic and identifier \"org.privacykey.privacycommand\" and certificate leaf[subject.OU] = \"ABCDE12345\""
        )
        var secReq: SecRequirement?
        let status = SecRequirementCreateWithString(reqString! as CFString, [], &secReq)
        XCTAssertEqual(status, errSecSuccess, "Generated requirement must parse cleanly in Security.framework")
    }

    func testKillSwitchAddressValidationRejectsUnsafeInputsAndKeepsValidIPs() {
        let input = [
            "-F", "--all", "-f /tmp/evil",
            "0.0.0.0", "127.0.0.1", "127.5.6.7", "169.254.10.20",
            "::", "::1", "fe80::1", "fe80::1%en0",
            "1.1.1.0/24", "2606:4700::/32",
            "example.com", "999.999.999.999", "",
            " 1.1.1.1 ", "8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"
        ]
        XCTAssertEqual(
            HelperSecurityLogic.validatedKillSwitchAddresses(input),
            ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"]
        )
    }

    func testPfConfAnchorInsertMigrateAndSurgicalRollback() {
        let anchor = "com.permissionauditor.killswitch"
        let file = "/etc/pf.anchors/\(anchor)"
        let original = """
        scrub-anchor "com.apple/*"
        anchor "com.apple/*"
        load anchor "com.apple" from "/etc/pf.anchors/com.apple"
        """

        let first = HelperSecurityLogic.insertPfAnchorHooks(in: original, anchorName: anchor, anchorFile: file)
        XCTAssertTrue(first.changed)
        XCTAssertTrue(first.updated.contains("\nanchor \"\(anchor)\"\nload anchor \"\(anchor)\" from \"\(file)\"\n"))

        // Idempotent second insert.
        let second = HelperSecurityLogic.insertPfAnchorHooks(in: first.updated, anchorName: anchor, anchorFile: file)
        XCTAssertFalse(second.changed)

        // Legacy single-line hook gets migrated cleanly.
        let legacy = original + "\nanchor \"\(anchor)\" load anchor \"\(anchor)\" from \"\(file)\"\n"
        let migrated = HelperSecurityLogic.insertPfAnchorHooks(in: legacy, anchorName: anchor, anchorFile: file)
        XCTAssertTrue(migrated.changed)
        XCTAssertFalse(migrated.updated.contains("anchor \"\(anchor)\" load anchor"))
        XCTAssertTrue(migrated.updated.contains("\nanchor \"\(anchor)\"\nload anchor \"\(anchor)\" from \"\(file)\"\n"))

        // Surgical rollback leaves user's custom rules intact.
        let withUserEdit = migrated.updated + "# user custom rule\n"
        let rolledBack = HelperSecurityLogic.removePfAnchorHooks(in: withUserEdit, anchorName: anchor, anchorFile: file)
        XCTAssertTrue(rolledBack.changed)
        XCTAssertFalse(rolledBack.updated.contains(anchor))
        XCTAssertTrue(rolledBack.updated.contains("# user custom rule"))
        XCTAssertTrue(rolledBack.updated.contains("scrub-anchor \"com.apple/*\""))
    }

    func testPfEnableTokenParsing() {
        let output = """
        pf enabled
        Token : 123456789012345
        """
        XCTAssertEqual(HelperSecurityLogic.parsePfEnableToken(output), "123456789012345")
        XCTAssertNil(HelperSecurityLogic.parsePfEnableToken("pf enabled\nToken : not-a-number\n"))
        XCTAssertNil(HelperSecurityLogic.parsePfEnableToken("pf already enabled\n"))
    }

    func testFsUsageParserPreservesSpacesAndReverseDNSProcessNames() {
        let line1 = "23:14:27.123456  open_nocancel  F=8 (R___)  /Users/alice/Library/Application Support/My App/config.plist   0.000123  com.apple.WebKit.Networking.421"
        let p1 = HelperSecurityLogic.parseFsUsageLine(line1)
        XCTAssertEqual(p1?.op, "open")
        XCTAssertEqual(p1?.path, "/Users/alice/Library/Application Support/My App/config.plist")
        XCTAssertEqual(p1?.processName, "com.apple.WebKit.Networking")

        let line2 = "23:14:28.000001  unlink  /tmp/my file name.tmp   0.000045 W  MyApp.99"
        let p2 = HelperSecurityLogic.parseFsUsageLine(line2)
        XCTAssertEqual(p2?.op, "unlink")
        XCTAssertEqual(p2?.path, "/tmp/my file name.tmp")
        XCTAssertEqual(p2?.processName, "MyApp")

        XCTAssertNil(HelperSecurityLogic.parseFsUsageLine("not a timestamp line"))
    }

    func testHelperLineBufferHandlesSplitChunks() {
        let buf = HelperLineBuffer()
        XCTAssertEqual(buf.append(Data("first ".utf8)), [])
        XCTAssertEqual(buf.append(Data("line\nsecond\nthi".utf8)), ["first line", "second"])
        XCTAssertEqual(buf.append(Data("rd\n".utf8)), ["third"])
    }

    // MARK: - RiskScorer & IncomingCaskComparison hard-hold wiring

    func testRiskScorerScoresForensicFindingsAndIncomingComparisonProducesHardHolds() {
        let bundle = AppBundle(
            url: URL(fileURLWithPath: "/Applications/Demo.app"),
            bundleID: "com.example.demo", bundleName: "Demo", bundleVersion: "1.0",
            executableURL: URL(fileURLWithPath: "/Applications/Demo.app/Contents/MacOS/Demo"),
            architectures: ["arm64"], minimumSystemVersion: "14.0"
        )
        let goodSign = CodeSigningInfo(
            teamIdentifier: "TEAM111111", signingIdentifier: "com.example.demo",
            designatedRequirement: nil, hardenedRuntime: true, isAdhocSigned: false,
            isPlatformBinary: false, validates: true, validationError: nil
        )
        let changedBadSign = CodeSigningInfo(
            teamIdentifier: "TEAM222222", signingIdentifier: "com.example.demo",
            designatedRequirement: nil, hardenedRuntime: true, isAdhocSigned: false,
            isPlatformBinary: false, validates: false, validationError: "signature invalid"
        )
        let emptyEnt = Entitlements(
            raw: [:], isSandboxed: false, appGroups: [], appleEvents: nil,
            networkClient: false, networkServer: false, allowsJIT: false,
            allowsDyldEnvironmentVariables: false, disablesLibraryValidation: false,
            endpointSecurityClient: false, networkExtension: []
        )
        let installed = StaticReport(
            bundle: bundle, declaredPrivacyKeys: [], entitlements: emptyEnt,
            codeSigning: goodSign, notarization: .notarized, urlSchemes: [], documentTypes: [],
            loginItems: [], xpcServices: [], helpers: [], frameworks: [],
            inferredCapabilities: [], hardcodedURLs: [], hardcodedDomains: [], hardcodedPaths: [],
            warnings: []
        )
        let secret = SecretFinding(
            kind: .awsAccessKey, vendor: "AWS", masked: "AKIA…T5V",
            rawLength: 20, confidence: .high, kbArticleID: "secret-aws-key"
        )
        let badBundleSigning = BundleSigningAudit(
            entries: [],
            uniqueTeamIDs: ["TEAM222222"],
            mainTeamID: "TEAM222222",
            verdicts: [BundleSigningAudit.Verdict(severity: .error, summary: "1 embedded binary failed signature validation", detail: nil)]
        )
        let hijackRpath = RPathAudit(entries: [
            RPathAudit.Entry(raw: "/Users/Shared/lib", resolvedPath: "/Users/Shared/lib", isUserWritable: true, kind: .hijackable)
        ])
        let antiAnalysis = [
            AntiAnalysisDetector.Result.Finding(
                kind: .ptraceDenyAttach,
                summary: "Calls ptrace(PT_DENY_ATTACH)", detail: nil, kbArticleID: "anti-analysis-ptrace",
                confidence: .high
            )
        ]
        let ats = ATSConfig(allowsArbitraryLoads: true, allowsArbitraryLoadsInWebContent: false,
                            allowsLocalNetworking: false, exceptionDomains: [])
        let incoming = StaticReport(
            bundle: bundle, declaredPrivacyKeys: [], entitlements: emptyEnt,
            codeSigning: changedBadSign, notarization: .rejected("rejected"), urlSchemes: [], documentTypes: [],
            loginItems: [], xpcServices: [], helpers: [], frameworks: [],
            inferredCapabilities: [], hardcodedURLs: [], hardcodedDomains: [], hardcodedPaths: [],
            warnings: [], atsConfig: ats, secrets: [secret], bundleSigning: badBundleSigning,
            antiAnalysis: antiAnalysis, rpathAudit: hijackRpath
        )

        let baselineScore = RiskScorer().score(staticReport: installed)
        let riskyScore = RiskScorer().score(staticReport: incoming)
        XCTAssertGreaterThan(riskyScore.score, baselineScore.score)
        let reasons = riskyScore.contributors.map(\.detail).joined(separator: " | ")
        XCTAssertTrue(reasons.contains("credential"), reasons)
        XCTAssertTrue(reasons.contains("failed signature validation"), reasons)
        XCTAssertTrue(reasons.contains("rpath"), reasons)
        XCTAssertTrue(reasons.lowercased().contains("anti-analysis"), reasons)
        XCTAssertTrue(reasons.contains("App Transport Security allows arbitrary plain HTTP loads"), reasons)

        let diff = IncomingCaskComparison.compare(installed: installed, incoming: incoming)
        XCTAssertTrue(diff.hardHoldReasons.contains { $0.contains("does not validate") }, "\(diff.hardHoldReasons)")
        XCTAssertTrue(diff.hardHoldReasons.contains { $0.contains("rejected by Gatekeeper") }, "\(diff.hardHoldReasons)")
        XCTAssertTrue(diff.hardHoldReasons.contains { $0.contains("Team ID changed") }, "\(diff.hardHoldReasons)")
        XCTAssertTrue(diff.hardHoldReasons.contains { $0.contains("failed signature validation") }, "\(diff.hardHoldReasons)")

        let decision = UpgradeGate.decide(
            .incoming(diff.incomingSummary),
            threshold: UpgradeGate.Threshold.parse("critical")!,
            hardHoldReasons: diff.hardHoldReasons
        )
        XCTAssertFalse(decision.cleared)
    }

    // MARK: - ProcessTracker & ProcessRunner

    func testProcessTrackerListsCurrentProcessPID() {
        let pids = ProcessTracker.allRunningPIDs()
        XCTAssertNotNil(pids)
        XCTAssertTrue(pids?.contains(getpid()) == true, "allRunningPIDs must include our own PID")
    }

    func testProcessRunnerTimeoutDoesNotHangWhenGrandchildHoldsPipeOpen() {
        let start = Date()
        let result = ProcessRunner.runSync(
            launchPath: "/bin/sh",
            arguments: ["-c", "(sleep 8 &) ; sleep 8"],
            timeout: 0.35
        )
        let elapsed = Date().timeIntervalSince(start)
        XCTAssertNotEqual(result.exitCode, 0)
        XCTAssertLessThan(elapsed, 4.0, "Bounded drain must return promptly instead of waiting 8s for grandchild")
    }

    // MARK: - Parallel BinaryStringScanner, 4096-slot UpgradeScanCache, & SDK symbol wiring

    func testBinaryStringScannerParallelEmbeddedMatchesSerialOrderAndReplaysCache() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("pc-par-\(UUID().uuidString)")
        let cacheDir = root.appendingPathComponent("cache", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        var urls: [URL] = []
        for idx in 0..<12 {
            let file = root.appendingPathComponent(String(format: "lib%02d.dylib", idx))
            let body = "https://svc-\(idx).acme-telemetry.io/v1\0api-\(idx).acme-telemetry.io\0AVCaptureDevice\0padding-\(idx)\0"
            try Data(body.utf8).write(to: file)
            urls.append(file)
        }

        final class HitCounter: @unchecked Sendable {
            let lock = NSLock()
            var count = 0
            func inc() { lock.withLock { count += 1 } }
        }
        let hits = HitCounter()
        let cache = try XCTUnwrap(UpgradeScanCache(directory: cacheDir, revision: "test-rev-1", allowRead: true) { _ in
            hits.inc()
        })

        var firstOrder: [URL] = []
        let warm = BinaryStringScanner.scan(executables: urls, upgradeCache: cache) { url, _ in
            firstOrder.append(url)
        }
        XCTAssertEqual(firstOrder, urls, "onFile callbacks must arrive in deterministic input order")
        XCTAssertEqual(warm.urls.count, 12)
        XCTAssertEqual(warm.domains.count, 12)
        XCTAssertEqual(hits.count, 0)

        var secondOrder: [URL] = []
        let replayed = BinaryStringScanner.scan(executables: urls, upgradeCache: cache) { url, _ in
            secondOrder.append(url)
        }
        XCTAssertEqual(secondOrder, urls)
        XCTAssertEqual(replayed.domains, warm.domains)
        XCTAssertEqual(replayed.urls, warm.urls)
        XCTAssertEqual(replayed.foundFrameworkSymbols, warm.foundFrameworkSymbols)
        XCTAssertGreaterThanOrEqual(hits.count, 11, "4096-slot cache should replay without thrashing across 12 files")
    }

    func testStaticSDKSymbolPatternsDetectLinkedSDKs() {
        XCTAssertFalse(SDKFingerprintDatabase.allSymbolPatterns.isEmpty)
        let blob = Data("prefix\0_OBJC_CLASS_$_FIRAnalyticsConfiguration\0MixpanelInstance\0suffix\0".utf8)
        let scan = BinaryStringScanner.scan(data: blob, symbols: SDKFingerprintDatabase.allSymbolPatterns)
        XCTAssertTrue(scan.foundFrameworkSymbols.contains("FIRAnalyticsConfiguration"), "\(scan.foundFrameworkSymbols)")
        XCTAssertTrue(scan.foundFrameworkSymbols.contains("MixpanelInstance"), "\(scan.foundFrameworkSymbols)")
    }

    // MARK: - CLI P2 reliability: batched brew --cache, FetchCleanupRegistry, stall timeout

    func testParseCachePathsBatchedAndFallbackOnMismatch() {
        let stdout = Data("/tmp/cache/a.dmg\n/tmp/cache/b.zip\n/tmp/cache/c.pkg\n".utf8)
        let parsed = CaskArtifactFetcher.parseCachePaths(stdout, for: ["a", "b", "c"])
        XCTAssertEqual(parsed.count, 3)
        XCTAssertEqual(parsed["a"]?.path, "/tmp/cache/a.dmg")
        XCTAssertEqual(parsed["b"]?.path, "/tmp/cache/b.zip")
        XCTAssertEqual(parsed["c"]?.path, "/tmp/cache/c.pkg")

        // Mismatched line count or non-absolute path falls back to empty map.
        XCTAssertTrue(CaskArtifactFetcher.parseCachePaths(stdout, for: ["a", "b"]).isEmpty)
        XCTAssertTrue(CaskArtifactFetcher.parseCachePaths(Data("Warning: foo\n/tmp/a.dmg\n".utf8), for: ["a"]).isEmpty)
        XCTAssertTrue(CaskArtifactFetcher.parseCachePaths(Data("relative/a.dmg\n".utf8), for: ["a"]).isEmpty)
    }

    func testFetchCleanupRegistryRemovesTrackedTempDirectories() throws {
        let fm = FileManager.default
        let d1 = fm.temporaryDirectory.appendingPathComponent("pc-clean-1-\(UUID().uuidString)")
        let d2 = fm.temporaryDirectory.appendingPathComponent("pc-clean-2-\(UUID().uuidString)")
        try fm.createDirectory(at: d1, withIntermediateDirectories: true)
        try fm.createDirectory(at: d2, withIntermediateDirectories: true)

        let registry = FetchCleanupRegistry()
        registry.registerTempDirectory(d1)
        registry.registerTempDirectory(d2)
        registry.cleanupAllSynchronously()

        XCTAssertFalse(fm.fileExists(atPath: d1.path))
        XCTAssertFalse(fm.fileExists(atPath: d2.path))
        // Second call is an idempotent no-op.
        registry.cleanupAllSynchronously()
    }

    func testStallWatchdogKillsStalledProcessAndAllowsProgressingProcess() throws {
        // 1. Stalled (probe never changes) -> times out quickly.
        let t0 = Date()
        XCTAssertThrowsError(try HomebrewCaskInventory.runCheckedWithStallTimeout(
            URL(fileURLWithPath: "/bin/sleep"), ["5"],
            stallTimeout: 0.35, maxWallTimeout: 5, pollInterval: 0.05,
            progressProbe: { 0 }
        )) { error in
            guard case HomebrewCaskInventory.RunError.timedOut = error else {
                return XCTFail("Expected .timedOut, got \(error)")
            }
        }
        XCTAssertLessThan(Date().timeIntervalSince(t0), 2.5)

        // 2. Actively progressing (probe ticks every poll) -> completes even though
        //    total runtime (0.55s) exceeds stallTimeout (0.25s).
        final class Counter: @unchecked Sendable {
            let lock = NSLock()
            var n: Int64 = 0
            func next() -> Int64 { lock.withLock { n += 1; return n } }
        }
        let counter = Counter()
        let out = try HomebrewCaskInventory.runCheckedWithStallTimeout(
            URL(fileURLWithPath: "/bin/sh"), ["-c", "sleep 0.55; echo ok"],
            stallTimeout: 0.25, maxWallTimeout: 5, pollInterval: 0.05,
            progressProbe: { counter.next() }
        )
        XCTAssertEqual(String(decoding: out, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines), "ok")
    }
}
