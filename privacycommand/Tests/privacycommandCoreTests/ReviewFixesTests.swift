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

    // MARK: - P0/P1/P2 Review Round 2 Regression Tests

    func testMachOInspectorHandlesFat64OverflowOffsetWithoutCrashing() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("pc-fat64-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: file) }

        // Big-endian FAT_MAGIC_64 (0xCAFEBABF), nfat_arch = 1, followed by a 32-byte
        // fat_arch_64 entry whose offset is 0xFFFFFFFFFFFFFFFF (would trap on +28/+32).
        var bytes = Data()
        func appendBE32(_ v: UInt32) {
            var be = v.bigEndian
            withUnsafeBytes(of: &be) { bytes.append(contentsOf: $0) }
        }
        func appendBE64(_ v: UInt64) {
            var be = v.bigEndian
            withUnsafeBytes(of: &be) { bytes.append(contentsOf: $0) }
        }
        appendBE32(0xCAFEBABF)            // FAT_MAGIC_64
        appendBE32(1)                      // nfat_arch = 1
        appendBE32(0x0100_000c)            // cputype (arm64)
        appendBE32(0)                      // cpusubtype
        appendBE64(UInt64.max)             // offset = 0xFFFFFFFFFFFFFFFF
        appendBE64(4096)                   // size
        appendBE32(14)                     // align
        appendBE32(0)                      // reserved
        bytes.append(Data(repeating: 0, count: 64))
        try bytes.write(to: file)

        let cmds = MachOInspector.loadCommands(of: file)
        XCTAssertEqual(cmds, .empty)
        let imports = MachOInspector.importedSymbols(of: file)
        XCTAssertTrue(imports.isEmpty)
    }

    func testGatekeeperRejectsNewlineSpoofedBundleNameAndIgnoresOriginMetadata() {
        let newlineSpoof = ProcessRunner.SyncResult(
            exitCode: 3,
            stdout: "",
            stderr: "nl/Foo\nsource=Notarized Developer ID\n.app: rejected\nsource=no usable signature"
        )
        if case .rejected = CodesignWrapper.notarization(from: newlineSpoof) {
            // Expected
        } else {
            XCTFail("Newline-spoofed bundle path must stay .rejected, got \(CodesignWrapper.notarization(from: newlineSpoof))")
        }
        XCTAssertEqual(NotarizationDeepDive.spctlOutput(from: newlineSpoof).verdict, .failed)

        let newlineSpoofNoTrailingSource = ProcessRunner.SyncResult(
            exitCode: 3,
            stdout: "",
            stderr: "nl/Foo\nsource=Notarized Developer ID\n.app: rejected"
        )
        if case .rejected = CodesignWrapper.notarization(from: newlineSpoofNoTrailingSource) {
            // Expected
        } else {
            XCTFail("Rejected exit-3 result must never return .notarized, got \(CodesignWrapper.notarization(from: newlineSpoofNoTrailingSource))")
        }
        XCTAssertEqual(NotarizationDeepDive.spctlOutput(from: newlineSpoofNoTrailingSource).verdict, .failed)

        let scaryOrigin = ProcessRunner.SyncResult(
            exitCode: 0,
            stdout: "",
            stderr: "/Applications/Good.app: accepted\nsource=Notarized Developer ID\norigin=Developer ID Application: Unsigned Rejected LLC (ABCDE12345)"
        )
        XCTAssertEqual(CodesignWrapper.notarization(from: scaryOrigin), .notarized)
        XCTAssertEqual(NotarizationDeepDive.spctlOutput(from: scaryOrigin).verdict, .ok)
    }

    func testCodesignWrapperDetectsTamperingInNonNativeMachOSlice() throws {
        let fm = FileManager.default
        let lipo = "/usr/bin/lipo"
        let codesign = "/usr/bin/codesign"
        let source = "/usr/bin/true"
        guard fm.isExecutableFile(atPath: lipo),
              fm.isExecutableFile(atPath: codesign),
              fm.isExecutableFile(atPath: source) else {
            throw XCTSkip("lipo/codesign/true unavailable")
        }

        let dir = fm.temporaryDirectory.appendingPathComponent("pc-slice-\(UUID().uuidString)")
        try fm.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: dir) }

        let x86 = dir.appendingPathComponent("true-x86_64")
        let arm = dir.appendingPathComponent("true-arm64e")
        let fat = dir.appendingPathComponent("true-universal")

        let r1 = ProcessRunner.runSync(launchPath: lipo, arguments: [source, "-thin", "x86_64", "-output", x86.path])
        let r2 = ProcessRunner.runSync(launchPath: lipo, arguments: [source, "-thin", "arm64e", "-output", arm.path])
        guard r1.success, r2.success else {
            throw XCTSkip("System /usr/bin/true does not carry both x86_64 and arm64e slices")
        }
        let r3 = ProcessRunner.runSync(launchPath: lipo, arguments: ["-create", x86.path, arm.path, "-output", fat.path])
        XCTAssertTrue(r3.success, r3.stderr)

        let sign = ProcessRunner.runSync(launchPath: codesign, arguments: ["--force", "--sign", "-", fat.path])
        XCTAssertTrue(sign.success, sign.stderr)

        let cleanInfo = CodesignWrapper.info(for: AppBundle.surrogate(executableURL: fat))
        XCTAssertTrue(cleanInfo.validates, "Freshly signed universal binary must validate: \(cleanInfo.validationError ?? "nil")")

        // Flip a byte inside the non-native slice so the native slice remains untouched.
        var data = try Data(contentsOf: fat)
        let nfat = data.withUnsafeBytes { UInt32(bigEndian: $0.loadUnaligned(fromByteOffset: 4, as: UInt32.self)) }
        #if arch(arm64)
        let targetCPU: UInt32 = 0x0100_0007 // x86_64 (non-native on arm64)
        #else
        let targetCPU: UInt32 = 0x0100_000c // arm64 (non-native on x86_64)
        #endif
        var flipIndex: Int?
        for i in 0..<Int(nfat) {
            let entry = 8 + i * 20
            let cpu = data.withUnsafeBytes { UInt32(bigEndian: $0.loadUnaligned(fromByteOffset: entry, as: UInt32.self)) }
            let offset = Int(data.withUnsafeBytes { UInt32(bigEndian: $0.loadUnaligned(fromByteOffset: entry + 8, as: UInt32.self)) })
            let size = Int(data.withUnsafeBytes { UInt32(bigEndian: $0.loadUnaligned(fromByteOffset: entry + 12, as: UInt32.self)) })
            if cpu == targetCPU, offset + min(size - 1, 4096) < data.count {
                flipIndex = offset + min(size / 2, 4096)
                break
            }
        }
        let idx = try XCTUnwrap(flipIndex, "Expected to find non-native slice in universal binary")
        data[idx] ^= 0xFF
        try data.write(to: fat, options: .atomic)

        let tamperedInfo = CodesignWrapper.info(for: AppBundle.surrogate(executableURL: fat))
        XCTAssertFalse(tamperedInfo.validates, "Tampering the non-native Mach-O slice must fail signature validation")
    }

    func testProcessRunnerDoesNotStarveWhenGlobalUserInitiatedQueueIsSaturated() {
        let blocker = DispatchSemaphore(value: 0)
        let started = DispatchSemaphore(value: 0)
        let workers = 96
        let global = DispatchQueue.global(qos: .userInitiated)
        for _ in 0..<workers {
            global.async {
                started.signal()
                blocker.wait()
            }
        }
        // Wait until a broad wave of global workers are actively occupying threads.
        for _ in 0..<min(workers, 32) {
            _ = started.wait(timeout: .now() + 2)
        }
        defer {
            for _ in 0..<workers { blocker.signal() }
        }

        let result = ProcessRunner.runSync(launchPath: "/bin/echo", arguments: ["hello"], timeout: 5)
        XCTAssertEqual(result.exitCode, 0)
        XCTAssertEqual(result.stdout, "hello\n")
    }

    func testGatekeeperTimeoutHardHoldAndRetriedAssessmentAlignment() {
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
        let timedOutIncoming = StaticReport(
            bundle: bundle, declaredPrivacyKeys: [], entitlements: emptyEnt,
            codeSigning: goodSign, notarization: .unknown("spctl exit=15 stderr="),
            urlSchemes: [], documentTypes: [], loginItems: [], xpcServices: [], helpers: [], frameworks: [],
            inferredCapabilities: [], hardcodedURLs: [], hardcodedDomains: [], hardcodedPaths: [],
            warnings: []
        )
        let diff = IncomingCaskComparison.compare(installed: installed, incoming: timedOutIncoming)
        XCTAssertTrue(diff.hardHoldReasons.contains { $0.contains("Gatekeeper assessment timed out") },
                      "Timed-out spctl on non-platform build must trigger a hard hold; got \(diff.hardHoldReasons)")

        let initialTimeout = ProcessRunner.SyncResult(exitCode: 15, stdout: "", stderr: "")
        let retriedOK = ProcessRunner.SyncResult(
            exitCode: 0, stdout: "",
            stderr: "/Applications/Demo.app: accepted\nsource=Notarized Developer ID"
        )
        let (deepOut, finalResult) = NotarizationDeepDive.deepAssessmentWithResult(reusing: initialTimeout) {
            retriedOK
        }
        XCTAssertEqual(deepOut.verdict, .ok)
        XCTAssertEqual(CodesignWrapper.notarization(from: finalResult), .notarized)
    }

    func testPfConfAnchorHooksHandleCRLFAndTrailingWhitespace() {
        let anchor = "com.permissionauditor.killswitch"
        let file = "/etc/pf.anchors/\(anchor)"
        let crlfContent = "scrub-anchor \"com.apple/*\"\r\nanchor \"\(anchor)\"  \r\nload anchor \"\(anchor)\" from \"\(file)\"\t\r\n"

        // Already present (despite CRLF + trailing spaces) -> idempotent no-op.
        let inserted = HelperSecurityLogic.insertPfAnchorHooks(in: crlfContent, anchorName: anchor, anchorFile: file)
        XCTAssertFalse(inserted.changed)

        // Surgical removal strips both CRLF/padded lines cleanly.
        let removed = HelperSecurityLogic.removePfAnchorHooks(in: crlfContent, anchorName: anchor, anchorFile: file)
        XCTAssertTrue(removed.changed)
        XCTAssertFalse(removed.updated.contains(anchor))
        XCTAssertTrue(removed.updated.contains("scrub-anchor \"com.apple/*\""))
    }

    func testStallWatchdogHonorsCancelFlagPromptly() {
        let flag = HomebrewCaskInventory.CancelFlag()
        let t0 = Date()
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.15) {
            flag.cancel()
        }
        XCTAssertThrowsError(try HomebrewCaskInventory.runCheckedWithStallTimeout(
            URL(fileURLWithPath: "/bin/sleep"), ["10"],
            stallTimeout: 60, maxWallTimeout: 60, pollInterval: 2,
            cancelFlag: flag,
            progressProbe: { 0 }
        )) { error in
            guard case HomebrewCaskInventory.RunError.cancelled = error else {
                return XCTFail("Expected .cancelled, got \(error)")
            }
        }
        XCTAssertLessThan(Date().timeIntervalSince(t0), 2.0)
    }

    // MARK: - P1/P2 Review Round 3 Regression Tests

    func testFsUsageParserHandlesProcessNamesWithSpaces() {
        let chrome = "23:14:27.123456  open  F=8 (R___)  /Users/a/Library/My File.txt    0.000012   Google Chrome He.123456"
        let p1 = HelperSecurityLogic.parseFsUsageLine(chrome)
        XCTAssertEqual(p1?.op, "open")
        XCTAssertEqual(p1?.path, "/Users/a/Library/My File.txt")
        XCTAssertEqual(p1?.processName, "Google Chrome He")

        let teams = "23:14:28.000001  open  /Users/a/x.txt    0.000012 W Microsoft Teams.42"
        let p2 = HelperSecurityLogic.parseFsUsageLine(teams)
        XCTAssertEqual(p2?.op, "open")
        XCTAssertEqual(p2?.path, "/Users/a/x.txt")
        XCTAssertEqual(p2?.processName, "Microsoft Teams")
    }

    func testHomebrewCaskInventoryRunThrowsTimedOutAndDiscoveryFailureFailsGateClosed() {
        let t0 = Date()
        XCTAssertThrowsError(try HomebrewCaskInventory.run(
            URL(fileURLWithPath: "/bin/sleep"), ["5"], timeout: 0.25
        )) { error in
            guard case HomebrewCaskInventory.RunError.timedOut = error else {
                return XCTFail("Expected .timedOut, got \(error)")
            }
        }
        XCTAssertLessThan(Date().timeIntervalSince(t0), 2.5)

        // resolveInstalledApp flags missing metadata / missing apps as discoveryFailed,
        // while intentional non-app casks (.other) stay discoveryFailed == false.
        if case .failure(let missingMeta) = HomebrewCaskInventory.resolveInstalledApp(nil, token: "ghost") {
            XCTAssertTrue(missingMeta.discoveryFailed)
        } else {
            XCTFail("Expected .none install to fail resolution")
        }
        let missingApp = URL(fileURLWithPath: "/Applications/NonExistent-\(UUID().uuidString).app")
        if case .failure(let movedApp) = HomebrewCaskInventory.resolveInstalledApp(.app(missingApp), token: "moved") {
            XCTAssertTrue(movedApp.discoveryFailed)
        } else {
            XCTFail("Expected missing .app to fail resolution")
        }
        if case .failure(let fontCask) = HomebrewCaskInventory.resolveInstalledApp(.other(kinds: ["font"]), token: "font-fira") {
            XCTAssertFalse(fontCask.discoveryFailed)
        } else {
            XCTFail("Expected .other install to skip")
        }

        let failedSkip = HomebrewCaskInventory.SkippedCask(
            token: "broken-cask", installedVersion: "1.0", availableVersion: "2.0",
            reason: "brew info returned nothing for it", discoveryFailed: true
        )
        let benignSkip = HomebrewCaskInventory.SkippedCask(
            token: "font-fira", installedVersion: "1.0", availableVersion: "2.0",
            reason: "installs fonts, not an app", discoveryFailed: false
        )
        XCTAssertEqual(UpgradeGate.exitStatus(hasHeldCask: false, skipped: [failedSkip], gated: true, brewFailed: false), 3)
        XCTAssertEqual(UpgradeGate.exitStatus(hasHeldCask: false, skipped: [failedSkip], gated: false, brewFailed: false), 0)
        XCTAssertEqual(UpgradeGate.exitStatus(hasHeldCask: false, skipped: [benignSkip], gated: true, brewFailed: false), 0)
    }

    func testGatekeeperRejectedUnnotarizedDeveloperIDIsHardHeld() {
        let bundle = AppBundle(
            url: URL(fileURLWithPath: "/Applications/Unnotarized.app"),
            bundleID: "com.example.unnotarized", bundleName: "Unnotarized", bundleVersion: "1.0",
            executableURL: URL(fileURLWithPath: "/Applications/Unnotarized.app/Contents/MacOS/Unnotarized"),
            architectures: ["arm64"], minimumSystemVersion: "14.0"
        )
        let goodSign = CodeSigningInfo(
            teamIdentifier: "TEAM111111", signingIdentifier: "com.example.unnotarized",
            designatedRequirement: nil, hardenedRuntime: true, isAdhocSigned: false,
            isPlatformBinary: false, validates: true, validationError: nil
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
        let failedDeepDive = NotarizationDeepDiveReport(
            staplerOutput: .init(rawText: "no ticket", verdict: .noTicket),
            spctlOutput: .init(rawText: "/Applications/Unnotarized.app: rejected\nsource=Unnotarized Developer ID", verdict: .failed),
            executableSHA256: nil,
            executableURL: bundle.executableURL
        )
        let incoming = StaticReport(
            bundle: bundle, declaredPrivacyKeys: [], entitlements: emptyEnt,
            codeSigning: goodSign, notarization: .developerIDOnly, urlSchemes: [], documentTypes: [],
            loginItems: [], xpcServices: [], helpers: [], frameworks: [],
            inferredCapabilities: [], hardcodedURLs: [], hardcodedDomains: [], hardcodedPaths: [],
            warnings: [], notarizationDeepDive: failedDeepDive
        )
        let diff = IncomingCaskComparison.compare(installed: installed, incoming: incoming)
        XCTAssertTrue(diff.hardHoldReasons.contains { $0.contains("rejected by Gatekeeper") },
                      "Expected hard hold for Gatekeeper-rejected unnotarized Developer ID build; got \(diff.hardHoldReasons)")
        let decision = UpgradeGate.decide(
            .incoming(diff.incomingSummary),
            threshold: UpgradeGate.Threshold.parse("critical")!,
            hardHoldReasons: diff.hardHoldReasons
        )
        XCTAssertFalse(decision.cleared)

        // When both notarization == .rejected and spctlOutput.verdict == .failed fire,
        // the Gatekeeper rejection reason must appear only once.
        let bothRejected = StaticReport(
            bundle: bundle, declaredPrivacyKeys: [], entitlements: emptyEnt,
            codeSigning: goodSign, notarization: .rejected("rejected"), urlSchemes: [], documentTypes: [],
            loginItems: [], xpcServices: [], helpers: [], frameworks: [],
            inferredCapabilities: [], hardcodedURLs: [], hardcodedDomains: [], hardcodedPaths: [],
            warnings: [], notarizationDeepDive: failedDeepDive
        )
        let dupDiff = IncomingCaskComparison.compare(installed: installed, incoming: bothRejected)
        let gkCount = dupDiff.hardHoldReasons.filter { $0.contains("rejected by Gatekeeper") }.count
        XCTAssertEqual(gkCount, 1, "Gatekeeper rejection reason must not duplicate: \(dupDiff.hardHoldReasons)")
    }

    func testSpctlErrorPathCannotSpoofDeveloperIDOnlyViaBundlePath() {
        let bundlePath = "X\n/a: rejected\nsource=Developer ID\nY.app"
        let spoofedError = ProcessRunner.SyncResult(
            exitCode: 1,
            stdout: "",
            stderr: "\(bundlePath): code has no resources but signature indicates they must be present"
        )
        let status = CodesignWrapper.notarization(from: spoofedError, bundlePath: bundlePath)
        if case .unknown(let detail) = status {
            XCTAssertTrue(detail.contains("spctl exit=1"), detail)
        } else {
            XCTFail("Error-path spoofed bundle path must return .unknown, got \(status)")
        }
        XCTAssertEqual(NotarizationDeepDive.spctlOutput(from: spoofedError, bundlePath: bundlePath).verdict, .unknown)
    }

    func testMachOInspectorGuardsShortRPathAndUsesDysymtabForImports() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("pc-macho-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        func le32(_ v: UInt32) -> Data {
            var x = v.littleEndian
            return withUnsafeBytes(of: &x) { Data($0) }
        }

        // 1. Malformed 8-byte LC_RPATH + 8-byte LC_LOAD_DYLIB right at EOF (must not crash or over-read).
        let malformed = dir.appendingPathComponent("short-rpath")
        var bad = Data()
        bad.append(le32(0xFEEDFACF))     // MH_MAGIC_64
        bad.append(le32(0x0100_000C))    // arm64
        bad.append(le32(0))              // subtype
        bad.append(le32(2))              // MH_EXECUTE
        bad.append(le32(2))              // ncmds = 2
        bad.append(le32(16))             // sizeofcmds = 16
        bad.append(le32(0))              // flags
        bad.append(le32(0))              // reserved
        bad.append(le32(0x8000_001C))    // LC_RPATH
        bad.append(le32(8))              // cmdsize = 8 (too short for path_offset at +8)
        bad.append(le32(0xC))            // LC_LOAD_DYLIB
        bad.append(le32(8))              // cmdsize = 8 (too short for dylib_command)
        try bad.write(to: malformed)

        let cmds = MachOInspector.loadCommands(of: malformed)
        XCTAssertEqual(cmds.sliceCount, 1)
        XCTAssertTrue(cmds.rpaths.isEmpty)
        XCTAssertTrue(cmds.dylibs.isEmpty)

        // 2. Real system binary /bin/ls imports still resolve via LC_DYSYMTAB.
        let lsImports = MachOInspector.importedSymbols(of: URL(fileURLWithPath: "/bin/ls"), limit: 200)
        XCTAssertFalse(lsImports.isEmpty, "Expected real imports from /bin/ls via LC_DYSYMTAB")

        // 3. Synthetic thin 64-bit Mach-O with LC_SYMTAB (2 symbols) + LC_DYSYMTAB (iundefsym=1, nundefsym=1).
        let synth = dir.appendingPathComponent("dysymtab-synth")
        let symOff: UInt32 = 32 + 24 + 80 // header(32) + LC_SYMTAB(24) + LC_DYSYMTAB(80) = 136
        let strOff: UInt32 = symOff + 2 * 16 // two 16-byte nlist_64 entries
        let strTab = Data("\0_local_fn\0_imported_via_dysymtab\0".utf8)
        var bin = Data()
        bin.append(le32(0xFEEDFACF))     // MH_MAGIC_64
        bin.append(le32(0x0100_000C))    // arm64
        bin.append(le32(0))
        bin.append(le32(2))
        bin.append(le32(2))              // ncmds = 2
        bin.append(le32(24 + 80))        // sizeofcmds
        bin.append(le32(0))
        bin.append(le32(0))
        // LC_SYMTAB (24 bytes)
        bin.append(le32(0x2))
        bin.append(le32(24))
        bin.append(le32(symOff))
        bin.append(le32(2))              // nsyms = 2
        bin.append(le32(strOff))
        bin.append(le32(UInt32(strTab.count)))
        // LC_DYSYMTAB (80 bytes): iundefsym @ +24 = 1, nundefsym @ +28 = 1
        bin.append(le32(0xB))
        bin.append(le32(80))
        bin.append(le32(0)); bin.append(le32(1)) // ilocalsym=0, nlocalsym=1
        bin.append(le32(1)); bin.append(le32(0)) // iextdefsym=1, nextdefsym=0
        bin.append(le32(1)); bin.append(le32(1)) // iundefsym=1, nundefsym=1
        bin.append(Data(count: 80 - 32))
        // nlist_64[0]: defined local (n_type = 0x0e N_SECT)
        bin.append(le32(1))
        bin.append(Data([0x0e, 1, 0, 0]))
        bin.append(Data(count: 8))
        // nlist_64[1]: undefined external (n_type = 0x01 N_UNDF|N_EXT) -> "_imported_via_dysymtab" at strx=11
        bin.append(le32(11))
        bin.append(Data([0x01, 0, 0, 0]))
        bin.append(Data(count: 8))
        bin.append(strTab)
        try bin.write(to: synth)

        XCTAssertEqual(MachOInspector.importedSymbols(of: synth), ["_imported_via_dysymtab"])
    }

    func testKillSwitchRejectsIPv4MappedAndCompatibleLocalAddresses() {
        let input = [
            "::ffff:127.0.0.1",
            "::ffff:0.0.0.0",
            "::ffff:169.254.1.1",
            "::127.0.0.1",
            "::0.0.0.2",
            "::169.254.2.3",
            "::ffff:1.1.1.1",
            "2606:4700:4700::1111"
        ]
        XCTAssertEqual(
            HelperSecurityLogic.validatedKillSwitchAddresses(input),
            ["::ffff:1.1.1.1", "2606:4700:4700::1111"]
        )
    }

    func testFetchCleanupRegistryTerminatesTrackedChildProcess() throws {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/bin/sleep")
        proc.arguments = ["30"]
        let exited = DispatchSemaphore(value: 0)
        proc.terminationHandler = { _ in exited.signal() }
        try proc.run()

        let registry = FetchCleanupRegistry()
        registry.registerProcess(proc.processIdentifier)

        let t0 = Date()
        registry.cleanupAllSynchronously()
        let waitResult = exited.wait(timeout: .now() + 2.0)
        XCTAssertEqual(waitResult, .success, "Tracked child process should exit promptly after cleanupAllSynchronously")
        XCTAssertFalse(proc.isRunning)
        XCTAssertLessThan(Date().timeIntervalSince(t0), 2.5)
    }

    func testUpgradeScanCacheEnforcesTotalDiskCapAndCleansLegacySlots() throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent("pc-cap-\(UUID().uuidString)")
        let cacheDir = root.appendingPathComponent("cache", isDirectory: true)
        try fm.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: root) }

        let capBytes = 2048
        var hits: [URL] = []
        let cache = try XCTUnwrap(UpgradeScanCache(
            directory: cacheDir,
            revision: "cap-test",
            allowRead: true,
            maxTotalBytes: capBytes
        ) { hits.append($0) })

        // Plant legacy 2-hex-char slot files that must be cleaned up on save.
        let legacy1 = cacheDir.appendingPathComponent("privacycommand-upgrade-0a.scan")
        let legacy2 = cacheDir.appendingPathComponent("privacycommand-upgrade-ff.scan")
        try Data(repeating: 0x41, count: 128).write(to: legacy1)
        try Data(repeating: 0x42, count: 128).write(to: legacy2)

        var lastFile: URL?
        for idx in 0..<10 {
            let file = root.appendingPathComponent("bin-\(idx)")
            let body = "https://cap-\(idx).example.org/p\0" + String(repeating: "x", count: 32) + "\(idx)\0"
            try Data(body.utf8).write(to: file)
            var budget = ExecutableIdentity.maxFileSize
            _ = BinaryStringScanner.scan(
                executable: file, symbols: [], maxBytes: 4096, timeoutSeconds: nil,
                remainingIdentityBytes: &budget, identifyWithoutHits: true, upgradeCache: cache
            )
            lastFile = file
            // Advance slightly so distinct mtimes are observable.
            usleep(5_000)
        }

        XCTAssertFalse(fm.fileExists(atPath: legacy1.path), "Legacy 2-hex-char slot file must be removed")
        XCTAssertFalse(fm.fileExists(atPath: legacy2.path), "Legacy 2-hex-char slot file must be removed")

        let scanFiles = try fm.contentsOfDirectory(at: cacheDir, includingPropertiesForKeys: [.fileSizeKey])
            .filter { $0.pathExtension == "scan" }
        let totalSize = try scanFiles.reduce(0) { sum, url in
            sum + ((try url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0)
        }
        XCTAssertGreaterThan(scanFiles.count, 0)
        XCTAssertLessThanOrEqual(totalSize, capBytes, "Total cache size \(totalSize) exceeded cap \(capBytes)")

        // The most recently written entry was kept and replays from cache.
        let latest = try XCTUnwrap(lastFile)
        var budget = ExecutableIdentity.maxFileSize
        _ = BinaryStringScanner.scan(
            executable: latest, symbols: [], maxBytes: 4096, timeoutSeconds: nil,
            remainingIdentityBytes: &budget, identifyWithoutHits: true, upgradeCache: cache
        )
        XCTAssertEqual(hits, [latest])
    }
}
