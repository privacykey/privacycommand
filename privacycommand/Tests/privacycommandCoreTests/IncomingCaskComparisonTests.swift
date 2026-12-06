import XCTest
@testable import privacycommandCore

/// Covers the pure installed→incoming comparison that backs `privacycommand preview
/// --fetch`. No brew/network/mount — both sides are hand-built `StaticReport`s.
final class IncomingCaskComparisonTests: XCTestCase {

    func testUpgradeIntroducingEntitlementAndDomainShowsAsAdded() {
        let installed = Fix.report()   // notarized, clean, no entitlements/domains

        let weakerEntitlements = Entitlements(
            raw: ["com.apple.security.cs.allow-jit": .bool(true)],
            isSandboxed: false, appGroups: [], appleEvents: nil,
            networkClient: false, networkServer: false, allowsJIT: true,
            allowsDyldEnvironmentVariables: false, disablesLibraryValidation: false,
            endpointSecurityClient: false, networkExtension: [])

        let incoming = Fix.report(
            entitlements: weakerEntitlements,
            notarization: .unsigned,                     // pushes the incoming risk up
            hardcodedDomains: ["telemetry.example.com"])

        let result = IncomingCaskComparison.compare(installed: installed, incoming: incoming)

        XCTAssertTrue(result.diff.hasAnyChange)

        let sections = Dictionary(uniqueKeysWithValues: result.diff.changedSections.map { ($0.title, $0) })
        XCTAssertTrue(sections["Entitlements"]?.added.contains("com.apple.security.cs.allow-jit") ?? false,
                      "the new entitlement should show as added by the upgrade")
        XCTAssertTrue(sections["Hard-coded domains"]?.added.contains("telemetry.example.com") ?? false,
                      "the new domain should show as added by the upgrade")

        // Unsigned incoming scores higher than the notarized installed build.
        XCTAssertGreaterThan(result.incomingRiskScore, result.installedRiskScore)
        XCTAssertGreaterThan(result.riskScoreDelta, 0)

        // The incoming build's own summary is populated and flags the unsigned state.
        XCTAssertTrue(result.incomingSummary.isNoteworthy)
        XCTAssertEqual(result.incomingVersion, incoming.bundle.bundleVersion)
    }

    func testIdenticalBuildsHaveNoChange() {
        let result = IncomingCaskComparison.compare(installed: Fix.report(), incoming: Fix.report())
        XCTAssertFalse(result.diff.hasAnyChange)
        XCTAssertEqual(result.riskScoreDelta, 0)
        XCTAssertTrue(result.diff.changedSections.isEmpty)
    }
}

extension IncomingCaskComparisonTests {
    private func evidence(_ files: [String: String], limit: String? = nil, fileLimit: String? = nil, version: Int = 1, matchLimit: Int = 256) -> HostnameEvidence {
        let root = Fix.bundle().url
        var index = HostnameEvidence(version: version)
        for (path, text) in files {
            var sample = HostnameSample(matchLimit: matchLimit)
            if let fileLimit { sample.limits.insert(fileLimit) }
            sample.collect(text, encoding: "ASCII", offset: 0)
            sample.finish(data: Data(text.utf8), fileSize: text.utf8.count)
            index.record(root.appendingPathComponent(path), in: root, executable: true, sample: sample)
        }
        if let limit { index.limit(limit) }
        return index
    }

    private func compare(_ before: HostnameEvidence?, _ after: HostnameEvidence?) -> ReportDiff {
        IncomingCaskComparison.compare(installed: Fix.report(hostnameEvidence: before),
                                       incoming: Fix.report(hostnameEvidence: after)).diff
    }

    func testFilesystemComponentsAndEmailAreNotBareHostnames() {
        var sample = HostnameSample()
        sample.collect("/tmp/pkg.build/target.build/main.o ops@company.example.com updates.example.com",
                       encoding: "ASCII")
        XCTAssertEqual(Set(sample.hits.keys), ["updates.example.com"])
    }

    func testMongoDBUpgradeAddsOnlyTheSecondSeed() {
        let old = evidence(["Database": "mongodb://db1.example.org:27017/app"])
        let new = evidence(["Database": "mongodb://db1.example.org:27017,db2.example.org:27017/app"])
        let diff = compare(old, new)
        XCTAssertEqual(diff.hostnameChanges.map(\.host), ["db2.example.org"])
        XCTAssertEqual(diff.hostnameChanges.map(\.kind), [.newHostname])
        XCTAssertEqual(diff.hostnameChanges.first?.explicitAuthority, true)
        XCTAssertTrue(diff.coverageNotes.isEmpty)
    }

    func testUnknownBoundaryCannotEstablishRemovalAndSourceLineNumbersAreAmbiguous() {
        let full = evidence(["Main": "https://seven.example.org"])
        let packed = evidence(["Main": "errorhttps://seven.example.org"])
        XCTAssertFalse(packed.complete)
        XCTAssertEqual(compare(full, packed).hostnameChanges.map(\.kind), [.earlierOnly])
        let form = evidence(["Main": "u=https://seven.example.org&v=private.example.net"])
        XCTAssertEqual(compare(full, form).hostnameChanges.map(\.kind), [.earlierOnly])
        XCTAssertFalse(form.complete)
        var sample = HostnameSample()
        sample.collect("WebView.mm:42 file.am:4 input.ac:25 target.mk:1 file.pm:3 model.ml:65 test.in:2 bundle.sb:76", encoding: "Text")
        XCTAssertTrue(sample.hits.values.allSatisfy { $0.hostWithPort != true })
    }

    func testGoStringHeaderCoverageCannotEstablishAbsenceInAChangedExecutable() {
        let partial = evidence(["Main": "packed strings"], fileLimit: BinaryStringScanner.packedGoScopeNote)
        let full = evidence(["Main": "https://old.example.org"])
        XCTAssertFalse(partial.complete)
        XCTAssertEqual(compare(full, partial).hostnameChanges.map(\.kind), [.earlierOnly])
        XCTAssertEqual(compare(partial, full).hostnameChanges.map(\.kind), [.laterOnly])
    }

    func testTemplateAndSchemeNotesPreserveComparableLiteralHostnames() throws {
        let scoped = "%@.assets.example.org custom://unused.example.org/path"
        let before = evidence(["Main": scoped + " https://removed.example.org/"])
        let after = evidence(["Main": scoped])
        XCTAssertTrue(after.complete)
        let result = compare(before, after)
        let removal = try XCTUnwrap(result.hostnameChanges.first)
        XCTAssertEqual(removal.host, "removed.example.org")
        XCTAssertEqual(removal.kind, .removed)
        XCTAssertEqual(removal.laterScanComplete, true)
        XCTAssertTrue(result.coverageNotes.contains { $0.contains("Unsupported URL scheme") })
        XCTAssertTrue(result.coverageNotes.contains { $0.contains("Templated hostname outside scan scope") })
        XCTAssertFalse(result.coverageNotes.contains { $0.contains("incomplete") })
        XCTAssertEqual(compare(after, before).hostnameChanges.map(\.kind), [.newHostname])

        let capped = evidence(["Main": scoped + " https://unrecorded.example.org/"], matchLimit: 0)
        let qualified = compare(before, capped)
        XCTAssertFalse(capped.complete)
        XCTAssertEqual(qualified.hostnameChanges.map(\.kind), [.earlierOnly])
        XCTAssertTrue(qualified.coverageNotes.contains { $0.contains("incomplete (Occurrence limit)") })
        XCTAssertTrue(qualified.coverageNotes.contains { $0.contains("Unsupported URL scheme") })
    }

    func testTemplateNotesRequirePlausibleHostnameSuffix() {
        for prefix in ["", "https://"] {
            for suffix in ["width", "bundle", "example.invalid"] {
                var sample = HostnameSample()
                sample.collect(prefix + "%@." + suffix, encoding: "Text")
                XCTAssertTrue(sample.limits.isEmpty, prefix + suffix)
                XCTAssertTrue(sample.hits.isEmpty, prefix + suffix)
            }
            var sample = HostnameSample()
            sample.collect(prefix + "%@.cdn.example.org", encoding: "Text")
            XCTAssertEqual(sample.limits, ["Templated hostname outside scan scope"])
            XCTAssertTrue(sample.hits.isEmpty)
        }
    }

    func testComparisonNamesFilesWhoseCoverageNotesChanged() {
        let scheme = "custom://service.example.org/"
        let template = "${region}.cdn.example.org"
        let stable = "Contents/Resources/Stable.txt"
        let changed = "Contents/Resources/Changed.txt"
        let before = evidence([stable: scheme + " " + template, changed: scheme])
        let after = evidence([stable: scheme + " " + template, changed: template])
        let notes = compare(before, after).coverageNotes
        XCTAssertTrue(notes.contains {
            $0.contains(changed) && $0.contains("newly recorded · Templated hostname") && $0.contains("no longer recorded · Unsupported URL scheme")
        })
        XCTAssertFalse(notes.contains { $0.contains(stable) })

        let many = evidence(Dictionary(uniqueKeysWithValues: (0..<15).map { ("file-\($0)", scheme) }))
        let bounded = compare(evidence([:]), many).coverageNotes
        XCTAssertEqual(bounded.filter { $0.contains("file-") }.count, 12)
        XCTAssertTrue(bounded.contains { $0.contains("3 more files") })
    }

    func testCompletePathsRemainComparableAfterUnrelatedInventoryCap() throws {
        let before = evidence(["UpdateHelper": ""], limit: "Resource count limit")
        let after = evidence(["UpdateHelper": "updates.example.com"], limit: "Resource count limit")
        let result = compare(before, after)
        let section = try XCTUnwrap(result.changedSections.first { $0.title == "Hostname sources" })
        XCTAssertEqual(section.added.count, 1)
        XCTAssertTrue(section.added[0].contains("new in this file"))
        XCTAssertFalse(result.coverageNotes.isEmpty)
        let newHelper = compare(evidence([:], limit: "Resource count limit"), after)
        XCTAssertEqual(newHelper.changedSections.first { $0.title == "Hostname sources" }?.added.count, 1)
    }

    func testRevisionAndLegacyRetentionBoundaries() throws {
        let full = evidence(["Main": "updates.example.com"])
        var older = evidence(["Main": ""], limit: "Report occurrence limit")
        older.scannerRevision = nil
        let mixed = compare(older, full)
        XCTAssertTrue(mixed.coverageNotes.contains { $0.contains("rules differ") })
        XCTAssertEqual(mixed.changedSections.first { $0.title == "Hostname sources" }?.modified.count, 1)

        var legacyFull = full
        legacyFull.scannerRevision = nil
        XCTAssertEqual(compare(older, legacyFull).changedSections.first?.modified.count, 1)
        let retained = compare(evidence(["Main": ""], limit: "Report occurrence limit"), full)
        XCTAssertEqual(retained.changedSections.first?.added.count, 1)
    }

    func testOneResourceBudgetReadsApplicationManifestFirst() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root.appendingPathComponent("Contents"), withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        try Data("other.example.net".utf8).write(to: root.appendingPathComponent("Other.txt"))
        let manifest = root.appendingPathComponent("Contents/Info.plist")
        try Data("updates.example.net".utf8).write(to: manifest)
        let result = EmbeddedResourceScanner.scan(root: root, maxFiles: 1).evidence
        XCTAssertEqual(result.files.map(\.path), ["Contents/Info.plist"])
        XCTAssertTrue(result.limits.contains("Resource count limit"))
        XCTAssertTrue(result.resourceExtensions?.contains("plist") == true)
        XCTAssertFalse(result.resourceExtensions?.contains("asar") == true)
    }

    func testDocumentTypeHostIsSeparateUntilReferencedInContents() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let url = root.appendingPathComponent("Info.plist")
        func scan(_ text: String) throws -> HostnameEvidence {
            try Data(text.utf8).write(to: url)
            return EmbeddedResourceScanner.scan(root: root).evidence
        }
        let empty = try scan("<plist/>")
        let xml = "<!DOCTYPE plist SYSTEM \"https://schema.example.org/format.dtd\">"
        let meta = try scan(xml + "<plist/>")
        let mixed = try scan(xml + "<plist><string>schema.example.org</string></plist>")
        let entity = try scan("<!DOCTYPE plist [<!ENTITY update SYSTEM \"https://schema.example.org/payload\">]><plist/>")
        XCTAssertEqual(entity.files.first?.matches.first?.metadataOnly, false)
        let first = compare(empty, meta)
        XCTAssertEqual(first.changedSections.map(\.title), ["Signing and document metadata"])
        let changed = compare(meta, mixed)
        XCTAssertTrue(changed.changedSections.first?.modified.first?.display.contains("recorded outside metadata") == true)
    }

    func testHostnamePreviewRanksExplicitChangesAndIncludesBothDirections() throws {
        let additions = (1...16).map { "new\($0).example.org" }.joined(separator: " ")
        let removals = (1...16).map { "https://old\($0).example.org/" }.joined(separator: " ")
        let before = evidence(["Old": removals])
        let after = evidence(["Helpers": additions + " cdn.example.net", "Main": "https://cdn.example.net/"])
        let diff = compare(before, after)
        let section = try XCTUnwrap(diff.changedSections.first { $0.title == "Hostname sources" })
        let preview = try XCTUnwrap(diff.hostnamePreview(for: section))
        XCTAssertEqual(section.totalChanges, 34)
        XCTAssertEqual(preview.count, 12)
        XCTAssertTrue(preview.allSatisfy { $0.change.explicitAuthority == true })
        let addition = try XCTUnwrap(preview.first)
        XCTAssertEqual(addition.change.path, "Main")
        XCTAssertEqual(addition.fileCount, 2)
        XCTAssertEqual(preview.last?.change.kind, .removed)

        let manyAdditions = compare(evidence(["Gone": "old.example.net"]), evidence(["Main": removals]))
        let mixedSection = try XCTUnwrap(manyAdditions.changedSections.first { $0.title == "Hostname sources" })
        let balanced = try XCTUnwrap(manyAdditions.hostnamePreview(for: mixedSection))
        XCTAssertEqual(balanced.count, 12)
        XCTAssertEqual(balanced.filter { $0.change.kind == .removed }.map(\.change.host), ["old.example.net"])
    }

    func testSummarySeparatesAuthoritiesBareCandidatesAndMetadata() throws {
        let root = Fix.bundle().url
        var index = HostnameEvidence()
        var sample = HostnameSample()
        let declaration = "<!DOCTYPE root SYSTEM \"https://mixed.example.org/root.dtd\">"
        sample.collect(declaration, encoding: "Text", offset: 0,
                       documentType: NSRange(location: 0, length: declaration.utf16.count))
        sample.collect("mixed.example.org", encoding: "Text", offset: 100)
        sample.collect("https://cdn.example.org/ cdn.example.org applinks:accounts.example.org", encoding: "Text")
        sample.collect("https://metadata.example.org/", encoding: "Text",
                       documentType: NSRange(location: 0, length: 29))
        index.record(root.appendingPathComponent("Settings.xml"), in: root, executable: false, sample: sample)
        let counts = index.findingCounts
        XCTAssertEqual(counts.files, 1)
        XCTAssertEqual(counts.explicit, 2)
        XCTAssertEqual(counts.bare, 1)
        XCTAssertEqual(counts.metadata, 1)
        XCTAssertEqual(counts.unclassified, 0)
        XCTAssertEqual(index.rankedOccurrences.map(\.match.evidenceKind), [.explicit, .explicit, .bare, .metadata])

        var mixed = try XCTUnwrap(sample.hits["mixed.example.org"])
        XCTAssertEqual(mixed.explicitAuthority, false)
        XCTAssertTrue(mixed.locationSummary.contains("URL authority in metadata only"))
        XCTAssertTrue(mixed.locationSummary.contains("Recorded location · Text at byte"))
        XCTAssertEqual(mixed.region, "XML document type")
        mixed.nonMetadataAuthority = nil
        XCTAssertEqual(mixed.evidenceKind, .unclassified)
        XCTAssertNil(mixed.explicitAuthority)
    }

    func testFileRemovalReportsRetainedHostsAndLaterCoverage() throws {
        let host = "updates.example.com"
        let before = evidence(["Main": host, "Helper": host, "Notes": host])
        let after = evidence(["Main": "", "Helper": host + " " + host, "Notes": host])
        func lost(_ later: HostnameEvidence?) throws -> ReportDiff.HostnameChange {
            try XCTUnwrap(compare(before, later).hostnameChanges.first { $0.path == "Main" })
        }
        let removal = try lost(after)
        XCTAssertEqual(removal.kind, .removed)
        XCTAssertEqual(removal.laterOtherFileCount, 2)
        XCTAssertEqual(removal.laterScanComplete, true)
        XCTAssertTrue(removal.display.contains("still recorded in 2 other files"))
        let data = try JSONEncoder().encode(removal)
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(json["laterOtherFileCount"] as? Int, 2)
        XCTAssertEqual(json["laterScanComplete"] as? Bool, true)

        let partial = try lost(evidence(["Main": "", "Helper": host], limit: "Resource count limit"))
        XCTAssertEqual(partial.kind, .removed)
        XCTAssertEqual(partial.laterOtherFileCount, 1)
        XCTAssertEqual(partial.laterScanComplete, false)
        XCTAssertTrue(partial.display.contains("still recorded in 1 other file in the partial later scan"))
        let incompleteFile = try lost(evidence(["Helper": host], limit: "Executable count limit"))
        XCTAssertEqual(incompleteFile.kind, .earlierOnly)
        XCTAssertTrue(incompleteFile.display.contains("still recorded in 1 other file"))
        XCTAssertFalse(incompleteFile.display.contains("removed"))

        let emptyPartial = try lost(evidence(["Main": ""], limit: "Resource count limit"))
        XCTAssertEqual(emptyPartial.laterOtherFileCount, 0)
        XCTAssertTrue(emptyPartial.display.contains("no other match recorded in the partial later scan"))
        XCTAssertTrue(try lost(evidence(["Main": ""])).display.contains("no match in other scanned files"))
        let unavailable = try lost(nil)
        XCTAssertNil(unavailable.laterOtherFileCount)
        XCTAssertNil(unavailable.laterScanComplete)
    }

    func testCompletedEmptySliceCanGainOrLoseItsFirstNetworkingFunction() throws {
        var site = DisassemblyAnalyzer.NetworkCallSite(function: "_checkUpdateHost", calls: [], hostHints: ["updates.example.org"])
        site.architecture = "arm64"
        let empty = Fix.report(completeCodeSlices: ["arm64"])
        let full = Fix.report(callSites: [site], completeCodeSlices: ["arm64"])
        let sections = ["Main executable code hints", "Network call sites"]
        for title in sections {
            let forward = IncomingCaskComparison.compare(installed: empty, incoming: full).diff
            XCTAssertEqual(forward.changedSections.first { $0.title == title }?.added.count, 1)
            let reverse = IncomingCaskComparison.compare(installed: full, incoming: empty).diff
            XCTAssertEqual(reverse.changedSections.first { $0.title == title }?.removed.count, 1)
            let incomplete = IncomingCaskComparison.compare(installed: Fix.report(completeCodeSlices: []), incoming: full).diff
            XCTAssertFalse(incomplete.changedSections.contains { $0.title == title })
        }
        XCTAssertEqual(try JSONDecoder().decode(StaticReport.self, from: JSONEncoder().encode(full)).completeCodeSlices, ["arm64"])
    }

    func testExcludedScriptsAndBinaryTokenFragments() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        for filename in ["app.asar", "main.js"] { try Data().write(to: root.appendingPathComponent(filename)) }
        let result = EmbeddedResourceScanner.scan(root: root).evidence
        XCTAssertFalse(result.complete)
        XCTAssertTrue(result.limits.contains("ASAR archives outside scan scope"))
        XCTAssertTrue(result.limits.contains("JavaScript resources outside scan scope"))
        let bytes = Data("x!0b.cd$^array.prototype.map\0k.by\0https://t.co/resource\0api.example.com\0".utf8)
        let hits = BinaryStringScanner.scan(data: bytes).sample.hits
        XCTAssertEqual(Set(hits.keys), ["t.co", "api.example.com"])
        XCTAssertEqual(hits["t.co"]?.inURL, true)
        XCTAssertEqual(hits["api.example.com"]?.bare, true)
    }

    func testDisassemblyTargetsPreserveCPUSubtypeAndSkipAmbiguousSlices() {
        func slice(_ arch: String, _ subtype: UInt32) -> HostnameEvidence.Slice {
            .init(architecture: arch, cpuType: arch == "x86_64" ? 0x01000007 : 0x0100000c,
                  cpuSubtype: subtype, offset: 0, length: 1024, headerRead: true)
        }
        let arm = slice("arm64", 0), armE = slice("arm64", 0x80000002), intel = slice("x86_64", 8)
        XCTAssertEqual(StaticAnalyzer.disassemblyTargets([intel, armE, arm]), ["arm64", "arm64e", "x86_64h"])
        XCTAssertEqual(StaticAnalyzer.disassemblyTargets([arm, arm, intel]), ["x86_64h"])
    }

    func testURLPunctuationAndWebSocketMetadata() {
        var sample = HostnameSample()
        sample.collect("See https://updates.example.com, then wss://socket.example.org/?next=private.example.io or custom://service.example.net/path?q=secret.example.net", encoding: "ASCII")
        XCTAssertEqual(Set(sample.hits.keys), ["updates.example.com", "socket.example.org"])
        sample.collect("https://org.example.net/path", encoding: "Text")
        XCTAssertTrue(sample.hits["org.example.net"]?.inURL == true)
    }

    func testKnownHostnameInNewHelperAndNewHostnameInSameBuild() throws {
        let old = evidence(["A": "updates.example.com"])
        let new = evidence(["A": "updates.example.com", "B": "updates.example.com https://cdn.example.net/v2"])
        let result = compare(old, new)
        XCTAssertEqual(result.riskScoreDelta, 0)
        let rows = try XCTUnwrap(result.changedSections.first { $0.title == "Hostname sources" }).added
        XCTAssertTrue(rows.contains { $0.contains("B (executable)") && $0.contains("updates.example.com") && $0.contains("elsewhere") })
        XCTAssertTrue(rows.contains { $0.contains("cdn.example.net") && $0.contains("new hostname") })
        XCTAssertTrue(compare(old, old).changedSections.isEmpty)
    }

    func testInsufficientCoverageNeverConfirmsHostnameRemovalOrAddition() throws {
        let full = evidence(["UpdateHelper": "updates.example.com"])
        for partial in [nil, evidence([:], limit: "Executable count limit"), evidence([:], version: 99)] {
            for result in [compare(full, partial), compare(partial, full)] {
                XCTAssertFalse(result.coverageNotes.isEmpty)
                let section = try XCTUnwrap(result.changedSections.first { $0.title == "Hostname sources" })
                XCTAssertTrue(section.added.isEmpty && section.removed.isEmpty)
                XCTAssertTrue(try XCTUnwrap(section.modified.first).display.contains("coverage incomplete"))
            }
        }
        let legacy = try JSONDecoder().decode(StaticReport.self, from: JSONEncoder().encode(Fix.report()))
        XCTAssertNil(legacy.hostnameEvidence)
    }

    func testSameFileCanPromoteBareCandidateToAuthority() throws {
        let old = evidence(["Config": "updates.example.com"])
        let new = evidence(["Config": "https://updates.example.com/feed"])
        let result = compare(old, new)
        let change = try XCTUnwrap(result.hostnameChanges.first)
        XCTAssertEqual(change.kind, .authorityChanged)
        XCTAssertEqual(change.explicitAuthority, true)
        XCTAssertEqual(change.path, "Config")
        var legacy = old
        legacy.scannerRevision = nil
        XCTAssertFalse(compare(legacy, new).hostnameChanges.contains { $0.kind == .authorityChanged })
    }

    func testUniqueSigningIdentityFlagsPossibleMove() throws {
        func report(_ path: String) -> StaticReport {
            let item = BundleSigningAudit.Entry(url: Fix.bundle().url.appendingPathComponent(path), role: .helper,
                                                teamID: "TEAM", signingIdentifier: "example.updater", hardenedRuntime: true,
                                                isAdhocSigned: false, isPlatformBinary: false, validates: true, validationError: nil)
            return Fix.report(hostnameEvidence: evidence([path: "updates.example.com"]),
                              bundleSigning: BundleSigningAuditor.summarize(entries: [item]))
        }
        let diff = IncomingCaskComparison.compare(installed: report("A"), incoming: report("B")).diff
        let section = try XCTUnwrap(diff.changedSections.first { $0.title == "Hostname sources" })
        XCTAssertTrue(section.added.isEmpty && section.removed.isEmpty)
        XCTAssertTrue(try XCTUnwrap(section.modified.first).display.contains("possible component move"))
    }

    func testNearbyHostnameMovesBetweenNamedFunctionsWithoutLeakingURL() throws {
        func site(_ name: String, _ hints: [String]) -> DisassemblyAnalyzer.NetworkCallSite {
            var site = DisassemblyAnalyzer.NetworkCallSite(function: name, calls: [], hostHints: hints)
            site.architecture = "arm64"
            return site
        }
        let url = "https://updates.example.com?secret=redacted"
        let old = Fix.report(callSites: [site("_first", [url]), site("_second", [])])
        let new = Fix.report(callSites: [site("_first", []), site("_second", [url])])
        let result = IncomingCaskComparison.compare(installed: old, incoming: new).diff
        let section = try XCTUnwrap(result.changedSections.first { $0.title == "Main executable code hints" })
        XCTAssertEqual(section.modified.count, 2)
        XCTAssertTrue(section.modified.allSatisfy { $0.display.contains("nearby hostname") && !$0.display.contains("secret") })
        var intelSites = new.networkCallSites
        for i in intelSites.indices { intelSites[i].architecture = "x86_64" }
        let crossSlice = IncomingCaskComparison.compare(installed: old, incoming: Fix.report(callSites: intelSites)).diff
        XCTAssertFalse(crossSlice.changedSections.contains { $0.title == section.title })
        XCTAssertTrue(crossSlice.coverageNotes.contains { $0.contains("architecture slices") })
        let ambiguous = Fix.report(callSites: [site("_second", []), site("_second", [])])
        let skipped = IncomingCaskComparison.compare(installed: ambiguous, incoming: new).diff
        XCTAssertTrue(skipped.coverageNotes.contains { $0.contains("ambiguous") })
        XCTAssertFalse(skipped.changedSections.contains { $0.title == section.title })
        let unrelated = Fix.report(bundle: Fix.bundle(bundleID: "unrelated.fixture"), callSites: new.networkCallSites)
        let different = IncomingCaskComparison.compare(installed: old, incoming: unrelated).diff
        XCTAssertTrue(different.coverageNotes.contains { $0.contains("different app") })
        XCTAssertFalse(different.changedSections.contains { $0.title == section.title })
    }

    func testResourceAndExecutableSourcesRoundTripAndReopenOnlyMatchingBytes() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".app")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let helper = root.appendingPathComponent("UpdateHelper")
        let resource = root.appendingPathComponent("ReleaseNotes.txt")
        let contents = Data("updates.example.com\0https://updates.example.com/path?next=private.example.com https://cdn.example.org/v2".utf8)
        try contents.write(to: resource)
        try contents.write(to: helper)
        var index = EmbeddedResourceScanner.scan(root: root).evidence
        index.record(helper, in: root, executable: true, sample: BinaryStringScanner.scan(executable: helper).sample)
        let stored = try JSONDecoder().decode(HostnameEvidence.self, from: JSONEncoder().encode(index))
        XCTAssertEqual(stored, index)
        for file in stored.files {
            XCTAssertEqual(Set(file.matches.map(\.host)), ["updates.example.com", "cdn.example.org"])
            XCTAssertEqual(file.matches.first { $0.host == "updates.example.com" }?.count, 2)
        }
        let matched = try XCTUnwrap(stored.files.first { $0.executable })
        XCTAssertEqual(try matched.verifiedExecutable(in: root).path, helper.resolvingSymlinksInPath().path)
        var snapshot: HostnameEvidence.VerifiedSnapshot? = try matched.verifiedSnapshot(in: root)
        let snapshotURL = try XCTUnwrap(snapshot?.url)
        try Data(repeating: 65, count: contents.count).write(to: helper)
        XCTAssertEqual(try Data(contentsOf: snapshotURL), contents)
        XCTAssertThrowsError(try matched.verifiedSnapshot(in: root))
        snapshot = nil
        XCTAssertFalse(FileManager.default.fileExists(atPath: snapshotURL.path))
        XCTAssertThrowsError(try matched.verifiedExecutable(in: root))
        XCTAssertThrowsError(try XCTUnwrap(stored.files.first { !$0.executable }).verifiedExecutable(in: root))
        let clipped = EmbeddedResourceScanner.scan(root: root, maxBytesPerFile: 19).evidence
        XCTAssertFalse(clipped.complete)
        let text = "<script>alert</script>"
        var reportIndex = stored
        var sample = HostnameSample()
        sample.collect("updates.example.com", encoding: "Binary plist", plistKey: text)
        reportIndex.record(resource, in: root, executable: false, sample: sample)
        let wrapped = IncomingCaskComparison.wrap(Fix.report(hostnameEvidence: reportIndex), label: "fixture")
        let html = HTMLExporter.render(report: wrapped)
        XCTAssertTrue(html.contains("Found in file"))
        XCTAssertFalse(html.contains(text))
        XCTAssertFalse(html.contains("private.example.com"))
    }
}
