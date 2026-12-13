import Foundation
import privacycommandCore

enum InspectCommand {
    static let help = """
    usage: privacycommand inspect <preview.json> <cask> <installed|incoming> <hostname> <file> [--app <App.app>] [--arch <slice>] [--json]

    Inspect a hostname and bundle-relative file path from a saved
    'preview --fetch --json' report. For the installed side, supply the matching
    app with --app. For the incoming side, Homebrew's artifact must match the
    saved archive digest. Use --app to inspect a local copy by component digest.
    Use --arch to select another slice where the same hostname was recorded.
    """

    private struct Entry: Decodable {
        let token: String?
        let path: String?
        let fetched: Fetch?

        struct Fetch: Decodable {
            let incomingArtifactSHA256: String?
            let installedHostnameEvidence: HostnameEvidence?
            let incomingHostnameEvidence: HostnameEvidence?
        }
    }

    private struct Result: Encodable {
        let host: String
        let file: String
        let side: String
        let architecture: String
        let recordedArchitectures: [String]
        let fileSHA256: String
        let sliceSHA256: String
        let verifiedArchiveSHA256: String?
        let verifiedMainExecutableSHA256: String?
        let instructionReferences: DisassemblyAnalyzer.HostnameReferences
        let nearbyFunctions: [String]
        let coverage: String
        let evidenceNote: String
    }

    private struct ResourceResult: Encodable {
        let source = "resource"
        let host: String
        let file: String
        let side: String
        let fileSHA256: String
        let verifiedArchiveSHA256: String?
        let verifiedMainExecutableSHA256: String?
        let match: HostnameEvidence.Match
        let coverage: String
    }

    private static func printJSON(_ result: some Encodable) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        print(String(decoding: try encoder.encode(result), as: UTF8.self))
    }

    private static func validToken(_ token: String) -> Bool {
        token.range(of: #"\A[a-zA-Z0-9][a-zA-Z0-9._@+-]*(?:/[a-zA-Z0-9][a-zA-Z0-9._@+-]*){0,2}\z"#,
                    options: .regularExpression) != nil
    }

    private static func validDigest(_ digest: String?) -> Bool {
        guard let digest else { return false }
        return digest.utf8.count == 64 && digest.allSatisfy { $0.isHexDigit && $0.isASCII }
    }

    /// Use the preview's rank and the desktop inspector's side/path rules, including slice losses.
    static func example(for rows: [ReportDiff.HostnamePreviewRow], in comparison: IncomingCaskComparison.IncomingDiff,
                        token: String, installedApp: URL?) -> String? {
        let unsafe = CharacterSet.controlCharacters.union(.newlines)
        func quote(_ value: String) -> String? {
            guard value.rangeOfCharacter(from: unsafe) == nil, value != "--help", value != "-h" else { return nil }
            return "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
        }
        guard validToken(token), let cask = quote(token) else { return nil }
        for row in rows {
            for side in [HostnameEvidence.ComparisonSide.later, .earlier] {
                let incoming = side == .later
                guard incoming ? validDigest(comparison.diff.right.artifactSHA256) : installedApp != nil,
                      let index = incoming ? comparison.incomingHostnameEvidence : comparison.installedHostnameEvidence,
                      index.version == HostnameEvidence.currentVersion,
                      let hit = HostnameEvidence.InspectionBuild.occurrence(for: row.change, side: side, filesAt: { path in
                          index.files.filter { $0.path == path }
                      }), hit.file.verifiedDigest != nil, let host = quote(hit.match.host), let path = quote(hit.file.path)
                else { continue }
                var args = ["privacycommand", "inspect", "review.json", cask, incoming ? "'incoming'" : "'installed'", host, path]
                if !incoming {
                    guard let installedApp, let app = quote(installedApp.path) else { continue }
                    args += ["--app", app]
                }
                if hit.file.executable {
                    guard let slice = hit.match.recordedSlice(named: row.change.architecture, in: hit.file),
                          let arch = quote(slice.architecture) else { continue }
                    args += ["--arch", arch]
                }
                return args.joined(separator: " ")
            }
        }
        return nil
    }

    static func run(_ args: [String]) async throws {
        if args.contains("--help") || args.contains("-h") { print(help); return }
        guard args.count >= 5 else { die(help) }
        let (token, side, host, path) = (args[1], args[2], args[3].lowercased(), args[4])
        guard validToken(token), side == "installed" || side == "incoming" else { die(help) }
        var app: URL?
        var architecture: String?
        var json = false
        var options = args.dropFirst(5).makeIterator()
        while let arg = options.next() {
            switch arg {
            case "--app":
                guard app == nil, let value = options.next(), !value.hasPrefix("--") else { die(help) }
                app = URL(fileURLWithPath: (value as NSString).expandingTildeInPath)
            case "--arch":
                guard architecture == nil, let value = options.next(), !value.hasPrefix("--") else { die(help) }
                architecture = value
            case "--json": json = true
            default: die(help)
            }
        }
        let data = try Data(contentsOf: URL(fileURLWithPath: args[0]), options: .mappedIfSafe)
        let entries = try JSONDecoder().decode([Entry].self, from: data).filter { $0.token == token }
        guard entries.count == 1, let entry = entries.first, let fetched = entry.fetched else {
            die("Expected one fetched review for the selected cask.")
        }
        let evidence = side == "incoming" ? fetched.incomingHostnameEvidence : fetched.installedHostnameEvidence
        guard let evidence, evidence.version == HostnameEvidence.currentVersion else { die("No supported hostname index for the selected build.") }
        let files = evidence.files.filter { $0.path == path }
        guard files.count == 1, let file = files.first else { die("The selected file is missing or ambiguous in this build’s index.") }
        guard let match = file.matches.first(where: { $0.host == host }) else { die("The selected hostname was not recorded in this file.") }
        guard let digest = file.verifiedDigest else { die("The saved file lacks a full digest. Its recorded location is " + match.locationSummary) }

        let main = evidence.files.first { $0.path == evidence.mainExecutablePath && $0.executable }
        func withBuild<T>(_ inspect: (URL, String?) throws -> T) async throws -> T {
            if let app {
                if let main, main.path != path, main.verifiedDigest != nil { _ = try main.verifiedExecutable(in: app) }
                return try inspect(app, nil)
            }
            guard side == "incoming", let archive = fetched.incomingArtifactSHA256, validDigest(archive) else {
                die("Supply --app with the matching build. Reopening an incoming archive requires its saved SHA-256.")
            }
            let name = entry.path.map { URL(fileURLWithPath: $0).lastPathComponent }
            let fetchSignals = FetchSignalGuard.install()
            defer { fetchSignals.disarm() }
            return try await CaskArtifactFetcher.withDownloadedApp(token: token, preferredAppName: name,
                                                                    expectedSHA256: archive, inspect)
        }
        if !file.executable {
            guard architecture == nil else { die("A resource file has no architecture slice.") }
            let result = try await withBuild { bundle, archive in
                _ = try file.verifiedResource(in: bundle)
                return ResourceResult(host: host, file: path, side: side, fileSHA256: digest, verifiedArchiveSHA256: archive,
                                      verifiedMainExecutableSHA256: archive == nil ? main?.verifiedDigest : nil,
                                      match: match, coverage: file.coverageSummary)
            }
            if json { try printJSON(result) }
            else {
                print("\(host) · \(side) resource · \(path)")
                print(match.locationSummary)
                print(result.coverage)
                print("File SHA-256 · " + digest)
                if let main = result.verifiedMainExecutableSHA256 { print("Main executable SHA-256 · " + main) }
                if let archive = result.verifiedArchiveSHA256 { print("Incoming artifact SHA-256 · " + archive) }
            }
            return
        }
        guard let slice = match.recordedSlice(named: architecture, in: file) else {
            die("The saved review has no unique occurrence slice for this selection. Use --arch with a recorded architecture.")
        }

        let architectures = match.recordedSlices(in: file).map(\.architecture).sorted()
        let result = try await withBuild { bundle, archiveDigest in
            let snapshot = try file.verifiedSnapshot(in: bundle, slice: slice)
            defer { withExtendedLifetime(snapshot) {} }
            let scan = DisassemblyAnalyzer.scanDisassembly(executable: snapshot.url)
            let listing = scan.text ?? ""
            let references = DisassemblyAnalyzer.references(to: host, in: listing)
            let functions = DisassemblyAnalyzer.analyse(disassembly: listing).networkCallSites
                .filter { $0.nearbyHostnames.contains(host) && $0.ambiguousSymbol != true }
                .map(\.function)
            return Result(host: host, file: path, side: side, architecture: slice.architecture, recordedArchitectures: architectures,
                          fileSHA256: digest, sliceSHA256: snapshot.digest, verifiedArchiveSHA256: archiveDigest,
                          verifiedMainExecutableSHA256: archiveDigest == nil ? main?.verifiedDigest : nil,
                          instructionReferences: references, nearbyFunctions: functions.sorted(),
                          coverage: scan.limit ?? "Disassembly completed",
                          evidenceNote: references.total == 0
                            ? "No direct instruction annotation matched within this listing. References through global pointers can remain unresolved."
                            : "An annotation references a string in this slice. Use in a network request is unverified.")
        }

        if json {
            try printJSON(result)
        } else {
            print("\(result.host) · \(side) · \(path) · \(result.architecture)")
            if result.recordedArchitectures.count > 1 {
                print("Recorded architectures · " + result.recordedArchitectures.joined(separator: ", ") + " · select with --arch")
            }
            print("Component SHA-256 · " + result.fileSHA256)
            print("Slice SHA-256 · " + result.sliceSHA256)
            if let digest = result.verifiedMainExecutableSHA256 { print("Main executable SHA-256 · " + digest) }
            if let digest = result.verifiedArchiveSHA256 { print("Incoming artifact SHA-256 · " + digest) }
            print("\(result.instructionReferences.total) annotated instruction references · \(result.coverage)")

            for row in result.instructionReferences.shown {
                print("  0x" + String(row.address, radix: 16) + (row.isObjectiveCString ? " · Objective-C string" : " · literal pool string"))
            }
            if result.nearbyFunctions.isEmpty { print("No named networking function with this nearby hostname was recovered.") }
            else { print("Nearby hostname in networking function · " + result.nearbyFunctions.joined(separator: ", ")) }
            print(result.evidenceNote)
        }
    }
}
