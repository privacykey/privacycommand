import Foundation
import privacycommandCore

enum InspectCommand {
    static let help = """
    usage: privacycommand inspect <preview.json> <cask> <installed|incoming> <hostname> <file> [--app <App.app>] [--arch <slice>] [--json]

    Inspect a hostname and bundle-relative executable path from a saved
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
        let fileSHA256: String
        let sliceSHA256: String
        let verifiedArchiveSHA256: String?
        let verifiedMainExecutableSHA256: String?
        let instructionReferences: DisassemblyAnalyzer.HostnameReferences
        let nearbyFunctions: [String]
        let coverage: String
    }

    static func run(_ args: [String]) async throws {
        if args.contains("--help") || args.contains("-h") { print(help); return }
        guard args.count >= 5 else { die(help) }
        let (token, side, host, path) = (args[1], args[2], args[3].lowercased(), args[4])
        guard token.range(of: #"^[a-zA-Z0-9][a-zA-Z0-9._@+-]*(?:/[a-zA-Z0-9][a-zA-Z0-9._@+-]*){0,2}$"#,
                          options: .regularExpression) != nil,
              side == "installed" || side == "incoming" else { die(help) }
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
        let files = evidence?.files.filter { $0.path == path && $0.executable } ?? []
        guard evidence?.version == HostnameEvidence.currentVersion, files.count == 1, let file = files.first,
              let match = file.matches.first(where: { $0.host == host }), let digest = file.verifiedDigest else {
            die("The saved review must contain the selected hostname, executable digest and occurrence slice.")
        }

        guard let slice = match.recordedSlice(named: architecture, in: file) else {
            die("The saved review has no unique occurrence slice for this selection. Use --arch with a recorded architecture.")
        }

        func inspect(_ bundle: URL, archiveDigest: String?) throws -> Result {
            let main = evidence?.files.first { $0.path == evidence?.mainExecutablePath && $0.executable }
            if archiveDigest == nil, let main, main.path != path, main.verifiedDigest != nil {
                _ = try main.verifiedExecutable(in: bundle)
            }
            let snapshot = try file.verifiedSnapshot(in: bundle, slice: slice)
            defer { withExtendedLifetime(snapshot) {} }
            let scan = DisassemblyAnalyzer.scanDisassembly(executable: snapshot.url)
            let listing = scan.text ?? ""
            let references = DisassemblyAnalyzer.references(to: host, in: listing)
            let functions = DisassemblyAnalyzer.analyse(disassembly: listing).networkCallSites
                .filter { $0.nearbyHostnames.contains(host) && $0.ambiguousSymbol != true }
                .map(\.function)
            return Result(host: host, file: path, side: side, architecture: slice.architecture,
                          fileSHA256: digest, sliceSHA256: snapshot.digest, verifiedArchiveSHA256: archiveDigest,
                          verifiedMainExecutableSHA256: archiveDigest == nil ? main?.verifiedDigest : nil,
                          instructionReferences: references, nearbyFunctions: functions.sorted(),
                          coverage: scan.limit ?? "Disassembly completed")
        }

        let result: Result
        if let app {
            result = try inspect(app, archiveDigest: nil)
        } else {
            guard side == "incoming", let digest = fetched.incomingArtifactSHA256,
                  digest.count == 64, digest.allSatisfy({ $0.isHexDigit && $0.isASCII }) else {
                die("Supply --app with the matching build. Reopening an incoming archive requires its saved SHA-256.")
            }
            let name = entry.path.map { URL(fileURLWithPath: $0).lastPathComponent }
            result = try await CaskArtifactFetcher.withDownloadedApp(token: token, preferredAppName: name, expectedSHA256: digest) {
                bundle, verifiedDigest in try inspect(bundle, archiveDigest: verifiedDigest)
            }
        }
        if json {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
            print(String(decoding: try encoder.encode(result), as: UTF8.self))
        } else {
            print("\(result.host) · \(side) · \(path) · \(result.architecture)")
            print("Component SHA-256 · " + result.fileSHA256)
            print("Slice SHA-256 · " + result.sliceSHA256)
            if let digest = result.verifiedMainExecutableSHA256 { print("Main executable SHA-256 · " + digest) }
            if let digest = result.verifiedArchiveSHA256 { print("Incoming artifact SHA-256 · " + digest) }
            print("\(result.instructionReferences.total) annotated instruction references · \(result.coverage)")
            if result.instructionReferences.total == 0 {
                print("No direct instruction annotation matched within this listing. References through global pointers can remain unresolved.")
            }
            for row in result.instructionReferences.shown {
                print("  0x" + String(row.address, radix: 16) + (row.isObjectiveCString ? " · Objective-C string" : " · literal pool string"))
            }
            if result.nearbyFunctions.isEmpty { print("No named networking function with this nearby hostname was recovered.") }
            else { print("Nearby hostname in networking function · " + result.nearbyFunctions.joined(separator: ", ")) }
            print("These static references leave use in a network request unverified.")
        }
    }
}
