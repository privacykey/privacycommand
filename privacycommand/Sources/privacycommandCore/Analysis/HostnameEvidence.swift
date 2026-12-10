import CryptoKit
import Darwin
import Foundation

/// Static hostname occurrences in the selected bundle. Older reports omit the entire index.
public struct HostnameEvidence: Codable, Hashable, Sendable {
    public struct Coverage: Codable, Hashable, Sendable {
        public let mode: String
        public let offset: Int
        public let length: Int
    }

    public struct Slice: Codable, Hashable, Sendable {
        public let architecture: String
        public let cpuType: UInt32
        public let cpuSubtype: UInt32
        public let offset: Int
        public let length: Int
        public var headerRead: Bool? = nil
    }

    public struct SliceOccurrence: Codable, Hashable, Sendable {
        public enum Form: String, Codable, Sendable {
            case url = "URL authority", hostPort = "hostname with port", associated = "associated domain", bare = "bare candidate"
        }
        public let architecture: String
        public let form: Form
        public let metadata: Bool
        public let offset: Int
        public let length: Int
        public let encoding: String
        public var count: Int
        public var label: String { form.rawValue + (metadata ? " in metadata" : "") }
    }

    public struct Match: Codable, Hashable, Sendable {
        public let host: String
        public let encoding: String
        public let offset: Int?
        public let plistKey: String?
        /// Number of detections in the file. Location fields identify one representative.
        public var count: Int
        public var slice: Slice? = nil
        public var region: String? = nil
        public var byteLength: Int? = nil
        public var otherArchitectures: [String]? = nil
        /// One location and a count per observed form in each slice. Unlocated hits remain in the file count.
        public var sliceOccurrences: [SliceOccurrence]? = nil
        /// True only when every retained detection was in a signature or XML declaration.
        public var metadataOnly: Bool? = nil
        /// A host may occur both as a bare candidate and as the authority of a URL.
        public var associatedDomain: Bool? = nil
        public var hostWithPort: Bool? = nil
        public var inURL: Bool? = nil
        public var bare: Bool? = nil
        /// Whether a URL authority or associated-domain entry occurred outside signing/document metadata.
        public var nonMetadataAuthority: Bool? = nil
        /// The representative coordinate covers the complete MongoDB connection string, shared by its seeds.
        public var mongoConnectionStringLocation: Bool? = nil
        var sliceIndex: Int? = nil
    }

    public struct File: Codable, Hashable, Sendable, Identifiable {
        public var id: String { path }
        public let path: String
        public let executable: Bool
        public let size: Int?
        public let bytesRead: Int
        /// SHA-256 of the bytes buffered for hostname extraction, starting at byte zero.
        public let sha256: String?
        public let matches: [Match]
        public let limits: [String]
        public var component: String? = nil
        public var coverage: [Coverage]? = nil
        public var slices: [Slice]? = nil
        /// When the scan read a prefix, this separate digest can identify the entire executable.
        public var fullSHA256: String? = nil

        var complete: Bool { limits.allSatisfy(HostnameEvidence.isTokenScopeNote) }

        public var verifiedDigest: String? {
            guard let size, (1...ExecutableIdentity.maxFileSize).contains(size),
                  (1...size).contains(bytesRead),
                  let digest = bytesRead == size ? sha256 : fullSHA256,
                  digest.utf8.count == 64,
                  digest.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) })
            else { return nil }
            return digest
        }

        public var sourceLabel: String {
            "\(path) (\(executable ? "executable" : "resource"))"
        }

        public func verifiedExecutable(in bundle: URL) throws -> URL {
            guard executable else { throw VerificationError.unverified }
            return try checkedFile(in: bundle, copyingTo: nil)
        }

        public func verifiedResource(in bundle: URL) throws -> URL {
            guard !executable else { throw VerificationError.resourceUnverified }
            do { return try checkedFile(in: bundle, copyingTo: nil) }
            catch { throw VerificationError.resourceUnverified }
        }

        public func verifiedSnapshot(in bundle: URL, slice: Slice? = nil) throws -> VerifiedSnapshot {
            guard executable else { throw VerificationError.unverified }
            let snapshot = try copySnapshot(in: bundle, filename: "component")
            guard let slice else { return snapshot }
            let bytes = try Data(contentsOf: snapshot.url, options: .mappedIfSafe)
            guard slice.headerRead == true,
                  MachOInspector.evidenceSlices(in: bytes, fileSize: bytes.count, readSignature: false)
                      .contains(where: { $0.slice == slice })
            else { throw VerificationError.unverified }
            if slice.offset == 0 && slice.length == bytes.count { return snapshot }
            let thinBytes = bytes[slice.offset..<(slice.offset + slice.length)]
            let thinDigest = SHA256.hash(data: thinBytes).map { String(format: "%02x", $0) }.joined()
            let thin = try VerifiedSnapshot(digest: thinDigest)
            try thinBytes.write(to: thin.url)
            return thin
        }

        fileprivate func resourceSnapshot(in bundle: URL) throws -> VerifiedSnapshot {
            guard !executable, let name = path.split(separator: "/").last else { throw VerificationError.resourceUnverified }
            return try copySnapshot(in: bundle, filename: String(name))
        }

        private func copySnapshot(in bundle: URL, filename: String) throws -> VerifiedSnapshot {
            guard let digest = verifiedDigest else { throw VerificationError.unverified }
            let snapshot = try VerifiedSnapshot(digest: digest, filename: filename)
            let output = try FileHandle(forWritingTo: snapshot.url)
            defer { try? output.close() }
            _ = try checkedFile(in: bundle, copyingTo: output)
            try output.synchronize()
            return snapshot
        }

        private func checkedFile(in bundle: URL, copyingTo output: FileHandle?) throws -> URL {
            let parts = path.split(separator: "/", omittingEmptySubsequences: false)
            guard !parts.contains(where: { $0.isEmpty || $0 == "." || $0 == ".." }),
                  !path.utf8.contains(0), let size, let digest = verifiedDigest
            else { throw VerificationError.unverified }
            let root = bundle.standardizedFileURL.resolvingSymlinksInPath()
            let url = root.appendingPathComponent(path).standardizedFileURL.resolvingSymlinksInPath()
            guard url.path.hasPrefix(root.path + "/") else { throw VerificationError.unverified }
            // The selected path may have been replaced since the scan. Avoid
            // blocking on a FIFO or following a newly substituted symlink.
            let fd = open(url.path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)
            guard fd >= 0 else { throw VerificationError.unverified }
            let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            defer { try? handle.close() }
            guard let identity = ExecutableIdentity(handle), identity.size == size,
                  try identity.digest(on: handle, prefix: Data(), copyingTo: output) == digest,
                  identity.stillNames(url) else { throw VerificationError.unverified }
            return url
        }
    }

    /// The inspector retains this private copy for the lifetime of its sheet.
    public final class VerifiedSnapshot: Sendable {
        public let url: URL
        public let digest: String
        private let directory: URL

        fileprivate init(digest: String, filename: String = "component") throws {
            guard !filename.isEmpty, filename != ".", filename != "..", !filename.contains("/"),
                  !filename.utf8.contains(0) else { throw VerificationError.unverified }
            self.digest = digest
            let fm = FileManager.default
            directory = fm.temporaryDirectory.appendingPathComponent("pc-inspect-" + UUID().uuidString)
            try fm.createDirectory(at: directory, withIntermediateDirectories: false,
                                   attributes: [.posixPermissions: 0o700])
            url = directory.appendingPathComponent(filename)
            guard fm.createFile(atPath: url.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
                try? fm.removeItem(at: directory)
                throw VerificationError.unverified
            }
        }

        deinit { try? FileManager.default.removeItem(at: directory) }
    }

    public enum VerificationError: LocalizedError {
        case unverified, resourceUnverified
        public var errorDescription: String? {
            switch self {
            case .unverified: "The exact executable could not be verified. Reopen the app and scan this build again."
            case .resourceUnverified: "The exact resource could not be verified. Reopen the app and scan this build again."
            }
        }
    }

    public static let currentVersion = 1
    /// Extraction and retention rules used to compare saved scans.
    static let currentScannerRevision = 16
    public internal(set) var scannerRevision: Int? = Self.currentScannerRevision
    public private(set) var resourceExtensions: [String]? = EmbeddedResourceScanner.supportedExtensions.sorted()
    public let version: Int
    public internal(set) var artifactSHA256: String? = nil
    public internal(set) var artifactIdentityNote: String? = nil
    public internal(set) var mainExecutablePath: String? = nil
    public var mainExecutableSHA256: String? {
        guard let mainExecutablePath else { return nil }
        return files.first { $0.executable && $0.path == mainExecutablePath }?.verifiedDigest
    }
    public private(set) var files: [File] = []
    public private(set) var limits: [String] = []
    static let templateNote = "Templated hostname outside scan scope"
    static let schemeNote = "Unsupported URL scheme"
    static let encodingNote = "Unsupported URL encoding"
    /// These forms are intentionally excluded even when every byte and literal was examined.
    static func isTokenScopeNote(_ reason: String) -> Bool {
        switch reason {
        case templateNote, schemeNote, encodingNote: true
        default: false
        }
    }
    public var complete: Bool {
        limits.allSatisfy(Self.isTokenScopeNote) && files.allSatisfy(\.complete)
    }

    public struct Occurrence: Identifiable, Sendable {
        public let file: File
        public let match: Match
        public var id: String { file.path + "\0" + match.host }
    }

    public enum ComparisonSide: String, CaseIterable, Sendable {
        case earlier, later
    }

    /// Index one side once so expanding a comparison does not search every bundle file per row.
    public struct InspectionBuild: Sendable {
        private let bundle: AppBundle
        private let archiveDigest: String?
        private let files: [String: [File]]
        private let main: File?

        public init(_ report: StaticReport) {
            bundle = report.bundle
            archiveDigest = report.hostnameEvidence?.artifactSHA256
            guard let index = report.hostnameEvidence, index.version == HostnameEvidence.currentVersion else {
                files = [:]
                main = nil
                return
            }
            let byPath = Dictionary(grouping: index.files, by: \.path)
            files = byPath
            if let path = index.mainExecutablePath, let entries = byPath[path], entries.count == 1,
               let file = entries.first, file.executable, file.verifiedDigest != nil {
                main = file
            } else { main = nil }
        }

        private func occurrence(for change: ReportDiff.HostnameChange, side: ComparisonSide) -> Occurrence? {
            Self.occurrence(for: change, side: side, filesAt: { files[$0] })
        }

        /// A changed row can name a different path, or have no occurrence, on the other side.
        public static func occurrence(for change: ReportDiff.HostnameChange, side: ComparisonSide,
                                      filesAt: (String) -> [File]?) -> Occurrence? {
            let path: String
            switch (change.kind, side) {
            case (.removed, .later), (.earlierOnly, .later), (.laterOnly, .earlier),
                 (.newHostname, .earlier), (.newInFile, .earlier), (.knownInNewFile, .earlier):
                return nil
            case (.sliceChanged, _):
                guard change.architecture != nil else { return nil }
                switch (change.sliceChange, side) {
                case (.formsChanged, _), (.sliceIntroduced, .later), (.occurrenceAdded, .later), (.laterOnly, .later),
                     (.sliceDropped, .earlier), (.occurrenceRemoved, .earlier), (.earlierOnly, .earlier):
                    path = change.path
                default: return nil
                }
            case (.possibleMove, .earlier):
                guard let previous = change.previousPath else { return nil }
                path = previous
            default: path = change.path
            }
            guard let entries = filesAt(path), entries.count == 1, let file = entries.first else { return nil }
            let matches = file.matches.filter { $0.host == change.host }
            guard matches.count == 1, let match = matches.first else { return nil }
            return Occurrence(file: file, match: match)
        }

        public func target(for change: ReportDiff.HostnameChange, side: ComparisonSide) -> InspectionTarget? {
            guard let row = occurrence(for: change, side: side), row.file.executable, row.file.verifiedDigest != nil,
                  let slice = row.match.recordedSlice(named: change.kind == .sliceChanged ? change.architecture : nil, in: row.file) else { return nil }
            return InspectionTarget(bundle: bundle, file: row.file, match: row.match, side: side, slice: slice, archiveDigest: archiveDigest, main: main)
        }

        public func resource(for change: ReportDiff.HostnameChange, side: ComparisonSide) -> ResourceTarget? {
            guard let row = occurrence(for: change, side: side), !row.file.executable else { return nil }
            return ResourceTarget(bundle: bundle, occurrence: row, side: side, archiveDigest: archiveDigest, main: main)
        }
    }

    public struct ResourceTarget: Sendable {
        public let bundle: AppBundle
        public let occurrence: Occurrence
        public let side: ComparisonSide
        public let archiveDigest: String?
        fileprivate let main: File?

        public func verifiedURL(in app: URL) throws -> URL {
            let selected = try HostnameEvidence.matchingBundle(app, saved: bundle, main: main, file: occurrence.file)
            return try occurrence.file.verifiedResource(in: selected)
        }

        public func verifiedSnapshot(in app: URL) throws -> VerifiedSnapshot {
            do {
                let selected = try HostnameEvidence.matchingBundle(app, saved: bundle, main: main, file: occurrence.file)
                return try occurrence.file.resourceSnapshot(in: selected)
            } catch { throw VerificationError.resourceUnverified }
        }

        /// Copy the verified resource before the extractor removes or unmounts the source app.
        public func verifiedSnapshot(fromArchive archive: URL) async throws -> VerifiedSnapshot {
            guard let archiveDigest else { throw CaskArtifactFetcher.FetchError.archiveMismatch }
            return try await CaskArtifactFetcher.withMatchingArchive(at: archive, expectedSHA256: archiveDigest,
                                                                      preferredAppName: bundle.url.lastPathComponent) { app in
                try verifiedSnapshot(in: app)
            }
        }
    }

    private static func matchingBundle(_ app: URL, saved: AppBundle, main: File?, file: File) throws -> URL {
        guard app.isFileURL, let selected = try? AppBundle.resolve(bundleURL: app),
              saved.bundleID == nil || saved.bundleID == selected.bundleID,
              saved.bundleVersion == nil || saved.bundleVersion == selected.bundleVersion,
              saved.buildNumber == nil || saved.buildNumber == selected.buildNumber else { throw VerificationError.unverified }
        if let main, main.path != file.path { _ = try main.verifiedExecutable(in: selected.url) }
        return selected.url
    }

    public struct InspectionTarget: Identifiable, Sendable {
        public var id: String { [side.rawValue, file.path, match.host, slice.architecture, String(slice.offset)].joined(separator: "\0") }
        public let bundle: AppBundle
        public let file: File
        public let match: Match
        public let side: ComparisonSide
        public let slice: Slice
        public let archiveDigest: String?
        fileprivate let main: File?

        public func selecting(_ selection: Slice) -> Self? {
            guard match.recordedSlice(named: selection.architecture, in: file) == selection else { return nil }
            return .init(bundle: bundle, file: file, match: match, side: side, slice: selection, archiveDigest: archiveDigest, main: main)
        }

        /// A preview bundle may have been discarded or replaced. Verify the selected app's
        /// recorded identifiers and main executable (when available), then pin the actual slice.
        public func verifiedSnapshot(in app: URL) throws -> VerifiedSnapshot {
            let selected = try HostnameEvidence.matchingBundle(app, saved: bundle, main: main, file: file)
            return try file.verifiedSnapshot(in: selected, slice: slice)
        }
    }

    /// Each retained hostname/file pair contributes once, using its strongest evidence outside metadata.
    public struct FindingCounts: Sendable {
        public fileprivate(set) var explicit = 0, bare = 0, metadata = 0, unclassified = 0, files = 0
        public var total: Int { explicit + bare + metadata + unclassified }

        public var breakdown: String {
            let counts = "\(explicit) explicit authority matches · \(bare) bare candidates · \(metadata) signing/document metadata"
            return unclassified == 0 ? counts : counts + " · \(unclassified) unclassified in saved report"
        }
    }

    public var findingCounts: FindingCounts {
        var counts = FindingCounts()
        for file in files where !file.matches.isEmpty {
            counts.files += 1
            for match in file.matches {
                switch match.evidenceKind {
                case .explicit: counts.explicit += 1
                case .bare: counts.bare += 1
                case .metadata: counts.metadata += 1
                case .unclassified: counts.unclassified += 1
                }
            }
        }
        return counts
    }

    /// Use the same evidence ordering in the CLI and the desktop file browser.
    public var rankedOccurrences: [Occurrence] {
        var rows: [Occurrence] = []
        for file in files {
            rows.append(contentsOf: file.matches.map { Occurrence(file: file, match: $0) })
        }
        func priority(_ row: Occurrence) -> (Int, Int, String, String) {
            (row.match.evidenceKind.rawValue, row.file.path == mainExecutablePath ? 0 : 1,
             row.match.host, row.file.path)
        }
        return rows.sorted { priority($0) < priority($1) }
    }

    public var scopeSummary: String {
        guard let resourceExtensions else { return "Selected app bundle. Resource types were not recorded in this report." }
        let selection = "Selected app bundle. Mach-O executables and resources with these extensions: "
            + resourceExtensions.joined(separator: ", ") + ". String tables are searched for URLs. Archives and other resource types are outside this scan."
        guard (scannerRevision ?? 0) >= 7 else { return selection }
        let fields = selection + " Bare executable candidates use string and constant-data sections where available."
        if (scannerRevision ?? 0) >= 8 {
            return fields + " Explicit authorities include network URLs, hostname:port and associated-domain entries. Unresolved hostname templates are listed in coverage."
        }
        return fields + " URL authorities cover HTTP(S), WS(S) and scheme-relative references."
    }

    /// A missing file can be compared only if its own inventory finished.
    func inventoryCovers(executable: Bool) -> Bool {
        limits.allSatisfy { reason in
            if Self.isTokenScopeNote(reason) { return true }
            switch reason {
            case "Resource count limit", "Incomplete resource inventory", "Resource inventory unavailable",
                 "Resource unavailable", "Resource outside selected bundle": return executable
            case "Executable count limit", "Incomplete executable inventory": return !executable
            case "Report occurrence limit": return scannerRevision != nil
            case "JavaScript resources outside scan scope", "ASAR archives outside scan scope": return true
            default: return false
            }
        }
    }

    static let maxMatches = 4_096
    private var remainingMatches = maxMatches

    init(version: Int = HostnameEvidence.currentVersion) { self.version = version }

    private enum CodingKeys: String, CodingKey { case version, scannerRevision, resourceExtensions, files, limits, artifactSHA256, artifactIdentityNote, mainExecutablePath }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        resourceExtensions = try container.decodeIfPresent([String].self, forKey: .resourceExtensions)
        scannerRevision = try container.decodeIfPresent(Int.self, forKey: .scannerRevision)
        version = try container.decode(Int.self, forKey: .version)
        guard version == Self.currentVersion else {
            limit("Unsupported hostname evidence version")
            return
        }
        artifactIdentityNote = try container.decodeIfPresent(String.self, forKey: .artifactIdentityNote)
        mainExecutablePath = try container.decodeIfPresent(String.self, forKey: .mainExecutablePath)
        artifactSHA256 = try container.decodeIfPresent(String.self, forKey: .artifactSHA256)
        limits = try container.decode([String].self, forKey: .limits)
        let decoded = try container.decode([File].self, forKey: .files)
        for file in decoded { append(file) }
    }

    mutating func limit(_ reason: String) {
        if !limits.contains(reason) { limits.append(reason) }
    }

    mutating func append(_ other: HostnameEvidence) {
        for file in other.files { append(file) }
        artifactSHA256 = artifactSHA256 ?? other.artifactSHA256
        for reason in other.limits { limit(reason) }
        files.sort { $0.path < $1.path }
    }

    mutating func record(_ source: URL, in root: URL, executable: Bool, sample: HostnameSample) {
        let prefix = root.standardizedFileURL.resolvingSymlinksInPath().path + "/"
        let path = source.standardizedFileURL.resolvingSymlinksInPath().path
        guard path.hasPrefix(prefix) else { limit("File outside selected bundle"); return }
        let relative = String(path.dropFirst(prefix.count))
        let enclosing = relative.split(separator: "/").dropLast().last {
            ["app", "framework", "xpc", "appex", "bundle", "plugin"].contains(
                ($0 as NSString).pathExtension.lowercased())
        }
        let component = enclosing.map(String.init) ?? root.lastPathComponent
        append(File(path: relative, executable: executable,
                    size: sample.size, bytesRead: sample.bytesRead, sha256: sample.sha256,
                    matches: sample.hits.values.sorted { $0.host < $1.host }, limits: sample.limits.sorted(),
                    component: component, coverage: sample.coverage,
                    slices: sample.slices.isEmpty ? nil : sample.slices, fullSHA256: sample.fullSHA256))
    }

    private mutating func append(_ file: File) {
        let matches = Array(file.matches.prefix(remainingMatches))
        var fileLimits = file.limits
        if matches.count < file.matches.count {
            limit("Report occurrence limit")
            if !fileLimits.contains("Report occurrence limit") { fileLimits.append("Report occurrence limit") }
        }
        remainingMatches -= matches.count
        files.append(File(path: file.path, executable: file.executable, size: file.size,
                          bytesRead: file.bytesRead, sha256: file.sha256, matches: matches,
                          limits: fileLimits, component: file.component, coverage: file.coverage,
                          slices: file.slices, fullSHA256: file.fullSHA256))
    }
}

extension HostnameEvidence.Slice {
    public init(from decoder: Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        let cpu = try fields.decode(UInt32.self, forKey: .cpuType)
        let subtype = try fields.decode(UInt32.self, forKey: .cpuSubtype)
        let label = try fields.decode(String.self, forKey: .architecture)
        // Old scans used one family label for several subtypes. Upgrade only
        // that label so snapshot verification still checks the entire identity.
        let name = label == MachOInspector.legacyArchName(cpu) ? MachOInspector.archName(cpu, subtype) : label
        self.init(architecture: name, cpuType: cpu, cpuSubtype: subtype,
                  offset: try fields.decode(Int.self, forKey: .offset),
                  length: try fields.decode(Int.self, forKey: .length),
                  headerRead: try fields.decodeIfPresent(Bool.self, forKey: .headerRead))
    }
}

extension HostnameEvidence.File {
    private enum CodingKeys: String, CodingKey {
        case path, executable, size, bytesRead, sha256, matches, limits, component, coverage, slices, fullSHA256
    }

    public init(from decoder: Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        path = try fields.decode(String.self, forKey: .path)
        executable = try fields.decode(Bool.self, forKey: .executable)
        size = try fields.decodeIfPresent(Int.self, forKey: .size)
        bytesRead = try fields.decode(Int.self, forKey: .bytesRead)
        sha256 = try fields.decodeIfPresent(String.self, forKey: .sha256)
        fullSHA256 = try fields.decodeIfPresent(String.self, forKey: .fullSHA256)
        limits = try fields.decode([String].self, forKey: .limits)
        component = try fields.decodeIfPresent(String.self, forKey: .component)
        coverage = try fields.decodeIfPresent([HostnameEvidence.Coverage].self, forKey: .coverage)
        let fileSlices = try fields.decodeIfPresent([HostnameEvidence.Slice].self, forKey: .slices)
        slices = fileSlices
        matches = try fields.decode([HostnameEvidence.Match].self, forKey: .matches).map { match in
            guard let index = match.sliceIndex else { return match }
            guard match.slice == nil, let fileSlices, fileSlices.indices.contains(index) else {
                throw DecodingError.dataCorruptedError(forKey: .matches, in: fields,
                                                       debugDescription: "Invalid hostname evidence slice index")
            }
            var restored = match
            restored.slice = fileSlices[index]
            restored.sliceIndex = nil
            return restored
        }
    }

    public func encode(to encoder: Encoder) throws {
        var fields = encoder.container(keyedBy: CodingKeys.self)
        try fields.encode(path, forKey: .path)
        try fields.encode(executable, forKey: .executable)
        try fields.encodeIfPresent(size, forKey: .size)
        try fields.encode(bytesRead, forKey: .bytesRead)
        try fields.encodeIfPresent(sha256, forKey: .sha256)
        try fields.encodeIfPresent(fullSHA256, forKey: .fullSHA256)
        try fields.encode(limits, forKey: .limits)
        try fields.encodeIfPresent(component, forKey: .component)
        try fields.encodeIfPresent(coverage, forKey: .coverage)
        try fields.encodeIfPresent(slices, forKey: .slices)
        // Keep inline slice support for saved reports and slices absent from a file's table.
        try fields.encode(matches.map { match in
            guard let slice = match.slice, let index = slices?.firstIndex(of: slice) else { return match }
            var reference = match
            reference.slice = nil
            reference.sliceIndex = index
            return reference
        }, forKey: .matches)
    }
}

/// Snapshot of the opened inode. The prefix is the buffer that yielded the matches;
/// the remaining bytes come from that same handle. A size or timestamp change during
/// the read makes the full digest unavailable. Comparing the path again detects replacement.
struct ExecutableIdentity: Equatable {
    static let maxFileSize = 256 * 1024 * 1024
    private let device: dev_t
    private let inode: ino_t
    let size: Int
    private let modifiedSeconds: Int
    private let modifiedNanos: Int
    private let changedSeconds: Int
    private let changedNanos: Int

    init?(_ handle: FileHandle) {
        var info = stat()
        guard fstat(handle.fileDescriptor, &info) == 0,
              (info.st_mode & S_IFMT) == S_IFREG,
              info.st_size > 0, info.st_size <= Self.maxFileSize else { return nil }
        self.init(info)
    }

    private init(_ info: stat) {
        device = info.st_dev
        inode = info.st_ino
        size = Int(info.st_size)
        modifiedSeconds = info.st_mtimespec.tv_sec
        modifiedNanos = info.st_mtimespec.tv_nsec
        changedSeconds = info.st_ctimespec.tv_sec
        changedNanos = info.st_ctimespec.tv_nsec
    }

    func stillNames(_ url: URL) -> Bool {
        var info = stat()
        return lstat(url.path, &info) == 0 && (info.st_mode & S_IFMT) == S_IFREG
            && self == Self(info)
    }

    func digest(on handle: FileHandle, prefix: Data, prefixHasher: SHA256? = nil, copyingTo output: FileHandle? = nil) throws -> String? {
        guard try handle.offset() == prefix.count, prefix.count <= size else { return nil }
        var remaining = size - prefix.count
        var hasher: SHA256
        if let prefixHasher, output == nil {
            hasher = prefixHasher
        } else {
            hasher = SHA256()
            try output?.write(contentsOf: prefix)
            hasher.update(data: prefix)
        }
        while remaining > 0 {
            let read = try autoreleasepool {
                guard let chunk = try handle.read(upToCount: min(remaining, 1024 * 1024)) else { return 0 }
                try output?.write(contentsOf: chunk)
                hasher.update(data: chunk)
                return chunk.count
            }
            guard read > 0 else { return nil }
            remaining -= read
        }
        guard Self(handle) == self else { return nil }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }
}

/// Accumulated during the same reads as the legacy scanner. Scoring inputs stay independent.
struct HostnameSample: Hashable, Sendable {
    var size: Int?
    var bytesRead = 0
    var sha256: String?
    var fullSHA256: String?
    var coverage: [HostnameEvidence.Coverage] = []
    var slices: [HostnameEvidence.Slice] = []
    var binarySlices = [MachOInspector.EvidenceSlice]()
    var limits: Set<String> = []
    var hits: [String: HostnameEvidence.Match] = [:]
    let matchLimit: Int

    init(matchLimit: Int = 256) { self.matchLimit = matchLimit }

    mutating func finish(data: Data, fileSize: Int, identifyWithoutHits: Bool = false, digest: String? = nil) {
        size = fileSize
        bytesRead = data.count
        if coverage.isEmpty {
            coverage = [.init(mode: "Read", offset: 0, length: data.count)]
        }
        if data.count < fileSize { limits.insert("Byte limit") }
        if identifyWithoutHits || !hits.isEmpty {
            sha256 = digest ?? SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        }
    }

    // Treat an entire URL as one token. A hostname-shaped credential, query value
    // or path segment inside it must never become independent destination evidence.
    private static let pathOrEmailDelimiters: Set<unichar> = [47, 92, 64] // slash, backslash, at sign
    private static let urlTerminators = CharacterSet(charactersIn: ".,;!)]}")
    private static let propertyListDTD = try! NSRegularExpression(
        pattern: #"(?i)<!DOCTYPE\s+plist\s+PUBLIC\s+["'][^"'<>]*["']\s+["']https?://www\.apple\.com/DTDs/PropertyList-1\.0\.dtd["']\s*>"#)
    private static func isPortSuffix(_ character: unichar) -> Bool {
        (65...90).contains(character) || (97...122).contains(character) || character == 95
    }
    private static let hostnamePlaceholder = try! NSRegularExpression(pattern: #"(?i)(?:%[@svd]|\$?\{[a-z0-9_]+\})\."#)
    /// Mask placeholders before splitting userinfo: the at sign in "%@" belongs to the placeholder.
    private mutating func recordHostnameTemplate(in authority: String) -> Bool {
        let masked = Self.hostnamePlaceholder.stringByReplacingMatches(in: authority,
            range: NSRange(authority.startIndex..., in: authority), withTemplate: "~.")
        guard masked != authority, let hostPort = masked.split(separator: "@", omittingEmptySubsequences: false).last,
              let host = hostPort.split(separator: ":", maxSplits: 1).first, host.contains("~.") else { return false }
        let example = host.replacingOccurrences(of: "~.", with: "x.")
        if DomainValidator.isRegisteredHostname(example.hasSuffix(".") ? String(example.dropLast()) : example) {
            limits.insert(HostnameEvidence.templateNote)
        }
        return true
    }
    private static let networkSchemes: Set<String> = [
        "http", "https", "ws", "wss", "mqtt", "mqtts", "ftp", "ftps", "sftp", "ssh", "tcp", "tls",
        "imap", "imaps", "smtp", "smtps", "ldap", "ldaps", "amqp", "amqps", "grpc", "grpcs",
        "redis", "rediss", "postgres", "postgresql", "mysql", "mongodb", "mongodb+srv",
        "socks", "socks4", "socks5", "socks5h", "rtmp", "rtmps", "rtsp", "rtsps", "git", "git+ssh"
    ]
    // Capture groups are URL, associated domain, template, host, and numeric port.
    private static let urlPrefix = #"(?:[a-z][a-z0-9+.-]*(?::|%(?:25)*3a))?(?:\\?/|%(?:25)*2f){2}"#
    // A separator followed by another URL can terminate a bare authority in a list.
    // Once a path, query or fragment starts, any nested URLs remain part of that payload.
    private static let listPunctuation = #"[,;|](?!"# + urlPrefix + ")"
    private static let authority = #"(?:[^,;|\s"<>\\/?#]|"# + listPunctuation + #"|\\(?:u[0-9a-f]{4}|["\\])(?=[^\s"<>]))*"#
    private static let urlTail = authority + #"(?:\\?/(?:\\/|\\(?:u[0-9a-f]{4}|["\\])(?=[^\s"<>])|[^\s"<>\\?#])*)?(?:[?#](?:\\[^\r\n]|[^\s"<>\\])*)?"#
    private static let tokenPatterns = [
        "(" + urlPrefix + urlTail + ")",
        #"((?:applinks|webcredentials|activitycontinuation|appclips):[^\s"<>\\]+)"#,
        #"\\[nrt]|(?:mailto:|[/?#])[^\s"<>]*"#,
        #"((?:%[@svd]|\$?\{[a-z0-9_]+\})\.[a-z0-9][a-z0-9.-]*)"#,
        #"([a-z0-9][a-z0-9_.-]*)(?::([0-9]+)(?:[/?#](?:\\[^\r\n]|[^\s"<>\\])*)?)?"#
    ]
    private static let tokens = try! NSRegularExpression(pattern: tokenPatterns.joined(separator: "|"), options: .caseInsensitive)
    // A decoded JSON or XML field can contain prose around a URL. Keep punctuation in
    // its path/query, including quoted or bracketed whitespace and adjacent nested URLs.
    // In embedded markup, the enclosing attribute quote gives an independent boundary.
    private static let structuredPayload = #"(?:[^\s"'<>\[\]]++|"[^"]*+"|'[^']*+'|<[^<>]*+>|\[[^\[\]]*+\]|["'<>\[\]]|\s++(?=(?:[,;|]\s*+)?"# + urlPrefix + "))*+"
    private static let encodedPayloadDelimiter = #"(?:25)*(?:2f|3f|23)"#
    private static let fieldPayloadStart = #"(?:[/?#]|%"# + encodedPayloadDelimiter + ")"
    private static let otherPercent = "%(?!" + encodedPayloadDelimiter + ")"
    private static let structuredAuthority = #"(?:(?:[^\s/?#%@]++|"# + otherPercent + #")*+@)?"#
        + #"(?:[^,;|\s"<>/?#%]++|"# + otherPercent + "|" + listPunctuation + #")*+"#
    // A complete start tag supplies the boundaries of its attribute values, even
    // when HTML whitespace separates the name, equals sign and opening quote.
    private static let markupSpace = #"[ \t\n\f\r]"#
    private static let markupName = #"[^ \t\n\f\r\x00"'<>/=]++"#
    // An equals sign inside an unquoted URL (for example, a query parameter)
    // is part of the HTML attribute value until whitespace or the closing bracket.
    private static let markupValue = #""[^"]*+"|'[^']*+'|[^ \t\n\f\r"'<>`]++"#
    private static let markupEquals = markupSpace + "*+=" + markupSpace + "*+"
    private static let markupTag = "<[a-z][a-z0-9:._-]*+(?:" + markupSpace + "++" + markupName
        + "(?:" + markupEquals + "(?:" + markupValue + "))?)*+" + markupSpace + "*+/?+>"
    private static let markupAttributes = try! NSRegularExpression(
        pattern: markupSpace + "++" + markupName + markupEquals + #"(?:"([^"]*+)"|'([^']*+)'|([^ \t\n\f\r"'<>`]++))"#, options: .caseInsensitive)
    private static let structuredPattern = (["(" + urlPrefix + structuredAuthority + "(?:" + fieldPayloadStart + structuredPayload + ")?)"] + tokenPatterns.dropFirst()).joined(separator: "|")
    private static let structuredValueTokens = try! NSRegularExpression(pattern: structuredPattern, options: .caseInsensitive)
    private static let structuredTokens = try! NSRegularExpression(pattern: structuredPattern + "|(" + markupTag + ")", options: .caseInsensitive)
    // Require an attribute assignment and a complete start tag in prose and binary
    // strings. This also leaves angle-enclosed hostnames available as bare text.
    private static let textTokensWithMarkup = try! NSRegularExpression(
        pattern: tokenPatterns.joined(separator: "|") + #"|((?=<[^<>"'=]*+=)"# + markupTag + ")", options: .caseInsensitive)
    private static let possibleAuthorityEntity = try! NSRegularExpression(
        pattern: #"^(?:[a-z][a-z0-9+.-]*:)?//[^/?#\s]*?&(?:#[xX]?[0-9a-fA-F]+|[a-zA-Z][a-zA-Z0-9]*);"#, options: .caseInsensitive)

    private static func followsAssignmentQuote(_ text: NSString, at start: Int) -> Bool {
        guard start >= 2, [34, 39].contains(text.character(at: start - 1)) else { return false }
        var index = start - 2
        while index > 0, [9, 10, 12, 13, 32].contains(text.character(at: index)) { index -= 1 }
        return text.character(at: index) == 61
    }
    private static let apparentURLSeparator = try! NSRegularExpression(
        pattern: #"(?<![\s,;|])[\s,;|]++(?="# + urlPrefix + ")", options: .caseInsensitive)
    private static let spacedURLSeparator = try! NSRegularExpression(
        pattern: #"(?<![\s,;|])[,;|]*+\s[\s,;|]*+(?="# + urlPrefix + ")", options: .caseInsensitive)
    /// Punctuation can separate path-bearing links. In a query or fragment, literal
    /// whitespace is required before the next URL to make the field ambiguous.
    private static func firstURLInAmbiguousList(_ token: String, standalone: Bool, includePath: Bool) -> (url: String, length: Int)? {
        let all = NSRange(token.startIndex..., in: token)
        guard let match = apparentURLSeparator.firstMatch(in: token, range: all),
              let delimiter = Range(match.range, in: token),
              let first = normalizedURL(String(token[..<delimiter.lowerBound]), standalone: standalone),
              let authority = first.range(of: "//")?.upperBound,
              let payload = first[authority...].firstIndex(where: { "/?#".contains($0) }) else { return nil }
        if !first[payload...].contains(where: { "?#".contains($0) }) {
            return includePath ? (first, match.range.location) : nil
        }
        if token[delimiter].contains(where: \.isWhitespace) { return (first, match.range.location) }
        // An earlier comma inside a parameter does not rule out a later whitespace separator.
        guard let spaced = spacedURLSeparator.firstMatch(in: token, range: NSRange(delimiter.upperBound..., in: token)),
              let boundary = Range(spaced.range, in: token)?.lowerBound,
              let prefix = normalizedURL(String(token[..<boundary]), standalone: standalone) else { return nil }
        return (prefix, spaced.range.location)
    }

    private static let fieldPrefix = try! NSRegularExpression(pattern: #"^\s*"# + urlPrefix, options: .caseInsensitive)
    // A bounded value can carry an authority list. A path, query or fragment owns
    // the entire remaining value, including whitespace, quotes and further URLs.
    private static let fieldPunctuation = #"[,;|](?!\s*"# + urlPrefix + #")|\s++(?!(?:[,;|]\s*)?"# + urlPrefix + #"|\z)"#
    private static let fieldTokens = try! NSRegularExpression(pattern: (
        ["(" + urlPrefix + #"(?:[^,;|\s/?#]++|"# + fieldPunctuation + #")*+(?:[/?#][\s\S]*+)?)"#] + tokenPatterns.dropFirst()
    ).joined(separator: "|"), options: .caseInsensitive)
    private static let encodedFieldTokens = try! NSRegularExpression(pattern: (
        ["(" + urlPrefix + #"(?:[^,;|\s/?#%]++|"# + otherPercent + "|" + fieldPunctuation
         + #")*+(?:"# + fieldPayloadStart + #"[\s\S]*+)?)"#] + tokenPatterns.dropFirst()
    ).joined(separator: "|"), options: .caseInsensitive)
    static func startsWithURL(_ text: String) -> Bool {
        fieldPrefix.firstMatch(in: text, range: NSRange(location: 0, length: text.utf16.count)) != nil
    }
    // Only a line beginning with ordinary form fields establishes that a URL is
    // their value. Inside a standalone authority both '&' and ';' can be userinfo.
    private static let formKey = #"[a-z_][a-z0-9_.-]*="#
    private static let formPrefix = try! NSRegularExpression(
        pattern: #"^[ \t]*(?:"# + formKey + #"[a-z0-9+%_.-]*&)*"# + formKey + #"$"#, options: .caseInsensitive)
    private static let nextFormKey = try! NSRegularExpression(pattern: "^&" + formKey, options: .caseInsensitive)

    private static func hasOuterFormKey(_ source: NSString, before url: Int) -> Bool {
        guard url >= 2, source.character(at: url - 1) == 61 else { return false }
        let lookback = NSRange(location: max(0, url - 2048), length: min(2048, url))
        let lineBreak = source.rangeOfCharacter(from: .newlines, options: .backwards, range: lookback)
        guard lineBreak.location != NSNotFound || lookback.location == 0 else { return false }
        let start = lineBreak.location == NSNotFound ? 0 : NSMaxRange(lineBreak)
        let prefix = source.substring(with: NSRange(location: start, length: url - start))
        return formPrefix.firstMatch(in: prefix, range: NSRange(prefix.startIndex..., in: prefix)) != nil
    }

    private static let plainURLStart = try! NSRegularExpression(pattern: #"^(?:[a-z][a-z0-9+.-]*:)?//"#, options: .caseInsensitive)
    // An unqualified filename and source line can be identical to a two-label domain and port.
    private static let sourceSuffixes: Set<Substring> = ["sh", "md", "py", "cc", "rs", "so", "app", "pl", "js", "ts", "go", "cs", "c", "h", "m", "mm", "am", "ac", "mk", "pm", "ml", "in", "sb", "swift"]

    private static func normalizedURL(_ token: String, standalone: Bool = false) -> String? {
        if standalone, plainURLStart.firstMatch(in: token, range: NSRange(location: 0, length: min(260, token.utf16.count))) != nil {
            return token
        }
        var value = token.replacingOccurrences(of: #"\/"#, with: "/")
        for depth in 0...2 {
            let prefix = String(value.prefix(260))
            if plainURLStart.firstMatch(in: prefix, range: NSRange(prefix.startIndex..., in: prefix)) != nil { return value }
            guard depth < 2, let decoded = value.removingPercentEncoding, decoded != value else { return nil }
            value = decoded
        }
        return nil
    }

    // MongoDB standard URIs can name several hosts. Split the userinfo from the raw
    // authority first: %40 and commas in credentials must never become seed delimiters.
    private mutating func mongoHostnames(_ url: String, srv: Bool) -> [String] {
        guard let start = url.range(of: "//")?.upperBound else { return [] }
        let authority = url[start...].prefix { !"/?#".contains($0) }
        let limit = "Unresolved MongoDB seed list"
        guard authority.utf8.count <= 64 * 1024 else { limits.insert("MongoDB seed list limit"); return [] }
        let userAndSeeds = authority.split(separator: "@", maxSplits: 2, omittingEmptySubsequences: false)
        guard userAndSeeds.count <= 2, let hosts = userAndSeeds.last, !hosts.isEmpty else { limits.insert(limit); return [] }
        let seeds = hosts.split(separator: ",", maxSplits: 128, omittingEmptySubsequences: false)
        guard seeds.count <= 128 else { limits.insert("MongoDB seed list limit"); return [] }
        guard !srv || seeds.count == 1 else { limits.insert(limit); return [] }
        var names = [String]()
        for seed in seeds {
            let parts = seed.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
            if parts.count == 2 {
                guard !srv, parts[1].utf8.allSatisfy({ (48...57).contains($0) }),
                      let port = UInt16(parts[1]), port > 0 else { limits.insert(limit); return [] }
            }
            guard let raw = parts.first, let name = String(raw).removingPercentEncoding?.lowercased() else {
                limits.insert(limit); return []
            }
            let host = name.hasSuffix(".") ? String(name.dropLast()) : name
            guard DomainValidator.isRegisteredHostname(host) else { limits.insert(limit); return [] }
            names.append(host)
        }
        return names
    }

    private static func hasUnsupportedSeedList(_ address: String) -> Bool {
        guard address.contains(","), let start = address.range(of: "://"),
              networkSchemes.contains(address[..<start.lowerBound].lowercased()) else { return false }
        let authority = address[start.upperBound...]
        let hosts = authority.lastIndex(of: "@").map { authority[authority.index(after: $0)...] } ?? authority
        let seeds = hosts.split(separator: ",", maxSplits: 2, omittingEmptySubsequences: false)
        guard seeds.count >= 2 else { return false }
        return seeds.prefix(2).allSatisfy { seed in
            let name = seed.prefix { $0 != ":" }
            return DomainValidator.isRegisteredHostname(String(name).lowercased())
        }
    }

    mutating func collect(_ text: String, encoding: String, offset: Int? = nil,
                          stride: Int = 1, plistKey: String? = nil, bareHosts: Bool = true,
                          wholeBareLiteral: Bool = false, truncatedEnd: Bool = false, documentType: NSRange? = nil,
                          nonHostFields: [NSRange] = [], jsonResource: Bool = false, boundedURL: Bool = false,
                          textMarkup: Bool = false) {
        let json = jsonResource ? JSONInput.resource : (wholeBareLiteral || encoding == "Text"
            ? Self.embeddedJSON(text, truncated: truncatedEnd) : nil)
        if let json {
            collectJSON(text, encoding: encoding, offset: offset, stride: stride, plistKey: plistKey,
                        bareHosts: bareHosts, wholeBareLiteral: wholeBareLiteral, truncated: truncatedEnd, input: json)
            return
        }
        collectTokens(text, encoding: encoding, offset: offset, stride: stride, plistKey: plistKey, bareHosts: bareHosts,
                      wholeBareLiteral: wholeBareLiteral, truncatedEnd: truncatedEnd, documentType: documentType,
                      nonHostFields: nonHostFields, jsonString: encoding == "Binary plist", boundedURL: boundedURL,
                      textMarkup: textMarkup || wholeBareLiteral)
    }

    enum JSONInput { case resource, container, clipped, ambiguousEscapes }
    static let maxJSONBytes = 4 * 1024 * 1024

    /// Braces and brackets also begin Lua tables, log messages and ordinary machine strings.
    /// Only a parsed container establishes embedded JSON. If a malformed fragment could
    /// hide URI separators in its escapes, keep its raw credentials out of the plain tokenizer.
    static func embeddedJSON(_ text: String, truncated: Bool) -> JSONInput? {
        guard let first = text.utf8.first(where: { $0 != 32 && $0 != 9 && $0 != 10 && $0 != 13 }),
              first == 123 || first == 91, text.utf8.contains(34) else { return nil }
        let escaped = text.utf8.contains(92)
        guard text.utf8.contains(46) || escaped || text.utf8.contains(37) else { return nil }
        if text.utf8.count <= maxJSONBytes, (try? JSONSerialization.jsonObject(with: Data(text.utf8))) != nil {
            return .container
        }
        if truncated { return .clipped }
        return escaped ? .ambiguousEscapes : nil
    }

    private static func sourceWidth(_ unit: UInt16, stride: Int) -> Int {
        if stride == 2 { return 2 }
        switch unit {
        case 0..<128: return 1
        case 128..<2048: return 2
        case 0xd800...0xdbff: return 0
        case 0xdc00...0xdfff: return 4
        default: return 3
        }
    }

    /// XML character references denote one scalar. Never resolve DTD-defined names or
    /// recursively interpret a decoded ampersand. The optional map addresses original bytes.
    static func xmlValue(_ raw: String, start: Int, stride: Int) -> (text: String, bytes: [Int]?)? {
        let value = decodedMarkupValue(raw, start: start, stride: stride)
        return value.complete ? (value.text, value.bytes) : nil
    }

    // HTML names for ASCII URI syntax. Other named references remain explicit coverage limits.
    private static let htmlURIScalars: [String: Unicode.Scalar] = [
        "AMP": "&", "GT": ">", "LT": "<", "QUOT": "\"", "colon": ":", "commat": "@",
        "period": ".", "sol": "/", "quest": "?", "num": "#", "percnt": "%", "equals": "=",
        "semi": ";", "comma": ",", "plus": "+"
    ]

    private static func decodedMarkupValue(_ raw: String, start: Int, stride: Int, parentBytes: [Int]? = nil,
                                           htmlAttribute: Bool = false) -> (text: String, bytes: [Int]?, complete: Bool) {
        guard raw.utf8.contains(38) else { return (raw, parentBytes, true) }
        let units = Array(raw.utf16)
        var out = [UInt16](), bytes = [start], i = 0, byte = start
        decode: while i < units.count {
            let u = units[i]
            let bound = min(i + 34, units.count)
            var reference = u == 38
            if reference, htmlAttribute, i + 1 == units.count || units[i + 1] != 35 {
                // HTML attributes can contain literal '&', as in a query's '&name=value'.
                // A semicolon-terminated name is a reference even when it is unsupported.
                let afterName = units[i + 1..<bound].firstIndex {
                    !(65...90).contains($0) && !(97...122).contains($0) && !(48...57).contains($0)
                } ?? bound
                if afterName == bound && bound < units.count { break }
                reference = afterName < units.count && units[afterName] == 59 && afterName > i + 1
            }
            guard reference else {
                out.append(u)
                byte = parentBytes?[i + 1] ?? (byte + sourceWidth(u, stride: stride))
                bytes.append(byte)
                i += 1
                continue
            }
            guard let end = units[i + 1..<bound].firstIndex(of: 59) else { break decode }
            let name = String(decoding: units[i + 1..<end], as: UTF16.self)
            let scalar: Unicode.Scalar
            switch name {
            case "amp": scalar = "&"
            case "apos": scalar = "'"
            case "quot": scalar = "\""
            case "lt": scalar = "<"
            case "gt": scalar = ">"
            default:
                if htmlAttribute, let named = htmlURIScalars[name] {
                    scalar = named
                    break
                }
                guard name.hasPrefix("#") else { break decode }
                let hex = name.hasPrefix("#x") || (htmlAttribute && name.hasPrefix("#X"))
                let digits = name.dropFirst(hex ? 2 : 1).utf8
                guard !digits.isEmpty, digits.allSatisfy({
                    (48...57).contains($0) || (hex && ((65...70).contains($0) || (97...102).contains($0)))
                }), let n = UInt32(String(decoding: digits, as: UTF8.self), radix: hex ? 16 : 10),
                    n == 9 || n == 10 || n == 13 || (0x20...0xd7ff).contains(n)
                    || (0xe000...0xfffd).contains(n) || (0x10000...0x10ffff).contains(n),
                    let decoded = UnicodeScalar(n) else { break decode }
                scalar = decoded
            }
            // Entity spellings contain only ASCII, even for a supplementary-plane scalar.
            byte = parentBytes?[end + 1] ?? (byte + (end + 1 - i) * stride)
            for unit in scalar.utf16 { out.append(unit); bytes.append(byte) }
            i = end + 1
        }
        return (String(decoding: out, as: UTF16.self), bytes, i == units.count)
    }

    mutating func collectXMLValue(_ raw: String, encoding: String, offset: Int, stride: Int,
                                  bareHosts: Bool, truncated: Bool, decodeEntities: Bool) {
        guard let field = decodeEntities ? Self.xmlValue(raw, start: offset, stride: stride) : (text: raw, bytes: nil) else {
            limits.insert("Unresolved XML entity")
            return
        }
        collectTokens(field.text, encoding: encoding, offset: offset, stride: stride, plistKey: nil,
                      bareHosts: bareHosts, wholeBareLiteral: false, truncatedEnd: truncated,
                      jsonString: true, sourceBytes: field.bytes)
    }

    /// Decode one JSON string at a time. Each UTF-16 boundary used by Foundation's regex has
    /// a corresponding offset in the original encoded file, including six-byte Unicode escapes.
    mutating func collectJSON(_ text: String, encoding: String, offset: Int?, stride: Int, plistKey: String?,
                              bareHosts: Bool, wholeBareLiteral: Bool, truncated: Bool, input: JSONInput,
                              parentBytes: [Int]? = nil, depth: Int = 0) {
        if input == .ambiguousEscapes {
            if text.utf8.contains(46) || text.contains(#"\u"#) { limits.insert(HostnameEvidence.encodingNote) }
            return
        }
        guard text.utf8.count <= Self.maxJSONBytes else { limits.insert("JSON text byte limit"); return }
        if input == .resource, !truncated, (try? JSONSerialization.jsonObject(with: Data(text.utf8), options: .fragmentsAllowed)) == nil {
            limits.insert("Malformed JSON document")
        }
        let units = Array(text.utf16)
        var i = 0, byte = offset ?? 0
        func take() -> UInt16 {
            let u = units[i]
            i += 1
            if let parentBytes { byte = parentBytes[i] }
            else { byte += Self.sourceWidth(u, stride: stride) }
            return u
        }
        while i < units.count {
            guard take() == 34 else { continue }
            var decoded = [UInt16](), boundaries = [byte]
            var closed = false, valid = true
            while i < units.count {
                var u = take()
                if u == 34 { closed = true; break }
                if u < 32 { valid = false }
                if u == 92 {
                    guard i < units.count else { break }
                    switch take() {
                    case 34: u = 34
                    case 47: u = 47
                    case 92: u = 92
                    case 98: u = 8
                    case 102: u = 12
                    case 110: u = 10
                    case 114: u = 13
                    case 116: u = 9
                    case 117:
                        guard i + 4 <= units.count,
                              units[i..<i + 4].allSatisfy({ (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0) }),
                              let v = UInt16(String(decoding: units[i..<i + 4], as: UTF16.self), radix: 16) else {
                            valid = false
                            continue
                        }
                        u = v
                        for _ in 0..<4 { _ = take() }
                    default: valid = false
                    }
                }
                // IDNA recognizes these full stops as DNS label separators.
                decoded.append(u == 0x3002 || u == 0xff0e || u == 0xff61 ? 46 : u)
                if offset != nil { boundaries.append(byte) }
            }
            guard closed else { limits.insert("Incomplete JSON string"); break }
            let value = String(decoding: decoded, as: UTF16.self)
            guard valid, value.utf16.elementsEqual(decoded) else {
                limits.insert("Malformed JSON string")
                continue
            }
            if let nested = Self.embeddedJSON(value, truncated: false) {
                guard depth < 2 else { limits.insert("Nested JSON string limit"); continue }
                collectJSON(value, encoding: encoding, offset: offset, stride: stride, plistKey: plistKey,
                            bareHosts: bareHosts, wholeBareLiteral: wholeBareLiteral, truncated: false, input: nested,
                            parentBytes: offset == nil ? nil : boundaries, depth: depth + 1)
                continue
            }
            collectTokens(value, encoding: encoding, offset: offset, stride: stride, plistKey: plistKey,
                          bareHosts: bareHosts, wholeBareLiteral: wholeBareLiteral, jsonString: true,
                          sourceBytes: offset == nil ? nil : boundaries)
        }
    }

    private mutating func collectTokens(_ text: String, encoding: String, offset: Int?, stride: Int, plistKey: String?,
                                        bareHosts: Bool, wholeBareLiteral: Bool, truncatedEnd: Bool = false,
                                        documentType: NSRange? = nil, nonHostFields: [NSRange] = [],
                                        jsonString: Bool = false, sourceBytes: [Int]? = nil,
                                        boundedURL: Bool = false, embeddedMarkup: Bool = true, textMarkup: Bool = false) {
        // Single byte pass for pre-filtering before bridging to NSString / ICU regex.
        var hasDot = false
        var hasPercent = false
        var hasLt = false
        var hasAmp = false
        var hasColon = false
        var hasSlash = false
        let scannedContiguous = text.utf8.withContiguousStorageIfAvailable { bytes -> Bool in
            for b in bytes {
                if b == 46 { hasDot = true }
                else if b == 37 { hasPercent = true }
                else if b == 60 { hasLt = true }
                else if b == 38 { hasAmp = true }
                else if b == 58 { hasColon = true }
                else if b == 47 { hasSlash = true }
            }
            return true
        } ?? false
        if !scannedContiguous {
            for b in text.utf8 {
                if b == 46 { hasDot = true }
                else if b == 37 { hasPercent = true }
                else if b == 60 { hasLt = true }
                else if b == 38 { hasAmp = true }
                else if b == 58 { hasColon = true }
                else if b == 47 { hasSlash = true }
            }
        }
        // A percent-encoded hostname can lack a literal dot in the entire input.
        guard hasDot
                || (hasPercent && text.range(of: "2e", options: .caseInsensitive) != nil)
                || ((jsonString || textMarkup) && embeddedMarkup && hasLt && hasAmp)
                || (hasColon && text.range(of: "mongodb", options: .caseInsensitive) != nil) else { return }
        let ns = text as NSString
        var tokens = Self.tokens
        if jsonString { tokens = embeddedMarkup ? Self.structuredTokens : Self.structuredValueTokens }
        else if textMarkup, hasLt { tokens = Self.textTokensWithMarkup }
        var standalone = false
        if jsonString || boundedURL, hasSlash || hasPercent,
           let prefix = Self.fieldPrefix.firstMatch(in: text, range: NSRange(location: 0, length: ns.length)) {
            let tail = ns.substring(from: NSMaxRange(prefix.range))
            let authority = tail.prefix { !"/?#".contains($0) }
            // A space following a bare authority can introduce prose. If userinfo is
            // still open, that space can belong to the username or password instead.
            let whitespace = authority.firstIndex(where: \.isWhitespace)
            let isList = whitespace.map {
                let next = tail[$0...].drop(while: { $0.isWhitespace || ",;|".contains($0) })
                return Self.startsWithURL(String(next.prefix(260)))
            } ?? false
            let encodedPrefix = ns.substring(with: prefix.range).contains("%")
            if encodedPrefix || whitespace == nil || isList || authority.contains("@") {
                standalone = true
                tokens = encodedPrefix ? Self.encodedFieldTokens : Self.fieldTokens
            }
        }
        var markupIndex = 0, markupByte = offset ?? 0
        var adjacentPayloadEnd: Int?
        tokens.enumerateMatches(in: text, range: NSRange(location: 0, length: ns.length)) { match, _, stop in
            guard let match, !truncatedEnd || NSMaxRange(match.range) < ns.length else { return }
            if match.numberOfRanges > 6, match.range(at: 6).location != NSNotFound {
                if match.range.location == adjacentPayloadEnd {
                    limits.insert("Unresolved markup adjacent to a URL payload")
                    return
                }
                Self.markupAttributes.enumerateMatches(in: text, range: match.range) { attribute, _, end in
                    guard let attribute, let value = (1...3).map({ attribute.range(at: $0) }).first(where: { $0.location != NSNotFound }),
                          value.length > 0 else { return }
                    let mapped = sourceBytes.map { Array($0[value.location...NSMaxRange(value)]) }
                    let start = offset.map { base in
                        if let mapped { return mapped[0] }
                        if stride == 2 { return base + value.location * 2 }
                        markupByte += ns.substring(with: NSRange(location: markupIndex, length: value.location - markupIndex)).utf8.count
                        markupIndex = value.location
                        return markupByte
                    }
                    let field = Self.decodedMarkupValue(ns.substring(with: value), start: start ?? 0, stride: stride,
                                                        parentBytes: mapped, htmlAttribute: true)
                    var token = field.text
                    if !field.complete {
                        limits.insert("Unresolved HTML entity")
                        // Keep an authority only if its terminating slash, question mark or hash
                        // was already decoded. Later unresolved bytes cannot change that host.
                        guard Self.startsWithURL(token), let hostStart = token.range(of: "//")?.upperBound,
                              let tail = token[hostStart...].firstIndex(where: { "/?#".contains($0) }) else { return }
                        token = String(token[..<tail])
                    }
                    collectTokens(token, encoding: encoding, offset: start, stride: stride, plistKey: plistKey,
                                  bareHosts: bareHosts, wholeBareLiteral: false, jsonString: true, sourceBytes: field.bytes,
                                  embeddedMarkup: false)
                    if limits.contains("Occurrence limit") { end.pointee = true; stop.pointee = true }
                }
                return
            }
            let token = ns.substring(with: match.range)
            var evidenceRange = match.range
            let rawHosts: [String]
            var mongoLocation = false
            let isURL = match.range(at: 1).location != NSNotFound
            let association = match.range(at: 2).location != NSNotFound
            let numericSuffix = match.range(at: 5).location != NSNotFound
            let numericHost = numericSuffix ? ns.substring(with: match.range(at: 4)).lowercased().split(separator: ".") : []
            let ambiguousLine = numericHost.last.map { Self.sourceSuffixes.contains($0) } == true
                && (numericHost.count == 2 || numericHost.first.map { DomainValidator.reverseDNSRoots.contains(String($0)) } == true)
            let hostPort = numericSuffix && !ambiguousLine
            let explicit = isURL || association || hostPort
            if !explicit, nonHostFields.contains(where: { NSLocationInRange(match.range.location, $0) }) { return }
            if match.range(at: 3).location != NSNotFound {
                _ = recordHostnameTemplate(in: token)
                return
            }
            if isURL {
                let normalized: String?
                if jsonString || (boundedURL && standalone), let first = Self.firstURLInAmbiguousList(token, standalone: standalone, includePath: jsonString) {
                    // Bytes after the separator can use an independent encoding.
                    normalized = first.url
                    evidenceRange.length = first.length
                    limits.insert("Ambiguous URL list in a structured field")
                } else {
                    normalized = Self.normalizedURL(token, standalone: standalone)
                }
                guard let decoded = normalized else {
                    limits.insert(HostnameEvidence.encodingNote)
                    return
                }
                if textMarkup {
                    let end = NSMaxRange(match.range)
                    if end < ns.length, ns.character(at: end) == 60, let host = decoded.range(of: "//")?.upperBound,
                       decoded[host...].contains(where: { "/?#".contains($0) }) {
                        adjacentPayloadEnd = end
                    }
                    if decoded.contains("&"), Self.followsAssignmentQuote(ns, at: match.range.location),
                       Self.possibleAuthorityEntity.firstMatch(in: decoded, range: NSRange(decoded.startIndex..., in: decoded)) != nil {
                        limits.insert("Unresolved entity outside a markup attribute")
                        return
                    }
                }
                let schemePrefix = decoded.prefix(14).lowercased()
                if schemePrefix.hasPrefix("mongodb://") || schemePrefix == "mongodb+srv://" {
                    mongoLocation = true
                    rawHosts = mongoHostnames(decoded, srv: schemePrefix == "mongodb+srv://")
                } else {
                    let url = standalone ? decoded : decoded.trimmingCharacters(in: Self.urlTerminators)
                    if url.hasPrefix("//"), match.range.location > 0 {
                        let before = ns.character(at: match.range.location - 1)
                        guard let scalar = UnicodeScalar(before),
                              CharacterSet.whitespacesAndNewlines.contains(scalar) || "\"'=:(,;|[{<>".unicodeScalars.contains(scalar) else { return }
                    }
                    // Look only inside the authority for a template. A placeholder in a query is unrelated.
                    if url.contains("%") || url.contains("{"), let start = url.range(of: "//")?.upperBound {
                        let authority = String(url[start...].prefix { $0 != "/" && $0 != "?" && $0 != "#" })
                        if recordHostnameTemplate(in: authority) { return }
                    }
                    // Parse only the authority. Escaped payloads still belong to the URL token
                    // even when their spelling would be rejected by URLComponents.
                    guard let start = url.range(of: "//")?.upperBound else { return }
                    let end = url[start...].firstIndex { (standalone || jsonString ? "/?#" : "/?#\\").contains($0) } ?? url.endIndex
                    var address = String(url[..<end])
                    if !standalone { address = address.trimmingCharacters(in: Self.urlTerminators) }
                    // A single quote is valid URI userinfo, path and query data (RFC 3986 §2.2).
                    // A trailing quote can also close an enclosing source string. Keep interior quotes
                    // intact until URLComponents has separated credentials from the host.
                    if address.last == "'", end == url.endIndex, match.range.location > 0,
                       ns.character(at: match.range.location - 1) == 39 { address.removeLast() }
                    if jsonString, !standalone, address.contains("\\") { return }
                    if address.contains("="), address.contains("&") || address.contains(";") {
                        let outer = Self.hasOuterFormKey(ns, before: match.range.location)
                        let at = address.lastIndex(of: "@")
                        if outer, let at, let amp = address[..<at].firstIndex(of: "&"),
                           Self.nextFormKey.firstMatch(in: address, range: NSRange(amp..<at, in: address)) != nil,
                           let prefix = URLComponents(string: String(address[..<amp])),
                           let name = prefix.url?.host(percentEncoded: false), DomainValidator.isRegisteredHostname(name.lowercased()) {
                            // The later at sign could belong to credentials or to an email-valued second field.
                            limits.insert("Unresolved URL authority followed by a form field")
                            return
                        }
                        let hostStart = at.map { address.index(after: $0) } ?? address.startIndex
                        if let sep = address[hostStart...].firstIndex(where: { $0 == "&" || $0 == ";" }),
                           address[sep...].contains("="),
                           let prefix = URLComponents(string: String(address[..<sep])),
                           Self.networkSchemes.contains(prefix.scheme?.lowercased() ?? ""),
                           let host = prefix.url?.host(percentEncoded: false), DomainValidator.isRegisteredHostname(host.lowercased()) {
                            let origin = String(address[..<sep])
                            guard outer, token.hasPrefix(origin + "&"),
                                  Self.nextFormKey.firstMatch(in: address, range: NSRange(sep..., in: address)) != nil else {
                                limits.insert(address[sep] == ";" ? "Unresolved URL authority followed by a parameter"
                                                                 : "Unresolved URL authority followed by a form field")
                                return
                            }
                            address = origin
                            evidenceRange.length = origin.utf16.count
                        }
                    }
                    if Self.hasUnsupportedSeedList(address) {
                        limits.insert("Unsupported multi-host URL authority")
                        return
                    }
                    guard let parts = URLComponents(string: address),
                          let name = parts.url?.host(percentEncoded: false) else { return }
                    if !url.hasPrefix("//"), !Self.networkSchemes.contains(parts.scheme?.lowercased() ?? "") {
                        if parts.scheme?.lowercased() != "file", DomainValidator.isRegisteredHostname(name.lowercased()) {
                            let scheme = parts.scheme?.lowercased() ?? ""
                            if scheme.hasSuffix("http") || scheme.hasSuffix("https") {
                                limits.insert("Possible packed URL without a known string boundary")
                            } else {
                                limits.insert(HostnameEvidence.schemeNote)
                            }
                        }
                        return
                    }
                    rawHosts = [name.lowercased()]
                }
            } else if association {
                let value = token.drop(while: { $0 != ":" }).dropFirst()
                guard let authority = value.split(separator: "?", maxSplits: 1).first else { return }
                rawHosts = [(authority.hasPrefix("*.") ? authority.dropFirst(2) : authority).lowercased()]
            } else {
                // Ignore relative paths, fragments, queries and mailto payloads as a unit.
                guard match.range(at: 4).location != NSNotFound, hostPort || bareHosts, hostPort || !wholeBareLiteral || match.range == NSRange(location: 0, length: ns.length) else { return }
                // A path component can be a valid DNS name (for example an
                // Xcode target ending in .build). It is not a bare hostname.
                let start = match.range.location, end = NSMaxRange(match.range)
                if start > 0, Self.pathOrEmailDelimiters.contains(ns.character(at: start - 1)) { return }
                if end < ns.length, Self.pathOrEmailDelimiters.contains(ns.character(at: end)) { return }
                if numericSuffix {
                    let port = ns.substring(with: match.range(at: 5))
                    guard let number = UInt16(port), number > 0,
                          end == ns.length || !Self.isPortSuffix(ns.character(at: end)) else { return }
                }
                rawHosts = [ns.substring(with: match.range(at: 4)).lowercased()]
            }
            let evidenceToken = evidenceRange == match.range ? token : ns.substring(with: evidenceRange)
            for rawHost in rawHosts {
                let host = rawHost.hasSuffix(".") ? String(rawHost.dropLast()) : rawHost
                guard host.utf8.contains(46), explicit ? DomainValidator.isRegisteredHostname(host) : DomainValidator.isLikelyDomain(host) else { return }
                let location = offset.flatMap { base -> Int? in
                    if let sourceBytes { return sourceBytes[match.range.location] }
                    if encoding == "Text" || encoding == "UTF-8" {
                        guard encoding != "Text" || hits[host] == nil, let start = Range(match.range, in: text)?.lowerBound else { return nil }
                        return base + text.utf8.distance(from: text.utf8.startIndex, to: start)
                    }
                    return base + match.range.location * stride
                }
                let length = sourceBytes.map { $0[NSMaxRange(evidenceRange)] - $0[evidenceRange.location] }
                    ?? (stride == 2 ? evidenceRange.length * 2 : evidenceToken.utf8.count)
                var slice: HostnameEvidence.Slice?
                var region: String?
                if let location, !binarySlices.isEmpty {
                    let candidates = binarySlices.filter {
                        $0.slice.headerRead == true && location >= $0.slice.offset
                            && location + length <= $0.slice.offset + $0.slice.length
                    }
                    if candidates.count == 1, let one = candidates.first {
                        slice = one.slice
                        if !explicit || hostPort, let ranges = one.bareStringRanges,
                           !ranges.contains(where: { $0.contains(location) && $0.contains(location + length - 1) }) {
                            return
                        }
                        if one.cmsRange.map({ $0.contains(location) && $0.contains(location + length - 1) }) == true {
                            region = "CMS signature"
                        } else if one.entitlementRanges.contains(where: { $0.contains(location) && $0.contains(location + length - 1) }) {
                            region = "Entitlements"
                        } else {
                            region = one.signatureRange.map { $0.contains(location) && $0.contains(location + length - 1) } == true
                            ? "Code signature" : "Mach-O slice"
                        }
                    }
                } else if let documentType, NSIntersectionRange(documentType, match.range) == match.range {
                    region = "XML document type"
                }
                // Code-directory hashes, requirements and DER entitlement keys are binary data.
                // Only explicitly typed authorities in signatures can identify an app domain.
                let signature = region == "Code signature" || region == "Entitlements" || region == "CMS signature"
                if signature && !explicit { return }
                if wholeBareLiteral, !explicit {
                    let labels = host.split(separator: ".")
                    if labels.count == 2, labels[0].count == 1, labels[1].count == 2 { return }
                }
                if isURL, host == "www.apple.com", text.contains("<!DOCTYPE"),
                   let dtd = Self.propertyListDTD.firstMatch(in: text, range: NSRange(location: 0, length: ns.length)),
                   NSIntersectionRange(dtd.range, match.range) == match.range {
                    region = "XML document type"
                }
                let metadata = region == "CMS signature" || region == "XML document type"
                guard hits[host] != nil || hits.count < matchLimit else {
                    limits.insert("Occurrence limit")
                    stop.pointee = true
                    return
                }
                let form: HostnameEvidence.SliceOccurrence.Form = isURL ? .url : (association ? .associated : (hostPort ? .hostPort : .bare))
                let occurrence = slice.flatMap { slice in
                    location.map { HostnameEvidence.SliceOccurrence(architecture: slice.architecture, form: form, metadata: metadata,
                                                                    offset: $0, length: length, encoding: encoding, count: 1) }
                }
                if var existing = hits[host] {
                    existing.count += 1
                    if isURL { existing.inURL = true }
                    else if association { existing.associatedDomain = true }
                    else if hostPort { existing.hostWithPort = true }
                    else { existing.bare = true }
                    existing.metadataOnly = existing.metadataOnly == true && metadata
                    if !metadata && explicit { existing.nonMetadataAuthority = true }
                    if let occurrence {
                        if let i = existing.sliceOccurrences?.firstIndex(where: {
                            $0.architecture == occurrence.architecture && $0.form == form && $0.metadata == metadata
                        }) {
                            existing.sliceOccurrences?[i].count += 1
                        } else { existing.sliceOccurrences?.append(occurrence) }
                    }
                    if let arch = slice?.architecture, existing.slice?.architecture != arch,
                       !(existing.otherArchitectures ?? []).contains(arch) {
                        existing.otherArchitectures = ((existing.otherArchitectures ?? []) + [arch]).sorted()
                    }
                    hits[host] = existing
                } else {
                    hits[host] = .init(host: host, encoding: encoding, offset: location, plistKey: plistKey,
                                      count: 1, slice: slice, region: region, byteLength: location == nil ? nil : length,
                                      sliceOccurrences: binarySlices.isEmpty ? nil : occurrence.map { [$0] } ?? [],
                                      metadataOnly: metadata, associatedDomain: association, hostWithPort: hostPort, inURL: isURL, bare: !explicit,
                                      nonMetadataAuthority: !metadata && explicit,
                                      mongoConnectionStringLocation: mongoLocation ? true : nil)
                }
            }
        }
    }
}

/// Keep human-readable coordinates consistent in the desktop view, copied rows and exports.
public extension HostnameEvidence.Match {
    enum EvidenceKind: Int, Sendable {
        case explicit, bare, unclassified, metadata

        public var label: String {
            switch self {
            case .explicit: "Explicit hostname authority"
            case .bare: "Bare hostname candidate"
            case .unclassified: "Unclassified in saved report"
            case .metadata: "Signing/document metadata"
            }
        }
    }

    var evidenceKind: EvidenceKind {
        if metadataOnly == true { return .metadata }
        if let nonMetadataAuthority {
            if nonMetadataAuthority { return .explicit }
            return bare == true ? .bare : .unclassified
        }
        // Older indexes merged the detection forms and metadata flags independently.
        // Where both forms occur, the only URL might be in the signature or document type.
        guard metadataOnly == false else { return .unclassified }
        if inURL == true || associatedDomain == true || hostWithPort == true { return bare == false ? .explicit : .unclassified }
        return bare == true ? .bare : .unclassified
    }

    var explicitAuthority: Bool? {
        switch evidenceKind {
        case .explicit: true
        case .bare: false
        case .metadata: inURL.map { $0 || associatedDomain == true || hostWithPort == true }
        case .unclassified: nil
        }
    }

    func recordedSlices(in file: HostnameEvidence.File) -> [HostnameEvidence.Slice] {
        let names = Set((otherArchitectures ?? []) + [slice?.architecture].compactMap { $0 })
        return names.sorted().compactMap { recordedSlice(named: $0, in: file) }
    }

    /// Select only an architecture in which this specific hostname was recorded.
    func recordedSlice(named architecture: String?, in file: HostnameEvidence.File) -> HostnameEvidence.Slice? {
        guard let architecture, architecture != slice?.architecture else {
            return slice?.headerRead == true ? slice : nil
        }
        guard otherArchitectures?.contains(architecture) == true else { return nil }
        let candidates = (file.slices ?? []).filter { $0.architecture == architecture && $0.headerRead == true }
        return candidates.count == 1 ? candidates.first : nil
    }

    var locationSummary: String {
        var parts = [String]()
        let metadataQualifier = nonMetadataAuthority == false && metadataOnly != true ? " in metadata only" : ""
        if associatedDomain == true { parts.append("associated-domain entry" + metadataQualifier) }
        if hostWithPort == true { parts.append("hostname with port" + metadataQualifier) }
        if inURL == true { parts.append("URL authority" + metadataQualifier) }
        if bare == true { parts.append("bare hostname candidate") }
        parts.append(count == 1 ? "1 occurrence" : "\(count) occurrences")
        // Detection forms apply to the whole file. The coordinate and region describe one occurrence.
        var location = (mongoConnectionStringLocation == true ? "MongoDB connection string · " : "Recorded location · ") + encoding
        if let offset { location += " at byte \(offset)" }
        else if let plistKey { location += " at key \(plistKey)" }
        else { location += " · original byte location unavailable" }
        parts.append(location)
        if let slice { parts.append(slice.architecture) }
        if let region { parts.append(region) }
        if metadataOnly == false, region == "CMS signature" || region == "XML document type" {
            parts.append("also found outside metadata")
        }
        if let otherArchitectures { parts.append("also found in " + otherArchitectures.joined(separator: ", ")) }
        if encoding.hasPrefix("Decoded") { parts.append("no direct literal reference") }
        return parts.joined(separator: " · ")
    }
}

public extension HostnameEvidence.File {
    var identitySummary: String {
        var parts: [String] = []
        if let sha256, bytesRead != size { parts.append("SHA-256 of first \(bytesRead) bytes · \(sha256)") }
        if let verifiedDigest { parts.append("Full file SHA-256 · \(verifiedDigest)") }
        else { parts.append("Full file identity unavailable") }
        return parts.joined(separator: " · ")
    }

    var coverageSummary: String {
        let read = size.map { "\(bytesRead) of \($0) bytes read" } ?? "\(bytesRead) bytes read · size unknown"
        let modes = (coverage ?? []).map { "\($0.mode) from byte \($0.offset) for \($0.length) bytes" }
        let sliceCoverage = (slices ?? []).map { slice in
            let readInSlice = slice.offset >= 0 && slice.offset < bytesRead
                ? min(max(0, slice.length), bytesRead - slice.offset) : 0
            return "\(slice.architecture) slice · \(readInSlice) of \(slice.length) bytes read"
        }
        return ([read] + modes + sliceCoverage + limits).joined(separator: " · ")
    }
}
