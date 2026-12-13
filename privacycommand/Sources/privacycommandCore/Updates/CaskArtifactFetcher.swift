import Darwin
import Foundation

/// Downloads an outdated Homebrew cask's **incoming** artifact, hands the `.app`
/// inside it to a caller, and guarantees teardown (DMG detach / temp-dir
/// removal) on every exit path.
///
/// Supported formats: `.dmg` (mounted read-only via `DMGMounter`), `.zip`
/// (extracted with `ditto -x -k`) and flat `.pkg` installers (expanded with
/// `pkgutil --expand-full` — never installed). A `.pkg` inside a `.dmg`/`.zip`
/// is expanded too. Anything else is rejected **before** downloading, so we
/// never pull hundreds of MB we can't open.
///
/// The format is read from `brew --cache --cask <token>` — which resolves the
/// would-be cache path *without* downloading — so the cheap skip happens first;
/// a checksum-pinned cache hit can be opened directly.
public enum CaskArtifactFetcher {

    public enum Format: Equatable, Sendable {
        case dmg
        case zip
        case pkg
        case unknown(String)   // the raw (lowercased) extension

        public var label: String {
            switch self {
            case .dmg: return "dmg"
            case .zip: return "zip"
            case .pkg: return "pkg"
            case .unknown(let e): return e.isEmpty ? "unknown" : e
            }
        }

        public var isSupported: Bool {
            switch self {
            case .dmg, .zip, .pkg: return true
            case .unknown:         return false
            }
        }
    }

    public enum FetchError: LocalizedError, Equatable {
        case brewNotFound
        case cacheLookupFailed
        case unsupportedFormat(Format)
        case fetchFailed(String)
        case extractionFailed(String)
        case dittoUnavailable
        case noAppInside
        case attachFailed(String)
        case pkgExpandFailed(String)
        case archiveMismatch

        public var errorDescription: String? {
            switch self {
            case .brewNotFound:            return "Homebrew (`brew`) not found."
            case .cacheLookupFailed:       return "Couldn't resolve the cask's download path from `brew --cache`."
            case .unsupportedFormat(let f):return "Incoming build is a .\(f.label) artifact — only .dmg, .zip and .pkg casks can be previewed."
            case .fetchFailed(let m):      return "brew fetch failed: \(m)"
            case .extractionFailed(let m): return "Couldn't extract the archive: \(m)"
            case .dittoUnavailable:        return "/usr/bin/ditto isn't available to extract the .zip."
            case .noAppInside:             return "No .app bundle was found inside the download."
            case .attachFailed(let m):     return "Couldn't mount the disk image: \(m)"
            case .pkgExpandFailed(let m):  return "Couldn't expand the installer package: \(m)"
            case .archiveMismatch:         return "The selected archive's SHA-256 differs from the saved scan."
            }
        }

        /// A skip is an expected "can't preview this one" outcome (skip + carry
        /// on); a failure is an unexpected error worth flagging more loudly.
        public var isSkip: Bool {
            switch self {
            case .unsupportedFormat, .noAppInside, .dittoUnavailable: return true
            default: return false
            }
        }
    }

    // MARK: - Pure helpers (unit-testable, no brew)

    /// True when `value` is a 64-character ASCII hexadecimal SHA-256 digest
    /// (as opposed to `nil`, empty, or `"no_check"`).
    public static func isPinnedSHA256(_ value: String?) -> Bool {
        guard let value, value.utf8.count == 64 else { return false }
        return value.utf8.allSatisfy {
            (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0)
        }
    }

    /// Map a cache-file extension (no leading dot, any case) to a `Format`.
    public static func detectFormat(cacheExtension ext: String) -> Format {
        switch ext.lowercased() {
        case "dmg":          return .dmg
        case "zip":          return .zip
        case "pkg", "mpkg":  return .pkg
        default:             return .unknown(ext.lowercased())
        }
    }

    /// Parse the single path `brew --cache --cask <token>` prints. Returns nil
    /// for empty/whitespace-only output.
    public static func parseCachePath(_ stdout: Data) -> URL? {
        guard let raw = String(data: stdout, encoding: .utf8) else { return nil }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        // brew prints exactly one path; defend against extra lines anyway.
        let firstLine = trimmed.split(whereSeparator: \.isNewline).first.map(String.init) ?? trimmed
        return URL(fileURLWithPath: firstLine)
    }

    /// Parse batched `brew --cache --cask <t1> <t2> ...` stdout into a token -> URL
    /// map. Only accepts the batch when line count matches token count exactly so a
    /// warning line or partial failure cleanly falls back to per-cask lookup.
    public static func parseCachePaths(_ stdout: Data, for tokens: [String]) -> [String: URL] {
        guard !tokens.isEmpty, let raw = String(data: stdout, encoding: .utf8) else { return [:] }
        let lines = raw
            .split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        guard lines.count == tokens.count else { return [:] }
        var out: [String: URL] = [:]
        out.reserveCapacity(tokens.count)
        for (token, line) in zip(tokens, lines) {
            guard line.hasPrefix("/") else { return [:] }
            out[token] = URL(fileURLWithPath: line)
        }
        return out
    }

    /// Resolve Homebrew cache paths for multiple casks in a single `brew --cache`
    /// invocation. Returns an empty dictionary on any error (callers fall back to
    /// per-cask resolution).
    public static func resolveCachePaths(tokens: [String]) -> [String: URL] {
        guard tokens.count > 1, let brew = HomebrewCaskInventory.brewExecutable() else { return [:] }
        guard let stdout = try? HomebrewCaskInventory.runChecked(
            brew, ["--cache", "--cask"] + tokens, timeout: 30,
            environmentOverrides: ["HOMEBREW_NO_AUTO_UPDATE": "1"]
        ) else { return [:] }
        return parseCachePaths(stdout, for: tokens)
    }

    /// Resolve Homebrew's cache file path for a single cask without downloading
    /// or updating taps.
    public static func resolveCachePath(token: String) -> URL? {
        guard let brew = HomebrewCaskInventory.brewExecutable() else { return nil }
        guard let stdout = try? HomebrewCaskInventory.runChecked(
            brew, ["--cache", "--cask", token], timeout: 30,
            environmentOverrides: ["HOMEBREW_NO_AUTO_UPDATE": "1"]
        ) else { return nil }
        return parseCachePath(stdout)
    }

    // MARK: - Scoped download + acquire + guaranteed cleanup

    /// What `withDownloadedApp` is doing, for progress display.
    public enum Phase: Sendable {
        /// `brew fetch` is downloading to `cacheFile` (brew's cache path).
        /// Until it finishes, the bytes so far are in `partialFile`.
        case downloading(cacheFile: URL)
        /// Mounting, extracting or expanding the download to reach the app.
        case unpacking
    }

    /// Where `brew fetch` keeps an unfinished download of `cacheFile`.
    public static func partialFile(for cacheFile: URL) -> URL {
        URL(fileURLWithPath: cacheFile.path + ".incomplete")
    }

    /// Resolve the cask's incoming artifact, expose the `.app` inside it to
    /// `body`, and tear everything down afterwards — on success or throw.
    /// Unsupported formats throw `.unsupportedFormat` *before* any download.
    ///
    /// - Parameters:
    ///   - preferredAppName: the installed bundle's file name (`Foo.app`), so
    ///     a download holding several apps yields the matching one.
    ///   - pkgPath: the cask's `pkg` stanza — the installer's path inside a
    ///     `.dmg`/`.zip` — for casks that install with a `.pkg`.
    ///   - progress: told when the download and the unpacking start; `body`
    ///     runs once the app is ready.
    public static func withDownloadedApp<T>(
        token: String,
        preferredAppName: String? = nil,
        pkgPath: String? = nil,
        progress: ((Phase) -> Void)? = nil,
        _ body: (URL) throws -> T
    ) async throws -> T {
        try await withDownloadedApp(token: token, preferredAppName: preferredAppName, pkgPath: pkgPath,
                                    progress: progress) { app, _ in try body(app) }
    }

    /// The digest names the private artifact used for extraction. A declared cask checksum is verified first.
    public static func withDownloadedApp<T>(
        token: String, preferredAppName: String? = nil, pkgPath: String? = nil,
        expectedSHA256: String? = nil, progress: ((Phase) -> Void)? = nil, _ body: (URL, String) throws -> T
    ) async throws -> T {
        let download = try prepareDownload(token: token, expectedSHA256: expectedSHA256, progress: progress)
        return try await download.withApp(preferredAppName: preferredAppName, pkgPath: pkgPath, body)
    }

    static func withDownloadedApp<T>(
        brew: URL, token: String, preferredAppName: String? = nil, pkgPath: String? = nil,
        expectedSHA256: String?, progress: ((Phase) -> Void)? = nil, _ body: (URL, String) throws -> T
    ) async throws -> T {
        let download = try prepareDownload(brew: brew, token: token, expectedSHA256: expectedSHA256, progress: progress)
        return try await download.withApp(preferredAppName: preferredAppName, pkgPath: pkgPath, body)
    }

    /// Owns the private archive whose checksum was checked during preparation.
    public struct PreparedDownload: Sendable {
        fileprivate let archive: HashedArchive
        fileprivate let format: Format

        public func withApp<T>(preferredAppName: String?, pkgPath: String?,
                               _ body: (URL, String) throws -> T) async throws -> T {
            try await withArchivedApp(archive, format: format, preferredAppName: preferredAppName, pkgPath: pkgPath, body)
        }
    }

    public static func prepareDownload(token: String, expectedSHA256: String?,
                                       knownCacheURL: URL? = nil,
                                       cancelFlag: HomebrewCaskInventory.CancelFlag? = nil,
                                       progress: ((Phase) -> Void)? = nil) throws -> PreparedDownload {
        guard let brew = HomebrewCaskInventory.brewExecutable() else { throw FetchError.brewNotFound }
        return try prepareDownload(brew: brew, token: token, expectedSHA256: expectedSHA256,
                                   knownCacheURL: knownCacheURL, cancelFlag: cancelFlag, progress: progress)
    }

    static func prepareDownload(brew: URL, token: String, expectedSHA256: String?,
                                knownCacheURL: URL? = nil,
                                cancelFlag: HomebrewCaskInventory.CancelFlag? = nil,
                                progress: ((Phase) -> Void)? = nil) throws -> PreparedDownload {
        if cancelFlag?.isCancelled == true { throw FetchError.fetchFailed("cancelled") }
        // 1. Resolve the cache path (no download) and decide if we can open it.
        let cacheURL: URL
        if let knownCacheURL {
            cacheURL = knownCacheURL
        } else {
            let cacheData: Data
            do {
                cacheData = try HomebrewCaskInventory.runChecked(
                    brew, ["--cache", "--cask", token], timeout: 30,
                    environmentOverrides: ["HOMEBREW_NO_AUTO_UPDATE": "1"])
            } catch HomebrewCaskInventory.RunError.launchFailed {
                throw FetchError.brewNotFound      // brew vanished/became non-executable mid-run
            } catch {
                throw FetchError.cacheLookupFailed
            }
            guard let parsed = parseCachePath(cacheData) else { throw FetchError.cacheLookupFailed }
            cacheURL = parsed
        }
        let format = detectFormat(cacheExtension: cacheURL.pathExtension)
        guard format.isSupported else { throw FetchError.unsupportedFormat(format) }
        if cancelFlag?.isCancelled == true { throw FetchError.fetchFailed("cancelled") }

        // Only a complete SHA-256 pin can authenticate the cached bytes without brew.
        // A failed copy, read or verification falls through to the usual single fetch.
        if let pin = expectedSHA256, Self.isPinnedSHA256(pin),
           FileManager.default.fileExists(atPath: cacheURL.path),
           let cached = try? HashedArchive(at: cacheURL), cached.digest == pin.lowercased() {
            progress?(.unpacking)
            return PreparedDownload(archive: cached, format: format)
        }

        // 2. Download. Idempotent + validates the checksum; stall-based watchdog
        //    allows large casks over slow links while terminating wedged transfers.
        progress?(.downloading(cacheFile: cacheURL))
        let partial = partialFile(for: cacheURL)
        do {
            _ = try HomebrewCaskInventory.runCheckedWithStallTimeout(
                brew, ["fetch", "--cask", token],
                stallTimeout: 180,
                maxWallTimeout: 3600,
                pollInterval: 2,
                cancelFlag: cancelFlag,
                environmentOverrides: ["HOMEBREW_NO_AUTO_UPDATE": "1"]
            ) {
                let fm = FileManager.default
                let pSize = (try? fm.attributesOfItem(atPath: partial.path))?[.size] as? Int64 ?? 0
                let cSize = (try? fm.attributesOfItem(atPath: cacheURL.path))?[.size] as? Int64 ?? 0
                return pSize &+ cSize
            }
        } catch {
            throw FetchError.fetchFailed((error as? LocalizedError)?.errorDescription ?? error.localizedDescription)
        }
        if cancelFlag?.isCancelled == true { throw FetchError.fetchFailed("cancelled") }
        guard FileManager.default.fileExists(atPath: cacheURL.path) else {
            throw FetchError.fetchFailed("brew fetch reported success but left nothing in the cache.")
        }

        // Freeze the downloaded bytes before exposing them to analysis.
        progress?(.unpacking)
        let archive = try HashedArchive(at: cacheURL)
        if let expectedSHA256, !["no_check", ":no_check"].contains(expectedSHA256),
           archive.digest != expectedSHA256.lowercased() {
            throw FetchError.fetchFailed("Downloaded artifact differs from the SHA-256 declared by Homebrew.")
        }
        return PreparedDownload(archive: archive, format: format)
    }

    /// Reopen an explicitly selected local archive only when the private copy matches the saved scan.
    static func withMatchingArchive<T>(at url: URL, expectedSHA256: String, preferredAppName: String,
                                       _ body: (URL) throws -> T) async throws -> T {
        let format = detectFormat(cacheExtension: url.pathExtension)
        guard url.isFileURL, format.isSupported else { throw FetchError.unsupportedFormat(format) }
        let archive = try HashedArchive(at: url)
        guard archive.digest == expectedSHA256.lowercased() else { throw FetchError.archiveMismatch }
        return try await withArchivedApp(archive, format: format, preferredAppName: preferredAppName,
                                         pkgPath: nil) { app, _ in try body(app) }
    }

    fileprivate struct HashedArchive: Sendable {
        let snapshot: ArtifactSnapshot
        var digest: String { snapshot.sha256 }

        init(at url: URL) throws {
            snapshot = try ArtifactSnapshot(copying: url)
        }
    }

    private static func withArchivedApp<T>(_ archive: HashedArchive, format: Format, preferredAppName: String?,
                                           pkgPath: String?, _ body: (URL, String) throws -> T) async throws -> T {
        // Keep the archive alive across asynchronous mount/teardown even after the URL is copied.
        defer { withExtendedLifetime(archive) {} }
        let artifact = archive.snapshot.url
        func analyze(_ app: URL) throws -> T { try body(app, archive.digest) }
        switch format {
        case .dmg:
            guard !FetchCleanupRegistry.shared.isClosing else {
                throw FetchError.attachFailed("Interrupted during shutdown")
            }
            let mount = try await mount(artifact)
            var acceptedAllMounts = true
            for point in mount.allMountPoints {
                if !FetchCleanupRegistry.shared.registerMountPoint(point) {
                    acceptedAllMounts = false
                }
            }
            guard acceptedAllMounts else {
                for point in mount.allMountPoints {
                    FetchCleanupRegistry.shared.unregisterMountPoint(point)
                }
                throw FetchError.attachFailed("Interrupted during shutdown")
            }
            return try await withCleanup({
                try? await DMGMounter.detach(mount)
                for point in mount.allMountPoints { FetchCleanupRegistry.shared.unregisterMountPoint(point) }
            }) {
                try withApp(in: mount.allMountPoints, preferredAppName: preferredAppName,
                            pkgPath: pkgPath, analyze)
            }
        case .zip:
            guard FileManager.default.isExecutableFile(atPath: "/usr/bin/ditto") else {
                throw FetchError.dittoUnavailable
            }
            guard !FetchCleanupRegistry.shared.isClosing else {
                throw FetchError.extractionFailed("Interrupted during shutdown")
            }
            let dir = FileManager.default.temporaryDirectory
                .appendingPathComponent("privacycommand-fetch-\(UUID().uuidString)", isDirectory: true)
            do {
                try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            } catch {
                throw FetchError.extractionFailed(error.localizedDescription)
            }
            guard FetchCleanupRegistry.shared.registerTempDirectory(dir) else {
                throw FetchError.extractionFailed("Interrupted during shutdown")
            }
            do {
                try extractZip(artifact, into: dir)
            } catch {
                FetchCleanupRegistry.shared.unregisterTempDirectory(dir)
                try? FileManager.default.removeItem(at: dir)
                throw error
            }
            return try await withCleanup({
                FetchCleanupRegistry.shared.unregisterTempDirectory(dir)
                try? FileManager.default.removeItem(at: dir)
            }) {
                try withApp(in: [dir], preferredAppName: preferredAppName, pkgPath: pkgPath, analyze)
            }
        case .pkg:
            return try withExpandedPkg(artifact, preferredAppName: preferredAppName, analyze)
        case .unknown:
            throw FetchError.unsupportedFormat(format)   // unreachable — guarded above
        }
    }

    // MARK: - Choosing the app

    /// Every `.app` under `root`, shallowest first, without descending into
    /// bundles or following symlinks (a DMG's `Applications` alias would
    /// otherwise lead into the host's own apps).
    static func appBundles(in root: URL, maxDepth: Int = 6) -> [URL] {
        let fm = FileManager.default
        let keys: [URLResourceKey] = [.isDirectoryKey, .isSymbolicLinkKey]
        var found: [URL] = []
        var level = [root]
        for _ in 0..<maxDepth where !level.isEmpty {
            var next: [URL] = []
            for dir in level {
                let entries = ((try? fm.contentsOfDirectory(
                    at: dir, includingPropertiesForKeys: keys, options: [.skipsHiddenFiles])) ?? [])
                    .sorted { $0.lastPathComponent < $1.lastPathComponent }
                for entry in entries {
                    let values = try? entry.resourceValues(forKeys: Set(keys))
                    guard values?.isSymbolicLink != true, values?.isDirectory == true else { continue }
                    if entry.pathExtension == "app" { found.append(entry) } else { next.append(entry) }
                }
            }
            level = next
        }
        return found
    }

    /// The app to analyze among those found: the one named like the installed
    /// app, else the first that isn't an uninstaller, else the first.
    public static func pickApp(_ apps: [URL], preferredName: String?) -> URL? {
        if let preferredName,
           let match = apps.first(where: { $0.lastPathComponent.caseInsensitiveCompare(preferredName) == .orderedSame }) {
            return match
        }
        return apps.first { !$0.lastPathComponent.lowercased().contains("uninstall") } ?? apps.first
    }

    /// Find the app inside an opened `.dmg`/`.zip` and run `body` on it. A
    /// `.pkg` cask's installer (its `pkgPath`, or failing an app, any `.pkg` at
    /// the top of the download) is expanded and searched instead.
    private static func withApp<T>(in roots: [URL], preferredAppName: String?, pkgPath: String?,
                                   _ body: (URL) throws -> T) throws -> T {
        let fm = FileManager.default
        func enclosedPackage(_ path: URL, in root: URL) -> URL? {
            let resolved = path.standardizedFileURL.resolvingSymlinksInPath()
            guard resolved.path.hasPrefix(root.standardizedFileURL.resolvingSymlinksInPath().path + "/"),
                  fm.fileExists(atPath: resolved.path) else { return nil }
            return resolved
        }
        if let pkgPath,
           let pkg = roots.compactMap({ enclosedPackage($0.appendingPathComponent(pkgPath), in: $0) }).first {
            return try withExpandedPkg(pkg, preferredAppName: preferredAppName, body)
        }
        if let app = pickApp(roots.flatMap { appBundles(in: $0) }, preferredName: preferredAppName) {
            return try body(app)
        }
        let pkgs = roots.flatMap { root in
            ((try? fm.contentsOfDirectory(at: root, includingPropertiesForKeys: nil,
                                          options: [.skipsHiddenFiles])) ?? [])
                .filter { ["pkg", "mpkg"].contains($0.pathExtension.lowercased()) }
                .compactMap { enclosedPackage($0, in: root) }
        }
        guard let pkg = pkgs.first else { throw FetchError.noAppInside }
        return try withExpandedPkg(pkg, preferredAppName: preferredAppName, body)
    }

    /// Expand a flat installer package into a temp dir (nothing is installed
    /// and no install scripts run), run `body` on the app in its payload, then
    /// remove the temp dir.
    private static func withExpandedPkg<T>(_ pkg: URL, preferredAppName: String?,
                                           _ body: (URL) throws -> T) throws -> T {
        guard !FetchCleanupRegistry.shared.isClosing else {
            throw FetchError.pkgExpandFailed("Interrupted during shutdown")
        }
        let fm = FileManager.default
        let dir = fm.temporaryDirectory
            .appendingPathComponent("auditctl-pkg-\(UUID().uuidString)", isDirectory: true)
        do {
            try fm.createDirectory(at: dir, withIntermediateDirectories: true)
        } catch {
            throw FetchError.pkgExpandFailed(error.localizedDescription)
        }
        guard FetchCleanupRegistry.shared.registerTempDirectory(dir) else {
            throw FetchError.pkgExpandFailed("Interrupted during shutdown")
        }
        defer {
            FetchCleanupRegistry.shared.unregisterTempDirectory(dir)
            try? fm.removeItem(at: dir)
        }
        // pkgutil requires the destination not to exist yet.
        let expanded = dir.appendingPathComponent("expanded", isDirectory: true)
        try runTool("/usr/sbin/pkgutil", ["--expand-full", pkg.path, expanded.path],
                    failure: FetchError.pkgExpandFailed)
        guard let app = pickApp(appBundles(in: expanded), preferredName: preferredAppName) else {
            throw FetchError.noAppInside
        }
        return try body(app)
    }

    // MARK: - internals

    /// Run `work`, then `cleanup` — on success *and* on throw.
    private static func withCleanup<T>(_ cleanup: @escaping () async -> Void,
                                       _ work: () throws -> T) async throws -> T {
        do {
            let result = try work()
            await cleanup()
            return result
        } catch {
            await cleanup()
            throw error
        }
    }

    private static func mount(_ url: URL) async throws -> DMGMounter.Mount {
        do {
            return try await DMGMounter.mount(dmg: url)
        } catch {
            // SLA-bearing images and other attach failures land here.
            throw FetchError.attachFailed(error.localizedDescription)
        }
    }

    private static func extractZip(_ zip: URL, into dir: URL) throws {
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        } catch {
            throw FetchError.extractionFailed(error.localizedDescription)
        }
        do {
            // -x -k: extract a PKZip archive. ditto (unlike unzip) drops the
            // __MACOSX/AppleDouble noise and preserves bundle symlinks + perms.
            try runTool("/usr/bin/ditto", ["-x", "-k", zip.path, dir.path], failure: FetchError.extractionFailed)
        } catch {
            try? FileManager.default.removeItem(at: dir)
            throw error
        }
    }

    /// Run a system tool to completion, throwing `failure(<stderr>)` if it
    /// can't launch or exits non-zero. stdout is discarded.
    internal static func runTool(_ path: String, _ args: [String],
                                 registry: FetchCleanupRegistry = .shared,
                                 stderrDrainTimeout: TimeInterval = 2.0,
                                 failure: (String) -> FetchError) throws {
        guard !registry.isClosing else {
            throw failure("Interrupted during shutdown")
        }
        final class PIDState: @unchecked Sendable {
            let lock = NSLock()
            var terminated = false
            var registeredPID: pid_t?
            var isGroupLeader = false
        }
        final class ErrBox: @unchecked Sendable {
            let lock = NSLock()
            var data = Data()
        }
        let pidState = PIDState()
        let errBox = ErrBox()
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: path)
        proc.arguments = args
        let err = Pipe()
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = err

        let errQueue = DispatchQueue(label: "privacycommand.runTool.stderr")
        let errGroup = DispatchGroup()
        errGroup.enter()
        errQueue.async {
            let d = (try? err.fileHandleForReading.readToEnd()) ?? Data()
            errBox.lock.withLock { errBox.data = d }
            errGroup.leave()
        }

        proc.terminationHandler = { _ in
            pidState.lock.withLock {
                pidState.terminated = true
                // Only unregister immediately when the child is not a process-group
                // leader; group leaders stay tracked through bounded stderr drain
                // so a lingering descendant holding stderr is still cleaned up on Ctrl-C.
                if !pidState.isGroupLeader, let pid = pidState.registeredPID {
                    registry.unregisterProcess(pid)
                    pidState.registeredPID = nil
                }
            }
        }
        do {
            try proc.run()
            let accepted = pidState.lock.withLock { () -> Bool in
                let pid = proc.processIdentifier
                let groupLeader = FetchCleanupRegistry.isOwnedProcessGroupLeader(pid)
                pidState.isGroupLeader = groupLeader
                if !pidState.terminated {
                    pidState.registeredPID = pid
                    return registry.registerProcess(pid)
                }
                return !registry.isClosing
            }
            if !accepted {
                proc.waitUntilExit()
                try? err.fileHandleForReading.close()
                throw failure("Interrupted during shutdown")
            }
        } catch let fetchErr as FetchError {
            try? err.fileHandleForReading.close()
            throw fetchErr
        } catch {
            try? err.fileHandleForWriting.close()
            try? err.fileHandleForReading.close()
            throw failure(error.localizedDescription)
        }

        proc.waitUntilExit()
        let drainFinished = errGroup.wait(timeout: .now() + stderrDrainTimeout) == .success
        if !drainFinished {
            // A descendant retained stderr past the bounded drain window.
            // Close our read end and reap any lingering group members before returning.
            try? err.fileHandleForReading.close()
            let (pid, groupLeader) = pidState.lock.withLock { (pidState.registeredPID, pidState.isGroupLeader) }
            if let pid, groupLeader {
                FetchCleanupRegistry.terminateProcessGroup(pid)
            }
        }
        pidState.lock.withLock {
            if let pid = pidState.registeredPID {
                registry.unregisterProcess(pid)
                pidState.registeredPID = nil
            }
        }
        let errData = errBox.lock.withLock { errBox.data }
        guard proc.terminationStatus == 0 else {
            let msg = String(data: errData, encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            throw failure(msg.isEmpty ? "\((path as NSString).lastPathComponent) exited \(proc.terminationStatus)" : msg)
        }
    }
}

/// Tracks active child processes, mounted DMGs, and temporary extraction
/// directories created during `preview --fetch` / `upgrade`, so `SIGINT` /
/// `SIGTERM` handlers can terminate subprocesses, detach volumes, and remove
/// temp files before exiting.
public final class FetchCleanupRegistry: @unchecked Sendable {
    public static let shared = FetchCleanupRegistry()

    private let lock = NSLock()
    private var closing = false
    /// Maps registered child PID -> whether that PID was verified at
    /// registration time to lead its own process group (distinct from ours).
    /// Capturing group ownership at registration ensures descendants remain
    /// reachable via `-pid` even after the direct leader exits.
    private var childProcesses: [pid_t: Bool] = [:]
    private var mountPoints: Set<URL> = []
    private var tempDirectories: Set<URL> = []
    private let inFlightLateCleanups = DispatchGroup()

    public init() {}

    public var isClosing: Bool {
        lock.withLock { closing }
    }

    /// Returns true iff `pid > 1`, `pid` leads its own process group, and that
    /// group is not the caller's own process group (preventing `kill(-1)`
    /// broadcasts or self-termination).
    internal static func isOwnedProcessGroupLeader(_ pid: pid_t) -> Bool {
        guard pid > 1 else { return false }
        let ownPGID = getpgrp()
        let pgid = getpgid(pid)
        return pgid == pid && pgid != ownPGID
    }

    internal static func terminateProcessGroup(_ pid: pid_t, graceMicroseconds: useconds_t = 100_000) {
        guard pid > 1, pid != getpgrp() else { return }
        _ = Darwin.kill(-pid, SIGTERM)
        if graceMicroseconds > 0 { usleep(graceMicroseconds) }
        if Darwin.kill(-pid, 0) == 0 || errno == EPERM {
            _ = Darwin.kill(-pid, SIGKILL)
        }
    }

    private static func signalTarget(_ pid: pid_t, isGroupLeader: Bool, signal: Int32) {
        guard pid > 1 else { return }
        if isGroupLeader {
            guard pid != getpgrp() else { return }
            _ = Darwin.kill(-pid, signal)
        } else {
            if Darwin.kill(pid, 0) == 0 {
                _ = Darwin.kill(pid, signal)
            }
        }
    }

    private static func isTargetAlive(_ pid: pid_t, isGroupLeader: Bool) -> Bool {
        guard pid > 1 else { return false }
        if isGroupLeader {
            guard pid != getpgrp() else { return false }
            return Darwin.kill(-pid, 0) == 0 || errno == EPERM
        }
        return Darwin.kill(pid, 0) == 0 || errno == EPERM
    }

    /// Register a child process for shutdown cleanup. Returns `true` if
    /// accepted, or `false` if shutdown has already started (in which case the
    /// process / its group is terminated immediately). Rejects `pid <= 1`.
    @discardableResult
    public func registerProcess(_ pid: pid_t) -> Bool {
        guard pid > 1 else { return false }
        let isGroupLeader = Self.isOwnedProcessGroupLeader(pid)
        let alreadyClosing = lock.withLock { () -> Bool in
            if closing {
                inFlightLateCleanups.enter()
                return true
            }
            childProcesses[pid] = isGroupLeader
            return false
        }
        if alreadyClosing {
            defer { inFlightLateCleanups.leave() }
            Self.signalTarget(pid, isGroupLeader: isGroupLeader, signal: SIGTERM)
            usleep(20_000)
            if Self.isTargetAlive(pid, isGroupLeader: isGroupLeader) {
                Self.signalTarget(pid, isGroupLeader: isGroupLeader, signal: SIGKILL)
            }
            return false
        }
        return true
    }

    public func unregisterProcess(_ pid: pid_t) {
        guard pid > 1 else { return }
        lock.withLock { _ = childProcesses.removeValue(forKey: pid) }
    }

    /// Register a mounted volume for shutdown cleanup. Returns `true` if
    /// accepted, or `false` if shutdown has already started (in which case the
    /// volume is detached immediately).
    @discardableResult
    public func registerMountPoint(_ url: URL) -> Bool {
        let alreadyClosing = lock.withLock { () -> Bool in
            if closing {
                inFlightLateCleanups.enter()
                return true
            }
            _ = mountPoints.insert(url)
            return false
        }
        if alreadyClosing {
            defer { inFlightLateCleanups.leave() }
            _ = ProcessRunner.runSync(
                launchPath: "/usr/bin/hdiutil",
                arguments: ["detach", "-force", url.path],
                timeout: 5
            )
            return false
        }
        return true
    }

    public func unregisterMountPoint(_ url: URL) {
        lock.withLock { _ = mountPoints.remove(url) }
    }

    /// Register an existing temporary directory for shutdown cleanup. Returns
    /// `true` if accepted, or `false` if shutdown has already started (in which
    /// case the directory is removed immediately).
    @discardableResult
    public func registerTempDirectory(_ url: URL) -> Bool {
        let alreadyClosing = lock.withLock { () -> Bool in
            if closing {
                inFlightLateCleanups.enter()
                return true
            }
            _ = tempDirectories.insert(url)
            return false
        }
        if alreadyClosing {
            defer { inFlightLateCleanups.leave() }
            try? FileManager.default.removeItem(at: url)
            return false
        }
        return true
    }

    public func unregisterTempDirectory(_ url: URL) {
        lock.withLock { _ = tempDirectories.remove(url) }
    }

    /// Synchronously terminate tracked child processes (and their verified
    /// process groups), detach every tracked mount point, and delete every
    /// tracked temporary directory. Marks the registry as closing so any late
    /// registration racing with shutdown is cleaned up immediately, and waits
    /// briefly for any in-flight late cleanups before returning. Safe to call
    /// from a `DispatchSourceSignal` handler.
    public func cleanupAllSynchronously() {
        let (targets, mounts, dirs) = lock.withLock { () -> ([(pid: pid_t, isGroupLeader: Bool)], [URL], [URL]) in
            closing = true
            let p = childProcesses.map { (pid: $0.key, isGroupLeader: $0.value) }
            let m = Array(mountPoints)
            let d = Array(tempDirectories)
            childProcesses.removeAll()
            mountPoints.removeAll()
            tempDirectories.removeAll()
            return (p, m, d)
        }
        if !targets.isEmpty {
            for target in targets {
                Self.signalTarget(target.pid, isGroupLeader: target.isGroupLeader, signal: SIGTERM)
            }
            usleep(100_000)
            for target in targets {
                if Self.isTargetAlive(target.pid, isGroupLeader: target.isGroupLeader) {
                    Self.signalTarget(target.pid, isGroupLeader: target.isGroupLeader, signal: SIGKILL)
                }
            }
        }
        for point in mounts {
            _ = ProcessRunner.runSync(
                launchPath: "/usr/bin/hdiutil",
                arguments: ["detach", "-force", point.path],
                timeout: 5
            )
        }
        let fm = FileManager.default
        for dir in dirs {
            try? fm.removeItem(at: dir)
        }
        _ = inFlightLateCleanups.wait(timeout: .now() + 2.0)
    }
}
