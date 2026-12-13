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
            brew, ["--cache", "--cask"] + tokens, timeout: 30
        ) else { return [:] }
        return parseCachePaths(stdout, for: tokens)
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
                cacheData = try HomebrewCaskInventory.runChecked(brew, ["--cache", "--cask", token], timeout: 30)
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
        if let pin = expectedSHA256, pin.utf8.count == 64,
           pin.utf8.allSatisfy({ (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0) }),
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
                cancelFlag: cancelFlag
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
            let mount = try await mount(artifact)
            for point in mount.allMountPoints { FetchCleanupRegistry.shared.registerMountPoint(point) }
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
            let dir = FileManager.default.temporaryDirectory
                .appendingPathComponent("privacycommand-fetch-\(UUID().uuidString)", isDirectory: true)
            FetchCleanupRegistry.shared.registerTempDirectory(dir)
            do {
                try extractZip(artifact, into: dir)
            } catch {
                FetchCleanupRegistry.shared.unregisterTempDirectory(dir)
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
        let fm = FileManager.default
        let dir = fm.temporaryDirectory
            .appendingPathComponent("auditctl-pkg-\(UUID().uuidString)", isDirectory: true)
        FetchCleanupRegistry.shared.registerTempDirectory(dir)
        defer {
            FetchCleanupRegistry.shared.unregisterTempDirectory(dir)
            try? fm.removeItem(at: dir)
        }
        do {
            try fm.createDirectory(at: dir, withIntermediateDirectories: true)
        } catch {
            throw FetchError.pkgExpandFailed(error.localizedDescription)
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
    private static func runTool(_ path: String, _ args: [String],
                                failure: (String) -> FetchError) throws {
        final class PIDState: @unchecked Sendable {
            let lock = NSLock()
            var terminated = false
            var registeredPID: pid_t?
        }
        let pidState = PIDState()
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: path)
        proc.arguments = args
        let err = Pipe()
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = err
        proc.terminationHandler = { _ in
            pidState.lock.withLock {
                pidState.terminated = true
                if let pid = pidState.registeredPID {
                    FetchCleanupRegistry.shared.unregisterProcess(pid)
                    pidState.registeredPID = nil
                }
            }
        }
        do {
            try proc.run()
            pidState.lock.withLock {
                if !pidState.terminated {
                    let pid = proc.processIdentifier
                    pidState.registeredPID = pid
                    FetchCleanupRegistry.shared.registerProcess(pid)
                }
            }
        } catch {
            throw failure(error.localizedDescription)
        }
        let errData = err.fileHandleForReading.readDataToEndOfFile()
        proc.waitUntilExit()
        pidState.lock.withLock {
            if let pid = pidState.registeredPID {
                FetchCleanupRegistry.shared.unregisterProcess(pid)
                pidState.registeredPID = nil
            }
        }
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
    private var childPIDs: Set<pid_t> = []
    private var mountPoints: Set<URL> = []
    private var tempDirectories: Set<URL> = []

    public init() {}

    /// Signal a child process — or its entire process group when the child
    /// leads its own group (as Foundation `Process` spawns do) so grandchildren
    /// like `curl` under `brew` are also terminated.
    private static func signalTarget(_ pid: pid_t, isGroupLeader: Bool, signal: Int32) {
        guard pid > 0 else { return }
        if isGroupLeader {
            _ = Darwin.kill(-pid, signal)
        } else {
            _ = Darwin.kill(pid, signal)
        }
    }

    private static func isTargetAlive(_ pid: pid_t, isGroupLeader: Bool) -> Bool {
        guard pid > 0 else { return false }
        let target = isGroupLeader ? -pid : pid
        return Darwin.kill(target, 0) == 0 || errno == EPERM
    }

    public func registerProcess(_ pid: pid_t) {
        guard pid > 0 else { return }
        let alreadyClosing = lock.withLock { () -> Bool in
            if closing { return true }
            _ = childPIDs.insert(pid)
            return false
        }
        if alreadyClosing {
            let isGroupLeader = (getpgid(pid) == pid)
            Self.signalTarget(pid, isGroupLeader: isGroupLeader, signal: SIGTERM)
            usleep(20_000)
            if Self.isTargetAlive(pid, isGroupLeader: isGroupLeader) {
                Self.signalTarget(pid, isGroupLeader: isGroupLeader, signal: SIGKILL)
            }
        }
    }

    public func unregisterProcess(_ pid: pid_t) {
        guard pid > 0 else { return }
        lock.withLock { _ = childPIDs.remove(pid) }
    }

    public func registerMountPoint(_ url: URL) {
        let alreadyClosing = lock.withLock { () -> Bool in
            if closing { return true }
            _ = mountPoints.insert(url)
            return false
        }
        if alreadyClosing {
            _ = ProcessRunner.runSync(
                launchPath: "/usr/bin/hdiutil",
                arguments: ["detach", "-force", url.path],
                timeout: 5
            )
        }
    }

    public func unregisterMountPoint(_ url: URL) {
        lock.withLock { _ = mountPoints.remove(url) }
    }

    public func registerTempDirectory(_ url: URL) {
        let alreadyClosing = lock.withLock { () -> Bool in
            if closing { return true }
            _ = tempDirectories.insert(url)
            return false
        }
        if alreadyClosing {
            try? FileManager.default.removeItem(at: url)
        }
    }

    public func unregisterTempDirectory(_ url: URL) {
        lock.withLock { _ = tempDirectories.remove(url) }
    }

    /// Synchronously terminate tracked child processes (and their process
    /// groups), detach every tracked mount point, and delete every tracked
    /// temporary directory. Marks the registry as closing so any late
    /// registration racing with shutdown is cleaned up immediately. Safe to
    /// call from a `DispatchSourceSignal` handler.
    public func cleanupAllSynchronously() {
        let (pids, mounts, dirs) = lock.withLock { () -> ([pid_t], [URL], [URL]) in
            closing = true
            let p = Array(childPIDs)
            let m = Array(mountPoints)
            let d = Array(tempDirectories)
            childPIDs.removeAll()
            mountPoints.removeAll()
            tempDirectories.removeAll()
            return (p, m, d)
        }
        if !pids.isEmpty {
            let targets = pids.map { (pid: $0, isGroupLeader: getpgid($0) == $0) }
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
    }
}
