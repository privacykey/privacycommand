import Darwin
import Foundation

/// Wraps `hdiutil` for read-only DMG mount/detach + a small helper to
/// find the first `.app` bundle inside a freshly-mounted volume.
///
/// **Why we shell out** rather than using DiskImages.framework — that
/// framework requires extra entitlements we don't ship with, and the
/// CLI is well-documented, predictable, and easy to parse with the
/// `-plist` flag. We always pass `-readonly -nobrowse -noautoopen` so
/// mounted images don't show up in the user's Finder sidebar and the
/// underlying file isn't modified.
public enum DMGMounter {

    public struct Mount: Sendable, Hashable, Codable {
        public let dmgURL: URL
        /// First mount point (the one we'll search for a .app in).
        public let primaryMountPoint: URL
        /// Every mount point hdiutil reported. Multi-volume DMGs (rare
        /// but real) need all of these to be `detach`ed on cleanup.
        public let allMountPoints: [URL]

        public init(dmgURL: URL,
                    primaryMountPoint: URL,
                    allMountPoints: [URL]) {
            self.dmgURL = dmgURL
            self.primaryMountPoint = primaryMountPoint
            self.allMountPoints = allMountPoints
        }
    }

    public enum MountError: LocalizedError {
        case hdiutilUnavailable
        case hdiutilFailed(Int32, String)
        case hdiutilTimedOut(Int)
        case parseFailed
        case noMountPoints

        public var errorDescription: String? {
            switch self {
            case .hdiutilUnavailable:
                return "/usr/bin/hdiutil isn't available on this system."
            case .hdiutilFailed(let code, let stderr):
                return "hdiutil exited with status \(code). \(stderr.trimmingCharacters(in: .whitespacesAndNewlines))"
            case .hdiutilTimedOut(let seconds):
                return "hdiutil timed out after \(seconds)s and was terminated."
            case .parseFailed:
                return "Couldn't parse hdiutil's plist output."
            case .noMountPoints:
                return "The disk image mounted but reported no mount points — nothing to inspect."
            }
        }
    }

    /// Mount a DMG read-only and return where it landed. Yields a
    /// non-zero `Mount` even for multi-volume DMGs — the caller picks
    /// which volume to inspect (we default to the first).
    public static func mount(dmg url: URL) async throws -> Mount {
        guard FileManager.default.isExecutableFile(atPath: "/usr/bin/hdiutil") else {
            throw MountError.hdiutilUnavailable
        }
        let result = try await runHdiutil(arguments: [
            "attach", "-nobrowse", "-noautoopen", "-readonly", "-plist", url.path
        ])
        // A 0-exit `attach` means the image is genuinely attached, even if we
        // then can't make sense of the plist. Parse leniently and, on any
        // shortfall, detach whatever attached so we never leak a volume.
        let plist = try? PropertyListSerialization.propertyList(
            from: result, options: [], format: nil) as? [String: Any]
        let entities = (plist?["system-entities"] as? [[String: Any]]) ?? []
        let mountPoints = entities.compactMap { $0["mount-point"] as? String }
            .filter { !$0.isEmpty }
            .map { URL(fileURLWithPath: $0, isDirectory: true) }
        guard let first = mountPoints.first else {
            // Attached but unusable (unparseable plist, or a block-level attach
            // with no mount point). Detach by device entry so it doesn't linger.
            for dev in entities.compactMap({ $0["dev-entry"] as? String }) {
                _ = try? await runHdiutil(arguments: ["detach", "-force", dev])
            }
            throw entities.isEmpty ? MountError.parseFailed : MountError.noMountPoints
        }
        return Mount(dmgURL: url,
                     primaryMountPoint: first,
                     allMountPoints: mountPoints)
    }

    /// Detach every mount point associated with a `Mount`. Forgiving —
    /// uses `-force` after a brief retry so a still-busy volume isn't
    /// blocked indefinitely if the user's just closed the auditor.
    public static func detach(_ mount: Mount) async throws {
        for point in mount.allMountPoints {
            do {
                _ = try await runHdiutil(arguments: ["detach", point.path])
            } catch {
                // Retry once with -force.
                _ = try? await runHdiutil(arguments: ["detach", "-force", point.path])
            }
        }
    }

    /// Walk a freshly-mounted volume looking for the first `.app`
    /// bundle. We deliberately stop at the first hit — most DMGs ship a
    /// single app, and surfacing a chooser for the rare multi-app DMG
    /// would be more confusing than helpful.
    public static func firstAppBundle(in mountPoint: URL, maxDepth: Int = 6) -> URL? {
        guard maxDepth > 0 else { return nil }
        let fm = FileManager.default
        let keys: [URLResourceKey] = [.isDirectoryKey, .isSymbolicLinkKey]
        guard let entries = try? fm.contentsOfDirectory(
            at: mountPoint,
            includingPropertiesForKeys: keys,
            options: [.skipsHiddenFiles, .skipsPackageDescendants])
        else { return nil }
        // Prefer top-level .app first — most DMGs have exactly that.
        for entry in entries {
            let values = try? entry.resourceValues(forKeys: Set(keys))
            guard values?.isSymbolicLink != true, values?.isDirectory == true else { continue }
            if entry.pathExtension.lowercased() == "app" { return entry }
        }
        // Otherwise walk deeper without following symlinks (e.g. a DMG's `Applications` alias).
        for sub in entries {
            let values = try? sub.resourceValues(forKeys: Set(keys))
            guard values?.isSymbolicLink != true, values?.isDirectory == true else { continue }
            if let app = firstAppBundle(in: sub, maxDepth: maxDepth - 1) { return app }
        }
        return nil
    }

    // MARK: - Subprocess

    internal static func runHdiutil(
        executablePath: String = "/usr/bin/hdiutil",
        arguments: [String],
        timeoutSeconds: TimeInterval = 60,
        graceSeconds: TimeInterval = 2,
        registry: FetchCleanupRegistry = .shared
    ) async throws -> Data {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Data, Error>) in
            let task = Process()
            task.executableURL = URL(fileURLWithPath: executablePath)
            task.arguments = arguments
            // Suppress the License Agreement prompt by sending /dev/null
            // on stdin. macOS's hdiutil shows the SLA on read-only
            // attaches if the DMG ships one; with stdin closed it emits
            // the EULA text and exits non-zero. We accept that — the
            // user can run `hdiutil attach -agree` themselves if they
            // need to bypass an SLA-bearing image.
            let outPipe = Pipe()
            let errPipe = Pipe()
            task.standardInput = FileHandle(forReadingAtPath: "/dev/null")
            task.standardOutput = outPipe
            task.standardError = errPipe

            // Drain both pipes concurrently while hdiutil runs so large EULA /
            // multi-volume plist output can never fill the 64 KB pipe buffer.
            final class PipeStore: @unchecked Sendable {
                let lock = NSLock()
                var outData = Data()
                var errData = Data()
            }
            let store = PipeStore()
            let drainQueue = DispatchQueue(label: "privacycommand.hdiutil.drain", attributes: .concurrent)
            let reads = DispatchGroup()
            reads.enter()
            drainQueue.async {
                let d = (try? outPipe.fileHandleForReading.readToEnd()) ?? Data()
                store.lock.withLock { store.outData = d }
                reads.leave()
            }
            reads.enter()
            drainQueue.async {
                let d = (try? errPipe.fileHandleForReading.readToEnd()) ?? Data()
                store.lock.withLock { store.errData = d }
                reads.leave()
            }

            final class PIDState: @unchecked Sendable {
                let lock = NSLock()
                var terminated = false
                var timedOut = false
                var registeredPID: pid_t?
                var spawnedPID: pid_t = 0
                var isGroupLeader = false
            }
            let pidState = PIDState()

            // Wall-clock cap (60s in production). Escalates SIGTERM -> SIGKILL
            // on the verified process group after the grace period so neither a
            // wedged leader nor a SIGTERM-resistant descendant can survive.
            let timeoutNs = UInt64(max(0, timeoutSeconds) * 1_000_000_000)
            let graceNs = UInt64(max(0, graceSeconds) * 1_000_000_000)
            let timeoutTask = Task {
                try? await Task.sleep(nanoseconds: timeoutNs)
                guard !Task.isCancelled else { return }
                let target: (pid: pid_t, isGroupLeader: Bool)? = pidState.lock.withLock {
                    guard !pidState.terminated else { return nil }
                    pidState.timedOut = true
                    let p = pidState.spawnedPID > 1 ? pidState.spawnedPID : task.processIdentifier
                    return (p, pidState.isGroupLeader)
                }
                guard let target, target.pid > 1 else { return }
                if target.isGroupLeader && target.pid != getpgrp() {
                    _ = Darwin.kill(-target.pid, SIGTERM)
                } else if task.isRunning {
                    task.terminate()
                }
                if graceNs > 0 {
                    try? await Task.sleep(nanoseconds: graceNs)
                }
                guard !Task.isCancelled else { return }
                if target.isGroupLeader && target.pid != getpgrp() {
                    if Darwin.kill(-target.pid, 0) == 0 || errno == EPERM {
                        _ = Darwin.kill(-target.pid, SIGKILL)
                    }
                } else if task.isRunning {
                    _ = Darwin.kill(target.pid, SIGKILL)
                }
            }
            task.terminationHandler = { proc in
                let wasTimedOut = pidState.lock.withLock { () -> Bool in
                    pidState.terminated = true
                    if let pid = pidState.registeredPID {
                        registry.unregisterProcess(pid)
                        pidState.registeredPID = nil
                    }
                    return pidState.timedOut
                }
                // Cancel escalation if we exited cleanly (status 0) or before timeout.
                // When we timed out and exited non-zero, leave timeoutTask active so
                // any SIGTERM-resistant descendant in the process group still gets SIGKILLed.
                if !wasTimedOut || proc.terminationStatus == 0 {
                    timeoutTask.cancel()
                }
                if reads.wait(timeout: .now() + 2) == .timedOut {
                    try? outPipe.fileHandleForReading.close()
                    try? errPipe.fileHandleForReading.close()
                }
                let (out, err) = store.lock.withLock { (store.outData, store.errData) }
                if proc.terminationStatus == 0 {
                    // Always return valid attachment output when hdiutil succeeded
                    // (even if the watchdog raced right before exit) so the caller
                    // can register and detach the mounted volume cleanly.
                    cont.resume(returning: out)
                } else if wasTimedOut {
                    cont.resume(throwing: MountError.hdiutilTimedOut(max(1, Int(timeoutSeconds.rounded()))))
                } else {
                    let stderr = String(decoding: err, as: UTF8.self)
                    cont.resume(throwing: MountError.hdiutilFailed(
                        proc.terminationStatus, stderr))
                }
            }
            do {
                try task.run()
                pidState.lock.withLock {
                    let pid = task.processIdentifier
                    pidState.spawnedPID = pid
                    pidState.isGroupLeader = FetchCleanupRegistry.isOwnedProcessGroupLeader(pid)
                    if !pidState.terminated {
                        pidState.registeredPID = pid
                        registry.registerProcess(pid)
                    }
                }
            } catch {
                timeoutTask.cancel()
                try? outPipe.fileHandleForWriting.close()
                try? errPipe.fileHandleForWriting.close()
                cont.resume(throwing: error)
            }
        }
    }
}
