import Foundation
import Darwin

/// Manages a `pf` anchor that drops all outbound traffic to a chosen
/// set of IP addresses. Used to implement the network kill switch.
///
/// **Approach**: pf can't filter by PID on macOS, only by user / port /
/// address / interface. We sidestep that limitation by collecting the
/// destination IPs the inspected app has been seen contacting (via
/// `NetworkMonitor`) and blackholing those at pf. While the kill
/// switch is engaged, *no process* on the machine can reach those
/// addresses — but in practice the inspected app is by far the most
/// likely consumer of the IPs in its own destination history, so the
/// collateral is small for the diagnostic value.
///
/// **Anchor lifecycle**:
///   1. Write the anchor file at /etc/pf.anchors/com.permissionauditor.killswitch
///   2. Append two hook lines in /etc/pf.conf so the system pf includes our
///      anchor when reloaded. (We remove only our hook lines on remove.)
///   3. Reload the system ruleset: `pfctl -f /etc/pf.conf`
///   4. Enable pf with a reference token (`pfctl -E`) and release it with
///      `pfctl -X <token>` on remove.
///   5. Populate the address table: `pfctl -a anchor -t blocked -T add -- ...`
///      using strictly validated single IPv4/IPv6 literals (no flags, CIDRs,
///      loopback, unspecified, or link-local addresses).
final class PfctlKillSwitch {

    static let anchorName = "com.permissionauditor.killswitch"
    static let tableName = "killswitch_blocked"
    static let anchorFile = "/etc/pf.anchors/\(anchorName)"
    static let pfConfPath = "/etc/pf.conf"
    static let pfConfBackupPath = "/etc/pf.conf.permauditor.bak"
    static let pfctlPath = "/sbin/pfctl"

    private let lock = NSLock()
    private var enableToken: String?
    private var ownerTable = HelperSecurityLogic.KillSwitchOwnerTable()

    // MARK: - Public API

    func install(addresses: [String], owner: UUID) throws {
        try lock.withLock {
            let cleaned = Self.validatedAddresses(addresses)
            guard !cleaned.isEmpty else {
                throw KillSwitchError.noAddresses
            }

            let targetUnion = ownerTable.proposedUnion(installing: cleaned, for: owner)
            let hadExistingOwners = !ownerTable.isEmpty

            if !hadExistingOwners {
                // 1. Write the anchor file.
                let anchorRule = """
                    table <\(Self.tableName)> persist
                    block drop out quick to <\(Self.tableName)>
                    """ + "\n"
                try anchorRule.write(toFile: Self.anchorFile,
                                     atomically: true, encoding: .utf8)

                // 2. Add two valid pf.conf hook lines if not already present.
                try ensurePfConfHook()

                // 3. Reload the system ruleset; roll back our hook lines if reload fails.
                let load = run(Self.pfctlPath, ["-f", Self.pfConfPath])
                guard load.status == 0 else {
                    try? rollbackPfConfHook()
                    throw KillSwitchError.pfctlFailed("pfctl -f", load.stderr)
                }

                // 4. Enable pf with a tracked reference token so we release only our
                //    own reference on remove without disturbing other firewall rules.
                if enableToken == nil {
                    let enable = run(Self.pfctlPath, ["-E"])
                    guard enable.status == 0 else {
                        _ = run(Self.pfctlPath, ["-a", Self.anchorName, "-F", "all"])
                        try? rollbackPfConfHook()
                        throw KillSwitchError.pfctlFailed("pfctl -E", enable.stderr)
                    }
                    enableToken = Self.parseEnableToken(enable.stderr + "\n" + enable.stdout)
                }
            }

            // 5. Atomically replace the table contents with the union of all owners'
            //    addresses. Using `-T replace` avoids flushing an active owner's block
            //    if the update fails, and `--` ends option parsing before validated IPs.
            let replace = run(Self.pfctlPath, ["-a", Self.anchorName,
                                               "-t", Self.tableName, "-T", "replace", "--"]
                              + targetUnion)
            guard replace.status == 0 else {
                if !hadExistingOwners {
                    _ = run(Self.pfctlPath, ["-a", Self.anchorName, "-F", "all"])
                    if let token = enableToken {
                        _ = run(Self.pfctlPath, ["-X", token])
                        enableToken = nil
                    }
                    try? rollbackPfConfHook()
                }
                throw KillSwitchError.pfctlFailed("pfctl -T replace", replace.stderr)
            }
            ownerTable.commitInstall(cleaned, for: owner)
        }
    }

    /// Remove only `owner`'s addresses from the kill switch. Tears down the
    /// pf anchor completely when no other owners remain, or atomically replaces
    /// the table with the remaining owners' union.
    func remove(owner: UUID) throws {
        try lock.withLock {
            let (wasOwner, remaining) = ownerTable.proposedRemoval(of: owner)
            guard wasOwner else { return }
            if remaining.isEmpty {
                ownerTable.commitRemoval(of: owner)
                try teardownLocked()
            } else {
                let replace = run(Self.pfctlPath, ["-a", Self.anchorName,
                                                   "-t", Self.tableName, "-T", "replace", "--"]
                                  + remaining)
                guard replace.status == 0 else {
                    throw KillSwitchError.pfctlFailed("pfctl -T replace", replace.stderr)
                }
                ownerTable.commitRemoval(of: owner)
            }
        }
    }

    /// Compatibility wrapper for disconnect cleanup.
    func removeIfLastOwner(_ owner: UUID) throws {
        try remove(owner: owner)
    }

    func remove() throws {
        try lock.withLock {
            ownerTable.clearAll()
            try teardownLocked()
        }
    }

    private func teardownLocked() throws {
        // Flush the anchor — drops all rules and the table contents.
        _ = run(Self.pfctlPath, ["-a", Self.anchorName, "-F", "all"])
        // Release our pf enable reference token if we acquired one.
        if let token = enableToken {
            _ = run(Self.pfctlPath, ["-X", token])
            enableToken = nil
        }
        // Surgically remove only our hook lines from /etc/pf.conf.
        try rollbackPfConfHook()
    }

    // MARK: - Address validation & /etc/pf.conf hook management (delegated to HelperSecurityLogic)

    static func validatedAddresses(_ addresses: [String]) -> [String] {
        HelperSecurityLogic.validatedKillSwitchAddresses(addresses)
    }

    private static func parseEnableToken(_ output: String) -> String? {
        HelperSecurityLogic.parsePfEnableToken(output)
    }

    private func ensurePfConfHook() throws {
        // Abort rather than clobber /etc/pf.conf if it cannot be read cleanly.
        let existing = try String(contentsOfFile: Self.pfConfPath, encoding: .utf8)
        let (updated, changed) = HelperSecurityLogic.insertPfAnchorHooks(
            in: existing, anchorName: Self.anchorName, anchorFile: Self.anchorFile)
        if changed {
            try updated.write(toFile: Self.pfConfPath, atomically: true, encoding: .utf8)
        }
    }

    private func rollbackPfConfHook() throws {
        guard FileManager.default.fileExists(atPath: Self.pfConfPath) else { return }
        let existing = try String(contentsOfFile: Self.pfConfPath, encoding: .utf8)
        let (updated, changed) = HelperSecurityLogic.removePfAnchorHooks(
            in: existing, anchorName: Self.anchorName, anchorFile: Self.anchorFile)
        if changed {
            try updated.write(toFile: Self.pfConfPath, atomically: true, encoding: .utf8)
            _ = run(Self.pfctlPath, ["-f", Self.pfConfPath])
        }
        // Clean up any legacy backup file left by older versions without overwriting user edits.
        if FileManager.default.fileExists(atPath: Self.pfConfBackupPath) {
            try? FileManager.default.removeItem(atPath: Self.pfConfBackupPath)
        }
    }

    // MARK: - Subprocess helper

    private struct RunResult {
        let status: Int32
        let stdout: String
        let stderr: String
    }

    private func run(_ path: String, _ args: [String], timeout: TimeInterval = 10) -> RunResult {
        let task = Process()
        task.executableURL = URL(fileURLWithPath: path)
        task.arguments = args
        let outPipe = Pipe()
        let errPipe = Pipe()
        task.standardOutput = outPipe
        task.standardError = errPipe

        let exited = DispatchSemaphore(value: 0)
        task.terminationHandler = { _ in exited.signal() }
        do { try task.run() } catch {
            return .init(status: -1, stdout: "", stderr: "\(error)")
        }

        let outQueue = DispatchQueue(label: "privacycommand.pfctl.drain.stdout")
        let errQueue = DispatchQueue(label: "privacycommand.pfctl.drain.stderr")
        let group = DispatchGroup()
        let dataLock = NSLock()
        var outData = Data()
        var errData = Data()
        group.enter()
        outQueue.async {
            let d = (try? outPipe.fileHandleForReading.readToEnd()) ?? Data()
            dataLock.withLock { outData = d }
            group.leave()
        }
        group.enter()
        errQueue.async {
            let d = (try? errPipe.fileHandleForReading.readToEnd()) ?? Data()
            dataLock.withLock { errData = d }
            group.leave()
        }

        if exited.wait(timeout: .now() + timeout) == .timedOut, task.isRunning {
            task.terminate()
            if exited.wait(timeout: .now() + .milliseconds(200)) == .timedOut, task.isRunning {
                kill(task.processIdentifier, SIGKILL)
            }
            task.waitUntilExit()
        }
        _ = group.wait(timeout: .now() + 2)
        let (finalOut, finalErr) = dataLock.withLock { (outData, errData) }
        return .init(
            status: task.terminationStatus,
            stdout: String(decoding: finalOut, as: UTF8.self),
            stderr: String(decoding: finalErr, as: UTF8.self)
        )
    }
}

enum KillSwitchError: LocalizedError {
    case noAddresses
    case pfctlFailed(String, String)

    var errorDescription: String? {
        switch self {
        case .noAddresses:
            return "No valid non-local IP addresses supplied for the kill switch."
        case .pfctlFailed(let cmd, let stderr):
            return "\(cmd) failed: \(stderr.trimmingCharacters(in: .whitespacesAndNewlines))"
        }
    }
}
