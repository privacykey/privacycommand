import Foundation

/// Runs `brew upgrade` for the casks `UpgradeGate` cleared. Kept apart from
/// `HomebrewCaskInventory` (which only reads) so the one place that changes
/// the machine is easy to find and audit.
public enum HomebrewUpgrader {

    /// `brew upgrade --cask [--greedy] <tokens…>`. Pure, so it's testable and
    /// so the human output can show the exact command it is about to run (or
    /// the one to run by hand for the casks that were held).
    public static func arguments(casks: [String], greedy: Bool) -> [String] {
        var args = ["upgrade", "--cask"]
        if greedy { args.append("--greedy") }
        return args + casks
    }

    public static func commandLine(casks: [String], greedy: Bool) -> String {
        (["brew"] + arguments(casks: casks, greedy: greedy)).joined(separator: " ")
    }

    /// True when `value` is a 64-character ASCII hexadecimal SHA-256 digest
    /// (as opposed to `nil`, empty, or `"no_check"`).
    public static func isPinnedSHA256(_ value: String?) -> Bool {
        guard let value, value.utf8.count == 64 else { return false }
        return value.utf8.allSatisfy {
            (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0)
        }
    }

    /// Confirm that Homebrew's current metadata for `token` still matches the
    /// version and checksum that were analyzed. Fails closed when expected or
    /// current metadata is missing. Returns `nil` when unchanged, or a
    /// plain-language reason to abort the install.
    public static func verifyIdentity(
        token: String,
        expectedVersion: String?,
        expectedSHA256: String?,
        current: HomebrewCaskInventory.CaskIdentity?
    ) -> String? {
        guard let expectedVersion, !expectedVersion.isEmpty else {
            return "Refusing to upgrade \(token): missing expected cask version from analysis."
        }
        guard let expectedSHA256, !expectedSHA256.isEmpty else {
            return "Refusing to upgrade \(token): missing expected cask checksum metadata from analysis."
        }
        guard let current else {
            return "Refusing to upgrade \(token): `brew info` returned no metadata immediately before install."
        }
        guard let actualVersion = current.version, !actualVersion.isEmpty else {
            return "Refusing to upgrade \(token): Homebrew cask version changed from \(expectedVersion) to unknown since analysis."
        }
        if actualVersion != expectedVersion {
            return "Refusing to upgrade \(token): Homebrew cask version changed from \(expectedVersion) to \(actualVersion) since analysis."
        }
        guard let actualSHA256 = current.sha256, !actualSHA256.isEmpty else {
            return "Refusing to upgrade \(token): Homebrew cask SHA-256 is missing immediately before install."
        }
        if actualSHA256.lowercased() != expectedSHA256.lowercased() {
            return "Refusing to upgrade \(token): Homebrew cask SHA-256 changed since analysis."
        }
        return nil
    }

    /// For unpinned (`:no_check`) casks, confirm that Homebrew's on-disk cache
    /// file still matches the SHA-256 of the private copy that passed analysis.
    /// Returns `nil` when verified, or a plain-language reason to abort.
    public static func verifyUnpinnedCacheFile(
        token: String,
        cacheFile: URL?,
        analyzedSHA256: String?
    ) -> String? {
        guard let analyzedSHA256, isPinnedSHA256(analyzedSHA256) else {
            return "Refusing to upgrade unpinned cask \(token): analyzed archive SHA-256 is unavailable."
        }
        guard let cacheFile else {
            return "Refusing to upgrade unpinned cask \(token): couldn't locate Homebrew's cached download."
        }
        guard let actualSHA256 = try? ProvenanceReader.sha256(of: cacheFile) else {
            return "Refusing to upgrade unpinned cask \(token): cached download is missing or unreadable before install."
        }
        if actualSHA256.lowercased() != analyzedSHA256.lowercased() {
            return "Refusing to upgrade unpinned cask \(token): cached download changed since analysis."
        }
        return nil
    }

    public enum UpgradeError: Error, LocalizedError {
        case brewNotFound
        case launchFailed(String)

        public var errorDescription: String? {
            switch self {
            case .brewNotFound:        return "Homebrew (`brew`) not found."
            case .launchFailed(let m): return "Couldn't run brew upgrade: \(m)"
            }
        }
    }

    public struct RunOutcome: Sendable, Equatable {
        /// Exit code when exited normally, or signal number when terminated by signal.
        public let status: Int32
        /// Non-nil when the child died from an uncaught signal (e.g. `SIGINT` / `SIGTERM`).
        public let uncaughtSignal: Int32?

        public init(status: Int32, uncaughtSignal: Int32?) {
            self.status = status
            self.uncaughtSignal = uncaughtSignal
        }
    }

    /// Run `brew upgrade` for `casks`, letting brew write to the given handles
    /// (the terminal normally; stderr when stdout has to stay machine-readable).
    /// stdin is inherited so a `.pkg` cask can still ask for an administrator
    /// password. Returns brew's exit status.
    ///
    /// Homebrew's auto-update is suppressed for this one call so brew installs
    /// the build that was just analyzed, not a newer one that may have landed
    /// in the tap meanwhile — the gate's verdict has to be about the build
    /// that ends up on disk.
    public static func run(casks: [String], greedy: Bool,
                           stdout: FileHandle = .standardOutput,
                           stderr: FileHandle = .standardError) throws -> Int32 {
        try runDetailed(casks: casks, greedy: greedy, stdout: stdout, stderr: stderr).status
    }

    /// Same as `run(...)`, plus foreground-tty handoff so `.pkg` `sudo` prompts
    /// and terminal Ctrl-C reach `brew` instead of hanging in a background
    /// process group, optional child PID lifecycle hooks, and signal awareness.
    public static func runDetailed(
        casks: [String],
        greedy: Bool,
        stdout: FileHandle = .standardOutput,
        stderr: FileHandle = .standardError,
        onStart: ((Int32) -> Void)? = nil,
        onExit: (() -> Void)? = nil
    ) throws -> RunOutcome {
        guard let brew = HomebrewCaskInventory.brewExecutable() else {
            throw UpgradeError.brewNotFound
        }
        return try runExecutable(
            brew,
            arguments: arguments(casks: casks, greedy: greedy),
            environmentOverrides: ["HOMEBREW_NO_AUTO_UPDATE": "1"],
            stdout: stdout,
            stderr: stderr,
            onStart: onStart,
            onExit: onExit
        )
    }

    /// Shared foreground-tty launcher (internal for PTY unit tests).
    static func runExecutable(
        _ executable: URL,
        arguments: [String],
        environmentOverrides: [String: String] = [:],
        stdout: FileHandle = .standardOutput,
        stderr: FileHandle = .standardError,
        onStart: ((Int32) -> Void)? = nil,
        onExit: (() -> Void)? = nil
    ) throws -> RunOutcome {
        let proc = Process()
        proc.executableURL = executable
        proc.arguments = arguments
        if !environmentOverrides.isEmpty {
            var env = ProcessInfo.processInfo.environment
            for (k, v) in environmentOverrides { env[k] = v }
            proc.environment = env
        }
        proc.standardOutput = stdout
        proc.standardError = stderr

        // Foundation `Process` places children in a new process group. When stdin
        // is our controlling terminal, hand foreground control to the child's
        // process group so `/dev/tty` prompts (e.g. `sudo` for `.pkg` casks) and
        // terminal Ctrl-C reach the child instead of stopping it with SIGTTIN.
        let ownPGID = getpgrp()
        let manageTTY = isatty(STDIN_FILENO) != 0 && tcgetpgrp(STDIN_FILENO) == ownPGID
        let previousTTOU = manageTTY ? signal(SIGTTOU, SIG_IGN) : nil
        defer {
            if manageTTY {
                _ = tcsetpgrp(STDIN_FILENO, ownPGID)
                _ = signal(SIGTTOU, previousTTOU)
            }
        }

        do { try proc.run() } catch { throw UpgradeError.launchFailed(error.localizedDescription) }
        let pid = proc.processIdentifier
        if manageTTY {
            let childPGID = getpgid(pid)
            if childPGID > 0 {
                _ = tcsetpgrp(STDIN_FILENO, childPGID)
                // Wake the child if it already hit SIGTTIN in the window before tcsetpgrp.
                _ = kill(-childPGID, SIGCONT)
            }
        }
        onStart?(pid)
        defer { onExit?() }

        proc.waitUntilExit()
        let uncaught: Int32? = proc.terminationReason == .uncaughtSignal ? proc.terminationStatus : nil
        return RunOutcome(status: proc.terminationStatus, uncaughtSignal: uncaught)
    }
}
