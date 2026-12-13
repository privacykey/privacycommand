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
        CaskArtifactFetcher.isPinnedSHA256(value)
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

        /// Non-nil when the child exited due to a user/termination interrupt:
        /// either an uncaught `SIGINT`/`SIGTERM`/`SIGHUP`, or a normal exit
        /// following shell/Homebrew convention (`130` for `SIGINT`, `143` for
        /// `SIGTERM`, `129` for `SIGHUP`, e.g. `brew.rb` rescuing `Interrupt`).
        public var interruptSignal: Int32? {
            if let sig = uncaughtSignal, [SIGINT, SIGTERM, SIGHUP].contains(sig) {
                return sig
            }
            if uncaughtSignal == nil {
                switch status {
                case 128 + SIGINT:  return SIGINT
                case 128 + SIGTERM: return SIGTERM
                case 128 + SIGHUP:  return SIGHUP
                default: break
                }
            }
            return nil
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

    /// Same as `run(...)`, spawned in the caller's process group via
    /// `posix_spawn` so `.pkg` `sudo` prompts, terminal `Ctrl-C`, and `Ctrl-Z`
    /// job control work natively without background-group `SIGTTIN` hangs,
    /// with terminal mode save/restore and optional child PID hooks.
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

    /// Spawn `executable` in the caller's own process group (no
    /// `POSIX_SPAWN_SETPGROUP`) while resetting termination/job-control signal
    /// dispositions to default so the child receives terminal `SIGINT`/`SIGTSTP`
    /// even when the parent installed `DispatchSourceSignal` handlers.
    static func runExecutable(
        _ executable: URL,
        arguments: [String],
        environmentOverrides: [String: String] = [:],
        stdout: FileHandle = .standardOutput,
        stderr: FileHandle = .standardError,
        onStart: ((Int32) -> Void)? = nil,
        onExit: (() -> Void)? = nil
    ) throws -> RunOutcome {
        // Save terminal modes so echo/canonical settings are restored if a
        // child (`sudo` during a `.pkg` cask install) dies mid-prompt.
        var savedTermios = termios()
        let hasSavedTermios = isatty(STDIN_FILENO) != 0 && tcgetattr(STDIN_FILENO, &savedTermios) == 0
        defer {
            if hasSavedTermios {
                let prevTTOU = signal(SIGTTOU, SIG_IGN)
                var restore = savedTermios
                _ = tcsetattr(STDIN_FILENO, TCSANOW, &restore)
                _ = signal(SIGTTOU, prevTTOU)
            }
        }

        var fileActions: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&fileActions)
        defer { posix_spawn_file_actions_destroy(&fileActions) }
        if stdout.fileDescriptor != STDOUT_FILENO {
            posix_spawn_file_actions_adddup2(&fileActions, stdout.fileDescriptor, STDOUT_FILENO)
        }
        if stderr.fileDescriptor != STDERR_FILENO {
            posix_spawn_file_actions_adddup2(&fileActions, stderr.fileDescriptor, STDERR_FILENO)
        }

        var attr: posix_spawnattr_t?
        posix_spawnattr_init(&attr)
        defer { posix_spawnattr_destroy(&attr) }
        var sigdef = sigset_t()
        sigemptyset(&sigdef)
        for sig in [SIGINT, SIGTERM, SIGHUP, SIGTSTP, SIGTTIN, SIGTTOU] {
            sigaddset(&sigdef, sig)
        }
        posix_spawnattr_setsigdefault(&attr, &sigdef)
        posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_SETSIGDEF))

        var env = ProcessInfo.processInfo.environment
        for (k, v) in environmentOverrides { env[k] = v }

        let argvStrings = [executable.path] + arguments
        var argv: [UnsafeMutablePointer<CChar>?] = argvStrings.map { strdup($0) }
        argv.append(nil)
        defer { for ptr in argv { free(ptr) } }

        let envStrings = env.map { "\($0.key)=\($0.value)" }
        var envp: [UnsafeMutablePointer<CChar>?] = envStrings.map { strdup($0) }
        envp.append(nil)
        defer { for ptr in envp { free(ptr) } }

        var pid: pid_t = 0
        let spawnErr = posix_spawn(&pid, executable.path, &fileActions, &attr, &argv, &envp)
        guard spawnErr == 0 else {
            throw UpgradeError.launchFailed(String(cString: strerror(spawnErr)))
        }

        onStart?(pid)
        defer { onExit?() }

        var rawStatus: Int32 = 0
        while true {
            let waited = waitpid(pid, &rawStatus, 0)
            if waited == pid { break }
            if waited == -1 && errno == EINTR { continue }
            throw UpgradeError.launchFailed("waitpid failed: \(String(cString: strerror(errno)))")
        }

        let termSignal = rawStatus & 0x7f
        if termSignal == 0 {
            let exitCode = (rawStatus >> 8) & 0xff
            return RunOutcome(status: exitCode, uncaughtSignal: nil)
        }
        return RunOutcome(status: termSignal, uncaughtSignal: termSignal)
    }
}
