import Foundation

/// Discovers the set of apps worth previewing before an update, and resolves
/// each to an on-disk `.app` bundle the static analyzer can read.
///
/// Two sources:
///  - **Outdated Homebrew casks** (default): the apps a `brew upgrade` would
///    replace. We query `brew outdated --cask --json=v2` for the list and
///    `brew info --cask --json=v2 <tokens…>` to resolve each cask's installed
///    `.app` path.
///  - **Installed apps** (`--all-apps`): every top-level `.app` in the given
///    directories (defaults to `/Applications` and `~/Applications`).
///
/// JSON handling is split into pure `static` functions so it can be unit-tested
/// without Homebrew installed; only `outdatedCaskTargets()` shells out to `brew`.
public struct HomebrewCaskInventory: Sendable {

    public init() {}

    // MARK: - Models

    /// One app to preview, plus where it came from.
    public struct PreviewTarget: Sendable, Hashable {
        public let displayName: String
        public let bundleURL: URL
        public let source: Source
        /// Expected digest supplied by this cask for the incoming archive, when available.
        public let declaredSHA256: String?
        /// For casks that install via a `.pkg`: the package's path inside the
        /// downloaded artifact (the cask's `pkg` stanza), so `--fetch` can
        /// expand it to reach the incoming app.
        public let incomingPkgPath: String?

        public init(displayName: String, bundleURL: URL, source: Source, incomingPkgPath: String? = nil, declaredSHA256: String? = nil) {
            self.declaredSHA256 = declaredSHA256
            self.displayName = displayName
            self.bundleURL = bundleURL
            self.source = source
            self.incomingPkgPath = incomingPkgPath
        }

        public enum Source: Sendable, Hashable {
            /// Installed via Homebrew Cask and currently outdated.
            case brewCask(token: String, installed: String?, available: String?)
            /// A plain installed app discovered by scanning a directory.
            case installedApp
        }
    }

    /// One entry from `brew outdated --cask --json=v2`.
    public struct OutdatedCask: Sendable, Hashable {
        public let token: String
        public let installedVersion: String?
        public let availableVersion: String?

        public init(token: String, installedVersion: String?, availableVersion: String?) {
            self.token = token
            self.installedVersion = installedVersion
            self.availableVersion = availableVersion
        }
    }

    /// An outdated cask that `brew upgrade` would touch but preview can't
    /// analyze (it installs no app, or the app can't be found), with why.
    public struct SkippedCask: Sendable, Hashable {
        public let token: String
        public let installedVersion: String?
        public let availableVersion: String?
        public let reason: String
        /// True when Homebrew reported the cask as outdated but its metadata
        /// could not be fetched or its expected app bundle could not be found,
        /// so `--max-risk` must hold it rather than treating it as a non-app skip.
        public let discoveryFailed: Bool

        public init(token: String, installedVersion: String?, availableVersion: String?,
                    reason: String, discoveryFailed: Bool = false) {
            self.token = token
            self.installedVersion = installedVersion
            self.availableVersion = availableVersion
            self.reason = reason
            self.discoveryFailed = discoveryFailed
        }
    }

    /// The version and declared checksum currently published by Homebrew for a
    /// cask, used to verify nothing changed between analysis and `brew upgrade`.
    public struct CaskIdentity: Sendable, Equatable {
        public let version: String?
        public let sha256: String?

        public init(version: String?, sha256: String?) {
            self.version = version
            self.sha256 = sha256
        }
    }

    /// Everything a `brew upgrade` would touch, split into what preview can
    /// analyze and what it can't — so the preview never silently covers less
    /// than the upgrade does.
    public struct OutdatedScan: Sendable {
        /// Outdated casks resolved to an installed `.app`.
        public let targets: [PreviewTarget]
        /// Outdated casks with no analyzable app, each with a reason.
        public let skipped: [SkippedCask]
        /// Outdated formulae (command-line packages). `brew upgrade` updates
        /// these too, but preview only analyzes apps.
        public let outdatedFormulae: [String]
        /// Casks only `brew upgrade --greedy` would update (self-updating or
        /// `version :latest`). Empty when the scan was already greedy.
        public let greedyOnlyCasks: [String]

        public init(targets: [PreviewTarget], skipped: [SkippedCask],
                    outdatedFormulae: [String], greedyOnlyCasks: [String]) {
            self.targets = targets
            self.skipped = skipped
            self.outdatedFormulae = outdatedFormulae
            self.greedyOnlyCasks = greedyOnlyCasks
        }
    }

    /// How a cask installs, read from its `brew info` artifacts.
    public enum CaskInstall: Sendable, Hashable {
        /// An `app` artifact, at this install path.
        case app(URL)
        /// A `suite` artifact: a folder of apps at this install path.
        case suite(URL)
        /// A `.pkg` installer: the receipt-id patterns from its `uninstall
        /// pkgutil:` stanza, the package's path inside the download, and the
        /// cask's display names (used to pick the main app among several).
        case pkg(receipts: [String], pkgPath: String?, names: [String])
        /// Anything else (command-line `binary`, `font`, `prefpane`, …).
        case other(kinds: [String])
    }

    public enum InventoryError: Error, LocalizedError {
        case brewNotFound
        case malformedOutdatedJSON(String)

        public var errorDescription: String? {
            switch self {
            case .brewNotFound:
                return "Homebrew (`brew`) not found under /opt/homebrew, /usr/local, or $HOMEBREW_PREFIX. Install Homebrew, or use `--all-apps` to preview installed apps directly."
            case .malformedOutdatedJSON(let detail):
                return "Couldn't parse `brew outdated --json=v2`: \(detail)."
            }
        }
    }

    // MARK: - Pure parsers (no brew required — unit-testable)

    /// Parse `brew outdated --cask --json=v2`. Pinned casks are skipped: a
    /// `brew upgrade` won't touch them, so they don't belong in the preview.
    /// Rejects malformed top-level payloads or entries lacking a string `name`
    /// so unusable `brew` output cannot masquerade as an up-to-date fleet.
    public static func parseOutdated(_ json: Data) throws -> [OutdatedCask] {
        guard let root = try JSONSerialization.jsonObject(with: json) as? [String: Any] else {
            throw InventoryError.malformedOutdatedJSON("expected a JSON object")
        }
        guard let rawCasks = root["casks"] as? [Any] else {
            throw InventoryError.malformedOutdatedJSON("missing or invalid `casks` array")
        }
        var out: [OutdatedCask] = []
        out.reserveCapacity(rawCasks.count)
        for item in rawCasks {
            guard let entry = item as? [String: Any],
                  let token = entry["name"] as? String,
                  !token.isEmpty else {
                throw InventoryError.malformedOutdatedJSON("cask entry is missing a valid `name`")
            }
            if entry["pinned"] as? Bool == true { continue }
            let installed = (entry["installed_versions"] as? [String])?.first
            let available = entry["current_version"] as? String
            out.append(OutdatedCask(token: token,
                                    installedVersion: installed,
                                    availableVersion: available))
        }
        return out
    }

    /// Parse the outdated **formulae** from `brew outdated --json=v2` (pinned
    /// ones skipped, as for casks).
    public static func parseOutdatedFormulae(_ json: Data) -> [String] {
        let root = (try? JSONSerialization.jsonObject(with: json)) as? [String: Any] ?? [:]
        let formulae = root["formulae"] as? [[String: Any]] ?? []
        return formulae.compactMap { entry in
            if entry["pinned"] as? Bool == true { return nil }
            return entry["name"] as? String
        }
    }

    /// Parse `brew info --cask --json=v2 <tokens…>` into `token → installed .app URL`.
    /// Uses the `app` artifact's `target` (the exact install path) when present,
    /// otherwise falls back to `<appDir>/<App name>`.
    public static func parseAppTargets(
        _ json: Data,
        appDir: URL = URL(fileURLWithPath: "/Applications")
    ) -> [String: URL] {
        parseInstallKinds(json, appDir: appDir).compactMapValues {
            if case .app(let url) = $0 { return url }
            return nil
        }
    }

    /// Parse `brew info --cask --json=v2 <tokens…>` into `token → (version, sha256)`.
    public static func parseCaskIdentities(_ json: Data) -> [String: CaskIdentity] {
        let root = (try? JSONSerialization.jsonObject(with: json)) as? [String: Any] ?? [:]
        let casks = root["casks"] as? [[String: Any]] ?? []
        var out: [String: CaskIdentity] = [:]
        for cask in casks {
            guard let token = cask["token"] as? String else { continue }
            out[token] = CaskIdentity(
                version: cask["version"] as? String,
                sha256: cask["sha256"] as? String)
        }
        return out
    }

    /// Re-query `brew info --cask --json=v2 <token>` without updating taps, so
    /// `upgrade --max-risk` can confirm the cask version and checksum haven't
    /// shifted since the build was analyzed.
    public static func currentCaskIdentity(token: String, timeout: TimeInterval = 30) throws -> CaskIdentity? {
        guard let brew = brewExecutable() else { throw InventoryError.brewNotFound }
        let data = try runChecked(
            brew,
            ["info", "--cask", "--json=v2", token],
            timeout: timeout,
            environmentOverrides: ["HOMEBREW_NO_AUTO_UPDATE": "1"])
        return parseCaskIdentities(data)[token]
    }

    /// Parse `brew info --cask --json=v2 <tokens…>` into `token → how it installs`.
    /// An `app` artifact wins over everything else, then `suite`, then `pkg`;
    /// a cask with none of those is `.other` with its artifact kinds.
    public static func parseInstallKinds(
        _ json: Data,
        appDir: URL = URL(fileURLWithPath: "/Applications")
    ) -> [String: CaskInstall] {
        let root = (try? JSONSerialization.jsonObject(with: json)) as? [String: Any] ?? [:]
        let casks = root["casks"] as? [[String: Any]] ?? []
        var out: [String: CaskInstall] = [:]
        for cask in casks {
            guard let token = cask["token"] as? String,
                  let artifacts = cask["artifacts"] as? [[String: Any]] else { continue }

            // e.g. {"app": ["Firefox.app"], "target": "/Applications/Firefox.app"}.
            // `target` is the exact install path; otherwise `<appDir>/<name>`.
            func installPath(_ key: String) -> URL? {
                guard let artifact = artifacts.first(where: { $0[key] is [Any] }),
                      let first = (artifact[key] as? [Any])?.first else { return nil }
                if let target = artifact["target"] as? String, !target.isEmpty {
                    return URL(fileURLWithPath: (target as NSString).expandingTildeInPath)
                }
                return (first as? String).map { appDir.appendingPathComponent($0) }
            }

            // An opaque `installer` stanza runs code we cannot statically audit,
            // even when paired with an `app`, `suite`, or `pkg` artifact.
            if artifacts.contains(where: { $0["installer"] != nil }) {
                let kinds = artifacts.flatMap(\.keys).filter { !ignoredArtifactKeys(contains: $0) }
                out[token] = .other(kinds: Array(Set(kinds)).sorted())
            } else if let app = installPath("app") {
                out[token] = .app(app)
            } else if let suite = installPath("suite") {
                out[token] = .suite(suite)
            } else if let pkg = artifacts.first(where: { $0["pkg"] is [Any] }) {
                // {"uninstall": [{"pkgutil": "org.x.*" | ["a", "b"], …}]}
                let receipts = artifacts
                    .compactMap { $0["uninstall"] as? [[String: Any]] }
                    .flatMap { $0 }
                    .flatMap { directive -> [String] in
                        if let one = directive["pkgutil"] as? String { return [one] }
                        return directive["pkgutil"] as? [String] ?? []
                    }
                out[token] = .pkg(receipts: receipts,
                                  pkgPath: (pkg["pkg"] as? [Any])?.first as? String,
                                  names: cask["name"] as? [String] ?? [])
            } else {
                let kinds = artifacts.flatMap(\.keys).filter { !ignoredArtifactKeys(contains: $0) }
                out[token] = .other(kinds: Array(Set(kinds)).sorted())
            }
        }
        return out
    }

    /// Artifact keys that describe housekeeping, not what the cask installs.
    private static func ignoredArtifactKeys(contains key: String) -> Bool {
        ["target", "uninstall", "zap", "preflight", "postflight", "manpage"].contains(key)
            || key.hasPrefix("uninstall_")
            || key.hasPrefix("generate_completions")
            || key.hasSuffix("_completion")
    }

    /// Plain-language reason a cask of these artifact kinds isn't previewed.
    public static func skipReason(forKinds kinds: [String]) -> String {
        let names: [String: String] = [
            "binary": "a command-line tool",
            "font": "fonts",
            "prefpane": "a System Settings pane",
            "qlplugin": "a Quick Look plug-in",
            "screen_saver": "a screen saver",
            "service": "a Services menu item",
            "artifact": "files",
        ]
        if kinds.contains("installer") {
            return "runs its own installer, so the app it installs can't be located"
        }
        let described = kinds.map { names[$0] ?? $0.replacingOccurrences(of: "_", with: " ") }
        guard !described.isEmpty else { return "installs no app" }
        return "installs \(described.joined(separator: " and ")), not an app"
    }

    /// Top-level `.app` bundles in `pkgutil --files <id>` output — e.g.
    /// `GPG Keychain.app` from `GPG Keychain.app/Contents/…`. Paths are
    /// relative to the receipt's install location; nested apps are ignored.
    public static func topLevelAppPaths(pkgutilFiles: String) -> [String] {
        var seen = Set<String>()
        var out: [String] = []
        for line in pkgutilFiles.split(whereSeparator: \.isNewline) {
            let parts = line.split(separator: "/", omittingEmptySubsequences: true)
            guard let idx = parts.firstIndex(where: { $0.hasSuffix(".app") }) else { continue }
            let path = parts[...idx].joined(separator: "/")
            if seen.insert(path).inserted { out.append(path) }
        }
        return out
    }

    /// The main app among a `.pkg` cask's installed apps: one named like the
    /// cask, else one at the top of an Applications folder, else the first —
    /// never an uninstaller when there's an alternative.
    public static func choosePrimaryApp(_ candidates: [URL], names: [String], token: String) -> URL? {
        func norm(_ s: String) -> String { s.lowercased().filter { $0.isLetter || $0.isNumber } }
        let wanted = Set((names + [token]).map(norm).filter { !$0.isEmpty })
        let usable = candidates.filter { !norm($0.lastPathComponent).contains("uninstall") }
        let pool = usable.isEmpty ? candidates : usable

        func score(_ url: URL) -> Int {
            let name = norm(url.deletingPathExtension().lastPathComponent)
            if wanted.contains(name) { return 3 }
            if wanted.contains(where: { name.contains($0) || $0.contains(name) }) { return 2 }
            return url.deletingLastPathComponent().lastPathComponent == "Applications" ? 1 : 0
        }
        // Stable: ties keep candidate order.
        return pool.enumerated().max { a, b in
            let sa = score(a.element), sb = score(b.element)
            return sa != sb ? sa < sb : a.offset > b.offset
        }?.element
    }

    // MARK: - Discovery

    /// Everything `brew upgrade` (or `brew upgrade --greedy`) would touch:
    /// outdated casks resolved to installed `.app` bundles, the casks that
    /// can't be (with a reason), and the outdated formulae. When not `greedy`,
    /// also lists the casks only a greedy upgrade would add. Throws
    /// `.brewNotFound` if `brew` isn't installed.
    ///
    /// `progress` receives a plain-language label as each step starts — the
    /// first can take a while, because `brew outdated` refreshes Homebrew's
    /// package index when it's stale.
    public func outdatedScan(
        greedy: Bool = false,
        appDir: URL = URL(fileURLWithPath: "/Applications"),
        progress: ((String) -> Void)? = nil
    ) throws -> OutdatedScan {
        guard let brew = Self.brewExecutable() else { throw InventoryError.brewNotFound }

        // One call covers casks and formulae, matching what `brew upgrade` sees.
        // Give cold Homebrew index refreshes a generous 300s budget.
        progress?("Asking Homebrew what's outdated (it may refresh its package index first)")
        let outdatedJSON = try Self.runChecked(
            brew,
            ["outdated", "--json=v2"] + (greedy ? ["--greedy"] : []),
            timeout: 300)
        let outdated = try Self.parseOutdated(outdatedJSON)
        let formulae = Self.parseOutdatedFormulae(outdatedJSON)

        if outdated.isEmpty {
            var greedyOnly: [String] = []
            if !greedy { progress?("Checking for casks that only update with --greedy") }
            if !greedy, let greedyJSON = try? Self.run(
                brew, ["outdated", "--cask", "--greedy", "--json=v2"],
                environmentOverrides: ["HOMEBREW_NO_AUTO_UPDATE": "1"]),
               let all = try? Self.parseOutdated(greedyJSON) {
                greedyOnly = all.map(\.token)
            }
            return OutdatedScan(targets: [], skipped: [], outdatedFormulae: formulae, greedyOnlyCasks: greedyOnly)
        }

        // Run the `--greedy` probe and the batched `brew info` concurrently so
        // they don't pay two sequential Ruby/Homebrew startup costs.
        progress?("Finding the installed apps for \(outdated.count) outdated cask\(outdated.count == 1 ? "" : "s")")
        final class BrewBox: @unchecked Sendable {
            let lock = NSLock()
            var greedyOnly: [String] = []
            var infoJSON = Data()
            var infoError: Error?
        }
        let brewBox = BrewBox()
        let tokens = outdated.map(\.token)
        let regularTokens = Set(tokens)
        let brewGroup = DispatchGroup()
        let brewQueue = DispatchQueue(label: "privacycommand.brew.inventory", qos: .userInitiated, attributes: .concurrent)
        if !greedy {
            brewGroup.enter()
            brewQueue.async {
                defer { brewGroup.leave() }
                if let greedyJSON = try? Self.run(
                    brew, ["outdated", "--cask", "--greedy", "--json=v2"],
                    environmentOverrides: ["HOMEBREW_NO_AUTO_UPDATE": "1"]),
                   let all = try? Self.parseOutdated(greedyJSON) {
                    let filtered = all.map(\.token).filter { !regularTokens.contains($0) }
                    brewBox.lock.withLock { brewBox.greedyOnly = filtered }
                }
            }
        }
        brewGroup.enter()
        brewQueue.async {
            defer { brewGroup.leave() }
            do {
                let data = try Self.run(
                    brew, ["info", "--cask", "--json=v2"] + tokens,
                    environmentOverrides: ["HOMEBREW_NO_AUTO_UPDATE": "1"])
                brewBox.lock.withLock { brewBox.infoJSON = data }
            } catch {
                brewBox.lock.withLock { brewBox.infoError = error }
            }
        }
        brewGroup.wait()

        if let infoError = brewBox.infoError {
            throw infoError
        }

        let greedyOnly = brewBox.greedyOnly
        let infoJSON = brewBox.infoJSON
        let installs = Self.parseInstallKinds(infoJSON, appDir: appDir)
        let info = (try? JSONSerialization.jsonObject(with: infoJSON)) as? [String: Any]
        var digests = [String: String]()
        for item in info?["casks"] as? [[String: Any]] ?? [] {
            if let token = item["token"] as? String, let digest = item["sha256"] as? String {
                digests[token] = digest
            }
        }

        var targets: [PreviewTarget] = []
        var skipped: [SkippedCask] = []
        for cask in outdated {
            let source = PreviewTarget.Source.brewCask(
                token: cask.token, installed: cask.installedVersion, available: cask.availableVersion)
            switch Self.resolveInstalledApp(installs[cask.token], token: cask.token) {
            case .success(let found):
                targets.append(PreviewTarget(
                    displayName: found.app.deletingPathExtension().lastPathComponent,
                    bundleURL: found.app, source: source, incomingPkgPath: found.pkgPath,
                    declaredSHA256: digests[cask.token]))
            case .failure(let why):
                skipped.append(SkippedCask(token: cask.token, installedVersion: cask.installedVersion,
                                           availableVersion: cask.availableVersion, reason: why.reason,
                                           discoveryFailed: why.discoveryFailed))
            }
        }
        return OutdatedScan(targets: targets, skipped: skipped,
                            outdatedFormulae: formulae, greedyOnlyCasks: greedyOnly)
    }

    struct ResolvedApp { let app: URL; let pkgPath: String? }
    struct Unresolved: Error { let reason: String; let discoveryFailed: Bool }

    /// Find the installed `.app` for one cask, or say why there isn't one.
    static func resolveInstalledApp(_ install: CaskInstall?, token: String)
        -> Result<ResolvedApp, Unresolved> {
        let fm = FileManager.default
        switch install {
        case .none:
            return .failure(Unresolved(reason: "brew info returned nothing for it", discoveryFailed: true))
        case .app(let url):
            guard fm.fileExists(atPath: url.path) else {
                return .failure(Unresolved(reason: "its app isn't at \(url.path) (moved or deleted?)", discoveryFailed: true))
            }
            return .success(ResolvedApp(app: url, pkgPath: nil))
        case .suite(let dir):
            guard let app = DMGMounter.firstAppBundle(in: dir) else {
                return .failure(Unresolved(reason: "no app found in its suite folder \(dir.path)", discoveryFailed: true))
            }
            return .success(ResolvedApp(app: app, pkgPath: nil))
        case .pkg(let receipts, let pkgPath, let names):
            let candidates = installedApps(forReceipts: receipts)
            guard let app = choosePrimaryApp(candidates, names: names, token: token) else {
                return .failure(Unresolved(reason: "installs with a .pkg, and none of its installed apps were found", discoveryFailed: true))
            }
            return .success(ResolvedApp(app: app, pkgPath: pkgPath))
        case .other(let kinds):
            return .failure(Unresolved(
                reason: skipReason(forKinds: kinds),
                discoveryFailed: kinds.contains("installer")))
        }
    }

    /// Installed `.app` bundles recorded by the package receipts matching
    /// `patterns` (the cask's `uninstall pkgutil:` ids, which brew treats as
    /// regular expressions — as does `pkgutil --pkgs=`). A receipt's path is
    /// tried first; installers that stage in a temp dir and move the app later
    /// are caught by looking for the same bundle name in the Applications folders.
    static func installedApps(forReceipts patterns: [String]) -> [URL] {
        let pkgutil = URL(fileURLWithPath: "/usr/sbin/pkgutil")
        let fm = FileManager.default
        func text(_ args: [String]) -> String {
            String(data: (try? run(pkgutil, args)) ?? Data(), encoding: .utf8) ?? ""
        }

        var ids: [String] = []
        for pattern in patterns {
            for id in text(["--pkgs=\(pattern)"]).split(whereSeparator: \.isNewline).map(String.init)
            where !ids.contains(id) {
                ids.append(id)
            }
        }

        var apps: [URL] = []
        for id in ids {
            var base = URL(fileURLWithPath: "/")
            if let plist = try? PropertyListSerialization.propertyList(
                   from: Data(text(["--pkg-info-plist", id]).utf8), format: nil) as? [String: Any] {
                base = URL(fileURLWithPath: plist["volume"] as? String ?? "/")
                    .appendingPathComponent(plist["install-location"] as? String ?? "")
            }
            for rel in topLevelAppPaths(pkgutilFiles: text(["--files", id])) {
                let recorded = base.appendingPathComponent(rel)
                let name = recorded.lastPathComponent
                let found = ([recorded] + defaultAppDirectories().map { $0.appendingPathComponent(name) })
                    .first { fm.fileExists(atPath: $0.path) }
                if let found, !apps.contains(found) { apps.append(found) }
            }
        }
        return apps
    }

    /// Every top-level `.app` in the given directories, de-duplicated by
    /// resolved path and sorted by name.
    public static func installedApps(in dirs: [URL]) -> [PreviewTarget] {
        let fm = FileManager.default
        var targets: [PreviewTarget] = []
        var seen = Set<String>()
        for dir in dirs {
            let entries = (try? fm.contentsOfDirectory(
                at: dir, includingPropertiesForKeys: nil, options: [.skipsHiddenFiles])) ?? []
            for url in entries where url.pathExtension == "app" {
                guard seen.insert(url.standardizedFileURL.path).inserted else { continue }
                targets.append(PreviewTarget(
                    displayName: url.deletingPathExtension().lastPathComponent,
                    bundleURL: url,
                    source: .installedApp))
            }
        }
        return targets.sorted { $0.displayName.lowercased() < $1.displayName.lowercased() }
    }

    /// `/Applications` plus the per-user `~/Applications`.
    public static func defaultAppDirectories() -> [URL] {
        [URL(fileURLWithPath: "/Applications"),
         FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Applications")]
    }

    // MARK: - brew plumbing

    /// Locate the `brew` binary, honouring `$HOMEBREW_PREFIX` and the two
    /// standard prefixes (Apple Silicon / Intel) — same convention as
    /// `HomebrewDetector`'s Caskroom lookup.
    static func brewExecutable() -> URL? {
        let fm = FileManager.default
        var candidates: [String] = []
        if let prefix = ProcessInfo.processInfo.environment["HOMEBREW_PREFIX"], !prefix.isEmpty {
            candidates.append(prefix + "/bin/brew")
        }
        candidates.append("/opt/homebrew/bin/brew")
        candidates.append("/usr/local/bin/brew")
        return candidates.first { fm.isExecutableFile(atPath: $0) }.map { URL(fileURLWithPath: $0) }
    }

    /// Run `brew` and return its stdout. stderr is discarded (brew prints
    /// progress/warnings there that would only muddy the JSON). Best-effort:
    /// a non-zero exit is NOT an error here — callers that need the data even
    /// when brew grumbles (the `outdated`/`info` JSON parsers) use this.
    static func run(_ executable: URL, _ args: [String], timeout: TimeInterval = 120,
                    environmentOverrides: [String: String] = [:]) throws -> Data {
        let proc = Process()
        proc.executableURL = executable
        proc.arguments = args
        if !environmentOverrides.isEmpty {
            var env = ProcessInfo.processInfo.environment
            for (k, v) in environmentOverrides { env[k] = v }
            proc.environment = env
        }
        let stdout = Pipe()
        proc.standardOutput = stdout
        proc.standardError = FileHandle.nullDevice
        let exited = DispatchSemaphore(value: 0)
        proc.terminationHandler = { _ in exited.signal() }
        try proc.run()
        let outReader = ProcessRunner.PipeReader(stdout, label: "privacycommand.brew.stdout")
        if exited.wait(timeout: .now() + timeout) == .timedOut {
            if proc.isRunning {
                proc.terminate()
                if exited.wait(timeout: .now() + .milliseconds(200)) == .timedOut, proc.isRunning {
                    kill(proc.processIdentifier, SIGKILL)
                }
                proc.waitUntilExit()
            }
            outReader.cancel()
            throw RunError.timedOut(seconds: timeout)
        }
        let finished = outReader.finish(timeout: 2)
        guard finished.completed else {
            throw RunError.timedOut(seconds: timeout)
        }
        return finished.data
    }

    /// Lightweight thread-safe cancellation flag shared with long-running
    /// synchronous download subprocesses (`brew fetch`).
    public final class CancelFlag: @unchecked Sendable {
        private let lock = NSLock()
        private var cancelled = false

        public init() {}

        public var isCancelled: Bool {
            lock.withLock { cancelled }
        }

        public func cancel() {
            lock.withLock { cancelled = true }
        }
    }

    public enum RunError: LocalizedError {
        case launchFailed(String)
        case nonzeroExit(code: Int32, stderr: String)
        case timedOut(seconds: TimeInterval)
        case cancelled

        public var errorDescription: String? {
            switch self {
            case .launchFailed(let m):     return "Couldn't run brew: \(m)"
            case .nonzeroExit(_, let e):   return e.isEmpty ? "brew exited with an error." : e
            case .timedOut(let s):         return "brew timed out after \(Int(s))s."
            case .cancelled:               return "brew command cancelled."
            }
        }
    }

    /// Run `brew`, draining both pipes off-thread (so large output can't fill a
    /// pipe buffer and deadlock), enforcing a wall-clock `timeout`, and throwing
    /// on a non-zero exit — carrying brew's stderr. Use for commands whose
    /// failure must be surfaced (notably `brew fetch`).
    static func runChecked(_ executable: URL, _ args: [String], timeout: TimeInterval,
                           environmentOverrides: [String: String] = [:]) throws -> Data {
        let proc = Process()
        proc.executableURL = executable
        proc.arguments = args
        if !environmentOverrides.isEmpty {
            var env = ProcessInfo.processInfo.environment
            for (k, v) in environmentOverrides { env[k] = v }
            proc.environment = env
        }
        let outPipe = Pipe(), errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe

        // Register terminationHandler BEFORE proc.run() so a fast exit can never
        // race ahead of registration and masquerade as a timeout.
        let exited = DispatchSemaphore(value: 0)
        proc.terminationHandler = { _ in exited.signal() }
        do { try proc.run() } catch { throw RunError.launchFailed(error.localizedDescription) }
        let childPID = proc.processIdentifier
        FetchCleanupRegistry.shared.registerProcess(childPID)
        defer { FetchCleanupRegistry.shared.unregisterProcess(childPID) }

        // Drain both pipes concurrently on dedicated private serial queues so
        // neither buffer can fill and wedge the child.
        let outReader = ProcessRunner.PipeReader(outPipe, label: "privacycommand.brew.checked.stdout")
        let errReader = ProcessRunner.PipeReader(errPipe, label: "privacycommand.brew.checked.stderr")

        // Wall-clock watchdog: terminate a wedged brew so the CLI can't hang.
        if exited.wait(timeout: .now() + timeout) == .timedOut {
            proc.terminate()
            if exited.wait(timeout: .now() + .milliseconds(200)) == .timedOut, proc.isRunning {
                kill(proc.processIdentifier, SIGKILL)
            }
            proc.waitUntilExit()
            outReader.cancel()
            errReader.cancel()
            throw RunError.timedOut(seconds: timeout)
        }

        let outData = outReader.finish(timeout: 2).data
        let errData = errReader.finish(timeout: 2).data
        guard proc.terminationStatus == 0 else {
            let msg = String(decoding: errData, as: UTF8.self)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            throw RunError.nonzeroExit(code: proc.terminationStatus, stderr: msg)
        }
        return outData
    }

    /// Run `brew` (typically `brew fetch`) with a stall-based watchdog instead
    /// of a tight fixed wall-clock cap: while `progressProbe()` continues to
    /// change (bytes arriving on disk), the download is allowed to continue up
    /// to `maxWallTimeout`; if no progress occurs for `stallTimeout`, it is
    /// terminated cleanly.
    static func runCheckedWithStallTimeout(
        _ executable: URL,
        _ args: [String],
        stallTimeout: TimeInterval = 180,
        maxWallTimeout: TimeInterval = 3600,
        pollInterval: TimeInterval = 2,
        cancelFlag: CancelFlag? = nil,
        environmentOverrides: [String: String] = [:],
        progressProbe: @escaping @Sendable () -> Int64
    ) throws -> Data {
        if cancelFlag?.isCancelled == true {
            throw RunError.cancelled
        }
        let proc = Process()
        proc.executableURL = executable
        proc.arguments = args
        if !environmentOverrides.isEmpty {
            var env = ProcessInfo.processInfo.environment
            for (k, v) in environmentOverrides { env[k] = v }
            proc.environment = env
        }
        let outPipe = Pipe(), errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe

        let exited = DispatchSemaphore(value: 0)
        proc.terminationHandler = { _ in exited.signal() }
        do { try proc.run() } catch { throw RunError.launchFailed(error.localizedDescription) }
        let childPID = proc.processIdentifier
        FetchCleanupRegistry.shared.registerProcess(childPID)
        defer { FetchCleanupRegistry.shared.unregisterProcess(childPID) }

        let outReader = ProcessRunner.PipeReader(outPipe, label: "privacycommand.brew.stall.stdout")
        let errReader = ProcessRunner.PipeReader(errPipe, label: "privacycommand.brew.stall.stderr")

        let startedAt = Date()
        var lastProgressAt = startedAt
        var lastProbeAt = startedAt
        var lastProbe = progressProbe()
        let probeStep = max(0.05, pollInterval)
        let waitStep = min(probeStep, 0.2)
        var timedOutSeconds: TimeInterval?
        var wasCancelled = false

        while exited.wait(timeout: .now() + waitStep) == .timedOut {
            if cancelFlag?.isCancelled == true {
                wasCancelled = true
                break
            }
            let now = Date()
            if now.timeIntervalSince(lastProbeAt) >= probeStep {
                lastProbeAt = now
                let current = progressProbe()
                if current != lastProbe {
                    lastProbe = current
                    lastProgressAt = now
                }
            }
            if now.timeIntervalSince(lastProgressAt) >= stallTimeout {
                timedOutSeconds = stallTimeout
                break
            }
            if now.timeIntervalSince(startedAt) >= maxWallTimeout {
                timedOutSeconds = maxWallTimeout
                break
            }
        }

        if wasCancelled || timedOutSeconds != nil {
            proc.terminate()
            if exited.wait(timeout: .now() + .milliseconds(200)) == .timedOut, proc.isRunning {
                kill(proc.processIdentifier, SIGKILL)
            }
            proc.waitUntilExit()
            outReader.cancel()
            errReader.cancel()
            if wasCancelled { throw RunError.cancelled }
            throw RunError.timedOut(seconds: timedOutSeconds ?? stallTimeout)
        }

        let outData = outReader.finish(timeout: 2).data
        let errData = errReader.finish(timeout: 2).data
        guard proc.terminationStatus == 0 else {
            let msg = String(decoding: errData, as: UTF8.self)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            throw RunError.nonzeroExit(code: proc.terminationStatus, stderr: msg)
        }
        return outData
    }
}
