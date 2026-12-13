import Foundation
import privacycommandCore
import privacycommandCLIKit

/// `privacycommand preview` — analyze the apps you're about to update and surface
/// anything noteworthy, *before* you run `brew upgrade`.
///
/// Default source is the set of outdated Homebrew casks (what `brew upgrade`
/// would replace); `--all-apps` previews everything installed instead. The
/// command is inform-only: it never runs `brew upgrade` and always exits 0 on
/// success. `privacycommand upgrade` is this command with `--fetch` on.
///
/// `--max-risk <limit>` turns either into a gate (`UpgradeGate`): each cask is
/// *cleared* when the judged build's risk is at or below the limit and *held
/// for review* otherwise, and the exit status says whether anything is held.
/// `upgrade --max-risk` goes one step further and runs `brew upgrade --cask`
/// for the cleared casks (asking about the held ones on a terminal).
enum PreviewCommand {

    static let help = """
    usage: privacycommand preview [options] [cask ...]

    Analyze the apps you're about to update and flag anything noteworthy.
    By default it checks the apps an outdated `brew upgrade` would touch.
    Pass one or more cask tokens to restrict to just those casks.

    options:
      --all-apps            preview every installed .app instead of brew casks
                            (scans /Applications and ~/Applications)
      --apps-dir <dir>      preview every .app in <dir> (implies --all-apps)
      --fetch               download each incoming cask, analyze it, and show
                            what the upgrade would change (brew-cask mode only)
      --greedy              also include casks only `brew upgrade --greedy`
                            updates (apps that normally update themselves)
      --max-risk <limit>    gate: mark a cask "cleared" when its risk is at or
                            below <limit> (low|medium|high|critical, or a score
                            0-100) and "held for review" otherwise; exit 3 if
                            anything is held. Judged on the incoming build with
                            --fetch, else on the installed one. Never runs brew.
      --min-tier <tier>     only show apps at risk tier >= low|medium|high|critical
      --only-noteworthy     hide apps with nothing noteworthy
      --no-color            disable coloured output (the NO_COLOR env var also works)
      --json                emit machine-readable JSON
      -h, --help            show this help

    Without --fetch, brew hasn't downloaded the new versions yet, so this
    analyzes the *installed* build — what each app already does. With --fetch it
    downloads each incoming cask, analyzes it, and diffs it against the installed
    build to show what the upgrade would change. Either way it never runs
    `brew upgrade`.

    Casks that install no app (command-line tools, fonts, …) are listed at the
    end with the reason, along with outdated formulae, so you can see everything
    `brew upgrade` will touch. `privacycommand upgrade` is `preview --fetch`,
    and with --max-risk it also applies the cleared upgrades.

    exit codes: 0 success (with --max-risk: nothing held) · 2 bad arguments
                · 3 (--max-risk) one or more casks are held for review, so
                `privacycommand preview --fetch --max-risk medium && brew upgrade`
                only upgrades when every app cleared
    """

    static let upgradeHelp = """
    usage: privacycommand upgrade [options] [cask ...]

    Show what `brew upgrade` would change in each app and, with --max-risk,
    apply the upgrades that clear a risk limit while holding the rest for you
    to review. Downloads each outdated cask's incoming build, analyzes it, and
    diffs it against the installed app. Pass one or more cask tokens to
    restrict to just those casks.

    options:
      --max-risk <limit>    upgrade a cask when its incoming build's risk is at
                            or below <limit> (low|medium|high|critical, or a
                            score 0-100); hold it for review otherwise. On a
                            terminal each held cask then asks "upgrade anyway?"
      --dry-run             with --max-risk: show what would be upgraded and
                            what would be held, but don't run brew
      --no-input            with --max-risk: never ask about held casks (they
                            stay held); implied when stdin isn't a terminal and
                            with --json
      --greedy              also include casks only `brew upgrade --greedy`
                            updates (apps that normally update themselves)
      --min-tier <tier>     only show apps at risk tier >= low|medium|high|critical
                            (not with --max-risk, which judges every cask)
      --only-noteworthy     hide apps with nothing noteworthy (not with --max-risk)
      --no-color            disable coloured output (the NO_COLOR env var also works)
      --json                emit machine-readable JSON (brew's output goes to stderr)
      -h, --help            show this help

    Without --max-risk this is `privacycommand preview --fetch`: inform-only,
    never runs `brew upgrade`, exits 0. With --max-risk it runs
    `brew upgrade --cask <token>` for each cleared cask — with brew's auto-update
    off for that step, so it installs the build it just analyzed — and leaves
    the held ones alone. A cask whose incoming build couldn't be fetched or
    analyzed (including metadata failures, missing apps, or opaque `installer`
    stanzas) is always held. Before installing an unpinned (`:no_check` / `:latest`)
    cask, the cached download is re-hashed against the analyzed copy, though
    Homebrew may still re-download mutable upstream files during `brew upgrade`.
    Casks that install no app (command-line tools, fonts) and outdated formulae
    aren't analyzed and aren't upgraded; the footer lists them with the brew
    command to run yourself.

    exit codes: 0 everything cleared and upgraded · 1 a brew upgrade failed
                · 2 bad arguments · 3 one or more casks are held for review

    A daily `update` that only stops to ask about risky apps:
      alias update='privacycommand upgrade --max-risk medium'
    """

    // MARK: - Entry point

    /// `upgrade` is true for `privacycommand upgrade` — `preview --fetch` under the
    /// name people reach for, with its own help and errors, and the only form
    /// that ever runs `brew upgrade` (with --max-risk).
    static func run(_ argv: [String], upgrade: Bool = false) -> Never {
        let command = upgrade ? "upgrade" : "preview"
        var allApps = false
        var appsDir: String?
        var json = false
        var onlyNoteworthy = false
        var fetch = upgrade
        var greedy = false
        var minTier: RiskTier?
        var threshold: UpgradeGate.Threshold?
        var dryRun = false
        var noInput = false
        var noColor = false
        var caskFilter: [String] = []   // positional cask tokens to restrict to

        var i = 0
        while i < argv.count {
            switch argv[i] {
            case "--all-apps":
                allApps = true
            case "--json":
                json = true
            case "--fetch":
                fetch = true
            case "--greedy":
                greedy = true
            case "--only-noteworthy":
                onlyNoteworthy = true
            case "--dry-run":
                dryRun = true
            case "--no-input":
                noInput = true
            case "--no-color":
                noColor = true
            case "--apps-dir":
                i += 1
                guard i < argv.count else { die("--apps-dir needs a directory") }
                appsDir = argv[i]
                allApps = true
            case "--min-tier":
                i += 1
                guard i < argv.count, let t = tier(from: argv[i]) else {
                    die("--min-tier needs one of: low, medium, high, critical")
                }
                minTier = t
            case "--max-risk":
                i += 1
                guard i < argv.count, let t = UpgradeGate.Threshold.parse(argv[i]) else {
                    die("--max-risk needs one of: low, medium, high, critical, or a score 0-100")
                }
                threshold = t
            case "-h", "--help":
                print(upgrade ? upgradeHelp : help)
                exit(0)
            default:
                if argv[i].hasPrefix("-") {
                    die("unknown option: \(argv[i])  (see `privacycommand \(command) --help`)")
                }
                caskFilter.append(argv[i])   // positional = cask token to restrict to
            }
            i += 1
        }

        if allApps && upgrade {
            die("`privacycommand upgrade` covers outdated Homebrew casks; use `privacycommand preview --all-apps` to scan installed apps.")
        }
        if fetch && allApps {
            die("--fetch only applies to outdated Homebrew casks; drop --all-apps/--apps-dir.")
        }
        if greedy && allApps {
            die("--greedy only applies to outdated Homebrew casks; drop --all-apps/--apps-dir.")
        }
        if !caskFilter.isEmpty && allApps {
            die("cask names only apply to brew-cask mode; drop --all-apps/--apps-dir.")
        }
        if threshold != nil && allApps {
            die("--max-risk gates Homebrew cask upgrades; drop --all-apps/--apps-dir.")
        }
        if threshold != nil && (minTier != nil || onlyNoteworthy) {
            die("--max-risk judges every outdated cask; drop --min-tier/--only-noteworthy.")
        }
        if (dryRun || noInput) && !upgrade {
            die("--dry-run/--no-input only apply to `privacycommand upgrade --max-risk`.")
        }
        if (dryRun || noInput) && threshold == nil {
            die("--dry-run/--no-input need --max-risk (without it, `upgrade` never runs brew).")
        }

        let ansi = Ansi(noColor: noColor)

        // Live progress on stderr (a terminal only) from here until the
        // report: one row per app once they're known, so the wait for brew,
        // the analysis and any downloads isn't silent.
        let board = StatusBoard()
        board.setFooter("Starting")
        board.start()

        // 1. Discover the apps to preview.
        let targets: [HomebrewCaskInventory.PreviewTarget]
        var scan: HomebrewCaskInventory.OutdatedScan?
        let header: String
        do {
            if allApps {
                let dirs = appsDir.map { [URL(fileURLWithPath: ($0 as NSString).expandingTildeInPath)] }
                    ?? HomebrewCaskInventory.defaultAppDirectories()
                board.setFooter("Listing installed apps")
                targets = HomebrewCaskInventory.installedApps(in: dirs)
                header = "Scanning \(targets.count) installed app\(plural(targets.count))…"
            } else {
                var found = try HomebrewCaskInventory().outdatedScan(greedy: greedy) { board.setFooter($0) }
                if !caskFilter.isEmpty {
                    let (restricted, notes) = restrict(found, to: caskFilter)
                    found = restricted
                    notes.forEach { board.log($0) }
                }
                scan = found
                targets = found.targets
                let total = targets.count + found.skipped.count
                header = found.skipped.isEmpty
                    ? "Checking \(total) outdated Homebrew cask\(plural(total))…"
                    : "Checking \(targets.count) of \(total) outdated Homebrew casks " +
                      "(\(found.skipped.count) can't be previewed — listed at the end)…"
            }
        } catch {
            board.stop()
            die((error as? LocalizedError)?.errorDescription ?? error.localizedDescription)
        }

        if targets.isEmpty && (scan?.skipped.isEmpty ?? true) {
            board.stop()
            if json {
                print("[]")
            } else if allApps {
                print("No apps found.")
            } else if !caskFilter.isEmpty {
                print("No matching outdated casks.")
            } else {
                print("Nothing to upgrade — all casks are up to date. ✓")
                if let scan { printBrewNotes(scan) }
            }
            exit(0)
        }

        // The header goes out now rather than with the report, so the run says
        // what it's checking straight away.
        if !json { board.log(header, toStdout: true) }
        board.setRows(targets.map { t in
            ProgressBoard.Row(id: rowID(t), state: .queued, name: t.displayName,
                              version: versionColumn(t), status: "queued")
        })

        // Install SIGINT/SIGTERM cleanup handlers during fetch/extraction so
        // Ctrl-C detaches mounted DMGs and removes private temp dirs cleanly.
        // Disarmed as soon as fetching finishes so `brew upgrade` is never
        // aborted mid-install by `_exit`.
        let fetchSignals = fetch ? FetchSignalGuard.install { board.stop() } : nil

        // Resolve all cask cache paths in a single batched `brew --cache` call
        // (saving one Ruby/Homebrew startup per cask).
        let batchedCachePaths: [String: URL] = fetch
            ? CaskArtifactFetcher.resolveCachePaths(tokens: targets.compactMap { token(of: $0) })
            : [:]

        // When every target will be fetched (no post-scan tier/noteworthy
        // filter), start downloading the first incoming archive immediately so
        // network I/O overlaps with the installed-app scans.
        typealias PreparedResult = Swift.Result<CaskArtifactFetcher.PreparedDownload, Error>
        var prestartedFirst: (token: String, task: Task<PreparedResult?, Never>, cancel: HomebrewCaskInventory.CancelFlag)?
        if fetch && minTier == nil && !onlyNoteworthy,
           let first = targets.first, let firstToken = token(of: first) {
            let expectedSHA = first.declaredSHA256
            let cachedPath = batchedCachePaths[firstToken]
            let cancelFlag = HomebrewCaskInventory.CancelFlag()
            let task = Task.detached { () -> PreparedResult? in
                PreparedResult {
                    try CaskArtifactFetcher.prepareDownload(
                        token: firstToken,
                        expectedSHA256: expectedSHA,
                        knownCacheURL: cachedPath,
                        cancelFlag: cancelFlag)
                }
            }
            prestartedFirst = (firstToken, task, cancelFlag)
        }

        // 2. Analyze the installed builds (parallel — I/O-bound on codesign/spctl).
        var results = analyze(targets, keepReports: fetch, board: board)

        // Display filter, reused for both the fetch set and rendering.
        let shouldShow: (Result) -> Bool = { r in
            guard let summary = r.summary else { return true } // always surface errors
            if onlyNoteworthy && !summary.isNoteworthy { return false }
            if let min = minTier, rank(summary.tier) < rank(min) { return false }
            return true
        }

        // 3. Optionally download + analyze + diff each incoming cask. Only the
        //    casks that would be shown are fetched, so --only-noteworthy /
        //    --min-tier bound how much gets downloaded. (With --max-risk those
        //    filters are rejected above, so every cask is fetched and judged.)
        if fetch {
            runFetchPass(&results, shouldShow: shouldShow, board: board,
                         knownCachePaths: batchedCachePaths, prestartedFirst: prestartedFirst)
            for idx in results.indices { results[idx].installedReport = nil }
        }
        board.stop()
        fetchSignals?.disarm()

        // 4. Gate: decide cleared / held per cask.
        if let threshold {
            for idx in results.indices {
                let holds: [String]
                if fetch, case .analyzed(let diff)? = results[idx].fetched {
                    holds = diff.hardHoldReasons
                } else {
                    holds = []
                }
                results[idx].decision = UpgradeGate.decide(
                    evidence(for: results[idx], fetched: fetch),
                    threshold: threshold,
                    hardHoldReasons: holds)
            }
        }

        // 5. Output, and — `upgrade --max-risk` only — apply the cleared upgrades.
        //    Human mode shows the analysis first so the "upgrade anyway?" prompts
        //    come after the findings; JSON mode runs brew first (to stderr) so
        //    the document can carry each cask's final status. (`Result` is a
        //    value type, so the shown subset is taken after that pass.)
        var brewFailed = false
        var interruptedSignal: Int32? = nil
        if json {
            if upgrade, threshold != nil {
                let outcome = applyUpgrades(&results, greedy: greedy, dryRun: dryRun,
                                            askAboutHeld: false, json: true)
                brewFailed = outcome.anyFailed
                interruptedSignal = outcome.interruptedSignal
            }
            emitJSON(results.filter(shouldShow), skipped: scan?.skipped ?? [],
                     fetched: fetch, threshold: threshold, upgrading: upgrade)
        } else {
            render(all: results, shown: results.filter(shouldShow), scan: scan,
                   fetched: fetch, threshold: threshold, willUpgrade: upgrade, greedy: greedy, ansi: ansi)
            if upgrade, threshold != nil {
                let interactive = !noInput && isatty(STDIN_FILENO) != 0 && isatty(STDOUT_FILENO) != 0
                let outcome = applyUpgrades(&results, greedy: greedy, dryRun: dryRun,
                                            askAboutHeld: interactive, json: false, ansi: ansi)
                brewFailed = outcome.anyFailed
                interruptedSignal = outcome.interruptedSignal
                renderUpgradeOutcome(results, skipped: scan?.skipped ?? [],
                                     greedy: greedy, dryRun: dryRun)
            }
        }

        if let sig = interruptedSignal {
            exit(128 + sig)
        }
        exit(exitStatus(results, skipped: scan?.skipped ?? [],
                        gated: threshold != nil, brewFailed: brewFailed))
    }

    /// 0 when nothing is left held (and brew succeeded, with no discovery
    /// failures); 1 when a brew upgrade failed; 3 when a cask is still held
    /// for review or failed discovery after everything ran.
    /// Without --max-risk the command is inform-only and always exits 0.
    static func exitStatus(_ results: [Result],
                           skipped: [HomebrewCaskInventory.SkippedCask] = [],
                           gated: Bool,
                           brewFailed: Bool) -> Int32 {
        let stillHeld = results.contains { r in
            guard let d = r.decision, !d.cleared else { return false }
            return r.upgradeStatus != .upgraded
        }
        return UpgradeGate.exitStatus(
            hasHeldCask: stillHeld,
            skipped: skipped,
            gated: gated,
            brewFailed: brewFailed
        )
    }

    /// Restrict a scan to the named casks, with a note for each that isn't
    /// outdated. Formula / greedy notes are dropped — they're about the whole upgrade.
    static func restrict(_ scan: HomebrewCaskInventory.OutdatedScan,
                         to tokens: [String]) -> (HomebrewCaskInventory.OutdatedScan, notes: [String]) {
        let wanted = Set(tokens.map { $0.lowercased() })
        let targets = scan.targets.filter { token(of: $0).map { wanted.contains($0.lowercased()) } ?? false }
        let skipped = scan.skipped.filter { wanted.contains($0.token.lowercased()) }
        let found = Set(targets.compactMap { token(of: $0)?.lowercased() } + skipped.map { $0.token.lowercased() })
        let notes = wanted.subtracting(found).sorted().map { missing in
            let greedyOnly = scan.greedyOnlyCasks.contains { $0.lowercased() == missing }
            let hint = greedyOnly ? " (it only updates with --greedy)" : ""
            return "note: ‘\(missing)’ is not an outdated cask\(hint) — skipping."
        }
        return (HomebrewCaskInventory.OutdatedScan(targets: targets, skipped: skipped,
                                                   outdatedFormulae: [], greedyOnlyCasks: []), notes)
    }

    private static func token(of target: HomebrewCaskInventory.PreviewTarget) -> String? {
        if case .brewCask(let token, _, _) = target.source { return token }
        return nil
    }

    // MARK: - Analysis

    /// Outcome of the optional `--fetch` pass for one cask.
    enum FetchOutcome {
        case analyzed(IncomingCaskComparison.IncomingDiff)
        case skipped(String)   // expected "can't preview this one" (format/no-app)
        case failed(String)    // unexpected error (download/extract)
    }

    /// What `upgrade --max-risk` did with a cask.
    enum UpgradeStatus: String {
        case upgraded
        case failed            // its `brew upgrade` exited non-zero (brew's output says why)
        case held              // held for review and not upgraded
        case dryRun = "dry-run" // would have been upgraded (--dry-run)
    }

    struct Result {
        let target: HomebrewCaskInventory.PreviewTarget
        let installedVersion: String?
        let installedBundleURL: URL?
        let summary: NoteworthySummary?
        var installedReport: StaticReport?
        let error: String?
        var fetched: FetchOutcome?
        /// Set only with --max-risk.
        var decision: UpgradeGate.Decision?
        /// Set only by `upgrade --max-risk`.
        var upgradeStatus: UpgradeStatus?
    }

    static func analyze(_ targets: [HomebrewCaskInventory.PreviewTarget], keepReports: Bool, board: StatusBoard) -> [Result] {
        let total = targets.count
        board.setFooter("Analyzing installed apps — 0 of \(total) done")
        var slots = [Result?](repeating: nil, count: total)
        var done = 0
        let lock = NSLock()
        let workerLimit = min(4, max(2, ProcessInfo.processInfo.activeProcessorCount / 2))
        BoundedScanWorkers.perform(count: total, limit: workerLimit) { idx in
            let target = targets[idx]
            let id = rowID(target)
            board.update(id) { $0.state = .working; $0.status = "reading the app" }
            let result: Result
            do {
                let analyzer = token(of: target).map { UpgradeAudit.analyzer(token: $0, side: "installed", reuseBaseline: keepReports) }
                    ?? StaticAnalyzer()
                let report = try analyzer.analyze(bundleAt: target.bundleURL) { phase in
                    board.update(id) { $0.status = StatusBoard.phaseText(phase) }
                }
                let summary = NoteworthySummary.summarize(report)
                result = Result(target: target,
                                installedVersion: report.bundle.bundleVersion,
                                installedBundleURL: report.bundle.url,
                                summary: summary,
                                installedReport: keepReports ? report : nil,
                                error: nil)
                board.update(id) {
                    $0.state = summary.isNoteworthy ? .noteworthy : .clean
                    $0.status = boardStatus(summary)
                }
            } catch {
                result = Result(target: target, installedVersion: nil,
                                installedBundleURL: nil,
                                summary: nil, installedReport: nil,
                                error: error.localizedDescription)
                board.update(id) { $0.state = .failed; $0.status = "couldn't analyze — " + error.localizedDescription }
            }
            lock.lock()
            slots[idx] = result
            done += 1
            board.setFooter("Analyzing installed apps — \(done) of \(total) done")
            lock.unlock()
        }
        return slots.compactMap { $0 }
    }

    /// The board row's key: the cask token, or the bundle path for --all-apps.
    static func rowID(_ target: HomebrewCaskInventory.PreviewTarget) -> String {
        token(of: target) ?? target.bundleURL.path
    }

    /// `3.7.0 → 3.7.4` for a cask row; nothing for a plain installed app.
    static func versionColumn(_ target: HomebrewCaskInventory.PreviewTarget) -> String? {
        guard case let .brewCask(_, installed, available) = target.source,
              let installed, let available else { return nil }
        return "\(displayVersion(installed)) → \(displayVersion(available))"
    }

    /// A row's one-line outcome: `low risk 14 · 4 findings · 2 signals`.
    static func boardStatus(_ s: NoteworthySummary) -> String {
        var bits = ["\(s.tier.label.lowercased()) risk \(s.riskScore)"]
        if !s.findings.isEmpty { bits.append("\(s.findings.count) finding\(plural(s.findings.count))") }
        if !s.signals.isEmpty { bits.append("\(s.signals.count) signal\(plural(s.signals.count))") }
        return s.isNoteworthy ? bits.joined(separator: " · ") : "nothing noteworthy · " + bits[0]
    }

    // MARK: - Fetch pass (download incoming cask → analyze → diff)

    /// For each shown brew-cask target, download the incoming artifact, analyze
    /// it, and diff against the installed build. Only the next private archive
    /// is prepared ahead of time; mounts and scans are serial. Bridges the CLI
    /// with a Task + semaphore so the process never exits before teardown.
    static func runFetchPass(
        _ results: inout [Result],
        shouldShow: (Result) -> Bool,
        board: StatusBoard,
        knownCachePaths: [String: URL] = [:],
        prestartedFirst: (token: String, task: Task<Swift.Result<CaskArtifactFetcher.PreparedDownload, Error>?, Never>, cancel: HomebrewCaskInventory.CancelFlag)? = nil
    ) {
        struct Job: Sendable {
            let index: Int
            let id: String
            let token: String
            let hasInstalled: Bool
            let appName: String
            let pkgPath: String?
            let declaredSHA256: String?
            let knownCacheURL: URL?
        }

        final class ReportStore: @unchecked Sendable {
            var reports: [Int: StaticReport] = [:]
            func take(_ index: Int) -> StaticReport? { reports.removeValue(forKey: index) }
        }
        let reportStore = ReportStore()

        var jobs: [Job] = []
        for i in results.indices where shouldShow(results[i]) {
            let target = results[i].target
            guard let token = token(of: target) else { continue }
            if let report = results[i].installedReport {
                reportStore.reports[i] = report
                results[i].installedReport = nil
            }
            jobs.append(Job(index: i, id: rowID(target), token: token, hasInstalled: reportStore.reports[i] != nil,
                            appName: target.bundleURL.lastPathComponent, pkgPath: target.incomingPkgPath,
                            declaredSHA256: target.declaredSHA256, knownCacheURL: knownCachePaths[token]))
        }
        guard !jobs.isEmpty else {
            if let prestartedFirst {
                prestartedFirst.cancel.cancel()
                let done = DispatchSemaphore(value: 0)
                Task { _ = await prestartedFirst.task.value; done.signal() }
                done.wait()
            }
            return
        }

        // On a terminal the board shows each step; elsewhere (logs, CI) one
        // plain line per cask is enough.
        if !board.enabled {
            board.log("Fetching \(jobs.count) incoming build\(plural(jobs.count))… (downloads may be large)")
        }
        for job in jobs { board.update(job.id) { $0.state = .queued; $0.status = "waiting to download" } }

        final class Box: @unchecked Sendable { var map: [Int: FetchOutcome] = [:] }
        let box = Box()
        let semaphore = DispatchSemaphore(value: 0)
        let jobsCopy = jobs
        let reusedFirst: Task<Swift.Result<CaskArtifactFetcher.PreparedDownload, Error>?, Never>?
        if let pre = prestartedFirst, let first = jobsCopy.first, first.token == pre.token, first.hasInstalled {
            reusedFirst = pre.task
            if !board.enabled { board.log("  fetching \(first.token)…") }
        } else {
            reusedFirst = nil
            prestartedFirst?.cancel.cancel()
        }
        let unusedPrestart = reusedFirst == nil ? prestartedFirst?.task : nil
        Task {
            typealias Preparation = Swift.Result<CaskArtifactFetcher.PreparedDownload, Error>
            var completed = 0
            board.setFooter("Fetching incoming builds — 1 of \(jobsCopy.count)")
            await DownloadLookahead.run(jobsCopy, firstPending: reusedFirst, prepare: { job -> Preparation? in
                if !board.enabled { board.log("  fetching \(job.token)…") }
                guard job.hasInstalled else { return nil }
                board.update(job.id) { $0.state = .working; $0.status = "looking up the download" }
                let prepared = Preparation {
                    try CaskArtifactFetcher.prepareDownload(
                        token: job.token,
                        expectedSHA256: job.declaredSHA256,
                        knownCacheURL: job.knownCacheURL
                    ) { phase in
                        switch phase {
                        case .downloading(let cacheFile):
                            board.update(job.id, live: { downloadStatus(cacheFile) }) {
                                $0.state = .downloading; $0.status = "downloading"
                            }
                        case .unpacking:
                            board.update(job.id) { $0.state = .working; $0.status = "checking the download" }
                        }
                    }
                }
                if case .success = prepared {
                    board.update(job.id) { $0.state = .queued; $0.status = "ready to inspect" }
                }
                return prepared
            }, consume: { job, prepared in
                completed += 1
                board.setFooter("Inspecting incoming builds — \(completed) of \(jobsCopy.count)")
                let outcome: FetchOutcome
                if let installed = reportStore.take(job.index), let prepared {
                    board.update(job.id) { $0.state = .working; $0.status = "opening the download" }
                    outcome = await inspectDownload(prepared, token: job.token, installed: installed, appName: job.appName, pkgPath: job.pkgPath) { step in
                        board.update(job.id) {
                            $0.state = .working; $0.status = "analyzing the new build — " + StatusBoard.phaseText(step)
                        }
                    }
                } else {
                    outcome = .skipped("installed build couldn't be analyzed")
                }
                box.map[job.index] = outcome
                let (state, status) = boardOutcome(outcome)
                board.update(job.id) { $0.state = state; $0.status = status }
            })
            if let unusedPrestart { _ = await unusedPrestart.value }
            semaphore.signal()
        }
        semaphore.wait()   // teardown is complete before we proceed to render/exit.

        for (i, outcome) in box.map { results[i].fetched = outcome }
    }

    /// How a cask's row ends after the fetch pass.
    static func boardOutcome(_ outcome: FetchOutcome) -> (ProgressBoard.Row.State, String) {
        switch outcome {
        case .analyzed(let d):
            let n = d.diff.changedSections.reduce(0) { $0 + $1.added.count + $1.removed.count + $1.modified.count }
            guard n > 0 else { return (.clean, "no changes within available coverage") }
            return (.noteworthy, "\(n) change\(plural(n)) · risk \(d.installedRiskScore) → \(d.incomingRiskScore)")
        case .skipped(let why): return (.skipped, "skipped — " + why)
        case .failed(let why):  return (.failed, "couldn't fetch — " + why)
        }
    }

    private static func inspectDownload(_ prepared: Swift.Result<CaskArtifactFetcher.PreparedDownload, Error>,
                                        token: String, installed: StaticReport, appName: String, pkgPath: String?,
                                        analyzing: @escaping (String) -> Void) async -> FetchOutcome {
        do {
            let download = try prepared.get()
            let incoming = try await download.withApp(preferredAppName: appName, pkgPath: pkgPath) { app, digest in
                analyzing("Reading the app")
                UpgradeTrace.emit("scan-start", token: token)
                defer { UpgradeTrace.emit("scan-end", token: token) }
                return try UpgradeAudit.analyzer(token: token, side: "incoming", reuseBaseline: false).analyze(bundleAt: app, artifactSHA256: digest) { analyzing($0) }
            }
            return .analyzed(IncomingCaskComparison.compare(installed: installed, incoming: incoming))
        } catch let e as CaskArtifactFetcher.FetchError {
            return e.isSkip ? .skipped(e.errorDescription ?? "skipped")
                            : .failed(e.errorDescription ?? "fetch failed")
        } catch {
            return .failed(error.localizedDescription)
        }
    }

    /// A downloading row's live status: how much `brew fetch` has written so
    /// far (brew keeps it in `<cache file>.incomplete`), or that the download
    /// is complete and brew is verifying it.
    static func downloadStatus(_ cacheFile: URL) -> String {
        let fm = FileManager.default
        let partial = CaskArtifactFetcher.partialFile(for: cacheFile)
        if let size = (try? fm.attributesOfItem(atPath: partial.path))?[.size] as? Int64 {
            return "downloading — " + ByteCountFormatter.string(fromByteCount: size, countStyle: .file) + " so far"
        }
        // Finished (or already cached from an earlier run): brew checks it now.
        if fm.fileExists(atPath: cacheFile.path) { return "downloaded — checking its checksum" }
        return "starting the download"
    }

    /// A cask version without brew's build suffix: `3.23.23,2dac24…` → `3.23.23`.
    static func displayVersion(_ version: String) -> String {
        String(version.split(separator: ",", maxSplits: 1).first ?? Substring(version))
    }

    // MARK: - Gate (--max-risk)

    /// What the gate gets to judge for one cask. With --fetch that's the
    /// incoming build when it was analyzed; anything short of that (installed
    /// app unreadable, download skipped or failed) is "unavailable", which the
    /// gate always holds. Without --fetch it's the installed build.
    static func evidence(for r: Result, fetched: Bool) -> UpgradeGate.Evidence {
        guard let summary = r.summary else {
            return .unavailable("couldn't analyze the installed app — \(r.error ?? "unknown error")")
        }
        guard fetched else { return .installedOnly(summary) }
        switch r.fetched {
        case .analyzed(let d)?: return .incoming(d.incomingSummary)
        case .skipped(let why)?: return .unavailable("incoming build not analyzed — \(why)")
        case .failed(let why)?:  return .unavailable("couldn't fetch the incoming build — \(why)")
        case nil:                return .unavailable("incoming build wasn't fetched")
        }
    }

    struct ApplyOutcome {
        let anyFailed: Bool
        let interruptedSignal: Int32?
    }

    /// `upgrade --max-risk`: on a terminal, ask about each held cask; then run
    /// `brew upgrade --cask <token>` for every cleared or accepted cask, one at
    /// a time so each cask gets an honest status. Records the status on each
    /// result; stops cleanly and forwards signals to the active `brew` child on
    /// `SIGINT`/`SIGTERM`.
    static func applyUpgrades(_ results: inout [Result], greedy: Bool, dryRun: Bool,
                              askAboutHeld: Bool, json: Bool, ansi: Ansi = Ansi(enabled: false)) -> ApplyOutcome {
        var toUpgrade: [Int] = []
        for i in results.indices {
            guard let d = results[i].decision, token(of: results[i].target) != nil else { continue }
            if d.cleared { toUpgrade.append(i) } else { results[i].upgradeStatus = .held }
        }

        // Review the held ones: the findings were just printed above; repeat
        // the one-line verdict and the reason so the question stands on its own.
        if askAboutHeld && !dryRun {
            let held = results.indices.filter { results[$0].upgradeStatus == .held }
            if !held.isEmpty {
                print("Held for review — answer y to upgrade anyway, anything else to leave it as is.")
            }
            for i in held {
                guard let token = token(of: results[i].target) else { continue }
                print("")
                print(line(for: results[i], ansi: ansi))
                if let reason = results[i].decision?.reason { print("    " + ansi.paint("held: \(reason)", .red)) }
                print("Upgrade \(token) anyway? [y/N] ", terminator: "")
                fflush(stdout)
                guard let answer = readLine(strippingNewline: true) else { print(""); break }   // EOF: stop asking
                if ["y", "yes"].contains(answer.trimmingCharacters(in: .whitespaces).lowercased()) {
                    toUpgrade.append(i)
                    results[i].upgradeStatus = nil
                }
            }
        }

        if dryRun {
            for i in toUpgrade { results[i].upgradeStatus = .dryRun }
            return ApplyOutcome(anyFailed: false, interruptedSignal: nil)
        }

        let upgradeSignals = UpgradeSignalGuard.install()
        defer { upgradeSignals.disarm() }

        var anyFailed = false
        var interruptedSignal: Int32? = nil
        for i in toUpgrade {
            if let sig = upgradeSignals.interruptedSignal {
                interruptedSignal = sig
                break
            }
            guard case let .brewCask(token, _, expectedVersion) = results[i].target.source else { continue }
            do {
                let current = try HomebrewCaskInventory.currentCaskIdentity(token: token)
                if let mismatch = HomebrewUpgrader.verifyIdentity(
                    token: token,
                    expectedVersion: expectedVersion,
                    expectedSHA256: results[i].target.declaredSHA256,
                    current: current
                ) {
                    FileHandle.standardError.write(Data("\(mismatch)\n".utf8))
                    results[i].upgradeStatus = .failed
                    anyFailed = true
                    continue
                }
            } catch {
                let why = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
                FileHandle.standardError.write(Data("Refusing to upgrade \(token): couldn't recheck cask metadata (\(why))\n".utf8))
                results[i].upgradeStatus = .failed
                anyFailed = true
                continue
            }
            if !HomebrewUpgrader.isPinnedSHA256(results[i].target.declaredSHA256) {
                let analyzedSHA256: String?
                if case .analyzed(let d)? = results[i].fetched {
                    analyzedSHA256 = d.diff.right.artifactSHA256
                } else {
                    analyzedSHA256 = nil
                }
                let cacheURL = CaskArtifactFetcher.resolveCachePath(token: token)
                if let mismatch = HomebrewUpgrader.verifyUnpinnedCacheFile(
                    token: token,
                    cacheFile: cacheURL,
                    analyzedSHA256: analyzedSHA256
                ) {
                    FileHandle.standardError.write(Data("\(mismatch)\n".utf8))
                    results[i].upgradeStatus = .failed
                    anyFailed = true
                    continue
                }
            }
            if let sig = upgradeSignals.interruptedSignal {
                interruptedSignal = sig
                break
            }
            let command = HomebrewUpgrader.commandLine(casks: [token], greedy: greedy)
            if json {
                FileHandle.standardError.write(Data("Running \(command)\n".utf8))
            } else {
                print("")
                print("▶ \(command)")
            }
            do {
                // In JSON mode brew's stdout is rerouted to stderr so the
                // document on stdout stays parseable.
                let outcome = try HomebrewUpgrader.runDetailed(
                    casks: [token],
                    greedy: greedy,
                    stdout: json ? .standardError : .standardOutput,
                    onStart: { upgradeSignals.setActiveChild($0) },
                    onExit: { upgradeSignals.clearActiveChild() }
                )
                if let sig = outcome.interruptSignal ?? upgradeSignals.interruptedSignal {
                    results[i].upgradeStatus = .failed
                    anyFailed = true
                    interruptedSignal = sig
                    break
                }
                results[i].upgradeStatus = outcome.status == 0 ? .upgraded : .failed
                if outcome.status != 0 { anyFailed = true }
            } catch {
                let why = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
                FileHandle.standardError.write(Data("\(why)\n".utf8))
                results[i].upgradeStatus = .failed
                anyFailed = true
            }
        }
        return ApplyOutcome(
            anyFailed: anyFailed,
            interruptedSignal: interruptedSignal ?? upgradeSignals.interruptedSignal
        )
    }

    // MARK: - Human rendering

    /// The report under the header, which `run` prints before the analysis.
    static func render(all: [Result], shown: [Result],
                       scan: HomebrewCaskInventory.OutdatedScan?, fetched: Bool,
                       threshold: UpgradeGate.Threshold? = nil, willUpgrade: Bool = false,
                       greedy: Bool = false, ansi: Ansi = Ansi(enabled: false)) {
        print("")

        // With a gate: held first. Then noteworthy first, then by risk tier
        // (desc), then by name.
        let ordered = shown.sorted { a, b in
            if let da = a.decision, let db = b.decision, da.cleared != db.cleared { return !da.cleared }
            let an = a.summary?.isNoteworthy ?? true, bn = b.summary?.isNoteworthy ?? true
            if an != bn { return an && !bn }
            let ar = a.summary.map { rank($0.tier) } ?? 99, br = b.summary.map { rank($0.tier) } ?? 99
            if ar != br { return ar > br }
            return a.target.displayName.lowercased() < b.target.displayName.lowercased()
        }

        for r in ordered {
            print(line(for: r, ansi: ansi))
            if let d = r.decision, !d.cleared, let reason = d.reason {
                print("    " + ansi.paint("held: \(reason)", .red))
            }
            if let summary = r.summary {
                if !summary.findings.isEmpty {
                    print("    findings:")
                    for f in summary.findings {
                        print("      \(AuditCommand.severityTag(f.severity, ansi: ansi)) \(f.message)")
                    }
                }
                if !summary.signals.isEmpty {
                    print("    signals:")
                    for s in summary.signals { print("      • \(s)") }
                }
            } else if let err = r.error {
                print("      " + ansi.paint("couldn't analyze: \(err)", .red))
            }
            if let outcome = r.fetched { renderIncoming(outcome, for: r, ansi: ansi) }
            print("")
        }

        if let skipped = scan?.skipped, !skipped.isEmpty {
            func skippedHead(_ s: HomebrewCaskInventory.SkippedCask) -> String {
                var head = "  – \(s.token)"
                if let i = s.installedVersion, let a = s.availableVersion {
                    head += "  \(displayVersion(i)) → \(displayVersion(a))"
                }
                return head
            }

            if threshold != nil {
                let discoveryHeld = skipped.filter(\.discoveryFailed)
                let nonAppSkipped = skipped.filter { !$0.discoveryFailed }
                if !discoveryHeld.isEmpty {
                    print(ansi.paint("Held — couldn't inspect:", .red))
                    for s in discoveryHeld {
                        print(ansi.paint(skippedHead(s) + "  —  " + s.reason, .red))
                    }
                    print("")
                }
                if !nonAppSkipped.isEmpty {
                    let these = nonAppSkipped.count == 1 ? "this" : "these"
                    print("Not analyzed, so not upgraded here — update \(these) yourself:")
                    for s in nonAppSkipped {
                        print(ansi.paint(skippedHead(s) + "  —  " + s.reason, .dim))
                    }
                    print("  " + HomebrewUpgrader.commandLine(casks: nonAppSkipped.map(\.token), greedy: greedy))
                    print("")
                }
            } else {
                let these = skipped.count == 1 ? "this" : "these"
                print("Not previewed — `brew upgrade` will still update \(these):")
                for s in skipped {
                    print(ansi.paint(skippedHead(s) + "  —  " + s.reason, .dim))
                }
                print("")
            }
        }

        // Summary footer.
        let analyzed = all.filter { $0.summary != nil }
        let noteworthy = analyzed.filter { $0.summary?.isNoteworthy == true }.count
        let failed = all.count - analyzed.count
        print("\(noteworthy) of \(analyzed.count) app\(plural(analyzed.count)) " +
              "\(analyzed.count == 1 ? "has" : "have") something noteworthy.")
        if failed > 0 { print("\(failed) couldn't be analyzed.") }

        if fetched {
            let analyzedIncoming = all.filter { if case .analyzed = $0.fetched { return true } else { return false } }
            let changed = analyzedIncoming.filter {
                if case .analyzed(let d) = $0.fetched { return d.diff.hasAnyChange } else { return false }
            }.count
            print("\(changed) of \(analyzedIncoming.count) fetched incoming build\(plural(analyzedIncoming.count)) " +
                  "\(analyzedIncoming.count == 1 ? "has" : "have") differences in the scan results.")
            print(ansi.paint("Incoming builds are analyzed before Gatekeeper clearance, so a 'notarization' " +
                             "difference can be an artifact of the fresh download rather than a real change.", .dim))
        } else if scan != nil {
            print(ansi.paint("Analysis is of the installed version — it previews what each app already " +
                             "does, not the incoming build. Re-run with --fetch to analyze the incoming build.", .dim))
        }
        if let scan { printBrewNotes(scan) }

        if let threshold {
            let decided = all.filter { $0.decision != nil }
            let cleared = decided.filter { $0.decision?.cleared == true }
            let discoveryHeld = (scan?.skipped ?? []).filter(\.discoveryFailed).count
            let held = decided.count - cleared.count + discoveryHeld
            let basis = fetched ? "the incoming build" : "the installed build"
            print("")
            print("Gate: cleared when risk ≤ \(threshold.description), judged on \(basis).")
            print("\(cleared.count) cleared, \(held) held for review.")
            if !willUpgrade {
                let tokens = cleared.compactMap { token(of: $0.target) }
                if !tokens.isEmpty {
                    print("To upgrade the cleared casks: " + HomebrewUpgrader.commandLine(casks: tokens, greedy: greedy))
                }
            }
        }
    }

    /// After `applyUpgrades`: what happened, and the command for whatever is
    /// still held so it's one paste away once the person is satisfied.
    private static func renderUpgradeOutcome(_ results: [Result],
                                             skipped: [HomebrewCaskInventory.SkippedCask] = [],
                                             greedy: Bool,
                                             dryRun: Bool) {
        func tokens(_ status: UpgradeStatus) -> [String] {
            results.filter { $0.upgradeStatus == status }.compactMap { token(of: $0.target) }
        }
        let upgraded = tokens(.upgraded), failed = tokens(.failed)
        let held = tokens(.held), wouldUpgrade = tokens(.dryRun)
        let discoveryHeld = skipped.filter(\.discoveryFailed).map(\.token)
        let allHeld = held + discoveryHeld
        print("")
        if dryRun {
            print(wouldUpgrade.isEmpty
                  ? "Dry run: nothing would be upgraded."
                  : "Dry run: would run " + HomebrewUpgrader.commandLine(casks: wouldUpgrade, greedy: greedy))
        } else {
            if !upgraded.isEmpty {
                print("Upgraded \(upgraded.count) cask\(plural(upgraded.count)): \(upgraded.joined(separator: ", ")).")
            }
            if !failed.isEmpty {
                print("Failed to upgrade \(failed.count) cask\(plural(failed.count)) (see details above): " +
                      failed.joined(separator: ", ") + ".")
            }
            if upgraded.isEmpty && failed.isEmpty && allHeld.isEmpty {
                print("Nothing to upgrade.")
            }
        }
        if !allHeld.isEmpty {
            print("Held for review, not upgraded: \(allHeld.joined(separator: ", ")).")
            if !held.isEmpty {
                print("  to upgrade anyway: " + HomebrewUpgrader.commandLine(casks: held, greedy: greedy))
            }
        }
    }

    /// Footer lines about what `brew upgrade` touches beyond the apps above.
    private static func printBrewNotes(_ scan: HomebrewCaskInventory.OutdatedScan) {
        let formulae = scan.outdatedFormulae
        if !formulae.isEmpty {
            print("`brew upgrade` will also update \(formulae.count) formula\(formulae.count == 1 ? "" : "e") " +
                  "(command-line packages, not analyzed): \(list(formulae)).")
        }
        let greedy = scan.greedyOnlyCasks
        if !greedy.isEmpty {
            print("\(greedy.count) more cask\(plural(greedy.count)) only update with `brew upgrade --greedy` " +
                  "(\(list(greedy))); add --greedy to include \(greedy.count == 1 ? "it" : "them").")
        }
    }

    private static func list(_ names: [String], limit: Int = 6) -> String {
        guard names.count > limit else { return names.joined(separator: ", ") }
        return names.prefix(limit).joined(separator: ", ") + ", +\(names.count - limit) more"
    }

    /// The per-cask "incoming build" block shown under each result when --fetch
    /// is on.
    private static func renderIncoming(_ outcome: FetchOutcome, for result: Result, ansi: Ansi) {
        switch outcome {
        case .analyzed(let d):
            let version = d.incomingVersion.map { " \($0)" } ?? ""
            let delta = d.riskScoreDelta
            let deltaText = ansi.paint("(\(deltaLabel(delta)))", delta > 0 ? .yellow : delta < 0 ? .green : .dim)
            print("    incoming\(version): risk \(d.installedRiskScore) → \(d.incomingRiskScore) \(deltaText)")
            for note in d.diff.coverageNotes { print("      " + ansi.paint(note, .dim)) }
            if let digest = d.diff.left.mainExecutableSHA256 { print("      Installed main executable SHA-256 · " + digest) }
            if let digest = d.diff.right.artifactSHA256 {
                let checked = result.target.declaredSHA256?.lowercased() == digest
                print("      Incoming artifact SHA-256 · " + digest + (checked ? " · matches Homebrew checksum" : " · no declared checksum"))
            }
            let changed = d.diff.changedSections
            if changed.isEmpty {
                print("      " + ansi.paint("no differences recorded within available coverage", .green))
            } else {
                var showedInspectExample = false
                for sec in changed {
                    if let rows = d.diff.hostnamePreview(for: sec) {
                        if sec.title == "Signing and document metadata" {
                            let names = Set(d.diff.hostnameChanges.filter(\.metadataOnly).map(\.host)).sorted()
                            print("      Signing and document metadata · \(sec.totalChanges) changed row\(plural(sec.totalChanges)) · \(list(names)). See --json for locations.")
                        } else {
                            let records = d.diff.hostnameChanges.filter { !$0.metadataOnly }
                            for row in rows { print("      Hostname sources: " + row.display) }
                            let partial = records.filter(\.inconclusive).count
                            if records.count > rows.count || partial > 0 {
                                print("      \(records.count) file changes · \(partial) inconclusive. Use --json for every row and file location.")
                            }
                        }
                        if !showedInspectExample, let token = token(of: result.target),
                           let example = InspectCommand.example(for: rows, in: d, token: token, installedApp: result.installedBundleURL) {
                            print("      Inspect with the preview --fetch --json output saved as review.json")
                            print("        " + example)
                            showedInspectExample = true
                        }
                        continue
                    }
                    if sec.title == "Hard-coded paths", sec.totalChanges > 12 {
                        print("      Hard-coded paths · \(sec.totalChanges) changed strings. See --json for individual paths.")
                        continue
                    }
                    let rows = sec.added.map { ansi.paint("+ \(sec.title): \($0)", .yellow) }
                        + sec.removed.map { ansi.paint("− \(sec.title): \($0)", .dim) }
                        + sec.modified.map { "~ \(sec.title): \($0.before) → \($0.after)" }
                    for row in rows.prefix(12) { print("      " + row) }
                    if rows.count > 12 { print("      \(rows.count - 12) more in \(sec.title). See --json for the full list.") }
                }
            }
        case .skipped(let why):
            print("    " + ansi.paint("incoming: skipped — \(why)", .dim))
        case .failed(let why):
            print("    " + ansi.paint("incoming: could not fetch — \(why)", .red))
        }
    }

    private static func deltaLabel(_ delta: Int) -> String {
        delta > 0 ? "Δ+\(delta)" : "Δ\(delta)"   // negative already carries its sign
    }

    private static func line(for r: Result, ansi: Ansi = Ansi(enabled: false)) -> String {
        // With a gate the marker is the verdict; otherwise it's "noteworthy?".
        let marker: String
        if let d = r.decision {
            marker = d.cleared ? ansi.paint("✓ cleared", .green) + "  " : ansi.paint("⚠ review", .yellow) + "   "
        } else {
            marker = (r.summary?.isNoteworthy ?? true) ? ansi.paint("⚠", .yellow) + " " : ansi.paint("✓", .green) + " "
        }
        var head = marker + ansi.paint(r.target.displayName, .bold)
        if case let .brewCask(token, installed, available) = r.target.source {
            head += "  " + ansi.paint("(\(token))", .dim)
            if let installed, let available {
                head += "  \(displayVersion(installed)) → \(displayVersion(available))"
            }
        } else if let v = r.installedVersion {
            head += "  v\(v)"
        }
        if let summary = r.summary {
            head += "  —  " + ansi.paint(summary.headline, AuditCommand.tierCode(summary.tier))
        } else {
            head += "  —  " + ansi.paint("analysis failed", .red)
        }
        return head
    }

    // MARK: - JSON rendering

    struct JSONEntry: Codable {
        let name: String
        /// nil for a skipped cask (no app to point at).
        let path: String?
        let source: String
        let token: String?
        let installedVersion: String?
        let availableVersion: String?
        let summary: NoteworthySummary?
        let error: String?
        /// Why a cask `brew upgrade` will update wasn't previewed (no app, …).
        let skippedReason: String?
        /// Present only with --fetch (nil omits the key — back-compatible superset).
        let fetched: FetchJSON?
        /// Present only with --max-risk.
        let gate: GateJSON?
        /// Present only for `upgrade --max-risk`: "upgraded" | "failed" |
        /// "held" | "dry-run".
        let upgrade: String?
    }

    struct FetchJSON: Codable {
        let status: String                 // "analyzed" | "skipped" | "failed"
        let reason: String?
        let incomingVersion: String?
        let installedRiskScore: Int?
        let incomingRiskScore: Int?
        let riskScoreDelta: Int?
        let changedSections: [SectionJSON]?
        var coverageNotes: [String]? = nil
        var installedMainExecutableSHA256: String? = nil
        var hostnameChanges: [ReportDiff.HostnameChange]? = nil
        var incomingArtifactSHA256: String? = nil
        var matchesDeclaredSHA256: Bool? = nil
        var installedHostnameEvidence: HostnameEvidence? = nil
        var incomingHostnameEvidence: HostnameEvidence? = nil
    }

    struct SectionJSON: Codable {
        let title: String
        let added: [String]
        let removed: [String]
        let modified: [String]
    }

    struct GateJSON: Codable {
        let decision: String               // "cleared" | "held"
        let reason: String?                // why it's held
        let score: Int?                    // the score judged (nil: nothing analyzable)
        let tier: String?
        let basis: String?                 // "incoming" | "installed"
        let maxRisk: Int                   // the --max-risk limit as a score
    }

    static func emitJSON(_ results: [Result], skipped: [HomebrewCaskInventory.SkippedCask],
                         fetched: Bool, threshold: UpgradeGate.Threshold? = nil,
                         upgrading: Bool = false) {
        var entries: [JSONEntry] = results.map { r in
            var token: String?, installed: String?, available: String?, source = "installed-app"
            if case let .brewCask(t, i, a) = r.target.source {
                source = "brew-cask"; token = t; installed = i; available = a
            }
            return JSONEntry(
                name: r.target.displayName,
                path: r.target.bundleURL.path,
                source: source,
                token: token,
                installedVersion: installed ?? r.installedVersion,
                availableVersion: available,
                summary: r.summary,
                error: r.error,
                skippedReason: nil,
                fetched: fetched ? fetchJSON(r.fetched, declaredSHA256: r.target.declaredSHA256) : nil,
                gate: gateJSON(r.decision, threshold: threshold),
                upgrade: r.upgradeStatus?.rawValue)
        }
        entries += skipped.map { s in
            let skippedGate: GateJSON?
            if let threshold, s.discoveryFailed {
                skippedGate = GateJSON(
                    decision: "held",
                    reason: "couldn't inspect cask — \(s.reason)",
                    score: nil, tier: nil, basis: nil,
                    maxRisk: threshold.maxScore)
            } else {
                skippedGate = nil
            }
            let skippedUpgrade = (upgrading && threshold != nil && s.discoveryFailed)
                ? UpgradeStatus.held.rawValue
                : nil
            return JSONEntry(name: s.token, path: nil, source: "brew-cask", token: s.token,
                             installedVersion: s.installedVersion, availableVersion: s.availableVersion,
                             summary: nil, error: nil, skippedReason: s.reason, fetched: nil,
                             gate: skippedGate, upgrade: skippedUpgrade)
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        if let data = try? encoder.encode(entries), let str = String(data: data, encoding: .utf8) {
            print(str)
        } else {
            die("Failed to encode JSON output.")
        }
    }

    private static func gateJSON(_ d: UpgradeGate.Decision?, threshold: UpgradeGate.Threshold?) -> GateJSON? {
        guard let d, let threshold else { return nil }
        return GateJSON(decision: d.cleared ? "cleared" : "held", reason: d.reason,
                        score: d.score, tier: d.tier?.rawValue, basis: d.basis?.rawValue,
                        maxRisk: threshold.maxScore)
    }

    private static func fetchJSON(_ outcome: FetchOutcome?, declaredSHA256: String?) -> FetchJSON? {
        switch outcome {
        case .none:
            return nil
        case .skipped(let why):
            return FetchJSON(status: "skipped", reason: why, incomingVersion: nil,
                             installedRiskScore: nil, incomingRiskScore: nil,
                             riskScoreDelta: nil, changedSections: nil)
        case .failed(let why):
            return FetchJSON(status: "failed", reason: why, incomingVersion: nil,
                             installedRiskScore: nil, incomingRiskScore: nil,
                             riskScoreDelta: nil, changedSections: nil)
        case .analyzed(let d):
            let sections = d.diff.changedSections.map { sec in
                SectionJSON(title: sec.title, added: sec.added, removed: sec.removed,
                            modified: sec.modified.map { $0.tokens.isEmpty ? $0.display : "\($0.before) → \($0.after)" })
            }
            return FetchJSON(status: "analyzed", reason: nil,
                             incomingVersion: d.incomingVersion,
                             installedRiskScore: d.installedRiskScore,
                             incomingRiskScore: d.incomingRiskScore,
                             riskScoreDelta: d.riskScoreDelta,
                             changedSections: sections,
                             coverageNotes: d.diff.coverageNotes.isEmpty ? nil : d.diff.coverageNotes,
                             installedMainExecutableSHA256: d.diff.left.mainExecutableSHA256,
                             hostnameChanges: d.diff.hostnameChanges,
                             incomingArtifactSHA256: d.diff.right.artifactSHA256,
                             matchesDeclaredSHA256: declaredSHA256.flatMap { $0.count == 64 ? $0.lowercased() == d.diff.right.artifactSHA256 : nil },
                             installedHostnameEvidence: d.installedHostnameEvidence,
                             incomingHostnameEvidence: d.incomingHostnameEvidence)
        }
    }

    // MARK: - Helpers

    static func die(_ message: String) -> Never {
        FileHandle.standardError.write(Data((message + "\n").utf8))
        exit(2)
    }

    private static func plural(_ n: Int) -> String { n == 1 ? "" : "s" }

    private static func tier(from s: String) -> RiskTier? {
        switch s.lowercased() {
        case "low":      return .low
        case "medium":   return .medium
        case "high":     return .high
        case "critical": return .critical
        default:         return nil
        }
    }

    private static func rank(_ t: RiskTier) -> Int {
        switch t {
        case .low:      return 0
        case .medium:   return 1
        case .high:     return 2
        case .critical: return 3
        }
    }
}

/// Optional timing events on stderr keep the JSON report stable for scripts.
enum UpgradeTrace {
    private static let enabled = ProcessInfo.processInfo.environment["PRIVACYCOMMAND_UPGRADE_TRACE"] == "1"

    static func emit(_ event: String, token: String, side: String? = nil) {
        guard enabled else { return }
        var fields: [String: Any] = ["event": event, "token": token, "timestamp": Date().timeIntervalSince1970]
        if let side { fields["side"] = side }
        guard let data = try? JSONSerialization.data(withJSONObject: fields) else { return }
        var line = Data("upgrade-trace ".utf8)
        line.append(data)
        line.append(10)
        try? FileHandle.standardError.write(contentsOf: line)
    }
}

enum UpgradeAudit {
    static func analyzer(token: String, side: String, reuseBaseline: Bool) -> StaticAnalyzer {
        StaticAnalyzer(upgradeCache: UpgradeScanCache.forCLI(allowRead: reuseBaseline) { _ in
            UpgradeTrace.emit("cache-hit", token: token, side: side)
        })
    }
}

/// Scoped `SIGINT`/`SIGTERM` handler for fetch/extraction phases: stops child
/// helpers, detaches mounted DMGs, removes private temp dirs, and exits `128 + sig`.
/// Serialized on its signal queue so `disarm()` guarantees no handler can race
/// into the `brew upgrade` phase.
final class FetchSignalGuard: @unchecked Sendable {
    private let queue: DispatchQueue
    private var sources: [DispatchSourceSignal] = []
    private var previousHandlers: [(Int32, sig_t?)] = []
    private var disarmed = false

    private init(queue: DispatchQueue) {
        self.queue = queue
    }

    static func install(beforeCleanup: (@Sendable () -> Void)? = nil) -> FetchSignalGuard {
        let queue = DispatchQueue(label: "privacycommand.cli.fetch-signal")
        let guardObj = FetchSignalGuard(queue: queue)
        queue.sync {
            for sig in [SIGINT, SIGTERM] {
                let prev = signal(sig, SIG_IGN)
                guardObj.previousHandlers.append((sig, prev))
                let src = DispatchSource.makeSignalSource(signal: sig, queue: queue)
                src.setEventHandler { [weak guardObj] in
                    guard let guardObj, !guardObj.disarmed else { return }
                    guardObj.disarmed = true
                    beforeCleanup?()
                    FetchCleanupRegistry.shared.cleanupAllSynchronously()
                    _exit(128 + sig)
                }
                src.resume()
                guardObj.sources.append(src)
            }
        }
        return guardObj
    }

    func disarm() {
        queue.sync {
            guard !disarmed else { return }
            disarmed = true
            for src in sources { src.cancel() }
            sources.removeAll()
            for (sig, prev) in previousHandlers {
                _ = signal(sig, prev)
            }
            previousHandlers.removeAll()
        }
    }
}

/// Scoped `SIGINT`/`SIGTERM` handler for `brew upgrade`: forwards signals to the
/// active `brew` child and records the interrupt so `applyUpgrades` stops cleanly
/// after `brew` finishes tearing down rather than `_exit`-ing mid-install.
final class UpgradeSignalGuard: @unchecked Sendable {
    private let lock = NSLock()
    private let queue: DispatchQueue
    private var sources: [DispatchSourceSignal] = []
    private var previousHandlers: [(Int32, sig_t?)] = []
    private var activePID: Int32? = nil
    private var receivedSignal: Int32? = nil
    private var disarmed = false

    private init(queue: DispatchQueue) {
        self.queue = queue
    }

    var interruptedSignal: Int32? {
        lock.withLock { receivedSignal }
    }

    static func install() -> UpgradeSignalGuard {
        let queue = DispatchQueue(label: "privacycommand.cli.upgrade-signal")
        let guardObj = UpgradeSignalGuard(queue: queue)
        queue.sync {
            for sig in [SIGINT, SIGTERM] {
                let prev = signal(sig, SIG_IGN)
                guardObj.previousHandlers.append((sig, prev))
                let src = DispatchSource.makeSignalSource(signal: sig, queue: queue)
                src.setEventHandler { [weak guardObj] in
                    guard let guardObj else { return }
                    let pid: Int32? = guardObj.lock.withLock {
                        guard !guardObj.disarmed else { return nil }
                        if guardObj.receivedSignal == nil { guardObj.receivedSignal = sig }
                        return guardObj.activePID
                    }
                    guardObj.signalChild(pid, signal: sig)
                }
                src.resume()
                guardObj.sources.append(src)
            }
        }
        return guardObj
    }

    private func signalChild(_ pid: Int32?, signal sig: Int32) {
        guard let pid, pid > 0 else { return }
        let pgid = getpgid(pid)
        guard pgid > 0 else { return }
        if pgid != getpgrp() {
            _ = kill(-pgid, sig)
        } else {
            _ = kill(pid, sig)
        }
    }

    func setActiveChild(_ pid: Int32) {
        let pendingSig: Int32? = lock.withLock {
            activePID = pid
            return receivedSignal
        }
        if let sig = pendingSig {
            signalChild(pid, signal: sig)
        }
    }

    func clearActiveChild() {
        lock.withLock { activePID = nil }
    }

    func disarm() {
        queue.sync {
            let shouldRestore: Bool = lock.withLock {
                guard !disarmed else { return false }
                disarmed = true
                return true
            }
            guard shouldRestore else { return }
            for src in sources { src.cancel() }
            sources.removeAll()
            for (sig, prev) in previousHandlers {
                _ = signal(sig, prev)
            }
            previousHandlers.removeAll()
        }
    }
}
