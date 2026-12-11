import Foundation

// MARK: - Public types

public struct ReportDiff: Hashable, Sendable {
    public let left: ReportSide
    public let right: ReportSide
    public let riskScoreDelta: Int
    public let sections: [DiffSection]
    public let coverageNotes: [String]
    public let hostnameChanges: [HostnameChange]

    public struct HostnameChange: Codable, Hashable, Sendable {
        public enum Kind: String, Codable, Sendable {
            case newHostname, newInFile, knownInNewFile, removed, earlierOnly, laterOnly, possibleMove, regionChanged, authorityChanged, sliceChanged
        }
        public enum SliceChange: String, Codable, Sendable {
            case sliceIntroduced, sliceDropped, occurrenceAdded, occurrenceRemoved, earlierOnly, laterOnly, formsChanged
        }
        public var architecture: String? = nil
        public var sliceChange: SliceChange? = nil
        public var earlierSliceForms: [String]? = nil
        public var laterSliceForms: [String]? = nil
        public var completeSliceForms: Bool? = nil
        public let host: String
        public let path: String
        public var previousPath: String? = nil
        public let kind: Kind
        public let metadataOnly: Bool
        public var explicitAuthority: Bool? = nil
        /// Distinct later bundle paths retaining this hostname outside the earlier path.
        /// Absent when the later index is unavailable or this row is not an earlier-file loss.
        public var laterOtherFileCount: Int? = nil
        /// A partial later scan makes laterOtherFileCount a lower bound.
        public var laterScanComplete: Bool? = nil
        public let display: String

        private var kindPriority: Int {
            switch kind {
            case .newHostname: 0
            case .newInFile: 1
            case .authorityChanged: 2
            case .regionChanged, .sliceChanged: 3
            case .knownInNewFile: 4
            case .removed: 5
            case .possibleMove: 6
            case .laterOnly: 7
            case .earlierOnly: 8
            }
        }
        fileprivate var isAddition: Bool { kind == .newHostname || kind == .newInFile || kind == .knownInNewFile }
        public var inconclusive: Bool {
            kind == .earlierOnly || kind == .laterOnly || sliceChange == .earlierOnly || sliceChange == .laterOnly || completeSliceForms == false
        }
        fileprivate var previewGroup: String {
            [kind.rawValue, host, architecture, sliceChange?.rawValue].compactMap { $0 }.joined(separator: ":")
        }
        fileprivate var previewRank: (Int, Int, Int, String, String, String) {
            (explicitAuthority == true || kind == .authorityChanged ? 0 : 1, inconclusive ? 1 : 0,
             kindPriority, host, path, previewGroup)
        }
    }

    public struct HostnamePreviewRow: Identifiable, Sendable {
        public var id: String { change.previewGroup }
        public let change: HostnameChange
        public let fileCount: Int
        public var display: String {
            change.display + (fileCount > 1 ? " · same change in \(fileCount) files" : "")
        }
    }

    /// One representative path per change kind and hostname. Prefer explicit authorities,
    /// and keep a confirmed addition and removal visible whenever the comparison has both.
    public func hostnamePreview(for section: DiffSection) -> [HostnamePreviewRow]? {
        guard ["Hostname sources", "Signing and document metadata"].contains(section.title) else { return nil }
        let metadata = section.title == "Signing and document metadata"
        let changes = hostnameChanges.filter { $0.metadataOnly == metadata }
        let groups = Dictionary(grouping: changes, by: \.previewGroup)
        let ordered = groups.values.compactMap { group -> HostnamePreviewRow? in
            guard let first = group.min(by: { $0.previewRank < $1.previewRank }) else { return nil }
            return HostnamePreviewRow(change: first, fileCount: Set(group.map(\.path)).count)
        }.sorted { $0.change.previewRank < $1.change.previewRank }
        let limit = 12
        guard ordered.count > limit else { return ordered }
        let addition = ordered.first { $0.change.isAddition }
        let removal = ordered.first { $0.change.kind == .removed }
        guard let addition, let removal else { return Array(ordered.prefix(limit)) }
        let reserved = [addition.id, removal.id]
        let others = ordered.lazy.filter { !reserved.contains($0.id) }.prefix(limit - reserved.count)
        let selected = Set(reserved + others.map(\.id))
        return ordered.filter { selected.contains($0.id) }
    }

    /// Sections that actually changed (non-empty added or removed).
    public var changedSections: [DiffSection] { sections.filter { !$0.isEmpty } }
    public var hasAnyChange: Bool { !changedSections.isEmpty }

    public struct ReportSide: Hashable, Sendable {
        public let id: UUID
        public let displayName: String
        public let version: String?
        public let artifactSHA256: String?
        public let mainExecutableSHA256: String?
        public let analyzedAt: Date
        public let riskScore: RiskScore
    }

    public struct DiffSection: Hashable, Sendable, Identifiable {
        public var id: String { title }
        public let title: String
        public let added: [String]
        public let removed: [String]
        /// Items present on both sides that differ only by a volatile build
        /// token (e.g. a Rust `/rustc/<hash>/…` path). Surfaced as a single
        /// "modified" entry instead of a separate added + removed pair, so the
        /// diff of a hash-stamped binary isn't drowned in per-build churn.
        public let modified: [Change]

        public init(title: String, added: [String], removed: [String], modified: [Change] = []) {
            self.title = title
            self.added = added
            self.removed = removed
            self.modified = modified
        }

        public var modifiedLabel: String {
            modified.allSatisfy { !$0.tokens.isEmpty } ? "Modified — build token only" : "Evidence comparison"
        }

        public var isEmpty: Bool { added.isEmpty && removed.isEmpty && modified.isEmpty }
        public var totalChanges: Int { added.count + removed.count + modified.count }

        /// One item that changed in place: the same logical entry with a
        /// different volatile token. `display` is the normalised form (volatile
        /// part replaced by a placeholder) for compact rendering; `before`/
        /// `after` keep the full strings for detail/tooltips.
        public struct Change: Hashable, Sendable, Identifiable {
            public var id: String { "\(before)\u{1}\(after)" }
            public let before: String
            public let after: String
            public let display: String
            /// The actual volatile token(s) that changed (e.g. the old vs new
            /// rustc commit hash), kept so the real values stay comparable
            /// instead of being hidden behind the `<hash>` placeholder.
            public let tokens: [TokenChange]

            public init(before: String, after: String, display: String, tokens: [TokenChange] = []) {
                self.before = before
                self.after = after
                self.display = display
                self.tokens = tokens
            }

            /// One volatile token's before → after values.
            public struct TokenChange: Hashable, Sendable {
                public let before: String
                public let after: String
                public init(before: String, after: String) {
                    self.before = before
                    self.after = after
                }
            }
        }
    }
}

// MARK: - Differ

public struct ReportDiffer: Sendable {

    public init() {}

    public func diff(left: RunReport, right: RunReport) -> ReportDiff {
        let leftSide  = makeSide(left)
        let rightSide = makeSide(right)

        let scoreDelta = right.summary.riskScore.score - left.summary.riskScore.score

        let sources = hostnameComparison(left.staticReport, right.staticReport)
        let hints = compareHostHints(left.staticReport, right.staticReport)
        var sections: [ReportDiff.DiffSection] = [
            diffCodeSigning(left, right),
            diffPrivacyKeys(left, right),
            diffEntitlements(left, right),
            diffStringSet(associatedDomains(left.staticReport), associatedDomains(right.staticReport), title: "Associated domains"),
            diffFrameworks(left, right),
            diffURLSchemes(left, right),
            diffEmbeddedBundles(left.staticReport.xpcServices, right.staticReport.xpcServices, title: "XPC services"),
            diffEmbeddedBundles(left.staticReport.helpers,     right.staticReport.helpers,     title: "Helpers"),
            diffEmbeddedBundles(left.staticReport.loginItems,  right.staticReport.loginItems,  title: "Login items"),
            sources.section,
            sources.metadata,
            hints.section,
            diffStringSet(Set(left.staticReport.hardcodedPaths),   Set(right.staticReport.hardcodedPaths),   title: "Hard-coded paths"),
            diffFindings(left, right),
            diffNetworkHosts(left, right),
            diffNetworkCallSites(left, right),
            diffPathCategories(left, right)
        ]

        if (left.staticReport.hostnameEvidence == nil) != (right.staticReport.hostnameEvidence == nil) {
            sections.append(diffStringSet(Set(left.staticReport.hardcodedDomains), Set(right.staticReport.hardcodedDomains),
                                          title: "Saved aggregate hostname lists"))
        }

        return ReportDiff(
            left: leftSide,
            right: rightSide,
            riskScoreDelta: scoreDelta,
            sections: sections,
            coverageNotes: sources.notes + hints.notes, hostnameChanges: sources.records
        )
    }

    // MARK: - Builders

    private func makeSide(_ report: RunReport) -> ReportDiff.ReportSide {
        ReportDiff.ReportSide(
            id: report.id,
            displayName: report.bundle.bundleName ?? report.bundle.bundleID ?? "?",
            version: report.bundle.bundleVersion,
            artifactSHA256: report.staticReport.hostnameEvidence?.artifactSHA256,
            mainExecutableSHA256: report.staticReport.hostnameEvidence?.mainExecutableSHA256,
            analyzedAt: report.endedAt,
            riskScore: report.summary.riskScore
        )
    }

    private func diffPrivacyKeys(_ left: RunReport, _ right: RunReport) -> ReportDiff.DiffSection {
        // Privacy keys can be added / removed AND have their purpose strings
        // edited. We surface key changes here; purpose-string edits come
        // through as "modified" entries with the new purpose appended.
        // Use uniquingKeysWith: rather than uniqueKeysWithValues: —
        // a malformed source Info.plist with duplicate privacy keys
        // would otherwise trap. Keep the last-seen purpose string to
        // match Info.plist's "last write wins" reading semantics.
        let leftMap = Dictionary(
            left.staticReport.declaredPrivacyKeys.map { ($0.rawKey, $0.purposeString) },
            uniquingKeysWith: { _, last in last })
        let rightMap = Dictionary(
            right.staticReport.declaredPrivacyKeys.map { ($0.rawKey, $0.purposeString) },
            uniquingKeysWith: { _, last in last })

        let leftKeys = Set(leftMap.keys), rightKeys = Set(rightMap.keys)

        let addedKeys = rightKeys.subtracting(leftKeys).sorted()
        let removedKeys = leftKeys.subtracting(rightKeys).sorted()

        // Purpose-string edits — show inline, but tag with "(purpose changed)"
        var purposeEdits: [String] = []
        for key in leftKeys.intersection(rightKeys).sorted() where leftMap[key] != rightMap[key] {
            purposeEdits.append("\(key) — purpose: ‘\(leftMap[key] ?? "")’ → ‘\(rightMap[key] ?? "")’")
        }

        return ReportDiff.DiffSection(
            title: "Privacy keys",
            added: addedKeys + purposeEdits,
            removed: removedKeys
        )
    }

    private typealias Comparison = (section: ReportDiff.DiffSection, notes: [String])

    private struct HostRows {
        var newHosts = [String](), newSources = [String](), knownHosts = [String](), removed = [String]()
        var modified = [ReportDiff.DiffSection.Change]()
        func section(_ title: String) -> ReportDiff.DiffSection {
            .init(title: title, added: newHosts + newSources + knownHosts, removed: removed, modified: modified)
        }
    }

    private func hostnameComparison(_ left: StaticReport, _ right: StaticReport)
        -> (section: ReportDiff.DiffSection, metadata: ReportDiff.DiffSection, notes: [String], records: [ReportDiff.HostnameChange]) {
        let metadataTitle = "Signing and document metadata"
        let old = left.hostnameEvidence
        let new = right.hostnameEvidence
        if old == nil, new == nil {
            return (diffStringSet(Set(left.hardcodedDomains), Set(right.hardcodedDomains), title: "Hard-coded domains"),
                    HostRows().section(metadataTitle), ["Hostname sources unavailable in both reports. Only the saved aggregate lists can be compared."], [])
        }
        func coverage(_ evidence: HostnameEvidence?, side: String) -> [String] {
            guard let evidence else { return ["\(side) hostname sources unavailable in this report."] }
            guard evidence.version == HostnameEvidence.currentVersion else { return ["\(side) hostname scanner version \(evidence.version) is unsupported."] }
            let reasons = Set(evidence.limits + evidence.files.flatMap(\.limits))
            let incomplete = reasons.filter { !HostnameEvidence.isTokenScopeNote($0) }.sorted()
            let excluded = reasons.filter(HostnameEvidence.isTokenScopeNote).sorted()
            var notes = [String]()
            if !incomplete.isEmpty { notes.append("\(side) hostname scan incomplete (\(incomplete.joined(separator: ", "))).") }
            if !excluded.isEmpty { notes.append("\(side) hostname scan scope (\(excluded.joined(separator: ", "))).") }
            return notes
        }
        var notes = coverage(old, side: "Earlier") + coverage(new, side: "Later")
        let sameRules = old?.scannerRevision == new?.scannerRevision
        if old != nil, new != nil, !sameRules {
            notes.append("Hostname extraction rules differ between scans.")
        }
        func index(_ value: HostnameEvidence?) -> [String: [HostnameEvidence.File]] {
            guard let value, value.version == HostnameEvidence.currentVersion else { return [:] }
            return Dictionary(grouping: value.files, by: \.path)
        }
        let before = index(old), after = index(new)
        let paths = Set(before.keys).union(after.keys).sorted()
        if old?.version == HostnameEvidence.currentVersion, new?.version == HostnameEvidence.currentVersion {
            var changedFiles = 0
            let fileLimit = 12
            for path in paths {
                let was = Set((before[path] ?? []).flatMap(\.limits))
                let now = Set((after[path] ?? []).flatMap(\.limits))
                guard was != now else { continue }
                changedFiles += 1
                guard changedFiles <= fileLimit else { continue }
                var detail = [String]()
                let added = now.subtracting(was), cleared = was.subtracting(now)
                if !added.isEmpty { detail.append("newly recorded · " + added.sorted().joined(separator: ", ")) }
                if !cleared.isEmpty { detail.append("no longer recorded · " + cleared.sorted().joined(separator: ", ")) }
                notes.append("Hostname scan coverage · " + path + " · " + detail.joined(separator: " · "))
            }
            if changedFiles > fileLimit {
                notes.append("Coverage notes changed in \(changedFiles - fileLimit) more files. See the saved file indexes for all paths.")
            }
        }
        let oldHosts = Set(before.values.joined().flatMap { $0.matches.map(\.host) })
        var laterPaths = [String: Set<String>]()
        for (path, files) in after {
            for file in files {
                for match in file.matches { laterPaths[match.host, default: []].insert(path) }
            }
        }
        let laterScanComplete = new.flatMap { $0.version == HostnameEvidence.currentVersion ? $0.complete : nil }

        var groups = [false: HostRows(), true: HostRows()]
        var records = [ReportDiff.HostnameChange]()
        let moves = componentMoves(left, right, before: before, after: after, records: &records)
        groups[false]?.modified = moves.changes
        groups[true]?.modified = moves.metadata
        for path in paths {
            let a = before[path] ?? [], b = after[path] ?? []
            // A time or retention limit can produce different samples of identical bytes.
            if a.count == 1, b.count == 1, let digest = a[0].verifiedDigest, digest == b[0].verifiedDigest {
                continue
            }
            let prior = Set(a.flatMap { $0.matches.map(\.host) })
            let later = Set(b.flatMap { $0.matches.map(\.host) })
            // A missing file is meaningful only when enumeration finished. Duplicate
            // source records (e.g. from a saved report) make that path ambiguous.
            guard let kind = (a.first ?? b.first)?.executable else { continue }
            func covered(_ files: [HostnameEvidence.File], in evidence: HostnameEvidence?) -> Bool {
                guard sameRules, let evidence, evidence.version == HostnameEvidence.currentVersion,
                      files.count <= 1 else { return false }
                guard let file = files.first else { return evidence.inventoryCovers(executable: kind) }
                // Older indexes marked report-level truncation only once, without naming affected files.
                if evidence.scannerRevision == nil, evidence.limits.contains("Report occurrence limit") { return false }
                return file.complete
            }
            let comparable = covered(a, in: old) && covered(b, in: new)
            if a.count == 1, b.count == 1 {
                let previous = Dictionary(a[0].matches.map { ($0.host, $0) }, uniquingKeysWith: { first, _ in first })
                // Revision 6 first preserved Mach-O subtypes in secondary occurrence labels.
                let compareSlices = sameRules && (old?.scannerRevision ?? 0) >= 6
                let oldSlices = compareSlices ? SliceCoverage(a[0]) : nil
                let newSlices = compareSlices ? SliceCoverage(b[0]) : nil
                for match in b[0].matches {
                    guard let earlier = previous[match.host] else { continue }
                    if !compareSlices, sameRules, a[0].executable, b[0].executable,
                       earlier.slice != nil || match.slice != nil {
                        let note = "Saved hostname occurrences lack comparable subtype-aware slice labels."
                        if !notes.contains(note) { notes.append(note) }
                    }
                    if let oldSlices, let newSlices {
                        for change in sliceChanges(earlier, match, old: oldSlices, new: newSlices) {
                            groups[change.record.metadataOnly]?.modified.append(change.row)
                            records.append(change.record)
                        }
                    }
                    if sameRules, earlier.metadataOnly == match.metadataOnly,
                       let wasAuthority = earlier.explicitAuthority, let isAuthority = match.explicitAuthority {
                        if wasAuthority != isAuthority {
                            let row = "Found in file · \(match.host) · \(b[0].sourceLabel)"
                            let from = wasAuthority ? "explicit authority recorded" : "bare candidate recorded"
                            let to = isAuthority ? "explicit authority recorded" : "bare candidate recorded"
                            let display = row + " · " + from + " → " + to + (comparable ? "" : " · coverage incomplete")
                            let metadata = earlier.metadataOnly == true && match.metadataOnly == true
                            groups[metadata]?.modified.append(.init(before: row + " · " + from, after: row + " · " + to, display: display))
                            records.append(.init(host: match.host, path: path, kind: .authorityChanged, metadataOnly: metadata,
                                                 explicitAuthority: isAuthority, display: display))
                        }
                    }
                    guard sameRules, let wasMetadata = earlier.metadataOnly,
                          let isMetadata = match.metadataOnly, wasMetadata != isMetadata else { continue }
                    let row = "Found in file · \(match.host) · \(b[0].sourceLabel)"
                    let from = wasMetadata ? "only in recorded metadata" : "recorded outside metadata"
                    let to = isMetadata ? "only in recorded metadata" : "recorded outside metadata"
                    let display = row + " · " + from + " → " + to + (comparable ? "" : " · coverage incomplete")
                    groups[false]?.modified.append(.init(before: row + " · " + from, after: row + " · " + to, display: display))
                    records.append(.init(host: match.host, path: path, kind: .regionChanged, metadataOnly: false,
                                         explicitAuthority: match.explicitAuthority, display: display))
                }
            }
            for host in prior.symmetricDifference(later).subtracting(moves.paired[path] ?? []).sorted() {
                let incoming = later.contains(host)
                guard let source = (incoming ? b : a).first(where: { file in file.matches.contains { $0.host == host } }),
                      let match = source.matches.first(where: { $0.host == host }) else { continue }
                let metadata = match.metadataOnly == true
                let row = "Found in file · \(host) · \(source.sourceLabel)"
                let location = " · " + match.locationSummary
                let kind: ReportDiff.HostnameChange.Kind
                let display: String
                let otherFiles = !incoming && laterScanComplete != nil ? laterPaths[host]?.count ?? 0 : nil
                let retention: String
                if let otherFiles, otherFiles > 0 {
                    let files = otherFiles == 1 ? "file" : "files"
                    retention = " · still recorded in \(otherFiles) other \(files)" + (laterScanComplete == false ? " in the partial later scan" : "")
                } else if otherFiles == 0 {
                    retention = laterScanComplete == true ? " · no match in other scanned files" : " · no other match recorded in the partial later scan"
                } else {
                    retention = ""
                }
                if !comparable {
                    kind = incoming ? .laterOnly : .earlierOnly
                    display = "\(row) · \(incoming ? "later" : "earlier") scan only for this file · coverage incomplete" + retention + location
                    let missing = "File comparison inconclusive"
                    groups[metadata]?.modified.append(.init(before: incoming ? missing : row + location, after: incoming ? row + location : missing, display: display))
                } else if !incoming {
                    kind = .removed; display = row + " · removed from this file" + retention + location
                    groups[metadata]?.removed.append(display)
                } else if oldHosts.contains(host) {
                    kind = .knownInNewFile; display = row + " · also recorded elsewhere in earlier build" + location
                    groups[metadata]?.knownHosts.append(display)
                } else if old?.complete == true {
                    kind = .newHostname; display = row + " · new hostname in scanned files" + location
                    groups[metadata]?.newHosts.append(display)
                } else {
                    kind = .newInFile; display = row + " · new in this file" + location
                    groups[metadata]?.newSources.append(display)
                }
                records.append(.init(host: host, path: path, kind: kind, metadataOnly: metadata,
                                     explicitAuthority: match.explicitAuthority, laterOtherFileCount: otherFiles,
                                     laterScanComplete: incoming ? nil : laterScanComplete, display: display))
            }
        }
        return (groups[false, default: HostRows()].section("Hostname sources"),
                groups[true, default: HostRows()].section(metadataTitle), notes, records)
    }

    /// A match keeps one exact occurrence and the names of other observed architectures.
    /// An architecture name must select one checked slice to be usable as evidence.
    private struct SliceCoverage {
        let file: HostnameEvidence.File
        let slices: [String: HostnameEvidence.Slice]
        let inventoryComplete: Bool
        let searched: Set<String>

        init?(_ file: HostnameEvidence.File) {
            guard file.executable, let inventory = file.slices, !inventory.isEmpty,
                  let size = file.size, size > 0, (0...size).contains(file.bytesRead) else { return nil }
            self.file = file
            let grouped = Dictionary(grouping: inventory, by: \.architecture)
            slices = grouped.compactMapValues { entries in
                guard entries.count == 1, let s = entries.first, s.headerRead == true,
                      MachOInspector.DisassemblyArchitecture(cpu: s.cpuType, subtype: s.cpuSubtype)?.rawValue == s.architecture,
                      s.offset >= 0, s.offset <= file.bytesRead - 28, s.length >= 28, s.length <= size - s.offset else { return nil }
                return s
            }
            // Only a checked whole-file thin header proves the slice list on a partial read.
            let thin = inventory.count == 1 && inventory[0].offset == 0 && inventory[0].length == size
            inventoryComplete = slices.count == inventory.count && (thin || file.bytesRead == size)
            let rangeLimits: Set<String> = ["Byte limit", "Embedded executable byte budget", "Scan deadline"]
            let modes = file.coverage ?? []
            let hasOnlyRangeLimits = file.limits.allSatisfy { rangeLimits.contains($0) || HostnameEvidence.isTokenScopeNote($0) }
            searched = Set(slices.values.compactMap { slice in
                guard hasOnlyRangeLimits else { return nil }
                let end = slice.offset + slice.length
                let complete = ["ASCII", "UTF-16LE"].allSatisfy { mode in
                    modes.contains { range in
                        guard range.mode == mode, range.offset == 0, range.length <= file.bytesRead else { return false }
                        // A token touching a clipped prefix can be discarded by the scanner.
                        return range.length > end || (range.length == size && end <= size)
                    }
                }
                return complete ? slice.architecture : nil
            })
        }

        func accountsForEveryOccurrence(_ match: HostnameEvidence.Match, observed: Set<String>) -> Bool {
            guard let occurrences = match.sliceOccurrences else { return observed.count == match.count }
            guard Set(occurrences.map(\.architecture)) == observed else { return false }
            var remaining = match.count
            for item in occurrences {
                guard let slice = slices[item.architecture], item.offset >= slice.offset,
                      item.offset <= slice.offset + slice.length, item.length > 0, item.length <= slice.offset + slice.length - item.offset,
                      item.count > 0, item.count <= remaining else { return false }
                remaining -= item.count
            }
            return remaining == 0
        }

        func observed(_ match: HostnameEvidence.Match) -> Set<String> {
            var names = Set((match.otherArchitectures ?? []).filter { slices[$0] != nil })
            if let first = match.slice, slices[first.architecture] == first,
               let offset = match.offset, let length = match.byteLength, length > 0,
               offset >= first.offset, offset <= first.offset + first.length,
               length <= first.offset + first.length - offset {
                names.insert(first.architecture)
            }
            return names
        }
    }

    private func sliceChanges(_ earlier: HostnameEvidence.Match, _ later: HostnameEvidence.Match,
                              old: SliceCoverage, new: SliceCoverage)
        -> [(record: ReportDiff.HostnameChange, row: ReportDiff.DiffSection.Change)] {
        func explicitAuthority(_ observations: [HostnameEvidence.SliceOccurrence]) -> Bool? {
            guard !observations.isEmpty else { return nil }
            let allMetadata = observations.allSatisfy(\.metadata)
            return observations.contains { $0.form != .bare && (!$0.metadata || allMetadata) }
        }
        let before = old.observed(earlier), after = new.observed(later)
        let label = "Found in file · " + later.host + " · " + new.file.sourceLabel
        let from = "earlier slice matches · " + (before.isEmpty ? "none attributed" : before.sorted().joined(separator: ", "))
        let to = "later slice matches · " + (after.isEmpty ? "none attributed" : after.sorted().joined(separator: ", "))
        var rows: [(record: ReportDiff.HostnameChange, row: ReportDiff.DiffSection.Change)] = before.symmetricDifference(after).sorted().map { arch in
            let gain = after.contains(arch)
            let opposite = gain ? old : new
            let match = gain ? earlier : later
            let observed = gain ? before : after
            let kind: ReportDiff.HostnameChange.SliceChange
            let detail: String
            if opposite.slices[arch] == nil, opposite.inventoryComplete {
                kind = gain ? .sliceIntroduced : .sliceDropped
                detail = gain ? "new executable slice with a match" : "executable slice with a match dropped"
            } else if opposite.searched.contains(arch), opposite.accountsForEveryOccurrence(match, observed: observed) {
                kind = gain ? .occurrenceAdded : .occurrenceRemoved
                detail = gain ? "hostname gained in the scanned slice" : "hostname lost from the scanned slice"
            } else {
                kind = gain ? .laterOnly : .earlierOnly
                detail = gain ? "later slice match only · coverage or attribution incomplete"
                              : "earlier slice match only · coverage or attribution incomplete"
            }
            let selected = (gain ? later : earlier).sliceOccurrences?.filter { $0.architecture == arch }
            let explicit = selected.flatMap(explicitAuthority)
            let metadata = selected.flatMap { $0.isEmpty ? nil : $0.allSatisfy(\.metadata) }
                ?? (earlier.metadataOnly == true && later.metadataOnly == true)
            let display = label + " · " + arch + " · " + detail + " · " + from + " → " + to
            let record = ReportDiff.HostnameChange(architecture: arch, sliceChange: kind, host: later.host,
                path: new.file.path, kind: .sliceChanged, metadataOnly: metadata, explicitAuthority: explicit,
                display: display)
            return (record, .init(before: label + " · " + arch + " · " + from,
                                  after: label + " · " + arch + " · " + to, display: display))
        }
        guard let oldForms = earlier.sliceOccurrences, let newForms = later.sliceOccurrences else { return rows }
        for arch in before.intersection(after).sorted() {
            let oldSlice = oldForms.filter { $0.architecture == arch }
            let newSlice = newForms.filter { $0.architecture == arch }
            let was = Set(oldSlice.map(\.label)).sorted()
            let now = Set(newSlice.map(\.label)).sorted()
            guard !was.isEmpty, !now.isEmpty, was != now else { continue }
            let complete = old.searched.contains(arch) && new.searched.contains(arch)
                && old.accountsForEveryOccurrence(earlier, observed: before) && new.accountsForEveryOccurrence(later, observed: after)
            let oldLabel = was.joined(separator: ", "), newLabel = now.joined(separator: ", ")
            let display = label + " · " + arch + " · " + oldLabel + " → " + newLabel + (complete ? "" : " · observed forms only, coverage incomplete")
            let record = ReportDiff.HostnameChange(architecture: arch, sliceChange: .formsChanged, earlierSliceForms: was,
                laterSliceForms: now, completeSliceForms: complete, host: later.host, path: new.file.path, kind: .sliceChanged,
                metadataOnly: oldSlice.allSatisfy(\.metadata) && newSlice.allSatisfy(\.metadata),
                explicitAuthority: explicitAuthority(newSlice), display: display)
            let source = label + " · " + arch + " · "
            rows.append((record, .init(before: source + oldLabel, after: source + newLabel, display: display)))
        }
        return rows
    }

    // A valid signature and unique team and signing identifier on both sides
    // can corroborate a possible move. Repeated identifiers stay unresolved.
    private func signedPaths(_ report: StaticReport) -> [String: String] {
        let root = report.bundle.url.standardizedFileURL.path + "/"
        let entries = report.bundleSigning.entries.compactMap { item -> (String, String)? in
            let path = item.url.standardizedFileURL.path
            guard path.hasPrefix(root), item.validates, let team = item.teamID, !team.isEmpty,
                  let id = item.signingIdentifier, !id.isEmpty else { return nil }
            return (team + "/" + id, String(path.dropFirst(root.count)))
        }
        return Dictionary(grouping: entries, by: { $0.0 }).compactMapValues {
            $0.count == 1 ? $0[0].1 : nil
        }
    }

    private func componentMoves(_ left: StaticReport, _ right: StaticReport,
                                before: [String: [HostnameEvidence.File]], after: [String: [HostnameEvidence.File]],
                                records: inout [ReportDiff.HostnameChange])
        -> (changes: [ReportDiff.DiffSection.Change], metadata: [ReportDiff.DiffSection.Change], paired: [String: Set<String>]) {
        let leftIDs = signedPaths(left), rightIDs = signedPaths(right)
        var changes = [ReportDiff.DiffSection.Change](), metadata = [ReportDiff.DiffSection.Change]()
        var paired = [String: Set<String>]()
        for id in Set(leftIDs.keys).intersection(rightIDs.keys).sorted() {
            guard let from = leftIDs[id], let to = rightIDs[id], from != to,
                  after[from] == nil, before[to] == nil, before[from]?.count == 1, after[to]?.count == 1,
                  let a = before[from]?.first, let b = after[to]?.first, a.executable, b.executable else { continue }
            let shared = Set(a.matches.map(\.host)).intersection(b.matches.map(\.host))
            for host in shared.sorted() {
                let prefix = "Found in file · \(host) · "
                let change = ReportDiff.DiffSection.Change(before: "Possible component move · " + prefix + a.sourceLabel,
                                     after: prefix + b.sourceLabel,
                                      display: "\(prefix)possible component move · \(from) → \(to) (\(id))")
                let metadataOnly = a.matches.first(where: { $0.host == host })?.metadataOnly == true
                    && b.matches.first(where: { $0.host == host })?.metadataOnly == true
                records.append(.init(host: host, path: to, previousPath: from, kind: .possibleMove,
                                     metadataOnly: metadataOnly, explicitAuthority: b.matches.first(where: { $0.host == host })?.explicitAuthority,
                                     display: change.display))
                if metadataOnly {
                    metadata.append(change)
                } else { changes.append(change) }
            }
            paired[from] = shared
            paired[to] = shared
        }
        return (changes, metadata, paired)
    }

    private func compareHostHints(_ left: StaticReport, _ right: StaticReport) -> Comparison {
        let before = Dictionary(grouping: left.comparisonCallSites, by: \.function)
        let after = Dictionary(grouping: right.comparisonCallSites, by: \.function)
        let names = Set(before.keys).intersection(after.keys)
        var changes = [ReportDiff.DiffSection.Change](), notes = [String]()
        var ambiguous = 0, partial = 0, unpairedSlices = 0
        let sameApp = left.bundle.bundleID != nil && left.bundle.bundleID == right.bundle.bundleID
        for name in names.sorted() where sameApp {
            let a = Dictionary(grouping: before[name] ?? [], by: \.architecture)
            let b = Dictionary(grouping: after[name] ?? [], by: \.architecture)
            let shared = Set(a.keys.compactMap { $0 }).intersection(b.keys.compactMap { $0 })
            if shared.isEmpty { unpairedSlices += 1 }
            for arch in shared.sorted() {
                guard let old = a[arch], let new = b[arch], old.count == 1, new.count == 1,
                      old[0].ambiguousSymbol != true, new[0].ambiguousSymbol != true,
                      name.range(of: #"^(?:_*sub_|_*fun_|_*fn_|_*func_|_*0x|_*lldb_unnamed_symbol|_*unnamed_)"#,
                                 options: [.regularExpression, .caseInsensitive]) == nil else {
                    ambiguous += 1
                    continue
                }
                guard old[0].incompleteBody != true, new[0].incompleteBody != true else { partial += 1; continue }
                let earlier = old[0].nearbyHostnames, later = new[0].nearbyHostnames
                guard earlier != later else { continue }
                func label(_ values: [String]) -> String {
                    "Code evidence · \(name) · \(arch) · nearby hostname hints · " + (values.isEmpty ? "none recorded" : values.joined(separator: ", "))
                }
                changes.append(.init(before: label(earlier), after: label(later), display: "\(label(earlier)) → \(label(later))"))
            }
        }
        let usableName = #"^(?:_*sub_|_*fun_|_*fn_|_*func_|_*0x|_*lldb_unnamed_symbol|_*unnamed_)"#
        func oneSided(_ report: StaticReport, comparedTo other: StaticReport) -> [String] {
            guard sameApp else { return [] }
            let completed = Set(other.completeCodeSlices ?? [])
            let otherSites = Dictionary(grouping: other.comparisonCallSites, by: \.function)
            return report.comparisonCallSites.compactMap { site in
                guard let arch = site.architecture, completed.contains(arch), site.incompleteBody != true,
                      site.ambiguousSymbol != true, !site.nearbyHostnames.isEmpty,
                      site.function.range(of: usableName, options: [.regularExpression, .caseInsensitive]) == nil,
                      !(otherSites[site.function] ?? []).contains(where: { $0.architecture == arch }) else { return nil }
                return "Code evidence · \(site.function) · \(arch) · nearby hostname hints · " + site.nearbyHostnames.joined(separator: ", ")
            }.sorted()
        }
        if ambiguous > 0 { notes.append("Skipped hostname-hint comparison for \(ambiguous) ambiguous function name(s).") }
        if partial > 0 { notes.append("Skipped hostname-hint comparison for \(partial) incomplete function body/bodies.") }
        if unpairedSlices > 0 { notes.append("Named code hints require matching recorded architecture slices.") }
        if !names.isEmpty, !sameApp { notes.append("Named code hints were not paired across missing or different app identities.") }
        if let limit = left.networkCallSiteLimit { notes.append("Earlier main-executable code coverage · " + limit) }
        if let limit = right.networkCallSiteLimit { notes.append("Later main-executable code coverage · " + limit) }
        return (.init(title: "Main executable code hints", added: oneSided(right, comparedTo: left),
                      removed: oneSided(left, comparedTo: right), modified: changes), notes)
    }

    private func diffNetworkCallSites(_ left: RunReport, _ right: RunReport) -> ReportDiff.DiffSection {
        let before = left.staticReport.comparisonCallSites, after = right.staticReport.comparisonCallSites
        let a = Set(before.compactMap(\.architecture)), b = Set(after.compactMap(\.architecture))
        let shared = a.union(left.staticReport.completeCodeSlices ?? []).intersection(b.union(right.staticReport.completeCodeSlices ?? []))
        let legacy = a.isEmpty && b.isEmpty
            && left.staticReport.completeCodeSlices == nil && right.staticReport.completeCodeSlices == nil
        func keys(_ sites: [DisassemblyAnalyzer.NetworkCallSite]) -> Set<String> {
            Set(sites.compactMap { site in
                guard legacy || site.architecture.map(shared.contains) == true else { return nil }
                let syms = site.calls.map(\.symbol).sorted().joined(separator: ", ")
                let slice = site.architecture.map { " · " + $0 } ?? ""
                return "\(site.function) [\(syms)]\(slice)"
            })
        }
        let oldKeys = keys(before), newKeys = keys(after)
        func confirmed(_ sites: [DisassemblyAnalyzer.NetworkCallSite], comparedTo existing: Set<String>,
                       in report: StaticReport) -> [String] {
            let completed = Set(report.completeCodeSlices ?? [])
            let comparable = legacy ? sites : sites.filter { $0.architecture.map(completed.contains) == true && $0.incompleteBody != true }
            return keys(comparable).subtracting(existing).sorted()
        }
        return .init(title: "Network call sites", added: confirmed(after, comparedTo: oldKeys, in: left.staticReport),
                     removed: confirmed(before, comparedTo: newKeys, in: right.staticReport))
    }

    private func associatedDomains(_ report: StaticReport) -> Set<String> {
        guard case let .array(entries) = report.entitlements.raw["com.apple.developer.associated-domains"] else { return [] }
        return Set(entries.compactMap { entry in
            guard case let .string(value) = entry else { return nil }
            let parts = value.split(separator: ":", maxSplits: 1)
            guard parts.count == 2, ["applinks", "webcredentials", "activitycontinuation", "appclips"].contains(parts[0]),
                  let authority = parts[1].split(separator: "?", maxSplits: 1).first else { return nil }
            let host = authority.hasPrefix("*.") ? authority.dropFirst(2) : authority[...]
            guard DomainValidator.isRegisteredHostname(String(host)) else { return nil }
            return "\(parts[0]):\(authority.lowercased())"
        })
    }

    private func diffCodeSigning(_ left: RunReport, _ right: RunReport) -> ReportDiff.DiffSection {
        let l = left.staticReport.codeSigning
        let r = right.staticReport.codeSigning
        var added: [String] = []
        var removed: [String] = []
        if l.teamIdentifier != r.teamIdentifier {
            if let old = l.teamIdentifier { removed.append("Team ID: \(old)") }
            if let new = r.teamIdentifier { added.append("Team ID: \(new)") }
        }
        if l.signingIdentifier != r.signingIdentifier {
            if let old = l.signingIdentifier { removed.append("Signing ID: \(old)") }
            if let new = r.signingIdentifier { added.append("Signing ID: \(new)") }
        }
        if l.validates != r.validates {
            if r.validates { added.append("Code signature validates") }
            else { removed.append("Code signature validates") }
        }
        return ReportDiff.DiffSection(title: "Code signing", added: added, removed: removed)
    }

    private func diffEntitlements(_ left: RunReport, _ right: RunReport) -> ReportDiff.DiffSection {
        let leftRaw  = left.staticReport.entitlements.raw
        let rightRaw = right.staticReport.entitlements.raw
        let leftEnt  = Set(leftRaw.keys)
        let rightEnt = Set(rightRaw.keys)
        let added    = rightEnt.subtracting(leftEnt).sorted()
        let removed  = leftEnt.subtracting(rightEnt).sorted()
        var modified: [ReportDiff.DiffSection.Change] = []
        for key in leftEnt.intersection(rightEnt).sorted() {
            guard let lv = leftRaw[key], let rv = rightRaw[key], lv != rv else { continue }
            let prev = Self.entitlementPreview(lv)
            let next = Self.entitlementPreview(rv)
            let before = "\(key) = \(prev)"
            let after  = "\(key) = \(next)"
            modified.append(.init(before: before, after: after, display: "\(key): \(prev) → \(next)", tokens: []))
        }
        return ReportDiff.DiffSection(title: "Entitlements", added: added, removed: removed, modified: modified)
    }

    private static func entitlementPreview(_ value: PlistValue) -> String {
        let text: String
        switch value {
        case .string(let s): text = "\"\(s)\""
        case .bool(let b):   text = b ? "true" : "false"
        case .int(let i):    text = "\(i)"
        case .double(let d): text = "\(d)"
        case .date(let dt):  text = ISO8601DateFormatter().string(from: dt)
        case .data(let d):   text = "<\(d.count) bytes>"
        case .array(let a):  text = "[" + a.prefix(6).map(entitlementPreview).joined(separator: ", ") + (a.count > 6 ? ", …" : "") + "]"
        case .dict(let d):   text = "{" + d.keys.sorted().prefix(6).map { "\($0): \(entitlementPreview(d[$0]!))" }.joined(separator: ", ") + (d.count > 6 ? ", …" : "") + "}"
        }
        return text.count > 120 ? String(text.prefix(119)) + "…" : text
    }

    private func diffFrameworks(_ left: RunReport, _ right: RunReport) -> ReportDiff.DiffSection {
        let leftFW  = Set(left.staticReport.frameworks.compactMap  { $0.bundleID ?? $0.url.lastPathComponent })
        let rightFW = Set(right.staticReport.frameworks.compactMap { $0.bundleID ?? $0.url.lastPathComponent })
        return diffStringSet(leftFW, rightFW, title: "Frameworks")
    }

    private func diffURLSchemes(_ left: RunReport, _ right: RunReport) -> ReportDiff.DiffSection {
        let leftSch  = Set(left.staticReport.urlSchemes.flatMap(\.schemes))
        let rightSch = Set(right.staticReport.urlSchemes.flatMap(\.schemes))
        return diffStringSet(leftSch, rightSch, title: "URL schemes")
    }

    private func diffEmbeddedBundles(_ leftBundles: [BundleRef],
                                     _ rightBundles: [BundleRef],
                                     title: String) -> ReportDiff.DiffSection {
        let leftSet  = Set(leftBundles.compactMap  { $0.bundleID ?? $0.url.lastPathComponent })
        let rightSet = Set(rightBundles.compactMap { $0.bundleID ?? $0.url.lastPathComponent })
        return diffStringSet(leftSet, rightSet, title: title)
    }

    private func diffFindings(_ left: RunReport, _ right: RunReport) -> ReportDiff.DiffSection {
        // Compare by message string — same warning twice across versions
        // shouldn't show as a diff.
        let leftSet  = Set(left.staticReport.warnings.map  { "[\($0.severity.rawValue)] \($0.message)" })
        let rightSet = Set(right.staticReport.warnings.map { "[\($0.severity.rawValue)] \($0.message)" })
        return diffStringSet(leftSet, rightSet, title: "Findings")
    }

    private func diffNetworkHosts(_ left: RunReport, _ right: RunReport) -> ReportDiff.DiffSection {
        func hosts(_ report: RunReport) -> Set<String> {
            let events = report.events.compactMap { event -> NetworkEvent? in
                if case .network(let value) = event { return value }
                return nil
            }
            if events.isEmpty { return Set(report.summary.topRemoteHosts.map(\.host)) }
            return Set(HostFrequency.summarize(events).prefix(20).map(\.host))
        }
        return diffStringSet(hosts(left), hosts(right), title: "Top remote hosts")
    }

    private func diffPathCategories(_ left: RunReport, _ right: RunReport) -> ReportDiff.DiffSection {
        // Categories that appear on one side but not the other; ignores
        // count differences (those would create noise).
        let leftSet  = Set(left.summary.topPathCategories.map  { $0.category.rawValue })
        let rightSet = Set(right.summary.topPathCategories.map { $0.category.rawValue })
        return diffStringSet(leftSet, rightSet, title: "Path categories touched")
    }

    private func diffStringSet(_ left: Set<String>, _ right: Set<String>, title: String) -> ReportDiff.DiffSection {
        let added   = Array(right.subtracting(left)).sorted()
        let removed = Array(left.subtracting(right)).sorted()
        let c = coalesceVolatile(added: added, removed: removed)
        return ReportDiff.DiffSection(title: title, added: c.added, removed: c.removed, modified: c.modified)
    }

    // MARK: - Volatile-token coalescing

    /// Pair an added item with a removed item when the two are identical after
    /// normalising volatile build tokens. Such a pair is the *same* item
    /// rebuilt (e.g. a Rust binary's `/rustc/<commit>/library/std/…` path where
    /// only the commit hash rotates), not a genuine add + remove — collapsing
    /// it into a single "modified" entry keeps the diff readable.
    func coalesceVolatile(added: [String], removed: [String])
        -> (added: [String], removed: [String], modified: [ReportDiff.DiffSection.Change]) {

        // Bucket only the removed items that actually carry a volatile token
        // (their normalised form differs from the original); nothing else can
        // ever pair. Sort buckets so pairing is deterministic.
        var removedByKey: [String: [String]] = [:]
        for r in removed {
            let key = Self.normalizeVolatile(r)
            if key != r { removedByKey[key, default: []].append(r) }
        }
        for key in removedByKey.keys { removedByKey[key]?.sort() }

        var remainingAdded: [String] = []
        var modified: [ReportDiff.DiffSection.Change] = []
        var consumedRemoved = Set<String>()

        for a in added {
            let key = Self.normalizeVolatile(a)
            if key != a, var bucket = removedByKey[key], !bucket.isEmpty {
                let before = bucket.removeFirst()
                removedByKey[key] = bucket
                consumedRemoved.insert(before)
                modified.append(.init(before: before, after: a, display: key,
                                      tokens: Self.tokenChanges(before: before, after: a)))
            } else {
                remainingAdded.append(a)
            }
        }

        let remainingRemoved = removed.filter { !consumedRemoved.contains($0) }
        return (remainingAdded,
                remainingRemoved,
                modified.sorted { $0.display < $1.display })
    }

    /// Replace per-build volatile identifiers with stable placeholders so that
    /// strings differing only by a build token compare equal. Conservative —
    /// only UUIDs and hex runs of 16+ chars (git/rustc commit hashes, cargo
    /// registry hashes) are touched, so unrelated items aren't merged.
    static func normalizeVolatile(_ s: String) -> String {
        s.replacing(uuidPattern, with: "<id>")
         .replacing(hashPattern, with: "<hash>")
    }
    private static let uuidPattern =
        try! Regex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
    private static let hashPattern = try! Regex("[0-9a-fA-F]{16,}")

    /// The actual volatile tokens that differ between two otherwise-identical
    /// strings, paired by position. Because both sides normalise to the same
    /// form, their token lists line up 1:1; we keep only the ones that changed.
    static func tokenChanges(before: String, after: String) -> [ReportDiff.DiffSection.Change.TokenChange] {
        let b = volatileTokens(before), a = volatileTokens(after)
        guard b.count == a.count else { return [] }
        return zip(b, a).filter { $0 != $1 }.map { .init(before: $0, after: $1) }
    }

    /// Volatile tokens (UUIDs and 16+ hex runs) in left-to-right order — the
    /// same spans `normalizeVolatile` would replace.
    static func volatileTokens(_ s: String) -> [String] {
        s.matches(of: volatilePattern).map { String(s[$0.range]) }
    }
    private static let volatilePattern = try! Regex(
        "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{16,}")
}
