import SwiftUI
import UniformTypeIdentifiers
#if SWIFT_PACKAGE
import privacycommandCore
#endif

/// Side-by-side comparison of two saved runs. Presented as a sheet from the
/// History tab. Two pickers select the runs; the body shows a per-section
/// added/removed list with color cues.
struct CompareView: View {
    @EnvironmentObject var coordinator: AnalysisCoordinator

    @State private var leftID: UUID?
    @State private var rightID: UUID?
    @State private var comparison: DesktopRunComparison?
    @State private var showOnlyChanges = true
    @State private var loadError: String?

    let onClose: () -> Void

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            pickers
            Divider()
            content
        }
        .frame(minWidth: 880, minHeight: 600)
        .onAppear { primeDefaults() }
    }

    // MARK: - Header

    private var header: some View {
        HStack {
            Text("Compare runs").font(.title2.bold())
            Spacer()
            Toggle("Show only changes", isOn: $showOnlyChanges)
                .toggleStyle(.switch)
                .labelsHidden()
            Text("Show only changes").font(.callout).foregroundStyle(.secondary)
            Button("Done", action: onClose).keyboardShortcut(.return)
        }
        .padding()
    }

    // MARK: - Pickers

    private var pickers: some View {
        HStack(alignment: .top, spacing: 12) {
            picker(title: "Left", selection: $leftID, exclude: rightID)
                .frame(maxWidth: .infinity, alignment: .leading)
            Image(systemName: "arrow.left.arrow.right")
                .foregroundStyle(.secondary)
                .padding(.top, 32)
            picker(title: "Right", selection: $rightID, exclude: leftID)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding()
        .onChange(of: leftID) { _ in recomputeDiff() }
        .onChange(of: rightID) { _ in recomputeDiff() }
    }

    private func picker(title: String, selection: Binding<UUID?>, exclude: UUID?) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.subheadline.bold()).foregroundStyle(.secondary)
            Picker("", selection: selection) {
                Text("— Pick a run —").tag(nil as UUID?)
                ForEach(coordinator.recentRuns.filter { $0.id != exclude }) { meta in
                    Text(label(for: meta)).tag(meta.id as UUID?)
                }
            }
            .labelsHidden()
            if let id = selection.wrappedValue,
               let meta = coordinator.recentRuns.first(where: { $0.id == id }) {
                runSummaryCard(meta: meta)
            }
        }
    }

    private func label(for meta: RunReportMeta) -> String {
        let v = meta.bundle.bundleVersion.map { " v\($0)" } ?? ""
        let when = meta.endedAt.formatted(date: .abbreviated, time: .shortened)
        return "\(meta.displayName)\(v) — \(when)"
    }

    private func runSummaryCard(meta: RunReportMeta) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            RiskTierBadge(score: meta.summary.riskScore)
            Text("\(meta.summary.networkEventCount) net · \(meta.summary.fileEventCount) file")
                .font(.caption.monospaced()).foregroundStyle(.secondary)
        }
        .padding(.vertical, 4)
    }

    // MARK: - Content

    @ViewBuilder
    private var content: some View {
        if let err = loadError {
            VStack(spacing: 6) {
                Image(systemName: "exclamationmark.triangle")
                    .foregroundStyle(.orange).font(.title)
                Text("Couldn't load runs").font(.headline)
                Text(err).font(.callout).foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .padding()
        } else if let comparison {
            let diff = comparison.diff
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    headlineCard(diff)
                    ForEach(diff.coverageNotes, id: \.self) { note in
                        Text(note).font(.caption).foregroundStyle(.secondary)
                    }
                    let sections = showOnlyChanges ? diff.changedSections : diff.sections
                    if sections.isEmpty {
                        emptyState
                    } else {
                        ForEach(sections) { section in
                            sectionView(section, comparison: comparison)
                        }
                    }
                }
                .padding(20)
            }
        } else {
            VStack {
                Spacer()
                Text("Pick two runs above to compare them.")
                    .foregroundStyle(.secondary)
                Spacer()
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private func headlineCard(_ diff: ReportDiff) -> some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 16) {
                    sideSummary(diff.left, role: "Baseline (left)")
                    Image(systemName: "arrow.right").foregroundStyle(.secondary)
                    sideSummary(diff.right, role: "Compared (right)")
                    Spacer()
                    deltaCard(diff)
                }
                Divider()
                changeSummary(diff)
            }
            .padding(8)
        }
    }

    /// One-line plain-language summary framed from the right app's point of
    /// view: "<right> adds N, removes M vs <left>". Makes it obvious that the
    /// right column is the one whose changes are listed below.
    private func changeSummary(_ diff: ReportDiff) -> some View {
        let added = diff.sections.reduce(0) { $0 + $1.added.count }
        let removed = diff.sections.reduce(0) { $0 + $1.removed.count }
        let modified = diff.sections.reduce(0) { $0 + $1.modified.count }
        return HStack(spacing: 8) {
            Text(diff.right.displayName).font(.callout.bold())
            if added == 0 && removed == 0 && modified == 0 {
                Text("has no tracked changes vs \(diff.left.displayName)")
                    .font(.callout).foregroundStyle(.secondary)
            } else {
                if added > 0 {
                    Label("\(added) added", systemImage: "plus.circle.fill")
                        .font(.callout).foregroundStyle(.green)
                }
                if removed > 0 {
                    Label("\(removed) removed", systemImage: "minus.circle.fill")
                        .font(.callout).foregroundStyle(.red)
                }
                if modified > 0 {
                    Label("\(modified) modified", systemImage: "arrow.triangle.2.circlepath.circle.fill")
                        .font(.callout).foregroundStyle(.orange)
                }
                Text("vs \(diff.left.displayName)")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Spacer()
        }
    }

    private func sideSummary(_ side: ReportDiff.ReportSide, role: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(role.uppercased())
                .font(.caption2.bold()).foregroundStyle(.secondary)
            Text(side.displayName).font(.headline)
            HStack(spacing: 6) {
                if let v = side.version {
                    Text("v\(v)").font(.caption.monospaced()).foregroundStyle(.secondary)
                }
                Text(side.analyzedAt.formatted(date: .abbreviated, time: .omitted))
                    .font(.caption).foregroundStyle(.secondary)
            }
            RiskTierBadge(score: side.riskScore)
        }
    }

    private func deltaCard(_ diff: ReportDiff) -> some View {
        VStack(alignment: .trailing, spacing: 2) {
            Text("Risk Δ")
                .font(.caption).foregroundStyle(.secondary)
            HStack(spacing: 4) {
                Image(systemName: deltaIcon(diff.riskScoreDelta))
                Text(deltaText(diff.riskScoreDelta))
                    .font(.title3.bold().monospacedDigit())
            }
            .foregroundStyle(deltaColor(diff.riskScoreDelta))
        }
    }

    private func sectionView(_ s: ReportDiff.DiffSection, comparison: DesktopRunComparison) -> some View {
        let rightName = comparison.diff.right.displayName
        return GroupBox(label: HStack(spacing: 8) {
            Text(s.title)
            Spacer()
            if !s.added.isEmpty {
                Text("+\(s.added.count)")
                    .font(.caption.monospacedDigit().bold()).foregroundStyle(.green)
            }
            if !s.removed.isEmpty {
                Text("−\(s.removed.count)")
                    .font(.caption.monospacedDigit().bold()).foregroundStyle(.red)
            }
            if !s.modified.isEmpty {
                Text("~\(s.modified.count)")
                    .font(.caption.monospacedDigit().bold()).foregroundStyle(.orange)
            }
        }) {
            VStack(alignment: .leading, spacing: 6) {
                if s.isEmpty {
                    Text("No changes").font(.callout).foregroundStyle(.secondary)
                } else if let rows = comparison.diff.hostnamePreview(for: s) {
                    HostnameChangePreview(rows: rows, section: s, comparison: comparison)
                        .id([comparison.diff.left.id, comparison.diff.right.id])
                } else {
                    diffList("Added in \(rightName)", items: s.added, color: .green, symbol: "plus")
                    diffList("Removed in \(rightName)", items: s.removed, color: .red, symbol: "minus")
                    modifiedList(s.modifiedLabel, changes: s.modified)
                }
            }
            .padding(8)
        }
    }

    @ViewBuilder
    private func diffList(_ label: String, items: [String], color: Color, symbol: String) -> some View {
        if !items.isEmpty {
            VStack(alignment: .leading, spacing: 3) {
                Text(label).font(.caption.bold()).foregroundStyle(color)
                ForEach(items, id: \.self) { item in
                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                        Image(systemName: symbol).font(.caption2).foregroundStyle(color)
                        Text(item).font(.callout)
                            .lineLimit(2).truncationMode(.middle)
                    }
                }
            }
        }
    }

    /// Items that changed only by a volatile build token (e.g. a Rust
    /// `/rustc/<hash>/…` path). Shows the normalised form with the token elided
    /// to a placeholder; the full before → after is on hover.
    @ViewBuilder
    private func modifiedList(_ label: String, changes: [ReportDiff.DiffSection.Change]) -> some View {
        if !changes.isEmpty {
            VStack(alignment: .leading, spacing: 3) {
                Text(label).font(.caption.bold()).foregroundStyle(.orange)
                tokenSummary(changes)
                ForEach(changes) { change in
                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                        Image(systemName: "arrow.triangle.2.circlepath")
                            .font(.caption2).foregroundStyle(.orange)
                        Text(change.display).font(.callout)
                            .lineLimit(2).truncationMode(.middle)
                    }
                    .help("\(change.before)\n→ \(change.after)")
                }
            }
        }
    }

    /// The actual volatile token(s) that changed across this section — usually
    /// one (the rebuilt binary's commit hash). Shown selectable so the real
    /// before/after values stay comparable, not just the elided `<hash>` form.
    @ViewBuilder
    private func tokenSummary(_ changes: [ReportDiff.DiffSection.Change]) -> some View {
        let tokens = Self.distinctTokens(changes)
        ForEach(Array(tokens.enumerated()), id: \.offset) { _, t in
            HStack(spacing: 4) {
                Image(systemName: "number").font(.caption2).foregroundStyle(.secondary)
                Text("\(t.before)  →  \(t.after)")
                    .font(.caption.monospaced()).foregroundStyle(.secondary)
                    .lineLimit(1).truncationMode(.middle)
                    .textSelection(.enabled)
            }
        }
    }

    static func distinctTokens(_ changes: [ReportDiff.DiffSection.Change])
        -> [ReportDiff.DiffSection.Change.TokenChange] {
        var seen = Set<ReportDiff.DiffSection.Change.TokenChange>()
        var out: [ReportDiff.DiffSection.Change.TokenChange] = []
        for c in changes { for t in c.tokens where seen.insert(t).inserted { out.append(t) } }
        return out.sorted { $0.before < $1.before }
    }

    private var emptyState: some View {
        HStack {
            Image(systemName: "checkmark.seal.fill").foregroundStyle(.green)
            Text("No differences in any tracked section.")
                .foregroundStyle(.secondary)
        }
        .padding(.vertical, 30)
        .frame(maxWidth: .infinity)
    }

    // MARK: - Helpers

    private func primeDefaults() {
        // Default to comparing the two newest runs if at least two exist.
        let metas = coordinator.recentRuns
        if leftID == nil, metas.count >= 2 {
            leftID  = metas[1].id   // older
            rightID = metas[0].id   // newer
            recomputeDiff()
        }
    }

    private func recomputeDiff() {
        loadError = nil
        guard let leftID, let rightID else { comparison = nil; return }
        do {
            let l = try RunStore.shared.load(id: leftID)
            let r = try RunStore.shared.load(id: rightID)
            comparison = DesktopRunComparison(left: l, right: r)
        } catch {
            comparison = nil
            loadError = error.localizedDescription
        }
    }

    private func deltaIcon(_ d: Int) -> String {
        if d > 0 { return "arrow.up" }
        if d < 0 { return "arrow.down" }
        return "equal"
    }
    private func deltaText(_ d: Int) -> String {
        if d > 0 { return "+\(d)" }
        if d < 0 { return "\(d)" }
        return "0"
    }
    private func deltaColor(_ d: Int) -> Color {
        if d > 5  { return .red }
        if d > 0  { return .orange }
        if d < -5 { return .green }
        if d < 0  { return .green.opacity(0.6) }
        return .secondary
    }
}

struct DesktopRunComparison {
    let diff: ReportDiff
    let earlier: HostnameEvidence.InspectionBuild
    let later: HostnameEvidence.InspectionBuild

    init(left: RunReport, right: RunReport) {
        diff = ReportDiffer().diff(left: left, right: right)
        earlier = .init(left.staticReport)
        later = .init(right.staticReport)
    }
}

struct HostnameChangePreview: View {
    let rows: [ReportDiff.HostnamePreviewRow]
    let section: ReportDiff.DiffSection
    let comparison: DesktopRunComparison
    @State private var expanded = false
    @State private var selected: HostnameEvidence.InspectionTarget?

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if expanded {
                let metadata = section.title == "Signing and document metadata"
                let changes = comparison.diff.hostnameChanges.filter { $0.metadataOnly == metadata }
                group("Added", changes: changes.filter { [.newHostname, .newInFile, .knownInNewFile].contains($0.kind) })
                group("Removed", changes: changes.filter { $0.kind == .removed })
                group("Evidence comparison", changes: changes.filter {
                    [.authorityChanged, .regionChanged, .possibleMove, .sliceChanged, .earlierOnly, .laterOnly].contains($0.kind)
                })
            } else {
                ForEach(rows) { item in row(item.change, display: item.display) }
                if rows.count < section.totalChanges {
                    Button("Show all \(section.totalChanges) changes") { expanded = true }
                }
            }
        }
        .sheet(item: $selected) { target in
            ComparisonExecutableInspector(target: target)
        }
    }

    @ViewBuilder
    private func group(_ label: String, changes: [ReportDiff.HostnameChange]) -> some View {
        if !changes.isEmpty {
            Text(label).font(.caption.bold())
            ForEach(changes, id: \.self) { change in row(change, display: change.display) }
        }
    }

    private func row(_ change: ReportDiff.HostnameChange, display: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Group {
                switch change.kind {
                case .newHostname, .newInFile, .knownInNewFile:
                    Image(systemName: "plus").foregroundStyle(.green)
                case .removed:
                    Image(systemName: "minus").foregroundStyle(.red)
                default:
                    Image(systemName: "arrow.triangle.2.circlepath").foregroundStyle(.orange)
                }
            }
            .font(.caption2).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(display).font(.callout).textSelection(.enabled)
                HStack {
                    inspectButton(comparison.earlier.target(for: change, side: .earlier), lockedSlice: change.architecture != nil)
                    inspectButton(comparison.later.target(for: change, side: .later), lockedSlice: change.architecture != nil)
                }
                if let target = comparison.earlier.resource(for: change, side: .earlier) { ResourceChangeDetails(target: target) }
                if let target = comparison.later.resource(for: change, side: .later) { ResourceChangeDetails(target: target) }
            }
        }
    }

    @ViewBuilder
    private func inspectButton(_ target: HostnameEvidence.InspectionTarget?, lockedSlice: Bool) -> some View {
        if let target {
            Button("Inspect \(target.side.rawValue) executable") { selected = target }
                .controlSize(.small)
                .help("\(target.file.path) · \(target.slice.architecture) · \(target.match.host)")
            let slices = target.match.recordedSlices(in: target.file)
            if !lockedSlice && slices.count > 1 {
                Menu("Choose \(target.side.rawValue) slice") {
                    ForEach(slices, id: \.self) { slice in
                        Button(slice.architecture) { selected = target.selecting(slice) }
                    }
                }
                .menuStyle(.borderlessButton).fixedSize().controlSize(.small)
            }
        }
    }
}

private struct ResourceChangeDetails: View {
    let target: HostnameEvidence.ResourceTarget
    private enum Source: Equatable {
        case app(URL), archive(URL)

        var url: URL {
            switch self { case .app(let url), .archive(let url): return url }
        }
    }

    @State private var request: Source?
    @State private var snapshot: HostnameEvidence.VerifiedSnapshot?
    @State private var notice: String?

    var body: some View {
        DisclosureGroup("\(target.side.rawValue.capitalized) resource evidence") {
            VStack(alignment: .leading, spacing: 4) {
                Text(target.occurrence.file.path).font(.caption.monospaced())
                Text(target.occurrence.match.locationSummary)
                Text(target.occurrence.file.coverageSummary)
                Text(target.occurrence.file.identitySummary)
                if let digest = target.archiveDigest { Text("Saved archive SHA-256 · \(digest)") }
                if target.occurrence.file.verifiedDigest != nil {
                    HStack {
                        Button("Reveal verified copy in Finder") {
                            if let snapshot { NSWorkspace.shared.activateFileViewerSelecting([snapshot.url]) }
                            else { request = .app(target.bundle.url) }
                        }
                        Button("Choose matching app…") { choose(archive: false) }
                        if target.archiveDigest != nil {
                            Button("Choose matching archive…") { choose(archive: true) }
                        }
                    }.disabled(request != nil)
                    if request != nil { ProgressView("Verifying resource…").controlSize(.small) }
                    else if let notice { Text(notice).foregroundStyle(.secondary) }
                }
            }.textSelection(.enabled)
        }.font(.caption)
        .task(id: request) {
            guard let source = request else { return }
            notice = nil
            snapshot = nil
            do {
                let copy = try await Task.detached(priority: .userInitiated) { [target] in
                    let scoped = source.url.startAccessingSecurityScopedResource()
                    defer { if scoped { source.url.stopAccessingSecurityScopedResource() } }
                    switch source {
                    case .archive(let url): return try await target.verifiedSnapshot(fromArchive: url)
                    case .app(let url): return try target.verifiedSnapshot(in: url)
                    }
                }.value
                try Task.checkCancellation()
                snapshot = copy
                switch source {
                case .app: notice = "Resource verified in the app. The Finder copy is available while these details are open."
                case .archive: notice = "Archive and resource verified. The Finder copy is available while these details are open."
                }
                NSWorkspace.shared.activateFileViewerSelecting([copy.url])
            } catch {
                guard !Task.isCancelled else { return }
                notice = error.localizedDescription
            }
            request = nil
        }
    }

    private func choose(archive: Bool) {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = archive
            ? ["dmg", "zip", "pkg", "mpkg"].compactMap { UTType(filenameExtension: $0) }
            : [.application]
        panel.message = "Choose the \(target.side.rawValue) \(archive ? "archive" : "app") containing \(target.occurrence.file.path)."
        guard panel.runModal() == .OK, let url = panel.url else { return }
        request = archive ? .archive(url) : .app(url)
    }
}

private struct ComparisonExecutableInspector: View {
    let target: HostnameEvidence.InspectionTarget
    @Environment(\.dismiss) private var dismiss
    @State private var replacement: URL?
    @State private var attempt = UUID()
    @State private var failed = false
    @State private var verified: HostnameEvidence.VerifiedSnapshot?

    private var sourceLabel: String {
        [target.side.rawValue.capitalized + " build", target.bundle.bundleID ?? target.bundle.url.lastPathComponent,
         target.bundle.bundleVersion.map { "v" + $0 }, target.bundle.buildNumber.map { "build " + $0 },
         target.file.path, target.slice.architecture].compactMap { $0 }.joined(separator: " · ")
    }

    var body: some View {
        Group {
            if let verified {
                DisassemblySummaryView(executableURL: verified.url, onClose: { dismiss() },
                                       selectedHostname: target.match.host, verifiedSHA256: verified.digest,
                                       sourceLabel: sourceLabel, componentDigest: target.file.verifiedDigest,
                                       archiveDigest: target.archiveDigest)
            } else {
                VStack(alignment: .leading, spacing: 10) {
                    Text(target.match.host).font(.headline)
                    Text(sourceLabel).font(.caption.monospaced()).textSelection(.enabled)
                    if failed {
                        Text("Choose the matching .app to verify this executable against the saved scan.")
                        Button("Choose matching app…") { chooseApp() }
                    } else {
                        ProgressView("Verifying executable…")
                    }
                    Button("Close") { dismiss() }.keyboardShortcut(.escape)
                }
                .padding(20)
                .frame(minWidth: 460)
            }
        }
        .task(id: attempt) {
            failed = false
            let app = replacement ?? target.bundle.url
            do {
                let snapshot = try await Task.detached(priority: .userInitiated) { [target] in
                    let scoped = app.startAccessingSecurityScopedResource()
                    defer { if scoped { app.stopAccessingSecurityScopedResource() } }
                    return try target.verifiedSnapshot(in: app)
                }.value
                try Task.checkCancellation()
                verified = snapshot
            } catch {
                guard !Task.isCancelled else { return }
                failed = true
            }
        }
    }

    private func chooseApp() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.application]
        panel.message = "Choose the \(target.side.rawValue) build containing \(target.file.path)."
        guard panel.runModal() == .OK, let url = panel.url else { return }
        replacement = url
        attempt = UUID()
    }
}
