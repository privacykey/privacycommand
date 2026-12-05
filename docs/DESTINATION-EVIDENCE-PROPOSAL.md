# Explaining a destination in a Mac app upgrade

**Status — proposed for review.** An upgrade introduces a hostname. A reviewer wants to know which component contains it, what the surrounding code suggests, and whether that changes the installation decision. The inputs are a public Mac app or DMG and, for an upgrade comparison, the installed build or a second public release.

## The review experience

In the CLI, `preview --fetch` could report “New destination in UpdateHelper” alongside the existing upgrade summary. In the desktop app, selecting the destination would show each matching file within the scan’s coverage. A plain-text release note can mention the same hostname as the updater executable. Both are relevant occurrences, but only a code reference can connect the hostname to a function.

**Illustrative result.** “UpdateHelper references `updates.example.com` while constructing an appcast request. The response goes to a feed parser. This suggests an update check.” Each statement would link to its supporting file or code reference. A separately recorded connection would name the process, endpoint and observation window. A shared hostname or IP alone cannot establish which function made a connection or what data it sent.

## Where the evidence enters the flow

```mermaid
flowchart TD
    CLI["CLI upgrade preview"] --> Scan["Shared Swift static analyzer"]
    App["Desktop opens a public app or DMG"] --> Scan
    Scan --> Reports["Current report and upgrade comparison"]
    Scan --> Index["Proposed per-file destination records"]
    Index --> Detail["Desktop destination detail and export"]
    Reports --> Select["Reviewer selects a destination"]
    Select --> Detail
    Detail -->|Explain code on demand| Adapter["Optional local REA adapter"]
    Bytes["Matching component from each available build"] --> Adapter
    Adapter --> Native["Native code via local Hopper or Ghidra"]
    Native --> Findings["Code references and reviewer interpretation"]
    Findings --> Detail
    App -->|User starts a run| Monitor["Existing host or VM monitoring"]
    Monitor -->|Observed process and endpoint| Detail
```

The [static analyzer](../privacycommand/Sources/privacycommandCore/Analysis/StaticAnalyzer.swift) already scans embedded binaries and resources, then merges their domains. Its automatic call-site map covers the main executable. The [report differ](../privacycommand/Sources/privacycommandCore/Reporting/ReportDiffer.swift) compares domains and networking functions separately. The desktop already [opens Hopper](../privacycommand/Sources/privacycommand/Views/DisassemblerLauncher.swift) and offers [Ghidra decompilation](../privacycommand/Sources/privacycommand/Views/DisassemblySummaryView.swift). REA would return evidence to the selected finding.

## First delivery — attribution in Swift

- Keep the normalized hostname, enclosing component, bundle-relative file path and source kind for each distinct occurrence. Repeated copies in one file can share a row. Distinguish a new host from a known host newly found in a second component. Record the scan policy, supported sources, coverage and reasons for omissions, such as read errors, byte or file caps, and timeouts. Claim an addition or removal only within comparable, adequately covered inputs on the two sides.
- Use bundle ID, build number and display version as labels. Record the downloaded artifact’s SHA-256 when available and a distinct digest for the matched resource or executable. A loose app with only a matching file digest has verified component identity and unknown whole-build identity. Record slice and address coordinates when a code reference identifies a particular architecture. Whole-file string hits have unknown architecture. A scanned prefix has its own byte range and hash; it cannot stand in for full-file verification.
- During a fresh evidence scan, collect occurrences alongside the existing bounded read. Hash full components needed for reopening with bounded-memory reads and record any missing identity. The current [static cache fingerprint](../privacycommand/Sources/privacycommandCore/Persistence/RunStore.swift) covers the main executable and Info.plist. Bypass it for fresh attribution until cache validation also covers eligible embedded files, including additions and removals.
- Extend the shared report additively. Older saved reports still open with “source unavailable”. Offer a fresh scan when the original build is available. Keep the aggregate domain list, CLI exit codes and existing upgrade risk policy. Use “found in this build” for static manifest findings and “observed during this run” for monitored events.
- Offer an opt-in CLI review-file export and a dedicated desktop importer. Keep ordinary `--json` output and the upgrade gate compatible. Copy a versioned record for each build inside the [cask fetcher’s](../privacycommand/Sources/privacycommandCore/Updates/CaskArtifactFetcher.swift) analysis callback, before cleanup. Write the completed export atomically. Missing evidence in a legacy report means “source unavailable”; a completed scan with zero hits can report its actual coverage.
- Opening a review file displays inert evidence. On a request to investigate, let the reviewer select a local artifact. Resolve only contained bundle-relative locations, reject paths that escape the selected root through symlinks, and verify the exact bytes supplied to the provider. A mismatch leaves the saved summary available and explains which identity could not be verified.

## Optional second delivery — explain the code

The reviewer selects one occurrence and starts a local investigation. A narrow adapter passes the verified component and a bounded question to a separately installed REA CLI. For native code it can use the reviewer's compatible Hopper or Ghidra installation. A resource-only occurrence can end at the file or configuration key. Packaged Electron modules are a later pilot using REA’s JavaScript reader.

Keep tool observations, interpretation and runtime events as distinct records. Save the tool and provider versions, build and component digests, architecture, function or source location, supporting references and coverage. Export concise findings by default. Render imported text as data. Apply limits on time, output size and retained records, with cancellation. Keep static evidence available if the provider is absent, the build cannot be reopened, or functions cannot be matched. Default scans and upgrade decisions run independently of the adapter.

The [privacy commitment](PRIVACY.md) applies to analysis providers too. The pilot should use a supported offline provider configuration, isolate its settings from any configured cloud agent and test operation with outbound network access blocked. Expose a provider as local only after verifying that mode. Key saved provider results to the verified component digest, architecture, provider version and analysis settings. The [existing Ghidra project key](../privacycommand/Sources/privacycommandCore/Analysis/GhidraDecompiler.swift) uses path and file metadata, which are insufficient to authenticate results reopened for another build.

REA documents [portable evidence](https://github.com/morluto/rea/blob/rea-agents-7.0.0/docs/getting-started/cli.md#import-export-and-compare-evidence) and [limits on cross-build function comparisons](https://github.com/morluto/rea/blob/rea-agents-7.0.0/docs/reference/mcp-contracts.md#function-comparison-limitations). A renamed symbol or relocated address can change rendered pseudocode. A behavioral change needs a supporting reference on each side or an explicit “comparison inconclusive”.

## Acceptance checks

**Swift attribution**

1. Put the same hostname in a scanned text file and an updater. Report both locations. Move the hostname to another helper without changing the main executable or version. The aggregate domain list stays the same and a fresh scan detects the component change.
2. Reopen a CLI review after the mount is gone. Exercise a legacy report, a partial read, a same-version rebuild with different helper bytes, a resource-only match, and an imported path outside the selected bundle. Confirm the existing CLI scores, exit codes and ordinary JSON contract on the same fixtures.
3. Measure the added static-scan time and report size on two public DMGs. A clean run, a capped scan and an unreadable input should produce distinguishable coverage.

**Optional REA pilot**

1. Trace an updater reference on a known fixture. The release-note-only case ends at “code use unknown”. Compare versions with the same host and a changed caller, and include an ambiguous function match.
2. Add a separately recorded monitored event. Verify that the location, code interpretation and observation are individually inspectable in the desktop view and export.
3. On the same public releases, compare time to a supported explanation and unresolved cases against the existing Ghidra workflow. Use the results to decide whether to ship the adapter.
