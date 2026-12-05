# Explaining a destination in a Mac app upgrade

**Status — proposed for review.** An upgrade introduces a hostname. A reviewer wants to know which component contains it, what the surrounding code suggests, and whether that changes the installation decision. The inputs are a public Mac app or DMG and, for an upgrade comparison, the installed build or a second public release.

## The review experience

In the CLI, `preview --fetch` could report “New destination in UpdateHelper” alongside the existing upgrade summary. In the desktop app, selecting the destination would show each matching file within the scan’s coverage. A plain-text release note can mention the same hostname as the updater executable. Both are relevant occurrences, but only a code reference can connect the hostname to a function.

**Illustrative result.** The file match says “`UpdateHelper` contains `updates.example.com`.” If a provider resolves a reference, the code evidence can say “Function F references that string and calls a URL loading API.” A reviewer could then write “Possible update check” and cite the reference. Proximity alone is a hint. A separately recorded connection would identify the observed process, endpoint and observation window. Showing both records leaves the originating function and transmitted data open unless there is independent evidence.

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
    Detail -->|Inspect selected component| Hints["Existing call-site hints and Ghidra view"]
    Hints -->|Reviewer has an unresolved question| Adapter["Optional local REA adapter"]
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

For each relevant file, record bytes examined, file size and whether a deadline, count cap or read error stopped the scan. Bound retained occurrences and report truncation. Confirm an addition or removal only when the relevant scope was fully examined under comparable policies on both sides. For partial results say “found in incoming scan; earlier coverage incomplete.” Ordinary scans cover selected binaries and resource formats; packaged Electron JavaScript needs a separate reader.

**Explain with tools already available.** The [call-site analyzer](../privacycommand/Sources/privacycommandCore/Analysis/DisassemblyAnalyzer.swift) already records `hostHints` from literals in a networking function. The current diff key uses its name and called symbols, so a change to the hint alone is invisible. First show changed hints for unambiguously matched functions in the main executable. Then let the reviewer run the same bounded pass or open the existing Ghidra view on a selected helper or framework. Show ambiguous matches and skipped or truncated disassembly as such. This is the baseline for evaluating REA.

## CLI-to-desktop handoff — separate design decision

- Offer an opt-in CLI review-file export and a dedicated desktop importer. Keep ordinary `--json` output and the upgrade gate compatible. Copy a versioned record for each build inside the [cask fetcher’s](../privacycommand/Sources/privacycommandCore/Updates/CaskArtifactFetcher.swift) analysis callback, before cleanup. Write the completed export atomically. Missing evidence in a legacy report means “source unavailable”; a completed scan with zero hits can report its actual coverage.
- Opening a review file displays inert evidence. On a request to investigate, let the reviewer select a local artifact. Resolve only contained bundle-relative locations, reject paths that escape the selected root through symlinks, and verify the exact bytes supplied to the provider. A mismatch leaves the saved summary available and explains which identity could not be verified.
- For a Homebrew cask, record the token, version, calculated artifact digest and whether a publisher checksum was available and matched. For `:no_check`, report the locally observed digest alone. Brew’s download may still be in its cache after the mount closes. Keep that lookup local and verify the bytes on reopen. After `brew cleanup`, the user can supply the matching download.
- Before building the handoff, compare an explicit file export with a local save to History using `RunStore`. Decide whether portability is needed, who retains the records, and how the importer handles unknown schema versions. Attribution and component inspection can be reviewed in the current session independently of this decision.

## Optional second delivery — explain the code

The reviewer selects one unresolved occurrence. A narrow adapter passes the verified component to a locally installed REA CLI from an explicitly supported version range and accepts only supported evidence schemas. The app does not download tools or invoke a language model. A human reviewer writes the interpretation. A resource-only occurrence can end at the file or configuration key. Packaged Electron modules are a later pilot using REA’s JavaScript reader.

Keep tool observations, interpretation and runtime events as distinct records. Save the tool and provider versions, build and component digests, architecture, function or source location, supporting references and coverage. Export concise findings by default. Render imported text as data. Apply limits on time, output size and retained records, with cancellation. Keep static evidence available if the provider is absent, the build cannot be reopened, or functions cannot be matched. Default scans and upgrade decisions run independently of the adapter.

The [privacy commitment](PRIVACY.md) applies to analysis providers too. The pilot should use a supported offline provider configuration, isolate its settings from any configured cloud agent and test operation with outbound network access blocked. Expose a provider as local only after verifying that mode. Key saved provider results to the verified component digest, architecture, provider version and analysis settings. The [existing Ghidra project key](../privacycommand/Sources/privacycommandCore/Analysis/GhidraDecompiler.swift) uses path and file metadata, which are insufficient to authenticate results reopened for another build.

REA documents [portable evidence](https://github.com/morluto/rea/blob/rea-agents-7.0.0/docs/getting-started/cli.md#import-export-and-compare-evidence) and [limits on cross-build function comparisons](https://github.com/morluto/rea/blob/rea-agents-7.0.0/docs/reference/mcp-contracts.md#function-comparison-limitations). Use Hopper for single-build explanations in the pilot. Use Ghidra for cross-build function matching, require an explicit architecture slice on each universal binary, and check the provider’s symbol-origin and ambiguity information. A renamed symbol or relocated address can change rendered pseudocode. A behavioral change needs supporting evidence on each side or an explicit “comparison inconclusive”.

## Acceptance checks

**Swift attribution**

1. Put the same hostname in a scanned text file and an updater. Report both locations. Move the hostname to another helper without changing the main executable or version. The aggregate domain list stays the same and a fresh scan detects the component change.
2. Exercise a legacy report, a partial read, a same-version rebuild with different helper bytes and a resource-only match. Include a fixture where the same host moves between two named functions. Verify the changed hint and the underlying evidence separately. Confirm existing CLI scores, exit codes and ordinary JSON output.
3. Measure the added static-scan time and report size on two public DMGs. A clean run, a capped scan and an unreadable input should produce distinguishable coverage.

**Optional REA pilot**

1. Trace an updater reference on a known fixture. The release-note-only case ends at “code use unknown”. Compare versions with the same host and a changed caller, and include an ambiguous function match.
2. Add a separately recorded monitored event. Verify that the location, code interpretation and observation are individually inspectable in the desktop view and export.
3. On the same public releases, compare time to a supported explanation and unresolved cases against the selected-component workflow above. Continue the pilot only if it produces at least one independently verifiable explanation the baseline missed, or makes a correct explanation quicker to reach on a repeat trial. A false attribution on the negative fixtures blocks rollout.

**Handoff, if selected.** Reopen a saved review after both mount and cache are gone. Exercise an unknown schema, a matching component from a different build, a changed component, and a path that would escape the selected bundle. The summary should remain readable when deeper inspection is unavailable.
