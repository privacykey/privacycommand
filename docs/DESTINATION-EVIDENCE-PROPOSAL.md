# Explaining a destination in a Mac app upgrade

**Status — First delivery shipped in 0.3.0; optional REA pilot and review-file handoff remain open decisions.** An upgrade introduces a hostname. A reviewer wants to know which component contains it, what the surrounding code suggests, and whether that changes the installation decision. The inputs are a public Mac app or DMG and, for an upgrade comparison, the installed build or a second public release.

> **Decision record:** The Swift attribution index, upgrade diff attribution, built-in instruction/function inspector, and runtime/export evidence labels below were implemented in PrivacyCommand 0.3.0. Two follow-up decisions remain open for future work:
> 1. Whether a local REA/Hopper pilot explains unresolved destinations better than the built-in inspector baseline.
> 2. Whether to add a portable CLI-to-desktop review-file handoff beyond `privacycommand inspect` and desktop History.

## The review experience

In the CLI, `preview --fetch` could report “New hostname string in UpdateHelper (executable), also found in ReleaseNotes.txt.” Selecting it in the desktop app would show each matching file within the scan’s coverage. A plain-text release note can mention the same hostname as an updater executable.

Each row carries one of four evidence labels, including when copied or exported.

| Label | Illustrative result | Evidence needed |
| --- | --- | --- |
| Found in file | “`UpdateHelper` contains `updates.example.com`.” | File identity, location or structured key, and how the string was recovered. |
| Code evidence | “Function F references the hostname string.” | Distinguish a nearby literal, a resolved reference and a value traced into a network call argument. Show “not investigated” or “no reference found in the examined code” when appropriate. A decoded value alone supplies no direct literal reference. |
| Reviewer interpretation | “Possible update check.” | The reviewer’s attribution and links to the supporting records. This is a human judgment. |
| Observed during run | “UpdateHelper connected to this address during the recorded window.” | The monitored build, process, endpoint, time and collection method. Attach a connection-time stack if one was captured. |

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
    Monitor -->|Same build and corroborated destination| Detail
    Monitor -->|Unmatched address or other build| Timeline["Run timeline"]
```

The [static analyzer](../privacycommand/Sources/privacycommandCore/Analysis/StaticAnalyzer.swift) already scans embedded binaries and resources, then merges their domains. Its automatic call-site map covers the main executable. The [report differ](../privacycommand/Sources/privacycommandCore/Reporting/ReportDiffer.swift) compares domains and networking functions separately. The desktop already [opens Hopper](../privacycommand/Sources/privacycommand/Views/DisassemblerLauncher.swift) and offers [Ghidra decompilation](../privacycommand/Sources/privacycommand/Views/DisassemblySummaryView.swift). REA would return evidence to the selected finding.

## First delivery — attribution in Swift (delivered in 0.3.0)

- The first delivery indexes **DNS hostnames**. Apply the same host validation and normalization to bare hostnames and the host of every HTTP(S) URL in both the [binary scanner](../privacycommand/Sources/privacycommandCore/Analysis/BinaryStringScanner.swift) and [resource scanner](../privacycommand/Sources/privacycommandCore/Analysis/EmbeddedResourceScanner.swift). An explicit port is optional occurrence metadata. IP literals are addresses, outside the hostname index. Exclude user information, URL queries and fragments from these evidence records. Derive the new index alongside the existing scoring inputs.
- For each file and hostname, keep the enclosing component, bundle-relative path, source kind, encoding, first available byte offset or plist key path, and count. Identify signature metadata when the offset supports it; a certificate URL belongs to that region. Distinguish a new hostname from a known one newly found in another component. Use a unique, corroborated signing or bundle identity to flag a possible move across paths; leave ambiguous matches unresolved.
- Use bundle ID, build number and display version as labels. Record the downloaded artifact’s SHA-256 when available and a distinct digest for the matched resource or executable. A loose app with only a matching file digest has verified component identity and unknown whole-build identity. Record the portion of each universal slice covered, mapping a hit to its slice when its byte range is known. Label unresolved architecture explicitly. A scanned prefix has its own byte range and hash; it cannot stand in for full-file verification.
- During a fresh evidence scan, collect occurrences alongside the existing bounded read. Hash full components needed for reopening with bounded-memory reads and record any missing identity. The current [static cache fingerprint](../privacycommand/Sources/privacycommandCore/Persistence/RunStore.swift) covers the main executable and Info.plist. Bypass it for fresh attribution until cache validation also covers eligible embedded files, including additions and removals.
- Extend the shared report additively. Older saved reports still open with “source unavailable”. Offer a fresh scan when the original build is available. Keep the aggregate domain list, CLI exit codes and existing upgrade risk policy. Replace the current static “contacted” wording with the file-evidence label above, including in the Privacy Manifest comparison.

Scope the report to the selected app in the artifact. For each relevant file, record the scanner version, extraction modes attempted, bytes examined, file size and reasons for omissions. These include a deadline, file cap, read error or a size-based decision to skip bare-host extraction. Bound retained occurrences and report truncation. Confirm a change only across fully examined, comparable scopes on both sides. A policy/version mismatch or incomplete inventory yields a qualified result such as “found in incoming scan; earlier coverage incomplete.” Packaged Electron JavaScript needs a separate reader.

**Linking a run.** Attach a socket to a static hostname only when the monitored build and process match and a forward name is attributable to that connection. A separate DNS lookup establishes a lookup only. The current [host monitor](../privacycommand/Sources/privacycommandCore/Monitoring/NetworkMonitor.swift) labels some addresses by reverse DNS. Show those as “reverse DNS” on the run timeline. A shared IP, suffix match or PTR record cannot bind that socket to the hostname. A [connection-time stack](../privacycommand/Sources/privacycommandCore/Analysis/ConnectionTracer.swift) can identify callers for its recorded event. Show “no matching connection observed” with the run window and polling limitations.

**Explain with tools already available.** The [call-site analyzer](../privacycommand/Sources/privacycommandCore/Analysis/DisassemblyAnalyzer.swift) already records `hostHints` from literals in a networking function. The current diff key uses its name and called symbols, so a change to the hint alone is invisible. First show changed hints for unambiguously matched functions in the main executable. Then let the reviewer run the same bounded pass or open the existing Ghidra view on a selected helper or framework. Show ambiguous matches and skipped or truncated disassembly as such. This is the baseline for evaluating REA.

## CLI-to-desktop handoff — separate design decision

- Offer an opt-in CLI review-file export and a dedicated desktop importer. Keep ordinary `--json` output and the upgrade gate compatible. Copy a versioned record for each build inside the [cask fetcher’s](../privacycommand/Sources/privacycommandCore/Updates/CaskArtifactFetcher.swift) analysis callback, before cleanup. Write the completed export atomically. Missing evidence in a legacy report means “source unavailable”; a completed scan with zero hits can report its actual coverage.
- Opening a review file displays inert evidence. On a request to investigate, let the reviewer select a local artifact. Resolve only contained bundle-relative locations, reject paths that escape the selected root through symlinks, and verify the exact bytes supplied to the provider. A mismatch leaves the saved summary available and explains which identity could not be verified.
- For a Homebrew cask, record the token, version, calculated artifact digest and whether a publisher checksum was available and matched. For `:no_check`, report the locally observed digest alone. Brew’s download may still be in its cache after the mount closes. Keep that lookup local and verify the bytes on reopen. After `brew cleanup`, the user can supply the matching download.
- Before building the handoff, compare an explicit file export with a local save to History using `RunStore`. Decide whether portability is needed, who retains the records, and how the importer handles unknown schema versions. Export only bundle-relative source paths. Compare callers before upgrading or retain access to both original builds. A saved summary alone cannot reconstruct an overwritten executable.

## Optional second delivery — explain the code

The reviewer selects one unresolved occurrence. A narrow adapter passes the verified component to a locally installed REA CLI from an explicitly supported version range and accepts only supported evidence schemas. The app does not download tools or invoke a language model. A human reviewer writes the interpretation. A resource-only occurrence can end at the file or configuration key. Packaged Electron modules are a later pilot using REA’s JavaScript reader.

Keep tool observations, interpretation and runtime events as distinct records. Save the tool and provider versions, build and component digests, architecture, function or source location, supporting references and coverage. Export concise findings by default. Render imported text as data. Apply limits on time, output size and retained records, with cancellation. Keep static evidence available if the provider is absent, the build cannot be reopened, or functions cannot be matched. Default scans and upgrade decisions run independently of the adapter.

The [privacy commitment](PRIVACY.md) applies to analysis providers too. The pilot should use a supported offline provider configuration, isolate its settings from any configured cloud agent and test operation with outbound network access blocked. Expose a provider as local only after verifying that mode. Key saved provider results to the verified component digest, architecture, provider version and analysis settings. The [existing Ghidra project key](../privacycommand/Sources/privacycommandCore/Analysis/GhidraDecompiler.swift) uses path and file metadata, which are insufficient to authenticate results reopened for another build.

REA documents [portable evidence](https://github.com/morluto/rea/blob/rea-agents-7.0.0/docs/getting-started/cli.md#import-export-and-compare-evidence) and [limits on cross-build function comparisons](https://github.com/morluto/rea/blob/rea-agents-7.0.0/docs/reference/mcp-contracts.md#function-comparison-limitations). Use Hopper for single-build explanations in the pilot. Use Ghidra for cross-build function matching, require an explicit architecture slice on each universal binary, and check the provider’s symbol-origin and ambiguity information. A renamed symbol or relocated address can change rendered pseudocode. A behavioral change needs supporting evidence on each side or an explicit “comparison inconclusive”.

## Acceptance checks

**Swift attribution**

1. Use both bare hosts and multiple URLs in one string in a text resource and an updater. Report both sources and each URL host. Include a hostname appearing only in signing metadata. Move a hostname to another helper without changing the main executable or version. A fresh scan detects the component change.
2. Exercise a legacy report, a partial read, a same-version rebuild with different helper bytes and a resource-only match. Include a fixture where the same host moves between two named functions. Verify the changed hint and the underlying evidence separately. Confirm existing CLI scores, exit codes and ordinary JSON output.
3. Exercise a deadline with an injected clock and a universal binary with one slice outside the scanned prefix. Set time and report-size budgets against the existing scanner before benchmarking release pairs that cover native universal, over-cap and Electron examples.
4. Exercise a shared CDN address alone, an unrelated PTR name and a run from a different version as three incomplete matches for one static hostname. All stay unattached. Add a positive fixture with a corroborated forward hostname on the same connection and build. Check the evidence labels and build identity on the detail screen, in JSON, HTML and PDF, and on a row copied by itself.

**Optional REA pilot**

1. Trace an updater reference on a known fixture. The release-note-only case ends at “code use unknown”. Compare versions with the same host and a changed caller, and include an ambiguous function match.
2. Add a separately recorded monitored event. Verify that the location, code interpretation and observation are individually inspectable in the desktop view and export.
3. On the same public releases, compare time to a supported explanation and unresolved cases against the selected-component workflow above. Continue the pilot only if it produces at least one independently verifiable explanation the baseline missed, or makes a correct explanation quicker to reach on a repeat trial. A false attribution on the negative fixtures blocks rollout.

**Handoff, if selected.** Reopen a saved review after both mount and cache are gone. Exercise an unknown schema, a matching component from a different build, a changed component, and a path that would escape the selected bundle. The summary should remain readable when deeper inspection is unavailable.
