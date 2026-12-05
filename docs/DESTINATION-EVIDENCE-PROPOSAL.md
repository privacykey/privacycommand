# Explaining a destination in a Mac app upgrade

**Status — proposed for review.** An upgrade introduces a hostname. A reviewer wants to know which component contains it, what the surrounding code suggests, and whether that changes the installation decision. The inputs are a public Mac app or DMG and, for an upgrade comparison, the installed build or a second public release.

## The review experience

In the CLI, `preview --fetch` could report “New destination in UpdateHelper” alongside the existing upgrade summary. In the desktop app, selecting the destination would show every matching file. A release note can mention the same hostname as the updater executable. Both are relevant occurrences, but only a code reference can connect the hostname to a function.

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

- Keep the normalized hostname, build identifier, enclosing component, bundle-relative file path and source kind for each distinct occurrence. Track scan coverage and distinguish a partial comparison from a confirmed addition or removal. Repeated copies in one file can share a row. Show all matching components for the same hostname.
- Record content identity for the bytes examined. A resource gets its own digest. A universal executable gets a file digest and a slice identifier when a reference can be assigned to one. Leave architecture unknown for whole-file string hits. Distinguish full-file hashes from hashes of scanned prefixes. Component-relative paths match candidates across releases; hashes identify exact bytes within a release.
- Extend the shared report additively. Older saved reports still open with “source unavailable”. Offer a fresh scan when the original build is available. Keep the aggregate domain list, CLI exit codes and existing upgrade risk policy. Use “found in this build” for static manifest findings and “observed during this run” for monitored events.
- Add a portable, versioned evidence section to an explicitly saved CLI review file that the desktop can open. Store relative paths and identities before the [cask fetcher](../privacycommand/Sources/privacycommandCore/Updates/CaskArtifactFetcher.swift) cleans up the mount or extraction. The desktop can read that summary on its own. A code investigation requires reopening a matching artifact and verifying the digest of the component selected by the reviewer.

## Optional second delivery — explain the code

The reviewer selects one occurrence and starts a local investigation. A narrow adapter passes the verified component and a bounded question to a separately installed REA CLI. For native code it can use the reviewer's compatible Hopper or Ghidra installation. A resource-only occurrence can end at the file or configuration key. Packaged Electron modules are a later pilot using REA’s JavaScript reader.

Keep tool observations, interpretation and runtime events as distinct records. Save the tool and provider versions, build and component digests, architecture, function or source location, supporting references and coverage. Export concise findings by default. Render imported text as data. Apply limits on time, output size and retained records, with cancellation. Keep static evidence available if the provider is absent, the build cannot be reopened, or functions cannot be matched. Default scans and upgrade decisions run independently of the adapter. All analysis stays local under the existing [privacy commitment](PRIVACY.md).

REA documents [portable evidence](https://github.com/morluto/rea/blob/rea-agents-7.0.0/docs/getting-started/cli.md#import-export-and-compare-evidence) and [limits on cross-build function comparisons](https://github.com/morluto/rea/blob/rea-agents-7.0.0/docs/reference/mcp-contracts.md#function-comparison-limitations). A renamed symbol or relocated address can change rendered pseudocode. A behavioral change needs a supporting reference on each side or an explicit “comparison inconclusive”.

## Acceptance checks for a pilot

1. Embed one hostname in both release notes and an updater. Show both sources. Attribute an updater code reference only when it is present. A build with just the release note yields “code use unknown”.
2. Compare two builds with an unchanged hostname and a changed caller. Verify the references with a known fixture, including an ambiguous symbol match. A partial scan or an old report cannot support a claim of absence.
3. Reopen a CLI review after the mount is gone. The saved summary works, an exact component permits deeper review, and a different build with the same display version asks for the matching artifact.
4. Create a separate monitored event. Verify that finding a string, referencing it in code and observing a connection remain independently inspectable in the UI and export.
5. On two public DMGs, measure the added static-scan time, report size and time to explain one changed destination. Compare the explanation with the existing Ghidra view. Use the results to decide whether the REA adapter earns a second delivery.
