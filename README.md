<div align="center">

<img src="brand/icon.svg" alt="privacycommand" width="160" height="160" />

# privacycommand

**drop an app. see everything it touches.**

Forensic permission audits for any macOS app.

[![Project status](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fprivacykey%2F.github%2Fmain%2Fbadges%2Fprivacycommand.json)](https://github.com/privacykey/.github/blob/main/STATUS.md#privacycommand)
[![Release](https://img.shields.io/github/v/release/privacykey/privacycommand?label=release)](https://github.com/privacykey/privacycommand/releases/latest)
[![Licence](https://img.shields.io/github/license/privacykey/privacycommand?label=licence)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/privacykey/privacycommand/app-ci.yml?branch=main&label=ci)](https://github.com/privacykey/privacycommand/actions/workflows/app-ci.yml)

</div>

<!-- disclosure:start -->
> [!WARNING]
> **Pre-1.0 — no stable release yet.** Anything can change in any release, including a patch: APIs, CLI flags, config keys, file formats, and data already on disk. Keep your own backups.
> **Project status.** The badge above is generated from [the privacykey status list](https://github.com/privacykey/.github/blob/main/STATUS.md), which says what I promise for this project and every other one.
<!-- disclosure:end -->

---

privacycommand takes a `.app` bundle (or a `.dmg`) and reports what the app actually touches: the entitlements it claims, the permissions it will ask for, the domains and URLs compiled into its binary, the third-party SDKs it ships, the login items and helpers it registers — and, if you let it, what it does while it runs.

It is built for people who want evidence rather than a vendor's word: security teams, IT, and anyone deciding whether a download deserves a place in `/Applications`. Every finding carries a plain-English explanation from an in-app knowledge base, so a report is readable without a reverse-engineering background.

All analysis happens on your machine, and the app ships no analytics of its own. The exact list of network calls it makes is in [`docs/PRIVACY.md`](docs/PRIVACY.md).

<img width="800" alt="privacycommand Dashboard" src="https://github.com/user-attachments/assets/170dedfb-e1d4-45e7-869f-39b8e39d87bb" />

## What it does

- **Static analysis** — entitlements, code signing (the 10-character Team ID expanded to the developer's name), a notarization deep-dive (stapler / spctl / SHA-256), URL schemes, document types, hard-coded domains, embedded launch agents and helpers, feature-flag and trial-state strings, secrets and licence-key names, anti-analysis signals, dylib hijacking surface, and Apple's Privacy Manifest checked against what the binary actually uses.
- **SDK fingerprints** — which analytics, advertising and attribution SDKs the bundle ships, with a heat-graded count and per-category breakdown.
- **Outbound call sites** — which functions can open a connection, the networking symbols they reach for (BSD sockets, `getaddrinfo`, CFNetwork, `nw_*`), and any host or URL literals sitting next to them. Any call site can be decompiled on demand if you have Ghidra installed.
- **App Store privacy labels** — for Mac App Store bundles, the developer's declared Privacy Nutrition Labels sit next to the static findings, so you can see whether the claims match the binary.
- **Background Task Management** — every login item, launch agent, daemon and helper the app has registered, read through the privileged helper.
- **Monitored runs** — launch the inspected app under privacycommand and watch, in real time, its file events (via the optional helper running `fs_usage`), network destinations with reverse-DNS labels, child processes, pasteboard / camera / microphone / screen-recording activity, USB device interactions and resource usage.
- **Network kill switch** — cut the app off from the destinations it is contacting, via a `pf` anchor installed by the helper, and watch how it copes.
- **VM mode** — a guest agent that runs inside a macOS VM (VirtualBuddy / UTM / Parallels) and ships observations back to the host, for apps you would rather not run on bare metal.
- **Compare runs** — diff any two saved reports from the History tab. Added and removed entitlements, domains, SDKs, login items and findings are colour-cued, with a "show only changes" toggle.
- **Batch scan** — point it at a folder, or at all of `/Applications`, and triage many apps at once in a sortable table of risk tiers, warning counts and headline signals.
- **Reports** — every finding exports as JSON, HTML or PDF.

## Get it

Requires macOS 14 or later.

**Homebrew** — the cask lives in [`privacykey/homebrew-tap`](https://github.com/privacykey/homebrew-tap):

```sh
brew install --cask privacykey/tap/privacycommand
```

`brew upgrade --cask privacycommand` keeps it current. When privacycommand detects it is running from a Homebrew Caskroom it disables in-app updates, so `brew` stays in charge of the on-disk version.

**Direct download** — take the signed and notarized `.dmg` from the [latest release](https://github.com/privacykey/privacycommand/releases/latest) and drag the app to `/Applications`. In-app updates use [Sparkle 2](https://sparkle-project.org) against an EdDSA-signed [appcast feed](https://privacykey.github.io/privacycommand/appcast.xml); automatic checks are **off by default** and you opt in under Settings → Updates.

**Command line** — the app also carries a command-line tool of the same name, `privacycommand`, which runs the same analyser from Terminal. There are two ways to put it on your `PATH`:

- **Homebrew** — the cask links `privacycommand` for you on install, along with its zsh, bash and fish tab completion, and removes them on uninstall. Nothing else to do.
- **Direct download** — choose **privacycommand ▸ Install Command Line Tool…**. It links the copy inside the app into `/usr/local/bin`, so the tool updates with the app. When that folder needs administrator rights, as it does on most Macs, it shows the `sudo ln -s` command to paste into Terminal instead, with a button that copies it. The same menu item then reads **Uninstall Command Line Tool…** and removes the link.

```sh
privacycommand slack --short   # one-line verdict for an installed app
privacycommand preview         # check outdated Homebrew casks before you upgrade
privacycommand upgrade --max-risk medium   # apply the low-risk upgrades, review the rest
privacycommand --help          # every command and flag
```

**Tab completion** — Homebrew sets it up. Otherwise add one line to your shell's startup file; `privacycommand completion --help` lists them. For zsh, put this in `~/.zshrc` after `compinit`:

```sh
eval "$(privacycommand completion zsh)"
```

`preview` inspects Homebrew casks *before* you update them. It runs read-only `brew` queries but never `brew upgrade`, never blocks an update, and exits 0 whenever it completes. `upgrade --max-risk <limit>` turns that into a gate: it downloads each incoming build, and a cask whose build scores at or below the limit (`low`, `medium`, `high`, `critical`, or a score 0–100) is upgraded through `brew`, while anything riskier is held for you to review — on a terminal it asks about each held app, and the exit status says whether something is still held. Many people keep it behind an alias, `alias update='privacycommand upgrade --max-risk medium'`, so a routine update only stops for the apps worth a look. To build the CLI from source instead, see [CONTRIBUTING.md](CONTRIBUTING.md#the-privacycommand-cli).

For a batch, the CLI can download and verify the next cask while it inspects
the current one. When a previously inspected binary becomes the installed
baseline, the CLI can reuse its string scan after verifying the binary’s full
SHA-256. It checks helpers independently and refreshes signing, permissions
and bundle resources for each audit. The incoming build gets a fresh risk assessment. Cache settings are described in
[the privacy guide](docs/PRIVACY.md#local-upgrade-cache).

### Investigate a hostname change

The fetched upgrade preview names the executable or resource where a hostname changed. To inspect an executable, use the hostname and path from its change row. For example, a Maccy upgrade introduced a reference to `sparkle-project.org` in Sparkle’s updater.

```sh
privacycommand preview --fetch --json maccy > maccy-review.json
privacycommand inspect maccy-review.json maccy incoming sparkle-project.org Contents/Frameworks/Sparkle.framework/Versions/B/Autoupdate
```

The command verifies the incoming archive against the saved digest, then inspects a private copy of the recorded executable slice. Use `--app /path/to/App.app` to verify a local component instead. For an earlier build, select `installed` and supply its app with `--app`. The output reports annotated instruction addresses, nearby named networking functions and disassembly coverage. Add `--json` for structured output.

In the desktop Static tab, inspecting a hostname in an executable shows any instructions annotated with a reference to a matching literal in the verified slice. This can identify a reference even in a stripped executable. Choose another recorded architecture to compare slices. In the upgrade comparison, a changed resource can show its saved location and reveal its verified file in Finder. Network use and caller names require separate evidence.

In the desktop Network tab, a connection with a TLS server name can show files containing that exact hostname in the selected static scan. The lookup identifies where the string occurred. It leaves the connection’s caller and build identity open.

### Hostname evidence and scan limits

For a single app, `privacycommand audit <app> --json` includes the file index in `hostnameEvidence` and per-function `nearbyCodeHints`. A bare hostname candidate is weaker evidence than a URL authority. Neither establishes that the app connected.

Hostname extraction scans fixed prefixes of up to 64 MiB for the main executable and 16 MiB for each embedded executable, with a 512 MiB total prefix budget for embedded files. ASCII and UTF-16LE scans cover the same prefix. For executables with a readable section table, bare candidates come from string and constant data sections. Explicit network URL authorities can also appear elsewhere in the file. The index includes hostnames with a numeric port in text and stored executable strings, and URLs using protocols such as MQTT, FTP, SSH, Redis and PostgreSQL. A MongoDB connection string with multiple seeds yields each valid hostname at the shared connection-string location. A spelling like `render.cc:1234` can identify a source line and stays a bare candidate unless a URL supplies the scheme. Info.plist document-type identifiers are excluded from bare-hostname evidence in their declared fields.

For Go binaries, the scanner can recover packed HTTP(S) strings with readable pointer-and-length records. Coverage notes identify unsupported URL schemes, unresolved hostname templates and packed strings whose boundaries were unavailable. JSON hostname evidence uses decoded string values. XML resources recognize numeric character references and the five predefined XML entities. Both retain locations in the original file bytes.

For URLs in structured text, the path, query and fragment can contain private text. If one field could be a URL with a path or a list of endpoints, the scan reports “Ambiguous URL list in a structured field” and records the first confirmed authority. Separate array items keep their own hostnames and locations. In free-form text, whitespace can separate a URL from a bare hostname candidate. A bare candidate is a string found in that file. The index records byte limits and omitted content.

For an upgrade, `privacycommand preview --fetch --json <cask>` includes `fetched.hostnameChanges`. Each row has a hostname, bundle-relative path, change kind, metadata flag and display text. For an earlier-file loss, `laterOtherFileCount` gives the number of other later paths retaining the hostname. Treat it as a lower bound when `laterScanComplete` is false. A `sliceChanged` row identifies the affected architecture and whether a slice, a hostname occurrence or the form of a hostname changed. Each recorded slice and form has its own count and representative byte coordinate in `sliceOccurrences`. An `authorityChanged` row marks a change between a bare candidate and an explicit URL authority or associated-domain entry in the same file. `earlierOnly` and `laterOnly` indicate incomplete coverage. `installedHostnameEvidence` and `incomingHostnameEvidence` carry the locations and file coverage for both sides. `installedMainExecutableSHA256` identifies the installed main executable when hashing succeeds. `incomingArtifactSHA256` identifies the archive used for extraction. If Homebrew declares a checksum, privacycommand verifies the archive before opening it and records the result in `matchesDeclaredSHA256`. A mismatch stops the comparison.

To check a scanner change against saved public upgrades, run `python3 scripts/check-hostname-replay.py previous.json current.json` on two fetched previews of the same builds. It verifies the build digests, compares explicit authorities by cask, side, file and recorded architecture-specific form, and reports missing evidence. It also flags conclusive changes that became inconclusive and build-wide additions that weakened to a file-only finding. With two `audit --json` reports, the same command compares the main executable after checking its full SHA-256.

## Docs

There is no docs site yet. What exists lives in the repo:

- [`.github/ARCHITECTURE.md`](.github/ARCHITECTURE.md) — the targets, why they are separate, how data moves between them.
- [`privacycommand/README.md`](privacycommand/README.md) — source-tree map, signing and entitlements reference, troubleshooting.
- [`privacycommand/HELPER.md`](privacycommand/HELPER.md) — privileged helper bundling, signing and verification.
- [`privacycommand/docs/GUEST_AGENT.md`](privacycommand/docs/GUEST_AGENT.md) — VM guest-agent walkthroughs.
- [`docs/PRIVACY.md`](docs/PRIVACY.md) — every network call the app makes, and why.
- [`NOTICES.md`](NOTICES.md) — third-party notices.

## Contributing

Issues and pull requests are welcome. CI runs two workflows on every pull request: the SPM build and test suite plus a `privacycommand` CLI smoke test, and an unsigned Xcode build of the app target. Reproduce the first locally from `privacycommand/`:

```sh
swift build
swift test
```

Or `just build` and `just test` from the repo root. Setup, the Xcode path, and what to include in a pull request are in [CONTRIBUTING.md](CONTRIBUTING.md).

Found a security issue? Please do not open a public issue — [`.github/SECURITY.md`](.github/SECURITY.md) has the reporting address and what is in scope.

## Licence

Released under the [MIT licence](LICENSE).
