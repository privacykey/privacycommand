# Changelog

## 0.3.0

- Static audits run independent signing, Gatekeeper, stapler, resource, secrets, and binary-string passes concurrently with bounded Mach-O header reads and per-file autorelease pools, cutting single-app audit time by 2–12× while keeping JSON output deterministic.
- Hardened the privileged helper's XPC code-signing check, `pfctl` kill-switch address validation and `/etc/pf.conf` rollback, VM wire framing, Gatekeeper/bundle-signing verification, risk scoring, and `--max-risk` hard holds. Gated upgrade previews now hold and exit non-zero when Homebrew metadata lookup, app resolution, or opaque `installer`-stanza casks cannot be inspected, and `upgrade --max-risk` rechecks each cask's version and SHA-256 (and re-hashes Homebrew's cached download for unpinned `:no_check` casks, though Homebrew may still re-download mutable upstream files) immediately before running `brew upgrade`. Added `SIGINT`/`SIGTERM` cleanup for mounted DMGs, batched `brew --cache` lookups, and a stall-based download watchdog.
- Audits resume as soon as macOS signing tools finish. This reduces the wait for apps with many embedded frameworks or helpers.
- Upgrade audits scan binary strings faster and limit simultaneous installed-app scans to up to four to reduce peak memory. A cached download whose private copy matches Homebrew’s declared SHA-256 can be analyzed immediately. The next download can run during analysis. The CLI reuses verified binary scan evidence across upgrades when the installed executable or helper matches a previous build.

- Fetched upgrade previews show which executable or resource gained or lost a hostname, where else it appears, and whether the change is conclusive. Summaries prioritize URL authorities and associated domains, group repeated findings, and list coverage limits such as skipped JavaScript and ASAR archives.
- `privacycommand audit --verbose` shows hostname locations. The JSON audit includes a per-file index, and upgrade JSON adds both indexes and typed `hostnameChanges` rows. Evidence records the byte or plist key, the architecture and how the host appears. The scanner reads escaped XML and JSON, supported network URLs, and MongoDB seed lists. For HTML links embedded in supported text resources and executable strings (standalone `.html` and `.htm` files are skipped), the index reads quoted and unquoted attributes, decodes character references, and records the original byte span. Credentials and URL payloads are excluded from structured hostname evidence, and hostname evidence informs the reviewer without altering the risk score.
- An upgrade preview prints an `inspect` command for a verified source. The desktop lets you inspect an executable on a selected architecture or reopen a resource from a matching app or archive. The tool checks the incoming archive against Homebrew’s checksum when available and verifies source digests before inspection.
- The desktop Static tab can locate instructions referencing a hostname string, including a percent-encoded hostname, and show nearby named networking functions when available. Runtime views label reverse DNS and can match a recorded TLS server name to static findings. History supports keyboard and VoiceOver navigation.

## 0.2.2

The command-line tool now shows what it's doing while it works, and its upgrade reports are easier to read.

### Command line

- `privacycommand preview` and `privacycommand upgrade` show a live progress board while they run. Each app gets a row with the step it's on, how many MB have downloaded (with `--fetch` and `upgrade`), and then its result. The board clears before the report prints. It only appears on a terminal, so piped output and `--json` are unchanged.
- The `preview` and `upgrade` report is now in colour, like a single-app audit. Each headline shows the app's risk tier, findings are tagged by severity, and held casks show in red. Versions leave out Homebrew's build hash. `--json` still has the full string.
- `--no-color` turns colour off for `preview` and `upgrade`. Setting `NO_COLOR` does the same.
- Auditing a single app now names the check it's running, such as "checking code signature". The interactive browser does the same while it analyses an app, so a slow app no longer looks stuck.

## 0.2.1

The command-line tool now ships inside the app, and it can check Homebrew upgrades before you install them.

### Command line

- The app now includes the `privacycommand` command-line tool. It was previously `auditctl`, which you had to build from source. Homebrew installs put it on your PATH. If you installed from the disk image, choose **privacycommand → Install Command Line Tool…**.
- `privacycommand <app>` audits one app by name or path, with `--short`, `--tree`, `--json` and `--warnings`. Run on its own, `privacycommand` opens an interactive app browser.
- `privacycommand preview` checks the apps `brew upgrade` would update. `privacycommand upgrade` downloads each new version and shows what it adds: permissions, entitlements, domains, network code, helpers and login items. It handles .dmg, .zip and .pkg casks, includes self-updating casks with `--greedy`, and lists anything it can't check.
- `--max-risk low|medium|high|critical` holds back upgrades above a risk level. With `upgrade`, it runs `brew upgrade` for the casks that pass and asks about the rest.
- Tab completion for zsh, bash and fish.

### In the app

- A permission matrix compares what an app asks for with what macOS has actually granted it, such as camera, Full Disk Access and Screen Recording.
- Optional whole-app decompilation with Ghidra, browsable by class, which can also run inside a VM. Ghidra now finds Java on its own when the app is opened from Finder.
- Import a Malimite project or a mac_apt TCC export, and browse a catalog of further security tools.
- New Settings, About window and menus, and a built-in manual under Help.
- The privacy-manifest check now reads the symbols an app actually imports. "Used but undeclared" findings now name real APIs, and the old false matches are gone.

### Before you update

- If you use VM mode, rebuild the guest agent after updating. Its protocol changed, and an older agent will report a mismatch.

## 0.2.0

The command-line tool now ships inside the app, and it can check Homebrew upgrades before you install them.

### Command line

- The app now includes the `privacycommand` command-line tool. It was previously `auditctl`, which you had to build from source. Homebrew installs put it on your PATH. If you installed from the disk image, choose **privacycommand → Install Command Line Tool…**.
- `privacycommand <app>` audits one app by name or path, with `--short`, `--tree`, `--json` and `--warnings`. Run on its own, `privacycommand` opens an interactive app browser.
- `privacycommand preview` checks the apps `brew upgrade` would update. `privacycommand upgrade` downloads each new version and shows what it adds: permissions, entitlements, domains, network code, helpers and login items. It handles .dmg, .zip and .pkg casks, includes self-updating casks with `--greedy`, and lists anything it can't check.
- `--max-risk low|medium|high|critical` holds back upgrades above a risk level. With `upgrade`, it runs `brew upgrade` for the casks that pass and asks about the rest.
- Tab completion for zsh, bash and fish.

### In the app

- A permission matrix compares what an app asks for with what macOS has actually granted it, such as camera, Full Disk Access and Screen Recording.
- Optional whole-app decompilation with Ghidra, browsable by class, which can also run inside a VM. Ghidra now finds Java on its own when the app is opened from Finder.
- Import a Malimite project or a mac_apt TCC export, and browse a catalog of further security tools.
- New Settings, About window and menus, and a built-in manual under Help.
- The privacy-manifest check now reads the symbols an app actually imports. "Used but undeclared" findings now name real APIs, and the old false matches are gone.

### Before you update

- If you use VM mode, rebuild the guest agent after updating. Its protocol changed, and an older agent will report a mismatch.

## Unreleased

Add approved release notes with `just version VERSION NOTES_FILE` before shipping.
