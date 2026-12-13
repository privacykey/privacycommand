import Foundation
import Darwin

/// Constants shared between the main app and the privileged helper.
///
/// The bundle ID and Mach-service name MUST match the values in:
///   - `Resources/org.privacykey.privacycommand.HelperTool.plist`  (LaunchDaemon plist)
///   - The helper executable's signing identifier
///   - The main app's `SMPrivilegedExecutables` Info.plist key (for SMJobBless)
///   - The arg passed to `SMAppService.daemon(plistName:)`
public enum HelperToolID {
    /// Mach-service name the helper listens on. Also used as the LaunchDaemon Label.
    public static let machServiceName = "org.privacykey.privacycommand.HelperTool"
    /// File name of the bundled launchd plist (relative to Contents/Library/LaunchDaemons/).
    public static let daemonPlistName = "org.privacykey.privacycommand.HelperTool.plist"
    /// Current protocol version. Bump when the wire format changes; helper rejects
    /// older clients to avoid garbage-in-garbage-out.
    public static let protocolVersion = 1
}

/// XPC interface the helper exposes to the main app.
///
/// All methods use completion-handler style because `NSXPCConnection` doesn't
/// natively bridge Swift `async` across a process boundary in older deployment
/// targets, and the completion-handler style works back to macOS 11.
@objc public protocol HelperToolProtocol {
    /// Returns the helper's version string. Useful both as a liveness probe and
    /// as a way for the GUI to detect a stale helper that needs an upgrade.
    func helperVersion(reply: @escaping (String, Int) -> Void)

    /// Begins streaming file events for the given PID and any descendant
    /// process. Replies with `(true, nil)` on success or `(false, "<reason>")`
    /// on failure. Events are delivered via the reverse interface
    /// (`HelperToolEventReceiver`) on the same connection.
    func startFileMonitor(forPID pid: Int32, reply: @escaping (Bool, String?) -> Void)

    /// Stops streaming file events.
    func stopFileMonitor(reply: @escaping () -> Void)

    /// Install a network kill switch — a pf anchor that drops all
    /// outbound traffic to the supplied IPv4 / IPv6 addresses, system-
    /// wide. Callers populate `addresses` from the destinations the
    /// inspected app has been seen contacting (via NetworkMonitor); the
    /// helper writes / loads / enables the anchor on `pf`.
    ///
    /// Replies with `(true, nil)` on success, `(false, "<reason>")`
    /// otherwise. Calling install while a switch is already active
    /// replaces the address set rather than failing.
    func installNetworkKillSwitch(addresses: [String],
                                  reply: @escaping (Bool, String?) -> Void)

    /// Tear down the network kill switch — flush the anchor and remove
    /// the rules. Idempotent.
    func removeNetworkKillSwitch(reply: @escaping (Bool, String?) -> Void)

    /// Uninstalls the helper. The GUI is responsible for calling
    /// `SMAppService.unregister` separately; this just stops any in-flight work.
    func uninstall(reply: @escaping () -> Void)

    /// Run `/usr/bin/sfltool dumpbtm` with elevated privileges and
    /// return its stdout to the caller.
    ///
    /// **Why this is on the helper.** On macOS 14+ Apple tightened
    /// `sfltool dumpbtm` so an unprivileged invocation triggers an
    /// Authorization Services prompt for an admin password — bad UX
    /// to fire every time the user clicks the Static tab. The helper
    /// already runs as root, so it can shell out without prompting.
    ///
    /// **Why we ship the bytes back rather than parsing in the
    /// helper.** Keeping the helper minimal: parsing and matching
    /// against the inspected bundle is pure-Swift work the GUI can
    /// do, and we don't want to grow the helper's API surface every
    /// time we change what fields we extract from the BTM output.
    ///
    /// Replies with `(stdout, nil)` on success or `(nil, "<reason>")`
    /// on failure. `stdout` may be megabytes — the wire layer is XPC,
    /// so it's a single transfer rather than streamed.
    func runSfltoolDumpBTM(reply: @escaping (String?, String?) -> Void)
}

/// Reverse XPC interface: the helper pushes events to the GUI on the same
/// connection. The GUI exports an object that implements this.
///
/// Events are JSON-encoded `FileEvent` instances. We use an opaque `Data` blob
/// to keep the protocol stable across `FileEvent` changes — only the Codable
/// shape needs to match between app and helper builds.
@objc public protocol HelperToolEventReceiver {
    func helperDidEmitFileEvent(_ data: Data)
    func helperDidEmitLog(_ message: String)
}

// MARK: - Shared pure helper logic (compiled into both Core and privacycommandHelper)

/// Pure validation, pf.conf manipulation, code-signing requirement formatting,
/// and `fs_usage` parsing shared by the privileged helper and unit tests.
public enum HelperSecurityLogic {

    public static let defaultClientIdentifier = "org.privacykey.privacycommand"

    /// Build an audit-token code-signing requirement string pinning the Apple
    /// anchor, exact client bundle identifier, and 10-character uppercase
    /// alphanumeric Team ID. Returns `nil` if the Team ID or identifier is
    /// invalid (fail-closed).
    public static func codeSigningRequirement(
        clientIdentifier: String = defaultClientIdentifier,
        teamID: String?
    ) -> String? {
        guard let teamID,
              teamID.utf8.count == 10,
              teamID.utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) }),
              !clientIdentifier.isEmpty,
              clientIdentifier.utf8.allSatisfy({
                  (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || $0 == 46 || $0 == 45
              }) else {
            return nil
        }
        return "anchor apple generic and identifier \"\(clientIdentifier)\"" +
               " and certificate leaf[subject.OU] = \"\(teamID)\""
    }

    /// Accept only canonical, non-local IPv4 or IPv6 host literals (never CLI
    /// flags, CIDR prefixes, zone IDs, hostnames, loopback, unspecified, or
    /// link-local addresses). Preserves order and deduplicates.
    public static func validatedKillSwitchAddresses(_ addresses: [String]) -> [String] {
        var seen = Set<String>()
        var out: [String] = []
        for raw in addresses {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty,
                  !trimmed.hasPrefix("-"),
                  !trimmed.contains("/"),
                  !trimmed.contains("%"),
                  trimmed.utf8.allSatisfy({ $0 >= 0x21 && $0 < 0x7f }) else { continue }

            var v4 = in_addr()
            if trimmed.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
                let ip = UInt32(bigEndian: v4.s_addr)
                let firstOctet = (ip >> 24) & 0xff
                let secondOctet = (ip >> 16) & 0xff
                guard firstOctet != 0,
                      firstOctet != 127,
                      !(firstOctet == 169 && secondOctet == 254) else { continue }
                if seen.insert(trimmed).inserted { out.append(trimmed) }
                continue
            }

            var v6 = in6_addr()
            if trimmed.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 {
                let bytes = withUnsafeBytes(of: v6) { Array($0) }
                let isUnspecified = bytes.allSatisfy { $0 == 0 }
                let isLoopback = bytes.prefix(15).allSatisfy { $0 == 0 } && bytes[15] == 1
                let isLinkLocal = bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80
                guard !isUnspecified, !isLoopback, !isLinkLocal else { continue }

                // Reject IPv4-mapped (::ffff:a.b.c.d) and legacy IPv4-compatible
                // (::a.b.c.d) IPv6 addresses targeting loopback, unspecified, or
                // link-local IPv4 ranges.
                let isIPv4Mapped = bytes[0..<10].allSatisfy { $0 == 0 }
                    && bytes[10] == 0xff && bytes[11] == 0xff
                let isIPv4Compatible = bytes[0..<12].allSatisfy { $0 == 0 }
                    && !(bytes[12] == 0 && bytes[13] == 0 && bytes[14] == 0 && (bytes[15] == 0 || bytes[15] == 1))
                if isIPv4Mapped || isIPv4Compatible {
                    let firstOctet = bytes[12]
                    let secondOctet = bytes[13]
                    guard firstOctet != 0,
                          firstOctet != 127,
                          !(firstOctet == 169 && secondOctet == 254) else { continue }
                }

                if seen.insert(trimmed).inserted { out.append(trimmed) }
            }
        }
        return out
    }

    /// Extract the numeric reference token emitted by `pfctl -E`
    /// (`Token : 1234567890`).
    public static func parsePfEnableToken(_ output: String) -> String? {
        for line in output.split(whereSeparator: \.isNewline) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if let range = trimmed.range(of: "Token :") {
                let token = trimmed[range.upperBound...].trimmingCharacters(in: .whitespaces)
                if !token.isEmpty, token.allSatisfy(\.isNumber) { return token }
            }
        }
        return nil
    }

    /// Ensure `/etc/pf.conf` contains the two valid anchor hook lines (migrating
    /// any legacy single-line hook) without clobbering unrelated lines.
    public static func insertPfAnchorHooks(
        in existing: String,
        anchorName: String,
        anchorFile: String
    ) -> (updated: String, changed: Bool) {
        let anchorLine = "anchor \"\(anchorName)\""
        let loadAnchorLine = "load anchor \"\(anchorName)\" from \"\(anchorFile)\""
        let legacyCombinedLine = "anchor \"\(anchorName)\" load anchor \"\(anchorName)\" from \"\(anchorFile)\""

        let lines = existing.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).map(String.init)
        let cleanedLines = lines.filter { $0.trimmingCharacters(in: .whitespacesAndNewlines) != legacyCombinedLine }
        let hasAnchor = cleanedLines.contains { $0.trimmingCharacters(in: .whitespacesAndNewlines) == anchorLine }
        let hasLoad = cleanedLines.contains { $0.trimmingCharacters(in: .whitespacesAndNewlines) == loadAnchorLine }
        if hasAnchor && hasLoad && cleanedLines.count == lines.count {
            return (existing, false)
        }

        var updated = cleanedLines
        while let last = updated.last, last.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            updated.removeLast()
        }
        if !hasAnchor { updated.append(anchorLine) }
        if !hasLoad { updated.append(loadAnchorLine) }
        return (updated.joined(separator: "\n") + "\n", true)
    }

    /// Surgically remove only our anchor hook lines from `/etc/pf.conf`.
    public static func removePfAnchorHooks(
        in existing: String,
        anchorName: String,
        anchorFile: String
    ) -> (updated: String, changed: Bool) {
        let anchorLine = "anchor \"\(anchorName)\""
        let loadAnchorLine = "load anchor \"\(anchorName)\" from \"\(anchorFile)\""
        let legacyCombinedLine = "anchor \"\(anchorName)\" load anchor \"\(anchorName)\" from \"\(anchorFile)\""

        let lines = existing.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).map(String.init)
        let filtered = lines.filter { line in
            let norm = line.trimmingCharacters(in: .whitespacesAndNewlines)
            return norm != anchorLine && norm != loadAnchorLine && norm != legacyCombinedLine
        }
        guard filtered.count != lines.count else { return (existing, false) }
        let text = filtered.joined(separator: "\n")
        let normalized = text.hasSuffix("\n") || text.isEmpty ? text : text + "\n"
        return (normalized, true)
    }

    public struct ParsedFsUsageLine: Equatable, Sendable {
        public let op: String
        public let path: String
        public let processName: String
    }

    /// Parse a single `fs_usage -w -f filesys` output line while preserving
    /// interior spaces in paths and process names as well as dotted reverse-DNS
    /// process names.
    public static func parseFsUsageLine(_ line: String) -> ParsedFsUsageLine? {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty,
              trimmed.first.map({ $0.isNumber }) == true else { return nil }

        let head = trimmed.split(maxSplits: 2, omittingEmptySubsequences: true, whereSeparator: \.isWhitespace)
        guard head.count == 3 else { return nil }
        let op = mapFsUsageOp(String(head[1]))
        let rest = String(head[2]).trimmingCharacters(in: .whitespaces)

        // Tokenize `rest` into non-whitespace spans so we can anchor from the
        // right on the elapsed-time column (`\d+\.\d+`, optionally followed by
        // a standalone `W` wait flag) rather than splitting on the last space,
        // which would corrupt paths when process names contain spaces.
        var tokenRanges: [Range<String.Index>] = []
        var idx = rest.startIndex
        while idx < rest.endIndex {
            while idx < rest.endIndex, rest[idx].isWhitespace {
                idx = rest.index(after: idx)
            }
            guard idx < rest.endIndex else { break }
            let start = idx
            while idx < rest.endIndex, !rest[idx].isWhitespace {
                idx = rest.index(after: idx)
            }
            tokenRanges.append(start..<idx)
        }

        /// `fs_usage -w` always prints elapsed seconds with 6 fractional digits
        /// (`\d+\.\d{6}`, e.g. `0.000012`). Requiring exactly 6 fractional digits
        /// prevents version numbers in process names (`App 2.0 Helper.12345`,
        /// `1.5 App.99`) or filenames (`/tmp/report 1.234 final`) from being
        /// mistaken for the elapsed-time column.
        func isElapsedToken(_ token: Substring) -> Bool {
            guard let dot = token.firstIndex(of: "."),
                  dot > token.startIndex,
                  token.index(after: dot) < token.endIndex else { return false }
            let left = token[..<dot]
            let right = token[token.index(after: dot)...]
            return right.utf8.count == 6
                && left.utf8.allSatisfy({ $0 >= 48 && $0 <= 57 })
                && right.utf8.allSatisfy({ $0 >= 48 && $0 <= 57 })
        }

        var elapsedIndex: Int?
        for i in stride(from: tokenRanges.count - 1, through: 0, by: -1) {
            guard isElapsedToken(rest[tokenRanges[i]]) else { continue }
            var procStart = i + 1
            if procStart < tokenRanges.count, rest[tokenRanges[procStart]] == "W" {
                procStart += 1
            }
            if procStart < tokenRanges.count {
                // If an adversarial process name starts with a 6-digit decimal
                // (e.g. `0.000012 [W] 0.123456 App.99`), prefer the immediately
                // preceding elapsed token so the real elapsed column isn't left
                // appended to the path.
                var resolved = i
                if resolved >= 1 && isElapsedToken(rest[tokenRanges[resolved - 1]]) {
                    resolved -= 1
                } else if resolved >= 2 && rest[tokenRanges[resolved - 1]] == "W"
                            && isElapsedToken(rest[tokenRanges[resolved - 2]]) {
                    resolved -= 2
                }
                elapsedIndex = resolved
                break
            }
        }

        let tail: String
        let procField: String
        if let eIdx = elapsedIndex {
            tail = String(rest[..<tokenRanges[eIdx].lowerBound]).trimmingCharacters(in: .whitespaces)
            var procStart = eIdx + 1
            if procStart < tokenRanges.count, rest[tokenRanges[procStart]] == "W" {
                procStart += 1
            }
            guard procStart < tokenRanges.count else { return nil }
            procField = String(rest[tokenRanges[procStart].lowerBound...]).trimmingCharacters(in: .whitespaces)
        } else {
            guard let lastSpace = rest.lastIndex(where: \.isWhitespace) else { return nil }
            procField = String(rest[rest.index(after: lastSpace)...])
            tail = String(rest[..<lastSpace]).trimmingCharacters(in: .whitespaces)
        }

        let processName: String = {
            if let dot = procField.lastIndex(of: "."), dot > procField.startIndex {
                return String(procField[..<dot])
            }
            return procField.isEmpty ? "?" : procField
        }()

        // Locate the first absolute path in `tail` (at the start or preceded by
        // any whitespace character, including tabs).
        let path: String
        if tail.hasPrefix("/") {
            path = tail
        } else {
            var foundSlash: String.Index?
            var pos = tail.startIndex
            while pos < tail.endIndex {
                let next = tail.index(after: pos)
                if tail[pos].isWhitespace, next < tail.endIndex, tail[next] == "/" {
                    foundSlash = next
                    break
                }
                pos = next
            }
            guard let slash = foundSlash else { return nil }
            path = String(tail[slash...]).trimmingCharacters(in: .whitespaces)
        }
        guard path.hasPrefix("/") else { return nil }
        return ParsedFsUsageLine(op: op, path: path, processName: processName)
    }

    public static func mapFsUsageOp(_ raw: String) -> String {
        switch raw {
        case "open", "open_nocancel", "open_dprotected_np", "openat", "openat_nocancel": return "open"
        case "creat":                       return "create"
        case "mkdir":                       return "mkdir"
        case "rmdir":                       return "rmdir"
        case "rename", "renameat", "renameatx_np": return "rename"
        case "unlink", "unlinkat":          return "unlink"
        case "symlink", "symlinkat":        return "symlink"
        case "link", "linkat":              return "link"
        case "chmod", "fchmod", "fchmodat": return "chmod"
        case "chown", "fchown", "fchownat": return "chown"
        case "truncate", "ftruncate":       return "truncate"
        case "write", "writev", "pwrite":   return "write"
        case "read", "readv", "pread":      return "read"
        default:                            return "other"
        }
    }

    /// Per-connection ownership table for the shared `pf` kill-switch anchor.
    /// Computes proposed address unions before committing so a failed `pfctl`
    /// replacement preserves previously committed owners and blocked addresses.
    public struct KillSwitchOwnerTable: Sendable, Equatable {
        private var ownerAddresses: [UUID: Set<String>] = [:]

        public init() {}

        public var isEmpty: Bool { ownerAddresses.isEmpty }
        public var ownerCount: Int { ownerAddresses.count }

        public var activeAddresses: [String] {
            var union = Set<String>()
            for set in ownerAddresses.values { union.formUnion(set) }
            return union.sorted()
        }

        /// Return the sorted address union that would be active if `owner`
        /// installs/replaces its set with `addresses`, without mutating state.
        public func proposedUnion(installing addresses: [String], for owner: UUID) -> [String] {
            var next = ownerAddresses
            next[owner] = Set(addresses)
            var union = Set<String>()
            for set in next.values { union.formUnion(set) }
            return union.sorted()
        }

        public mutating func commitInstall(_ addresses: [String], for owner: UUID) {
            ownerAddresses[owner] = Set(addresses)
        }

        /// Return whether `owner` currently holds addresses and what sorted
        /// union would remain after `owner` is removed, without mutating state.
        public func proposedRemoval(of owner: UUID) -> (wasOwner: Bool, remaining: [String]) {
            guard ownerAddresses[owner] != nil else { return (false, activeAddresses) }
            var next = ownerAddresses
            next.removeValue(forKey: owner)
            var union = Set<String>()
            for set in next.values { union.formUnion(set) }
            return (true, union.sorted())
        }

        public mutating func commitRemoval(of owner: UUID) {
            ownerAddresses.removeValue(forKey: owner)
        }

        public mutating func clearAll() {
            ownerAddresses.removeAll()
        }
    }
}

/// O(N) newline-delimited line accumulator shared between the helper and tests.
public final class HelperLineBuffer: @unchecked Sendable {
    private var pending = Data()
    private let lock = NSLock()

    public init() {}

    public func append(_ data: Data) -> [String] {
        lock.lock(); defer { lock.unlock() }
        pending.append(data)
        var lines: [String] = []
        var cursor = pending.startIndex
        while let nl = pending[cursor...].firstIndex(of: 0x0A) {
            lines.append(String(decoding: pending[cursor..<nl], as: UTF8.self))
            cursor = pending.index(after: nl)
        }
        if cursor > pending.startIndex {
            pending.removeSubrange(pending.startIndex..<cursor)
        }
        return lines
    }
}
