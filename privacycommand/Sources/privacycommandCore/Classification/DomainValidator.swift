import Foundation

/// Decides whether a string lifted from a binary is plausibly a real,
/// registrable **hostname** versus a compiled fragment that merely *looks*
/// domain-shaped.
///
/// **Why this exists.** The binary-string scanner used to accept anything of
/// the form `label.label…[a-z]{2,}` as a "hard-coded domain". That structure
/// matches a lot of things that aren't hostnames:
///   • reverse-DNS identifiers — `com.apple.security.device.usb`, `com.google.chrome.beta`
///   • X.509 / ASN.1 field fragments — `subject.ou`, `issuer.cn`
///   • file names — `config.plist`, `image.png`, `index.html`
///   • random dotted fragments — `jq.oje`, `g.sa`
/// All of these polluted the "hard-coded domains" list and the compare-runs
/// diff with false positives.
///
/// **The two checks that remove the bulk of them:**
///   1. The last label must be a real IANA TLD (`KnownTLDs`). Kills `.ou`,
///      `.usb`, `.png`, `.plist`, `.oje`, and the long tail of file-extension /
///      symbol noise.
///   2. The first label must not be a reverse-DNS root (`com`, `org`, `io`, …).
///      Kills bundle IDs / entitlement keys even when they happen to end in a
///      word that *is* a TLD (`com.example.app`, `org.foo.dev`).
///
/// **Known residual.** A short fragment that coincidentally ends in a real
/// ccTLD — e.g. `g.sa` — is *structurally identical* to a legitimate short
/// domain like `g.co`, `x.ai`, or `t.co`. No structural rule separates them,
/// so we deliberately keep them rather than risk dropping real domains. This
/// is a conscious precision/recall trade-off, not an oversight.
public enum DomainValidator {

    /// Reverse-DNS roots. A "domain" whose *first* label is one of these is
    /// almost certainly a reverse-DNS identifier (`com.apple.…`), not a host.
    /// Kept deliberately small — these are the roots that actually start
    /// Apple-ecosystem bundle IDs and entitlement keys.
    static let reverseDNSRoots: Set<String> = [
        "com", "org", "net", "io", "edu", "gov", "mil", "int"
    ]

    /// True when `host` is plausibly a real registrable domain.
    public static func isLikelyDomain(_ host: String) -> Bool {
        guard host.utf8.contains(46), isRegisteredHostname(host) else { return false }
        let firstEnd = host.utf8.firstIndex(of: 46) ?? host.utf8.endIndex
        let first = String(decoding: host.utf8[..<firstEnd], as: UTF8.self).lowercased()
        return !reverseDNSRoots.contains(first)
    }

    /// Explicit URL authorities and TLS names can legitimately start with com, org or net.
    /// Equivalent to `^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$` (case-insensitive)
    /// plus non-`.local` and IANA TLD membership, implemented directly on UTF-8 bytes
    /// to avoid invoking Foundation/Swift Regex on every token.
    static func isRegisteredHostname(_ host: String) -> Bool {
        let count = host.utf8.count
        guard count >= 4, count <= 253 else { return false }
        return host.utf8.withContiguousStorageIfAvailable { bytes -> Bool in
            validateHostnameBytes(bytes)
        } ?? validateHostnameBytes(Array(host.utf8))
    }

    private static func validateHostnameBytes<C: Collection>(_ bytes: C) -> Bool where C.Element == UInt8, C.Index == Int {
        let start = bytes.startIndex
        let end = bytes.endIndex
        var labelStart = start
        var lastDot = -1
        var i = start
        while i < end {
            let raw = bytes[i]
            if raw == 46 { // '.'
                let len = i - labelStart
                guard len >= 1, len <= 63 else { return false }
                let first = bytes[labelStart] | 0x20
                let last = bytes[i - 1] | 0x20
                guard isASCIIAlnum(bytes[labelStart], lowered: first),
                      isASCIIAlnum(bytes[i - 1], lowered: last) else { return false }
                lastDot = i
                labelStart = i + 1
            } else {
                let lowered = raw | 0x20
                guard isASCIIAlnum(raw, lowered: lowered) || raw == 45 else { return false }
            }
            i += 1
        }
        guard lastDot >= start else { return false }
        let tldStart = lastDot + 1
        let tldLen = end - tldStart
        guard tldLen >= 2, tldLen <= 63 else { return false }
        var tldBytes = [UInt8]()
        tldBytes.reserveCapacity(tldLen)
        var j = tldStart
        while j < end {
            let raw = bytes[j]
            let lowered = raw | 0x20
            guard (97...122).contains(lowered), (raw >= 65 && raw <= 90) || (raw >= 97 && raw <= 122) else {
                return false
            }
            tldBytes.append(lowered)
            j += 1
        }
        let tld = String(decoding: tldBytes, as: UTF8.self)
        if tld == "local" { return false }
        return KnownTLDs.set.contains(tld)
    }

    @inline(__always)
    private static func isASCIIAlnum(_ raw: UInt8, lowered: UInt8) -> Bool {
        (raw >= 48 && raw <= 57) || (raw >= 65 && raw <= 90) || (raw >= 97 && raw <= 122)
    }
}
