import Foundation
#if canImport(Security)
import Security
#endif

/// Reads code-signing information for an `.app` bundle.
///
/// Prefers `Security.framework` (`SecStaticCodeCreateWithPath`,
/// `SecCodeCopySigningInformation`) and falls back to shelling out to
/// `codesign(1)` and `spctl(8)` for fields the API doesn't expose cleanly.
public enum CodesignWrapper {

    public static func info(for bundle: AppBundle) -> CodeSigningInfo {
        #if canImport(Security)
        var staticCode: SecStaticCode?
        let createStatus = SecStaticCodeCreateWithPath(bundle.url as CFURL, [], &staticCode)
        guard createStatus == errSecSuccess, let code = staticCode else {
            return CodeSigningInfo(
                teamIdentifier: nil,
                signingIdentifier: nil,
                designatedRequirement: nil,
                hardenedRuntime: false,
                isAdhocSigned: false,
                isPlatformBinary: false,
                validates: false,
                validationError: "SecStaticCodeCreateWithPath failed: \(createStatus)"
            )
        }

        var infoCF: CFDictionary?
        let infoStatus = SecCodeCopySigningInformation(
            code,
            SecCSFlags(rawValue: kSecCSSigningInformation | kSecCSRequirementInformation),
            &infoCF
        )
        let dict = (infoCF as? [String: Any]) ?? [:]

        let teamID = dict[kSecCodeInfoTeamIdentifier as String] as? String
        let teamName = developerName(from: dict)
        let signingID = dict[kSecCodeInfoIdentifier as String] as? String
        let flags = (dict[kSecCodeInfoFlags as String] as? UInt32) ?? 0

        // Bits documented in <Security/SecCode.h>
        // 0x00010000 kSecCodeSignatureHardenedRuntime
        // 0x00000002 kSecCodeSignatureAdhoc
        let hardened = (flags & 0x00010000) != 0
        let adhoc    = (flags & 0x00000002) != 0
        // Require Apple anchor validation before treating a binary as an Apple
        // platform binary — kSecCodeInfoPlatformIdentifier mirrors the
        // CodeDirectory platform byte, which must not be trusted unverified.
        let hasPlatformByte = (dict[kSecCodeInfoPlatformIdentifier as String] != nil)
        let platform: Bool = {
            guard hasPlatformByte else { return false }
            var appleReq: SecRequirement?
            guard SecRequirementCreateWithString("anchor apple" as CFString, [], &appleReq) == errSecSuccess,
                  let appleReq else { return false }
            return SecStaticCodeCheckValidity(code, [], appleReq) == errSecSuccess
        }()

        var requirement: SecRequirement?
        var requirementText: String?
        if SecCodeCopyDesignatedRequirement(code, [], &requirement) == errSecSuccess,
           let req = requirement {
            var cfText: CFString?
            if SecRequirementCopyString(req, [], &cfText) == errSecSuccess, let text = cfText as String? {
                requirementText = text
            }
        }

        var validateError: Unmanaged<CFError>?
        let validateFlags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSStrictValidate)
        let validateStatus = SecStaticCodeCheckValidityWithErrors(code, validateFlags, nil, &validateError)
        let validates = validateStatus == errSecSuccess
        let validateMessage: String? = validates ? nil : (validateError?.takeRetainedValue() as Error?)?.localizedDescription
            ?? "SecStaticCodeCheckValidityWithErrors=\(validateStatus)"
        _ = infoStatus

        return CodeSigningInfo(
            teamIdentifier: teamID,
            teamName: teamName,
            signingIdentifier: signingID,
            designatedRequirement: requirementText,
            hardenedRuntime: hardened,
            isAdhocSigned: adhoc,
            isPlatformBinary: platform,
            validates: validates,
            validationError: validateMessage
        )
        #else
        return CodeSigningInfo(
            teamIdentifier: nil, signingIdentifier: nil, designatedRequirement: nil,
            hardenedRuntime: false, isAdhocSigned: false, isPlatformBinary: false,
            validates: false, validationError: "Security.framework unavailable on this build")
        #endif
    }

    #if canImport(Security)
    /// Expand the Team ID into the developer / organization name by
    /// reading the leaf signing certificate's common name. For a
    /// developer-identity cert this is shaped like
    /// "Developer ID Application: ACME Inc. (AB12CD34EF)" — we return
    /// the "ACME Inc." in the middle. Returns `nil` when the signature
    /// carries no developer-identity cert (ad-hoc, unsigned, or an
    /// App-Store-resigned leaf such as "Apple Mac OS Application
    /// Signing", which has no developer name and no Team-ID suffix).
    private static func developerName(from dict: [String: Any]) -> String? {
        guard let certs = dict[kSecCodeInfoCertificates as String] as? [SecCertificate],
              let leaf = certs.first else { return nil }
        var cn: CFString?
        guard SecCertificateCopyCommonName(leaf, &cn) == errSecSuccess,
              let commonName = cn as String? else { return nil }
        return developerName(fromCommonName: commonName)
    }

    /// Pull the org name out of a signing-cert common name. The
    /// trailing "(<10-char Team ID>)" is the discriminator: only
    /// developer-identity certs carry it, so requiring it keeps us from
    /// mistaking Apple's re-signing identity for the developer.
    /// Exposed `internal` so it can be unit-tested without a real cert.
    static func developerName(fromCommonName commonName: String) -> String? {
        guard let teamSuffix = commonName.range(
            of: #"\s*\([A-Z0-9]{10}\)\s*$"#, options: .regularExpression)
        else { return nil }
        var name = String(commonName[..<teamSuffix.lowerBound])
        // Drop the leading role prefix ("Developer ID Application: ",
        // "Apple Distribution: ", "Apple Development: ", …).
        if let colon = name.range(of: ": ") {
            name = String(name[colon.upperBound...])
        }
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }
    #endif

    public static func notarization(for bundle: AppBundle) -> NotarizationStatus {
        notarization(from: assessGatekeeper(bundleURL: bundle.url), bundlePath: bundle.url.path)
    }

    private static let gatekeeperSemaphore = DispatchSemaphore(value: 2)

    static func assessGatekeeper(bundleURL: URL) -> ProcessRunner.SyncResult {
        // `spctl --assess -vvv <app>` is the documented way to query Gatekeeper assessment.
        // Output is parsed conservatively; spctl can require network on first lookup.
        // Cap concurrent invocations process-wide so parallel app scans do not overload
        // `syspolicyd` and trigger spurious 15 s timeouts.
        gatekeeperSemaphore.wait()
        defer { gatekeeperSemaphore.signal() }
        return ProcessRunner.runSync(
            launchPath: "/usr/sbin/spctl",
            arguments: ["--assess", "-vvv", bundleURL.path],
            timeout: 15
        )
    }

    static func isSpctlMetadataLine(_ lowercasedLine: String) -> Bool {
        lowercasedLine.hasPrefix("source=")
            || lowercasedLine.hasPrefix("origin=")
            || lowercasedLine.hasPrefix("override=")
    }

    static func spctlStatusText(of lowercasedLine: String) -> String {
        if let colon = lowercasedLine.range(of: ": ", options: .backwards) {
            return String(lowercasedLine[colon.upperBound...])
        }
        return lowercasedLine
    }

    /// Strip an exact leading `<bundlePath>: ` prefix from a `spctl` stream
    /// before splitting lines so a bundle name containing embedded newlines
    /// (e.g. `X\n/a: rejected\nsource=Developer ID\nY.app`) cannot inject fake
    /// status or metadata lines on `spctl`'s error path.
    static func stripSpctlBundlePathPrefix(_ text: String, bundlePath: String?) -> String {
        guard let bundlePath, !bundlePath.isEmpty else { return text }
        let prefix = bundlePath + ": "
        if text.hasPrefix(prefix) {
            return "<bundle>: " + text.dropFirst(prefix.count)
        }
        return text
    }

    static func normalizedSpctlLines(from result: ProcessRunner.SyncResult, bundlePath: String? = nil) -> [String] {
        let out = stripSpctlBundlePathPrefix(result.stdout, bundlePath: bundlePath)
        let err = stripSpctlBundlePathPrefix(result.stderr, bundlePath: bundlePath)
        return (out + "\n" + err)
            .split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
    }

    /// Index of the final `<path>: accepted|rejected...` line emitted by `spctl`,
    /// if present. Everything before it can be attacker-controlled path fragments
    /// (including embedded newlines).
    static func lastSpctlPathStatusIndex(in lowercasedLines: [String]) -> Int? {
        lowercasedLines.lastIndex { line in
            guard !isSpctlMetadataLine(line),
                  let colon = line.range(of: ": ", options: .backwards) else { return false }
            let tail = line[colon.upperBound...]
            return tail.hasPrefix("accepted") || tail.hasPrefix("rejected")
        }
    }

    static func notarization(from result: ProcessRunner.SyncResult, bundlePath: String? = nil) -> NotarizationStatus {
        let lines = normalizedSpctlLines(from: result, bundlePath: bundlePath)

        let lastPathStatusIdx = lastSpctlPathStatusIndex(in: lines)
        let statusSlice: ArraySlice<String> = lastPathStatusIdx.map { lines[$0...] } ?? lines[...]
        let statuses = statusSlice.compactMap { line -> String? in
            guard !isSpctlMetadataLine(line) else { return nil }
            return spctlStatusText(of: line)
        }
        let isRejected = statuses.contains(where: { $0.hasPrefix("rejected") || $0.contains("rejected") })
        let isUnsigned = statuses.contains(where: { $0.contains("unsigned") || $0.contains("not signed") })

        // Parse only `source=` lines after the final `<path>: accepted|rejected` line
        // (falling back to the last `source=` line when no path prefix exists) so a
        // bundle name containing newlines + `source=Notarized Developer ID` cannot spoof
        // the Gatekeeper verdict.
        let sourceSlice: ArraySlice<String> = lastPathStatusIdx.map { lines[lines.index(after: $0)...] } ?? lines[...]
        let effectiveSource: String? = sourceSlice.last(where: { $0.hasPrefix("source=") }).map {
            String($0.dropFirst("source=".count)).trimmingCharacters(in: .whitespaces)
        }

        // Never return `.notarized` when `spctl` exited non-zero or rejected the app.
        if result.exitCode == 0 && !isRejected && !isUnsigned, let source = effectiveSource {
            if source == "notarized developer id"
                || source == "mac app store"
                || source == "apple system"
                || source == "apple" {
                return .notarized
            }
        }
        // Only trust `source=Developer ID` when `spctl` exited 0 or emitted an
        // authentic rejection status line (not a generic error path).
        if (result.exitCode == 0 || isRejected), let source = effectiveSource,
           (source == "developer id" || source == "unnotarized developer id") {
            return .developerIDOnly
        }
        if isRejected {
            return .rejected(result.stderr.isEmpty ? result.stdout : result.stderr)
        }
        if isUnsigned {
            return .unsigned
        }
        if !result.success {
            return .unknown("spctl exit=\(result.exitCode) stderr=\(result.stderr.prefix(160))")
        }
        return .unknown(result.stdout.prefix(160).description)
    }
}
