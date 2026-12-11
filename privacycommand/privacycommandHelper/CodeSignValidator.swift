import Foundation
import Security

/// Validates that a connecting XPC peer is the main `privacycommand` app
/// signed by the same Apple Developer Team ID as the helper itself.
///
/// Uses `NSXPCConnection.setCodeSigningRequirement(_:)` (macOS 13+), which
/// evaluates the requirement against the kernel-supplied audit token rather
/// than a raceable PID.
enum CodeSignValidator {

    private static let allowedClientIdentifier = "org.privacykey.privacycommand"

    /// Reads our own Team ID at startup via `SecCodeCopySelf` with
    /// `kSecCSSigningInformation` (which is required for Security.framework to
    /// populate `kSecCodeInfoTeamIdentifier`).
    static let allowedTeamID: String? = {
        var selfCode: SecCode?
        if SecCodeCopySelf([], &selfCode) == errSecSuccess, let code = selfCode {
            var staticCode: SecStaticCode?
            if SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let sc = staticCode {
                var info: CFDictionary?
                let flags = SecCSFlags(rawValue: kSecCSSigningInformation)
                if SecCodeCopySigningInformation(sc, flags, &info) == errSecSuccess,
                   let dict = info as? [String: Any],
                   let teamID = dict[kSecCodeInfoTeamIdentifier as String] as? String,
                   !teamID.isEmpty {
                    return teamID
                }
            }
        }
        let exec = URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath()
        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(exec as CFURL, [], &staticCode) == errSecSuccess,
              let staticCode else { return nil }
        var info: CFDictionary?
        let flags = SecCSFlags(rawValue: kSecCSSigningInformation)
        guard SecCodeCopySigningInformation(staticCode, flags, &info) == errSecSuccess,
              let dict = info as? [String: Any],
              let teamID = dict[kSecCodeInfoTeamIdentifier as String] as? String,
              !teamID.isEmpty else { return nil }
        return teamID
    }()

    /// Enforce an audit-token-backed code-signing requirement on `connection`
    /// before `resume()`. Returns `false` if the helper lacks a valid Team ID
    /// in Release builds (fail-closed) or if the requirement is malformed.
    static func configureConnection(_ connection: NSXPCConnection) -> Bool {
        guard let allowedTeamID, !allowedTeamID.isEmpty else {
            #if DEBUG
            NSLog("[privacycommandHelper] No Team ID — accepting connection (DEBUG build only)")
            return true
            #else
            NSLog("[privacycommandHelper] Refusing connection: helper Team ID unavailable")
            return false
            #endif
        }

        guard let reqString = HelperSecurityLogic.codeSigningRequirement(
            clientIdentifier: allowedClientIdentifier,
            teamID: allowedTeamID
        ) else {
            NSLog("[privacycommandHelper] Refusing connection: unexpected Team ID format")
            return false
        }
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(reqString as CFString, [], &requirement) == errSecSuccess else {
            return false
        }
        connection.setCodeSigningRequirement(reqString)
        return true
    }
}
