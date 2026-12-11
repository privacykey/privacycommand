import Foundation
#if canImport(Security)
import Security
#endif

public enum FrameworkScanner {

    public static func scan(bundle: AppBundle) -> (frameworks: [FrameworkRef],
                                                   loginItems: [BundleRef],
                                                   xpcServices: [BundleRef],
                                                   helpers: [BundleRef]) {
        let fm = FileManager.default
        // Standard macOS bundles nest these under Contents/; flat iOS bundles
        // keep Frameworks/ at the root (and don't ship the macOS-only
        // XPCServices/LoginItems/Helpers dirs, which simply won't exist).
        let contents = bundle.contentsURL

        let frameworksDir = bundle.frameworksURL
        let xpcDir = contents.appendingPathComponent("XPCServices", isDirectory: true)
        let loginDir = contents.appendingPathComponent("Library/LoginItems", isDirectory: true)
        let helpersDir = contents.appendingPathComponent("Helpers", isDirectory: true)

        let frameworks = listBundles(at: frameworksDir, ext: "framework").map { url -> FrameworkRef in
            let info = readBundleInfo(at: url)
            let cs = csTeamID(at: url)
            return FrameworkRef(
                url: url,
                bundleID: info.bundleID,
                version: info.version,
                teamID: cs.teamID,
                isAppleSigned: cs.isApple
            )
        }

        let xpcServices = listBundles(at: xpcDir, ext: "xpc").map { url in
            let info = readBundleInfo(at: url)
            let cs = csTeamID(at: url)
            return BundleRef(
                url: url, bundleID: info.bundleID, teamID: cs.teamID,
                isHelperApp: false, isXPCService: true, isLoginItem: false
            )
        }
        let loginItems = listBundles(at: loginDir, ext: "app").map { url in
            let info = readBundleInfo(at: url)
            let cs = csTeamID(at: url)
            return BundleRef(
                url: url, bundleID: info.bundleID, teamID: cs.teamID,
                isHelperApp: false, isXPCService: false, isLoginItem: true
            )
        }
        // Helpers may be apps or plain Mach-O binaries
        let helpers = ((try? fm.contentsOfDirectory(at: helpersDir, includingPropertiesForKeys: nil)) ?? [])
            .map { url -> BundleRef in
                let info = url.pathExtension == "app" ? readBundleInfo(at: url) : (bundleID: nil, version: nil)
                let cs = csTeamID(at: url)
                return BundleRef(
                    url: url, bundleID: info.bundleID, teamID: cs.teamID,
                    isHelperApp: true, isXPCService: false, isLoginItem: false
                )
            }

        return (frameworks, loginItems, xpcServices, helpers)
    }

    private static func listBundles(at dir: URL, ext: String) -> [URL] {
        let fm = FileManager.default
        guard fm.fileExists(atPath: dir.path) else { return [] }
        return ((try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)) ?? [])
            .filter { $0.pathExtension == ext }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
    }

    private static func readBundleInfo(at url: URL) -> (bundleID: String?, version: String?) {
        let plistURL = url.appendingPathComponent("Contents/Info.plist")
        let altPlistURL = url.appendingPathComponent("Resources/Info.plist") // frameworks
        let candidate = FileManager.default.fileExists(atPath: plistURL.path) ? plistURL : altPlistURL
        guard let data = try? Data(contentsOf: candidate),
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            return (nil, nil)
        }
        return (plist["CFBundleIdentifier"] as? String,
                (plist["CFBundleShortVersionString"] as? String) ?? (plist["CFBundleVersion"] as? String))
    }

    private static func csTeamID(at url: URL) -> (teamID: String?, isApple: Bool) {
        // Inspect the nested bundle's signature in-process via Security.framework
        // instead of spawning `/usr/bin/codesign -dvv` for every framework/helper.
        #if canImport(Security)
        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &staticCode) == errSecSuccess,
              let code = staticCode else {
            return (nil, false)
        }
        var infoCF: CFDictionary?
        let flags = SecCSFlags(rawValue: kSecCSSigningInformation)
        guard SecCodeCopySigningInformation(code, flags, &infoCF) == errSecSuccess,
              let dict = infoCF as? [String: Any] else {
            return (nil, false)
        }
        let teamID = (dict[kSecCodeInfoTeamIdentifier as String] as? String).flatMap { $0.isEmpty ? nil : $0 }
        var isApple = false
        if let certs = dict[kSecCodeInfoCertificates as String] as? [SecCertificate] {
            for cert in certs {
                var cn: CFString?
                if SecCertificateCopyCommonName(cert, &cn) == errSecSuccess,
                   let name = cn as String?,
                   name == "Software Signing"
                    || name == "Apple Code Signing Certification Authority"
                    || name == "Apple Mac OS Application Signing" {
                    isApple = true
                    break
                }
            }
        }
        return (teamID, isApple)
        #else
        return (nil, false)
        #endif
    }
}
