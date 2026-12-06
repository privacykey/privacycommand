import Foundation

/// Extracts network endpoints from a bundle's **resource files** — plist,
/// JSON, `.strings`, and other text configs — not just its Mach-O binaries.
///
/// Apps routinely keep their API base URLs, analytics endpoints, and
/// feature-config hosts in a bundled config file (a `Settings.bundle` plist,
/// a `config.json`, an SDK's `*-Info.plist`) rather than hard-coded in the
/// executable. The binary-string scan misses those entirely, so this closes
/// a real coverage gap for "what does this app talk to".
public enum EmbeddedResourceScanner {

    public struct Result: Hashable, Sendable {
        public var urls: Set<String> = []
        public var domains: Set<String> = []
        var evidence = HostnameEvidence()
        public init(urls: Set<String> = [], domains: Set<String> = []) {
            self.urls = urls; self.domains = domains
        }
    }

    /// A small, text-config-oriented extension set. We deliberately don't read
    /// every asset — images, fonts, and `.car` archives aren't text configs.
    static let supportedExtensions: Set<String> = [
        "plist", "json", "strings", "xml", "cfg", "conf",
        "yaml", "yml", "txt", "config", "ini", "env"
    ]

    // Values in these Info.plist fields identify document types, even when their spelling is a valid domain.
    private static let fileTypeKeys = ["LSItemContentTypes", "UTTypeIdentifier", "UTTypeConformsTo"]
    private static let xmlTypeValues = try! NSRegularExpression(pattern:
        #"<key>\s*(?:"# + fileTypeKeys.joined(separator: "|") + #")\s*</key>\s*(?:<string>[^<&]*</string>|<array>\s*(?:<string>[^<&]*</string>\s*)*</array>)"#)

    public static func scan(bundle: AppBundle,
                            maxFiles: Int = 400,
                            maxBytesPerFile: Int = 4 * 1024 * 1024) -> Result {
        scan(root: bundle.url, maxFiles: maxFiles, maxBytesPerFile: maxBytesPerFile)
    }

    /// Directory-rooted core (testable without constructing an `AppBundle`).
    static func scan(root: URL,
                     maxFiles: Int = 400,
                     maxBytesPerFile: Int = 4 * 1024 * 1024) -> Result {
        var result = Result()
        let fm = FileManager.default
        var enumerationFailed = false
        guard let walker = fm.enumerator(at: root, includingPropertiesForKeys: [.isRegularFileKey],
                                         options: [.skipsHiddenFiles], errorHandler: { _, _ in
            enumerationFailed = true
            return true
        }) else {
            result.evidence.limit("Resource inventory unavailable")
            return result
        }
        var scanned = 0
        var processed = Set<String>()
        let rootPrefix = root.resolvingSymlinksInPath().standardizedFileURL.path + "/"
        let mainManifests = Set(["Contents/Info.plist", "Info.plist"].map { root.appendingPathComponent($0).path })
        var candidates = [(priority: Int, url: URL)]()
        // Inventory first so directories enumerated in a different order still select the same files.
        for (i, entry) in walker.enumerated() {
            guard i < 65_536 else { result.evidence.limit("Incomplete resource inventory"); break }
            guard let url = entry as? URL else { continue }
            let ext = url.pathExtension.lowercased()
            if ["js", "mjs", "cjs"].contains(ext) { result.evidence.limit("JavaScript resources outside scan scope") }
            if ext == "asar" { result.evidence.limit("ASAR archives outside scan scope") }
            guard supportedExtensions.contains(ext) else { continue }
            let priority: Int
            if mainManifests.contains(url.path) { priority = 0 }
            else if url.lastPathComponent == "Info.plist" { priority = 1 }
            else if url.pathComponents.contains(where: { $0.hasSuffix(".lproj") }) { priority = 3 }
            else { priority = 2 }
            candidates.append((priority, url))
        }
        candidates.sort { ($0.priority, $0.url.path) < ($1.priority, $1.url.path) }
        for (_, url) in candidates {
            let ext = url.pathExtension.lowercased()
            let resolved = url.resolvingSymlinksInPath().standardizedFileURL
            guard resolved.path.hasPrefix(rootPrefix)
            else { result.evidence.limit("Resource outside selected bundle"); continue }
            guard (try? resolved.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true
            else { result.evidence.limit("Resource unavailable"); continue }
            guard processed.insert(resolved.path).inserted else { continue }
            guard scanned < maxFiles else { result.evidence.limit("Resource count limit"); break }
            scanned += 1
            var sample = HostnameSample()
            do {
                let handle = try FileHandle(forReadingFrom: resolved)
                defer { try? handle.close() }
                let size = try handle.seekToEnd()
                try handle.seek(toOffset: 0)
                let data = try handle.read(upToCount: maxBytesPerFile) ?? Data()
                ingest(data: data, ext: ext, manifest: url.lastPathComponent == "Info.plist", truncated: UInt64(data.count) < size, into: &result, sample: &sample)
                sample.finish(data: data, fileSize: Int(clamping: size))
            } catch { sample.limits.insert("Unreadable resource") }
            result.evidence.record(url, in: root, executable: false, sample: sample)
        }
        if enumerationFailed { result.evidence.limit("Incomplete resource inventory") }
        return result
    }

    private static func ingest(data bytes: Data, ext: String, manifest: Bool, truncated: Bool, into r: inout Result, sample: inout HostnameSample) {
        let isPlist = ext == "plist" || ext == "strings"
        let binaryPlist = isPlist && bytes.starts(with: "bplist".utf8)
        let wideText = bytes.starts(with: [0xff, 0xfe]) || bytes.starts(with: [0xfe, 0xff])
        if isPlist, let obj = try? PropertyListSerialization.propertyList(from: bytes, options: [], format: nil) {
            walkPlist(obj, into: &r, sample: &sample, manifest: manifest, collect: binaryPlist, bareHosts: ext != "strings", path: nil)
        } else if binaryPlist {
            sample.limits.insert("Unreadable binary plist")
        }
        let legacyText = String(decoding: bytes, as: UTF8.self)
        extractText(legacyText, into: &r)
        if binaryPlist {
            sample.coverage = [.init(mode: "Binary plist", offset: 0, length: bytes.count)]
            return
        }
        let text = wideText ? String(data: bytes, encoding: .utf16) : String(data: bytes, encoding: .utf8)
        guard let text else {
            sample.limits.insert("Unsupported text encoding")
            return
        }
        let bareHosts = ext != "strings" && bytes.count <= 256 * 1024
        if ext != "strings" && !bareHosts { sample.limits.insert("Bare-host text limit") }
        let mode = (wideText ? "UTF-16" : "UTF-8") + (bareHosts ? " hostnames and URLs" : " URLs")
        sample.coverage = [.init(mode: mode, offset: 0, length: bytes.count)]
        if ext == "json" {
            let start = wideText ? 2 : (bytes.starts(with: [0xef, 0xbb, 0xbf]) ? 3 : 0)
            sample.collect(text, encoding: wideText ? "UTF-16 text" : "Text", offset: start, stride: wideText ? 2 : 1,
                           bareHosts: bareHosts, truncatedEnd: truncated, jsonResource: true)
            return
        }
        let declaration = (isPlist || ext == "xml") ? text.range(of: #"(?s)^\s*(?:<\?xml[^?]*\?>\s*)?<!DOCTYPE\s+[\w.-]+\s+(?:SYSTEM\s+|PUBLIC\s+["'][^"'<>]*["']\s+)["'][^"'<>\[\]]+["']\s*>"#, options: .regularExpression) : nil
        let typeValues = manifest ? xmlTypeValues.matches(in: text, range: NSRange(text.startIndex..., in: text)).map(\.range) : []
        sample.collect(text, encoding: wideText ? "UTF-16 text" : "Text", offset: wideText ? nil : 0,
                       bareHosts: bareHosts, truncatedEnd: truncated, documentType: declaration.map { NSRange($0, in: text) }, nonHostFields: typeValues)
    }

    private static func walkPlist(_ obj: Any, into r: inout Result, sample: inout HostnameSample,
                                  manifest: Bool, collect: Bool, bareHosts: Bool, path: String?) {
        switch obj {
        case let s as String:
            extractText(s, into: &r)
            if collect { sample.collect(s, encoding: "Binary plist", plistKey: path, bareHosts: bareHosts) }
        case let arr as [Any]:
            for (i, v) in arr.enumerated() { walkPlist(v, into: &r, sample: &sample, manifest: manifest, collect: collect, bareHosts: bareHosts, path: (path ?? "") + "[\(i)]") }
        case let dict as [String: Any]:
            for k in dict.keys.sorted() {
                extractText(k, into: &r)
                if collect { sample.collect(k, encoding: "Binary plist", plistKey: path, bareHosts: bareHosts) }
                let safeKey = k.count <= 80 && k.allSatisfy { $0.isLetter || $0.isNumber || $0 == "_" || $0 == "-" }
                let child = [path, safeKey ? k : "[key]"].compactMap { $0 }.joined(separator: ".")
                if let v = dict[k] {
                    // Localisation identifiers such as "window.photos" can be syntactically valid DNS names.
                    let stringKey = ["localization", "localizationkey", "localizedstringkey"].contains(k.lowercased())
                    walkPlist(v, into: &r, sample: &sample, manifest: manifest, collect: collect, bareHosts: bareHosts && !stringKey && !(manifest && fileTypeKeys.contains(k)), path: child)
                }
            }
        default: break
        }
    }

    /// Pull every http(s) URL (and its host) out of arbitrary text, plus bare
    /// host-like tokens that pass `DomainValidator` (which already rejects the
    /// reverse-DNS / cert-field / filename look-alikes).
    static func extractText(_ text: String, into r: inout Result) {
        // URLs — find ALL matches, not just the first.
        let urlPattern = #"https?://[A-Za-z0-9._~:/?#@!$&'()*+,;=%-]+"#
        var search = text.startIndex
        while let m = text.range(of: urlPattern, options: .regularExpression,
                                 range: search..<text.endIndex) {
            let url = String(text[m])
            r.urls.insert(url)
            // Gate the URL's host through DomainValidator too: a URL followed by
            // in-charclass punctuation (",", ";", ")") yields a polluted host
            // like "a.example.com)" that must not leak into the domain list.
            if let host = URLComponents(string: url)?.host?.lowercased(),
               DomainValidator.isLikelyDomain(host) { r.domains.insert(host) }
            search = m.upperBound
        }
        // Bare domains — tokenize on non-host characters, validate strictly.
        // Bounded to smaller files: the split is the only expensive step and
        // large resource files are usually data, not config.
        guard text.utf8.count <= 256 * 1024 else { return }
        let tokens = text.split { !($0.isLetter || $0.isNumber || $0 == "." || $0 == "-") }
        for t in tokens {
            let tok = String(t)
            if DomainValidator.isLikelyDomain(tok) { r.domains.insert(tok.lowercased()) }
        }
    }
}
