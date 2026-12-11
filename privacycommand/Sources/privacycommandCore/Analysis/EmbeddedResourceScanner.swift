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
    private static let xmlKeyValues = try! NSRegularExpression(pattern:
        #"<key>([^<]*)</key>\s*(?:<string>[^<]*</string>|<array>\s*(?:<string>[^<]*</string>\s*)*</array>)"#)
    // Comments, CDATA and DTD declarations have their own entity rules. Quoted
    // attributes and element text are independent string fields with known byte bounds.
    private static let xmlParts = try! NSRegularExpression(pattern:
        #"(?s)<!--(.*?)(?:-->|\z)|<!\[CDATA\[(.*?)(?:\]\]>|\z)|(<!DOCTYPE\b(?:[^<>"'\[]++|"[^"]*+"|'[^']*+'|\[(?:[^\]"']++|"[^"]*+"|'[^']*+')*+\])*+>)|(<(?:[^<>"']++|"[^"<]*+"|'[^'<]*+')*+>)|([^<]++)"#)
    private static let xmlAttributes = try! NSRegularExpression(pattern: #""([^"]*)"|'([^']*)'"#)
    private static let legacyURLRegex = try! NSRegularExpression(pattern: #"https?://[A-Za-z0-9._~:/?#@!$&'()*+,;=%-]+"#)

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
                                         options: [], errorHandler: { _, _ in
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
            autoreleasepool {
                do {
                    let handle = try FileHandle(forReadingFrom: resolved)
                    defer { try? handle.close() }
                    let size = try handle.seekToEnd()
                    try handle.seek(toOffset: 0)
                    let data = try handle.read(upToCount: maxBytesPerFile) ?? Data()
                    ingest(data: data, ext: ext, manifest: url.lastPathComponent == "Info.plist", truncated: UInt64(data.count) < size, into: &result, sample: &sample)
                    sample.finish(data: data, fileSize: Int(clamping: size))
                } catch { sample.limits.insert("Unreadable resource") }
            }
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
        // Foundation versions differ on consuming a UTF-8 BOM. Remove leading byte-order marks explicitly so XML
        // detection and offsets use the same byte origin on every supported macOS.
        let bom = wideText ? Data(bytes.prefix(2)) : Data([0xef, 0xbb, 0xbf])
        var start = bytes.startIndex
        while bytes[start...].starts(with: bom) { start += bom.count }
        let encodingForBytes: String.Encoding = wideText
            ? (bytes.first == 0xff ? .utf16LittleEndian : .utf16BigEndian) : .utf8
        let text = String(data: bytes[start...], encoding: encodingForBytes)
        guard let text else {
            sample.limits.insert("Unsupported text encoding")
            return
        }
        let bareHosts = ext != "strings" && bytes.count <= 256 * 1024
        if ext != "strings" && !bareHosts { sample.limits.insert("Bare-host text limit") }
        let mode = (wideText ? "UTF-16" : "UTF-8") + (bareHosts ? " hostnames and URLs" : " URLs")
        sample.coverage = [.init(mode: mode, offset: 0, length: bytes.count)]
        let stride = wideText ? 2 : 1, encoding = wideText ? "UTF-16 text" : "Text"
        if ext == "json" {
            sample.collect(text, encoding: encoding, offset: start, stride: stride,
                           bareHosts: bareHosts, truncatedEnd: truncated, jsonResource: true)
            return
        }
        if (isPlist || ext == "xml"), text.drop(while: \.isWhitespace).first == "<" {
            ingestXML(text, encoding: encoding, start: start, stride: stride, manifest: manifest,
                      bareHosts: bareHosts, truncated: truncated, sample: &sample)
            return
        }
        sample.collect(text, encoding: encoding, offset: start, stride: stride, bareHosts: bareHosts,
                       truncatedEnd: truncated, textMarkup: true)
    }

    private static func ingestXML(_ text: String, encoding: String, start: Int, stride: Int, manifest: Bool,
                                  bareHosts: Bool, truncated: Bool, sample: inout HostnameSample) {
        let source = text as NSString, all = NSRange(location: 0, length: source.length)
        let declaration = text.range(of: #"(?s)^\s*(?:<\?xml[^?]*\?>\s*)?<!DOCTYPE\s+[\w.-]+\s+(?:SYSTEM\s+|PUBLIC\s+["'][^"'<>]*["']\s+)["'][^"'<>\[\]]+["']\s*>"#, options: .regularExpression).map { NSRange($0, in: text) }
        var typeValues = [NSRange]()
        if manifest {
            xmlKeyValues.enumerateMatches(in: text, range: all) { match, _, _ in
                guard let match else { return }
                let key = source.substring(with: match.range(at: 1))
                if let value = HostnameSample.xmlValue(key, start: 0, stride: 1)?.text,
                   fileTypeKeys.contains(value.trimmingCharacters(in: .whitespacesAndNewlines)) {
                    typeValues.append(match.range)
                }
            }
        }
        var result = sample
        var previous = 0, byte = start, typeIndex = 0
        func offset(of range: NSRange) -> Int {
            if stride == 2 { return start + range.location * 2 }
            byte += source.substring(with: NSRange(location: previous, length: range.location - previous)).utf8.count
            previous = range.location
            return byte
        }
        func field(_ range: NSRange, entities: Bool) {
            guard range.location != NSNotFound, range.length > 0 else { return }
            while typeIndex < typeValues.count && NSMaxRange(typeValues[typeIndex]) <= range.location { typeIndex += 1 }
            let typed = typeIndex < typeValues.count && NSLocationInRange(range.location, typeValues[typeIndex])
            result.collectXMLValue(source.substring(with: range), encoding: encoding, offset: offset(of: range), stride: stride,
                                   bareHosts: bareHosts && !typed, truncated: truncated && NSMaxRange(range) == source.length,
                                   decodeEntities: entities)
        }
        xmlParts.enumerateMatches(in: text, range: all) { part, _, _ in
            guard let part else { return }
            if part.range(at: 3).location != NSNotFound {
                let raw = source.substring(with: part.range)
                let metadata = declaration.map { NSIntersectionRange($0, part.range) == part.range } == true
                result.collect(raw, encoding: encoding, offset: offset(of: part.range), stride: stride, bareHosts: bareHosts,
                               documentType: metadata ? NSRange(location: 0, length: part.range.length) : nil)
            } else if part.range(at: 4).location != NSNotFound {
                xmlAttributes.enumerateMatches(in: text, range: part.range) { attr, _, _ in
                    guard let attr else { return }
                    field(attr.range(at: attr.range(at: 1).location == NSNotFound ? 2 : 1), entities: true)
                }
            } else {
                field(part.range(at: 1), entities: false)
                field(part.range(at: 2), entities: false)
                field(part.range(at: 5), entities: true)
            }
        }
        sample = result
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
        // Quick byte pre-check: neither http(s) URLs nor bare domains can exist
        // without at least a dot or a colon.
        let hasDot = text.utf8.contains(46)
        let hasColon = text.utf8.contains(58)
        guard hasDot || hasColon else { return }

        // URLs — find ALL matches, not just the first, using a precompiled regex
        // gated on `:` + `/`.
        if hasColon && text.utf8.contains(47) {
            let ns = text as NSString
            legacyURLRegex.enumerateMatches(in: text, range: NSRange(location: 0, length: ns.length)) { m, _, _ in
                guard let m, let range = Range(m.range, in: text) else { return }
                let url = String(text[range])
                r.urls.insert(url)
                if let host = URLComponents(string: url)?.host?.lowercased(),
                   DomainValidator.isLikelyDomain(host) { r.domains.insert(host) }
            }
        }
        // Bare domains — tokenize on non-host characters, validate strictly.
        // Bounded to smaller files and gated on `.` so ordinary prose words
        // never invoke domain validation.
        guard hasDot, text.utf8.count <= 256 * 1024 else { return }
        let tokens = text.split { !($0.isLetter || $0.isNumber || $0 == "." || $0 == "-") }
        for t in tokens where t.utf8.contains(46) {
            let tok = String(t)
            if DomainValidator.isLikelyDomain(tok) { r.domains.insert(tok.lowercased()) }
        }
    }
}
