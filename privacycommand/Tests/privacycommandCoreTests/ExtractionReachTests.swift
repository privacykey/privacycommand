import XCTest
import Foundation
@testable import privacycommandCore

/// Wave 12 — extraction reach: UTF-16LE wide strings, base64/hex decode in the
/// binary scanner, and the new resource-file endpoint scanner.
final class ExtractionReachTests: XCTestCase {

    // MARK: - UTF-16LE wide strings

    func testUTF16LE_URL_isExtracted() {
        var d = Data([0, 0])
        d.append("https://wide.example.com/x".data(using: .utf16LittleEndian)!)
        d.append(contentsOf: [0, 0])
        let r = BinaryStringScanner.scan(data: d)
        XCTAssertTrue(r.urls.contains("https://wide.example.com/x"),
                      "UTF-16LE URL should be decoded, got \(r.urls)")
    }

    func testUTF16LE_bareDomain_isExtracted() {
        var d = Data([0, 0])
        d.append("telemetry.example.org".data(using: .utf16LittleEndian)!)
        d.append(contentsOf: [0, 0])
        let r = BinaryStringScanner.scan(data: d)
        XCTAssertTrue(r.domains.contains("telemetry.example.org"),
                      "UTF-16LE bare domain should be decoded, got \(r.domains)")
    }

    func testASCII_stillExtractedAlongsideUTF16() {
        // Regression: the ASCII pass must keep working after the refactor.
        let d = Data("https://ascii.example.net/api".utf8)
        let r = BinaryStringScanner.scan(data: d)
        XCTAssertTrue(r.urls.contains("https://ascii.example.net/api"))
    }

    // MARK: - base64 / hex decode

    func testBase64Blob_decodesToURL() {
        let payload = "https://b64.example.net/p"
        let b64 = Data(payload.utf8).base64EncodedString()
        var d = Data([0])
        d.append(Data(b64.utf8))
        d.append(contentsOf: [0])
        let r = BinaryStringScanner.scan(data: d)
        XCTAssertTrue(r.urls.contains(payload), "base64 blob should decode to its URL, got \(r.urls)")
    }

    func testHexBlob_decodesToURL() {
        let payload = "https://hexd.example.net"
        let hex = Data(payload.utf8).map { String(format: "%02x", $0) }.joined()
        var d = Data([0])
        d.append(Data(hex.utf8))
        d.append(contentsOf: [0])
        let r = BinaryStringScanner.scan(data: d)
        XCTAssertTrue(r.urls.contains(payload), "hex blob should decode to its URL, got \(r.urls)")
    }

    func testBinaryBase64Blob_isNotSurfaced() {
        // base64 of non-printable bytes must NOT be re-ingested (no noise).
        let binary = Data((0..<24).map { UInt8($0) })
        let b64 = binary.base64EncodedString()
        var d = Data([0])
        d.append(Data(b64.utf8))
        d.append(contentsOf: [0])
        let r = BinaryStringScanner.scan(data: d)
        XCTAssertTrue(r.urls.isEmpty && r.domains.isEmpty,
                      "binary base64 must not surface endpoints, got urls=\(r.urls) domains=\(r.domains)")
    }

    // MARK: - Resource-file scanner

    func testResourceScanner_jsonURLAndHost() throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("pcres-\(UUID().uuidString)")
        let res = tmp.appendingPathComponent("Contents/Resources")
        try FileManager.default.createDirectory(at: res, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let json = #"{"api":"https://res.example.com/v1","host":"telemetry.contoso.io"}"#
        try Data(json.utf8).write(to: res.appendingPathComponent("config.json"))

        let r = EmbeddedResourceScanner.scan(root: tmp)
        XCTAssertTrue(r.urls.contains("https://res.example.com/v1"), "got urls=\(r.urls)")
        XCTAssertTrue(r.domains.contains("res.example.com"), "URL host should be captured, got \(r.domains)")
        XCTAssertTrue(r.domains.contains("telemetry.contoso.io"), "bare host should be captured, got \(r.domains)")
    }

    func testResourceScanner_binaryPlist() throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("pcres-\(UUID().uuidString)")
        let res = tmp.appendingPathComponent("Contents/Resources")
        try FileManager.default.createDirectory(at: res, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let dict: [String: Any] = ["endpoint": "https://plist.example.org/x",
                                    "nodes": [["localization": "window.photos"], ["localization": "https://docs.example.org/help"]],
                                    "server": "updates.example.org"]
        let plistData = try PropertyListSerialization.data(
            fromPropertyList: dict, format: .binary, options: 0)
        try plistData.write(to: res.appendingPathComponent("Settings.plist"))

        let r = EmbeddedResourceScanner.scan(root: tmp)
        let hosts = Set(r.evidence.files.flatMap(\.matches).map(\.host))
        XCTAssertEqual(hosts, ["plist.example.org", "docs.example.org", "updates.example.org"])
        XCTAssertTrue(r.urls.contains("https://plist.example.org/x"),
                      "binary-plist string should be walked, got \(r.urls)")
    }

    func testDocumentTypeFieldsDoNotTurnUniformTypeIdentifiersIntoHostnames() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let info: [String: Any] = ["UTExportedTypeDeclarations": [["UTTypeConformsTo": ["public.data", "type.example.org"]]],
                                   "Hostname": "type.example.org", "URL": "https://docs.example.org/"]
        for format in [PropertyListSerialization.PropertyListFormat.xml, .binary] {
            try PropertyListSerialization.data(fromPropertyList: info, format: format, options: 0)
                .write(to: root.appendingPathComponent("Info.plist"))
            let matches = EmbeddedResourceScanner.scan(root: root).evidence.files.flatMap(\.matches)
            XCTAssertEqual(Set(matches.filter { $0.metadataOnly != true }.map(\.host)), ["type.example.org", "docs.example.org"])
            XCTAssertEqual(matches.first { $0.host == "type.example.org" }?.count, 1)
        }
    }

    func testResourceScanner_ignoresNonConfigExtensions() throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("pcres-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }
        // A .png "file" containing a URL must be ignored (not a text config).
        try Data("https://ignored.example.com/x".utf8)
            .write(to: tmp.appendingPathComponent("image.png"))
        let r = EmbeddedResourceScanner.scan(root: tmp)
        XCTAssertTrue(r.urls.isEmpty, "non-config extensions must be skipped, got \(r.urls)")
    }

    func testResourceByteSpansSurviveBOMUnicodeAndXMLCharacterReferences() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let prefix = "Ångström 東京 👩🏽‍💻 العربية "
        let uri = "https://user.example.org:secret.example.org@real.example.org/秘密/path.example.org?q=private.example.net"
        let xml = "https://user.example.org&#x3A;secret.example.org&#64;real&#46;example.org/秘密/&#x1F680;&lt;path.example.org&gt;?q=&quot;private.example.net another.example.net&quot;&amp;token=hidden.example.net"
        for (encoding, bom) in [(String.Encoding.utf8, Data([0xef, 0xbb, 0xbf])),
                                (.utf16LittleEndian, Data([0xff, 0xfe])), (.utf16BigEndian, Data([0xfe, 0xff]))] {
            for (name, literal, source) in [
                ("literal.txt", uri, prefix + uri),
                ("value.plist", xml, "<plist><array><string>" + prefix + xml + "</string></array></plist>"),
                ("attribute.xml", xml, "<root label='" + prefix + "' endpoint='" + xml + "'/>")
            ] {
                let url = root.appendingPathComponent(name)
                let bytes = bom + (try XCTUnwrap(source.data(using: encoding)))
                try bytes.write(to: url)
                let scanned = EmbeddedResourceScanner.scan(root: root).evidence
                let saved = try JSONDecoder().decode(HostnameEvidence.self, from: JSONEncoder().encode(scanned))
                let file = try XCTUnwrap(saved.files.first { $0.path == name })
                XCTAssertEqual(file.limits, [], name)
                XCTAssertEqual(file.matches.map(\.host), ["real.example.org"], name)
                let hit = try XCTUnwrap(file.matches.first)
                let raw = try XCTUnwrap(literal.data(using: encoding))
                XCTAssertEqual(hit.offset, bytes.range(of: raw)?.lowerBound, name)
                XCTAssertEqual(hit.byteLength, raw.count, name)
                XCTAssertEqual(hit.inURL, true)
                try FileManager.default.removeItem(at: url)
            }
        }
    }

    func testRepeatedByteOrderMarksPreserveXMLDispatchAndByteLocations() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let uri = "https://user.example.net&#64;real&#46;example.org/?key=private.example.net"
        let body = "<root><url>" + uri + "</url></root>"
        for (encoding, bom): (String.Encoding, [UInt8]) in [(.utf8, [0xef, 0xbb, 0xbf]), (.utf16LittleEndian, [0xff, 0xfe]), (.utf16BigEndian, [0xfe, 0xff])] {
            let data = Data(bom + bom) + (try XCTUnwrap(body.data(using: encoding)))
            try data.write(to: root.appendingPathComponent("config.xml"))
            let file = try XCTUnwrap(EmbeddedResourceScanner.scan(root: root).evidence.files.first)
            XCTAssertEqual(file.matches.map(\.host), ["real.example.org"])
            XCTAssertEqual(file.matches.first?.offset, data.range(of: try XCTUnwrap(uri.data(using: encoding)))?.lowerBound)
        }
    }

    func testXMLTypeFieldsAndCustomEntitiesNeverPromotePrivateValues() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let xml = """
        <!DOCTYPE plist SYSTEM "https://schema.example.org/format.dtd">
        <plist><dict>
        <key>UTTyp&#101;Identifier</key><string>private&#46;example.org</string>
        <key>unknown</key><string>https://private.example.org&custom;real.example.org/path</string>
        <key>endpoint</key><string>https://user&apos;s.example.net:secret.example.org&#64;kept.example.net</string>
        </dict></plist>
        """
        try Data(xml.utf8).write(to: root.appendingPathComponent("Info.plist"))
        let file = try XCTUnwrap(EmbeddedResourceScanner.scan(root: root).evidence.files.first)
        XCTAssertEqual(Set(file.matches.map(\.host)), ["schema.example.org", "kept.example.net"])
        XCTAssertEqual(file.matches.first { $0.host == "schema.example.org" }?.metadataOnly, true)
        XCTAssertTrue(file.limits.contains("Unresolved XML entity"))

        let data = root.appendingPathComponent("entity.payload")
        try Data("https://external.example.org/".utf8).write(to: data)
        let external = "<!DOCTYPE root [<!ENTITY ref SYSTEM \"\(data.absoluteString)\">]><root><value>&ref;</value></root>"
        try Data(external.utf8).write(to: root.appendingPathComponent("external.xml"))
        let reference = try XCTUnwrap(EmbeddedResourceScanner.scan(root: root).evidence.files.first { $0.path == "external.xml" })
        XCTAssertTrue(reference.matches.isEmpty)
        XCTAssertTrue(reference.limits.contains("Unresolved XML entity"))
    }
}
