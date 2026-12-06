import Foundation
import XCTest
@testable import privacycommandCore

final class JSONHostnameEvidenceTests: XCTestCase {
    private func resource(_ bytes: Data, byteLimit: Int? = nil) throws -> HostnameEvidence.File {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        try bytes.write(to: root.appendingPathComponent("endpoints.json"))
        return try XCTUnwrap(EmbeddedResourceScanner.scan(root: root, maxBytesPerFile: byteLimit ?? bytes.count).evidence.files.first)
    }

    func testJSONCredentialsAndEncodedDelimitersResolveToOneAuthorityAtOriginalBytes() throws {
        let values = [
            "https://username.example.org:password.example.org@real.example.org/test?secret=private.example.net",
            #"https://username.example.org\u003apassword.example.org\u0040real.example.org/test?secret=private.example.net"#,
            #"https\u003a\u002f\u002fusername\u002eexample\u002eorg\u003apassword\u002eexample\u002eorg\u0040real\u002eexample\u002eorg\u002fprivate\u002eexample\u002enet"#,
            #"https:\/\/real\u3002example\uff0eorg\/caf\u00e9\/\ud83d\ude80?secret=\"private.example.net other.example.org\"&more=hidden.example.net"#
        ]
        for value in values {
            let json = #"{"comment":"Résumé 🚀","urls":["\#(value)","contact https://next.example.org/ then https://last.example.net/"]}"#
            let bytes = Data(json.utf8)
            let hits = try resource(bytes).matches
            XCTAssertEqual(Set(hits.map(\.host)), ["real.example.org", "next.example.org", "last.example.net"], json)
            let real = try XCTUnwrap(hits.first { $0.host == "real.example.org" })
            XCTAssertEqual(real.offset, bytes.range(of: Data(value.utf8))?.lowerBound)
            XCTAssertEqual(real.byteLength, value.utf8.count)
            let next = try XCTUnwrap(hits.first { $0.host == "next.example.org" })
            XCTAssertEqual(next.offset, bytes.range(of: Data("https://next.example.org/".utf8))?.lowerBound)

            let embedded = #"{"url":"\#(value)"}"#
            for stride in [1, 2] {
                let encoded = stride == 2 ? Data(embedded.utf16.flatMap { [UInt8(truncatingIfNeeded: $0), UInt8($0 >> 8)] }) : Data(embedded.utf8)
                let prefix = Data([0, 1, 0, 0, 0])
                let sample = BinaryStringScanner.scan(data: prefix + encoded).sample
                XCTAssertEqual(Set(sample.hits.keys), ["real.example.org"], embedded)
                let hit = try XCTUnwrap(sample.hits["real.example.org"])
                XCTAssertEqual(hit.offset, prefix.count + #"{"url":""#.utf8.count * stride)
                XCTAssertEqual(hit.byteLength, value.utf8.count * stride)
            }
        }
    }

    func testWideJSONResourceCoordinatesIncludeBOMAndLiteralUnicode() throws {
        let token = #"https:\/\/real\u002eexample.org/café"#
        let json = #"{"label":"🚀","url":"\#(token)"}"#
        let bytes = Data([0xff, 0xfe]) + Data(json.utf16.flatMap { [UInt8(truncatingIfNeeded: $0), UInt8($0 >> 8)] })
        let hit = try XCTUnwrap(resource(bytes).matches.first)
        let prefix = json[..<(try XCTUnwrap(json.range(of: token))).lowerBound]
        XCTAssertEqual(hit.host, "real.example.org")
        XCTAssertEqual(hit.offset, 2 + prefix.utf16.count * 2)
        XCTAssertEqual(hit.byteLength, token.utf16.count * 2)
    }

    func testUTF8ExecutableJSONSpansPrintableRunsAndRetainsRawOffsets() throws {
        let literal = #"https://user.example.org:password.example.net@real。example．org/café?token=private.example.net"#
        let json = "{\n" + #""url":"\#(literal)","label":"🚀","next":"https://next.example.net/"}"#
        let bytes = Data(("https://before.example.org/\0" + json + "\0https://after.example.org/").utf8)
        let result = BinaryStringScanner.scan(data: bytes).sample
        XCTAssertEqual(Set(result.hits.keys), ["before.example.org", "real.example.org", "next.example.net", "after.example.org"])
        let hit = try XCTUnwrap(result.hits["real.example.org"])
        XCTAssertEqual(hit.count, 1)
        XCTAssertEqual(hit.encoding, "UTF-8")
        XCTAssertEqual(hit.offset, bytes.range(of: Data(literal.utf8))?.lowerBound)
        XCTAssertEqual(hit.byteLength, literal.utf8.count)
    }

    func testMarkupAndNestedJSONPreserveIndependentURLsAndTheirLocations() throws {
        let nested = #"{"url":"https://user.example.net\u0040nested.example.org/path.examplenet.org?value=\"secret.example.org\"&other=private.example.net","more":"then https://another.example.org/test"}"#
        let json = try JSONEncoder().encode(["nested": nested, "html": #"<a href="https://markup.example.org">link</a>"#])
        let hits = try resource(json).matches
        XCTAssertEqual(Set(hits.map(\.host)), ["nested.example.org", "another.example.org", "markup.example.org"])
        XCTAssertTrue(hits.allSatisfy { $0.inURL == true && $0.count == 1 })
        let hit = try XCTUnwrap(hits.first { $0.host == "nested.example.org" })
        let start = try XCTUnwrap(hit.offset), length = try XCTUnwrap(hit.byteLength)
        let raw = String(decoding: json[start..<start + length], as: UTF8.self)
        XCTAssertTrue(raw.hasPrefix("https"))
        XCTAssertTrue(raw.contains(#"\\u0040nested.example.org"#))
        XCTAssertTrue(raw.hasSuffix("private.example.net"))
    }

    func testMalformedAndTruncatedJSONKeepOnlyCompleteStringEvidence() throws {
        let good = #"{"first":"https://ok.example.org/","second":""#
        let prefix = good + #"https://user.example.org\u003a"#
        let whole = prefix + #"pass\u0040real.example.org/"}"#
        let clipped = try resource(Data(whole.utf8), byteLimit: prefix.utf8.count)
        XCTAssertEqual(clipped.matches.map(\.host), ["ok.example.org"])
        XCTAssertTrue(clipped.limits.contains("Byte limit"))
        let malformed = try resource(Data((good + #"https://user.example.org\qprivate.example.org","more":"https://also.example.net/"}"#).utf8))
        XCTAssertEqual(Set(malformed.matches.map(\.host)), ["ok.example.org", "also.example.net"])
        XCTAssertTrue(malformed.limits.contains("Malformed JSON string"))
    }

    func testOnlyValidatedEmbeddedContainersAffectJSONCoverage() throws {
        let source = ["[{xk%", "[[A^]", #"["u"] = "up","#, #"{"l", "video-margin-ratio-left"},"#,
                      #"{"l", "video.margin-left", "https://lua.example.org/feed"},"#]
        let utf8 = Data(source.joined(separator: "\0").utf8)
        let binary = BinaryStringScanner.scan(data: utf8).sample
        XCTAssertEqual(Set(binary.hits.keys), ["lua.example.org"])
        XCTAssertTrue(binary.limits.isEmpty)

        // The same Lua table can occur inside a valid JSON description or an ordinary text file.
        let nested = try resource(JSONEncoder().encode(["example": try XCTUnwrap(source.last)]))
        XCTAssertEqual(nested.matches.map(\.host), ["lua.example.org"])
        XCTAssertTrue(nested.limits.isEmpty)
        var plain = HostnameSample()
        plain.collect(try XCTUnwrap(source.last), encoding: "Text")
        XCTAssertTrue(plain.limits.isEmpty)
        XCTAssertEqual(Set(plain.hits.keys).filter { plain.hits[$0]?.inURL == true }, ["lua.example.org"])

        let broken = #"{"url":"https://private.example.org\u0040real.example.org/path?key=query.example.net"} garbage"#
        let opaque = BinaryStringScanner.scan(data: Data(broken.utf8)).sample
        XCTAssertTrue(opaque.hits.isEmpty)
        XCTAssertEqual(opaque.limits, [HostnameEvidence.encodingNote])
        let clipped = BinaryStringScanner.scan(data: Data(#"{"ok":"https://ok.example.org","url":"https://private.example.org\u0040"#.utf8),
                                               truncatedEnd: true, expired: nil).sample
        XCTAssertEqual(Set(clipped.hits.keys), ["ok.example.org"])
        XCTAssertTrue(clipped.limits.contains("Incomplete JSON string"))
        XCTAssertTrue(try resource(Data(broken.utf8)).limits.contains("Malformed JSON document"))
    }
}
