import Foundation
import XCTest
@testable import privacycommandCore

final class JSONHostnameEvidenceTests: XCTestCase {
    private func resource(_ bytes: Data, name: String = "endpoints.json", byteLimit: Int? = nil) throws -> HostnameEvidence.File {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        try bytes.write(to: root.appendingPathComponent(name))
        return try XCTUnwrap(EmbeddedResourceScanner.scan(root: root, maxBytesPerFile: byteLimit ?? bytes.count).evidence.files.first)
    }

    func testEmbeddedHTMLAttributeEntitiesComposeWithOuterSourceCoordinates() throws {
        let uris = ["https://one&#46;example&#x2e;org/a",
                    "https&#58;&#47;&#x2F;name.example.net&#58;pass.example.net&#64;one%2Eexample.org/秘密",
                    "https://one.example.org/a?first=private.example.net&amp;next=https://secret.example.org",
                    "https://one.example.org/path/&quot;private.example.net&#32;quoted&quot;",
                    "https://one.example.org/&#128640;?x=private.example.net&another=private.example.net",
                    "https://name.example.net&colon;pass.example.net&commat;one&period;example.org/a",
                    "https://one.example.org&sol;person@private.example.net/x",
                    "https://one.example.org&quest;email=person@private.example.net/x",
                    "https://one.example.org&num;person@private.example.net/x"]
        for (index, uri) in uris.enumerated() {
            let quote = index.isMultiple(of: 2) ? "\"" : "'"
            let html = "東京🚀 <a href = " + quote + uri + quote + ">read</a>"
            let encoder = JSONEncoder()
            encoder.outputFormatting = .withoutEscapingSlashes
            for document in [try encoder.encode(html), try encoder.encode([html])] {
                // Escaping ampersands at the outer JSON layer changes the source coordinates.
                let json = String(decoding: document, as: UTF8.self).replacingOccurrences(of: "&", with: #"\u0026"#)
                let raw = uri.replacingOccurrences(of: "&", with: #"\u0026"#)
                for (encoding, bom) in [(String.Encoding.utf8, [UInt8]()), (.utf16LittleEndian, [0xff, 0xfe]),
                                        (.utf16BigEndian, [0xfe, 0xff])] {
                    let bytes = Data(bom) + (try XCTUnwrap(json.data(using: encoding)))
                    let expected = try XCTUnwrap(raw.data(using: encoding))
                    let file = try resource(bytes)
                    XCTAssertEqual(file.matches.map(\.host), ["one.example.org"], uri)
                    XCTAssertTrue(file.complete, uri)
                    let hit = try XCTUnwrap(file.matches.first)
                    XCTAssertEqual(hit.inURL, true)
                    XCTAssertEqual(hit.offset, bytes.range(of: expected)?.lowerBound, uri)
                    XCTAssertEqual(hit.byteLength, expected.count, uri)
                }
            }
            for (text, raw) in [("<w><![CDATA[" + html + "]]></w>", uri),
                                ("<w>" + html.replacingOccurrences(of: "&", with: "&amp;").replacingOccurrences(of: "<", with: "&lt;")
                                    .replacingOccurrences(of: ">", with: "&gt;") + "</w>", uri.replacingOccurrences(of: "&", with: "&amp;"))] {
                let bytes = Data(text.utf8), expected = Data(raw.utf8)
                let file = try resource(bytes, name: "embedded.xml")
                XCTAssertEqual(file.matches.map(\.host), ["one.example.org"], uri)
                XCTAssertTrue(file.complete)
                let match = try XCTUnwrap(file.matches.first)
                XCTAssertEqual(match.offset, bytes.range(of: expected)?.lowerBound)
                XCTAssertEqual(match.byteLength, expected.count)
            }
        }
    }

    func testUnresolvedEmbeddedHTMLEntitiesQualifyOnlyWhatCouldNotBeRead() throws {
        let uri = "https://user.example.net&unknown;pass.example.net&#64;one.example.org/path"
        let html = "<a href='" + uri + "'>1</a><a href='https://known&#46;example.org/q?secret=&unknown;'>2</a>"
            + "<a href='https://also.example.org/'>3</a>"
        let file = try resource(JSONEncoder().encode(html))
        XCTAssertEqual(Set(file.matches.map(\.host)), ["known.example.org", "also.example.org"])
        XCTAssertEqual(file.limits, ["Unresolved HTML entity"])
        XCTAssertFalse(file.complete)

        // HTML names have no built-in meaning in an ordinary XML attribute.
        let xml = "<a href='https://one.example.org&sol;person@private.example.net/x'>read</a>"
        let outer = try resource(Data(xml.utf8), name: "ordinary.xml")
        XCTAssertTrue(outer.matches.isEmpty)
        XCTAssertEqual(outer.limits, ["Unresolved XML entity"])
    }

    func testEntityOnlyMarkupUpgradePreservesTheRecordedHostname() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        for name in ["links.json", "links.txt"] {
            let root = dir.appendingPathComponent(name + "-fixture")
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
            func evidence(_ url: String) throws -> HostnameEvidence {
                let html = "<a href='" + url + "'>read</a>"
                let bytes = name.hasSuffix(".txt") ? Data(html.utf8) : try JSONEncoder().encode(["html": html])
                try bytes.write(to: root.appendingPathComponent(name))
                return EmbeddedResourceScanner.scan(root: root).evidence
            }
            let plain = try evidence("https://one.example.org/a?token=private.example.net")
            let encoded = try evidence("https://one&#46;example.org/a?token=private.example.net")
            let unsupported = try evidence("https://one&custom;example.org/a?token=private.example.net")
            let original = Fix.report(hostnameEvidence: plain)
            let difference = IncomingCaskComparison.compare(installed: original, incoming: Fix.report(hostnameEvidence: encoded)).diff
            XCTAssertTrue(difference.hostnameChanges.isEmpty, name)
            XCTAssertTrue(difference.coverageNotes.isEmpty, name)
            let partial = IncomingCaskComparison.compare(installed: original, incoming: Fix.report(hostnameEvidence: unsupported)).diff
            XCTAssertEqual(partial.hostnameChanges.map(\.kind), [.earlierOnly], name)
        }
    }

    func testUnquotedHTMLAttributesRetainOnlyTheAuthorityAndOriginalBytes() throws {
        let uris = ["https://one&#46;example.org/feed",
                    "https://one&#46;example.org/feed?token=private.example.net",
                    "https&colon;&sol;&sol;one&period;example&period;org&sol;feed&quest;t&equals;private.example.net"]
        for uri in uris {
            let tag = "<a disabled href = " + uri + ">Read</a>"
            for quote in ["", "'"] {
                let text = "📖 " + tag.replacingOccurrences(of: uri, with: quote + uri + quote)
                for (encoding, bom) in [(String.Encoding.utf8, [UInt8]()), (.utf16LittleEndian, [0xff, 0xfe])] {
                    let bytes = Data(bom) + (try XCTUnwrap(text.data(using: encoding)))
                    let file = try resource(bytes, name: "links.txt")
                    let expected = try XCTUnwrap(uri.data(using: encoding))
                    XCTAssertEqual(file.matches.map(\.host), ["one.example.org"])
                    XCTAssertEqual(file.matches.first?.inURL, true)
                    XCTAssertEqual(file.matches.first?.offset, bytes.range(of: expected)?.lowerBound)
                    XCTAssertEqual(file.matches.first?.byteLength, expected.count)
                    XCTAssertTrue(file.complete)
                }
            }
        }
        let unknown = "<a href=https://one&custom;example.org/feed>"
        let partial = try resource(Data(unknown.utf8), name: "links.txt")
        XCTAssertTrue(partial.matches.isEmpty)
        XCTAssertEqual(partial.limits, ["Unresolved HTML entity"])
    }

    func testPlainTextEntityDecodingRequiresACompleteStartTag() throws {
        for quote in ["'", "\""] {
            let url = "https://user.example.net&#64;one&#46;example.org/a?x=private.example.net"
            let html = "🐈 文 <a href = " + quote + url + quote + ">more</a>"
            let raw = Data(html.utf8)
            let file = try resource(raw, name: "links.txt")
            XCTAssertEqual(file.matches.map(\.host), ["one.example.org"])
            XCTAssertEqual(file.matches.first?.offset, raw.range(of: Data(url.utf8))?.lowerBound)
            XCTAssertEqual(file.matches.first?.byteLength, url.utf8.count)
            XCTAssertTrue(file.complete)
            let pseudo = "The href = " + quote + "https://one&#46;example&#46;org/a" + quote
            XCTAssertTrue(try resource(Data(pseudo.utf8), name: "links.txt").matches.isEmpty)
            let unclear = "Use href = " + quote + "https://api.example.org&sol;person@private.example.net/x" + quote
            let field = try resource(Data(unclear.utf8), name: "links.txt")
            XCTAssertTrue(field.matches.isEmpty)
            XCTAssertFalse(field.complete)
        }
        let prose = "Server <old.example.org> <em>new.example.org</em>."
        let plain = try resource(Data(prose.utf8), name: "links.txt")
        XCTAssertEqual(Set(plain.matches.map(\.host)), ["old.example.org", "new.example.org"])
        XCTAssertTrue(plain.complete)
        let nested = #"Open https://real.example.org/path/<a href="https://private.example.net">"#
        let field = try resource(Data(nested.utf8), name: "links.txt")
        XCTAssertEqual(field.matches.map(\.host), ["real.example.org"])
        XCTAssertFalse(field.complete)
    }

    func testEmbeddedMarkupUsesQuotedAttributeBoundariesAcrossHTMLWhitespace() throws {
        let one = "https://one.example.org/a", two = "https://two.example.org/b"
        let three = "https://three.example.org/q?next=https://private.example.net/path"
        for whitespace in ["=", " =", " = ", "=\t", "\n=\n", "\u{c}=\r"] {
            for quote in ["\"", "'"] {
                let attribute = " href" + whitespace + quote
                let html = "Open <a disabled" + attribute + one + quote + ">1</a><a" + attribute + two
                    + quote + " data-url" + whitespace + quote + three + quote + ">2</a>"
                let encoder = JSONEncoder()
                encoder.outputFormatting = .withoutEscapingSlashes
                let bytes = try encoder.encode(["html": html])
                let file = try resource(bytes)
                XCTAssertEqual(file.matches.map(\.host).sorted(), ["one.example.org", "three.example.org", "two.example.org"])
                XCTAssertTrue(file.complete)
                for (host, literal) in [("one.example.org", one), ("two.example.org", two), ("three.example.org", three)] {
                    let hit = try XCTUnwrap(file.matches.first { $0.host == host }, html)
                    XCTAssertEqual(hit.offset, bytes.range(of: Data(literal.utf8))?.lowerBound)
                    XCTAssertEqual(hit.byteLength, literal.utf8.count)
                }
            }
        }
        let xmlURL = "https://one&#46;example.org/a"
        let xml = "<w>Read &lt;a href = &quot;" + xmlURL + "&quot;&gt;1&lt;/a&gt;</w>"
        let data = Data(xml.utf8)
        let xmlFile = try resource(data, name: "text.xml")
        let hit = try XCTUnwrap(xmlFile.matches.first)
        XCTAssertEqual(hit.host, "one.example.org")
        XCTAssertEqual(hit.offset, data.range(of: Data(xmlURL.utf8))?.lowerBound)
        XCTAssertEqual(hit.byteLength, xmlURL.utf8.count)

        let cdata = "<w><![CDATA[🚀<a href = '" + one + "'>1</a><a href = '" + two + "'>2</a>]]></w>"
        let raw = Data(cdata.utf8)
        let cdataFile = try resource(raw, name: "text.xml")
        for (match, literal) in zip(cdataFile.matches.sorted { $0.host < $1.host }, [one, two]) {
            XCTAssertEqual(match.offset, raw.range(of: Data(literal.utf8))?.lowerBound)
            XCTAssertEqual(match.byteLength, literal.utf8.count)
        }
        XCTAssertEqual(cdataFile.matches.count, 2)

        let prose = #"Open url = "https://real.example.org/search/"private.example.net"/end" to continue"#
        let nested = #"Open https://real.example.org/path/<a href="https://private.example.net">/end"#
        for value in [prose, nested] {
            XCTAssertEqual(try resource(JSONEncoder().encode([value])).matches.map(\.host), ["real.example.org"])
        }
    }

    func testAngleQuotedXMLOriginUsesTheOriginalURLBytes() throws {
        for (prefix, literal) in [("<w>", "https://ent1.example.org"), ("<w>🚀 ", "https://ent1&#46;example.org")] {
            let xml = prefix + "&lt;" + literal + "&gt;</w>"
            let bytes = Data(xml.utf8)
            let file = try resource(bytes, name: "quoted.xml")
            XCTAssertEqual(file.matches.map(\.host), ["ent1.example.org"])
            XCTAssertTrue(file.complete)
            let hit = try XCTUnwrap(file.matches.first)
            XCTAssertEqual(hit.inURL, true)
            XCTAssertEqual(hit.offset, bytes.range(of: Data(literal.utf8))?.lowerBound)
            XCTAssertEqual(hit.byteLength, literal.utf8.count)
        }
    }

    func testOuterFormOriginsKeepOriginalSpansAndPrivateValues() throws {
        let origin = "https://amp.example.org"
        let fields = ["u=" + origin + "&v=2", "mode=one&u=" + origin + "&v=private.example.net",
                      "u=" + origin + "&v=https://private.example.net/path"]
        for field in fields {
            let bytes = Data(field.utf8)
            let file = try resource(bytes, name: "form.txt")
            XCTAssertEqual(file.matches.map(\.host), ["amp.example.org"], field)
            XCTAssertTrue(file.complete, field)
            let hit = try XCTUnwrap(file.matches.first)
            XCTAssertEqual(hit.inURL, true)
            XCTAssertEqual(hit.offset, bytes.range(of: Data(origin.utf8))?.lowerBound)
            XCTAssertEqual(hit.byteLength, origin.utf8.count)
        }
        let xml = "<w>u=https://amp&#46;example.org&amp;v=private.example.net</w>"
        let file = try resource(Data(xml.utf8), name: "form.xml")
        let hit = try XCTUnwrap(file.matches.first)
        XCTAssertEqual(file.matches.map(\.host), ["amp.example.org"])
        XCTAssertTrue(file.complete)
        XCTAssertEqual(hit.offset, "<w>u=".utf8.count)
        XCTAssertEqual(hit.byteLength, "https://amp&#46;example.org".utf8.count)

        for field in [origin + "&v=private.example.net", origin + ";jsessionid=private.example.net",
                      "u=" + origin + "&=private.example.net", "u=" + origin + "&v=person@private.example.net"] {
            let file = try resource(Data(field.utf8), name: "form.txt")
            XCTAssertTrue(file.matches.isEmpty, field)
            let reason = field.contains(";jsessionid=") ? "Unresolved URL authority followed by a parameter"
                                                       : "Unresolved URL authority followed by a form field"
            XCTAssertEqual(file.limits, [reason], field)
            XCTAssertFalse(file.complete, field)
        }
        for field in ["u=https://user.example.net&team:pass.example.net@amp.example.org",
                      "https://user.example.net;key=x@amp.example.org",
                      origin + "/;jsessionid=private.example.net"] {
            let file = try resource(Data(field.utf8), name: "form.txt")
            XCTAssertEqual(file.matches.map(\.host), ["amp.example.org"], field)
            XCTAssertTrue(file.complete, field)
        }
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

    func testBoundedURLAuthorityMatchesFoundationAcrossUserinfoAndPayloadSpellings() throws {
        let scalar = "\"profile.user.net\""
        let fragments = [scalar, #"path\private.example.net"#, "two private.example.net words",
                         "first\nhttps://private.example.net", "<private.example.net>", "東京／private.example.net",
                         "redirect,https://private.example.net", #"%22private.example.net%22"#]
        var values = [String]()
        for fragment in fragments {
            values.append("https://real.example.org/search/\(fragment)/end?token=private.example.net")
            values.append("https://real.example.org/search?q=\(fragment)&token=private.example.net")
            values.append("https://real.example.org/#\(fragment) https://inside.example.net")
        }
        for separator in ["\"", "'", " ", "\\", "&", ";", "|", "%2F", "東京"] {
            values.append("https://name.example.net" + separator + "value:password.example.org@real.example.org/private.example.net")
        }
        for value in values {
            let expected = try XCTUnwrap(URLComponents(string: value)?.url?.host(percentEncoded: false), value)
            XCTAssertEqual(expected, "real.example.org", value)
            let data = try JSONEncoder().encode([value])
            var sample = HostnameSample()
            sample.collect(String(decoding: data, as: UTF8.self), encoding: "Text", offset: 0, jsonResource: true)
            XCTAssertEqual(Set(sample.hits.keys), [expected], value)
            let hit = try XCTUnwrap(sample.hits[expected])
            XCTAssertEqual(hit.inURL, true, value)
            XCTAssertEqual(hit.count, 1, value)
            XCTAssertEqual(hit.offset, 2, value)
            // Only the source through the first ambiguous separator is attributed.
            let prefix = ["first", "redirect"].map { "https://real.example.org/search/" + $0 }
                .first { value.hasPrefix($0) }
            let spaced = value.range(of: #"\s+(?=https://)"#, options: .regularExpression)
            let first = prefix ?? spaced.map { String(value[..<$0.lowerBound]) } ?? value
            let recorded = try JSONEncoder().encode(first)
            XCTAssertEqual(hit.byteLength, recorded.count - 2, value)
        }
    }

    func testBoundedResourcesAndBinaryStringsKeepPrivatePayloadInOneField() throws {
        let value = #"https://real.example.org/search/"user.profile.net"/end?next=https://inside.example.net"#
        let independent = "https://other.example.org/path"
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        for (name, format) in [("binary.plist", PropertyListSerialization.PropertyListFormat.binary), ("text.plist", .xml)] {
            let bytes = try PropertyListSerialization.data(fromPropertyList: [value, independent], format: format, options: 0)
            try bytes.write(to: root.appendingPathComponent(name))
        }
        let markup = #"<a href="https://markup.example.org">documentation</a>"#
        let prose = "See https://first.example.org/ and https://second.example.org/"
        try JSONEncoder().encode([value, independent, markup, prose]).write(to: root.appendingPathComponent("resources.json"))
        for file in EmbeddedResourceScanner.scan(root: root).evidence.files {
            let parsed: Set<String> = file.path.hasSuffix(".json")
                ? ["real.example.org", "other.example.org", "markup.example.org", "first.example.org", "second.example.org"]
                : ["real.example.org", "other.example.org"]
            XCTAssertEqual(Set(file.matches.filter { $0.metadataOnly != true }.map(\.host)), parsed, file.path)
        }
        let header = Data(([UInt32(0xfeedfacf), 0x0100000c, 0, 2, 0, 0, 0, 0]).flatMap {
            withUnsafeBytes(of: $0.littleEndian) { Array($0) }
        })
        for endpoint in [value, "https://real.example.org/東京/\"user.profile.net\"\nhttps://inside.example.net"] {
            let joined = [endpoint, independent, ""].joined(separator: "\0")
            for encoding in [String.Encoding.utf8, .utf16LittleEndian] {
                let sample = BinaryStringScanner.scan(data: header + (try XCTUnwrap(joined.data(using: encoding)))).sample
                XCTAssertEqual(Set(sample.hits.keys), ["real.example.org", "other.example.org"])
                XCTAssertEqual(sample.hits["real.example.org"]?.offset, header.count)
                XCTAssertEqual(sample.hits["real.example.org"]?.byteLength, endpoint.data(using: encoding)?.count)
            }
        }
    }

    func testBoundedAuthorityListFormattingPreservesEachSourceSpan() throws {
        for separator in [" ", "  \t", "\n", ",", ";", "|", " ,\t", "; ", " |  "] {
            let one = "https://one.example.org", two = "https://two.example.net"
            let value = "  " + one + separator + two + "  "
            let json = String(decoding: try JSONEncoder().encode([value]), as: UTF8.self)
            var sample = HostnameSample()
            sample.collect(json, encoding: "Text", offset: 0, jsonResource: true)
            XCTAssertEqual(Set(sample.hits.keys), ["one.example.org", "two.example.net"], separator)
            for (host, uri) in [("one.example.org", one), ("two.example.net", two)] {
                let expected = String(decoding: try JSONEncoder().encode(uri), as: UTF8.self).dropFirst().dropLast()
                let bytes = Data(json.utf8), raw = Data(expected.utf8)
                XCTAssertEqual(sample.hits[host]?.offset, bytes.range(of: raw)?.lowerBound)
                XCTAssertEqual(sample.hits[host]?.byteLength, raw.count)
            }
        }
        for (suffix, expected) in [(",https://two.example.net", ["one.example.org", "two.example.net"]),
                                    ("%2Fpath%3Fvalue%3Dtext https://private.example.net", ["one.example.org"])] {
            let uri = "https%3A%2F%2Fone.example.org" + suffix
            let json = String(decoding: try JSONEncoder().encode([uri]), as: UTF8.self)
            var sample = HostnameSample()
            sample.collect(json, encoding: "Text", jsonResource: true)
            XCTAssertEqual(Set(sample.hits.keys), Set(expected))
        }
    }

    func testStructuredProseKeepsQuotedAndBracketedURLPayloadAtOriginalBytes() throws {
        let jsonURI = #"https:\/\/real\u002eexample.org\/秘密\u002f\"private.example.net hidden.example.org\"\/<path.example.org>\/[nested.example.net]#part.example.org"#
        let xmlURI = "https://real&#46;example.org/秘密/&quot;private.example.net hidden.example.org&quot;/&lt;path.example.org&gt;/[nested.example.net]#part.example.org"
        for (name, source, literal) in [
            ("endpoints.json", #"{"hint":"🚀 Open \#(jsonURI) to continue"}"#, jsonURI),
            ("endpoints.xml", "<root>🚀 Open " + xmlURI + " to continue</root>", xmlURI),
            ("endpoints.xml", "<root hint='🚀 Open " + xmlURI + " to continue'/>", xmlURI)
        ] {
            let bytes = Data(source.utf8), raw = Data(literal.utf8)
            let file = try resource(bytes, name: name)
            XCTAssertEqual(file.matches.map(\.host), ["real.example.org"], name)
            XCTAssertTrue(file.complete, name)
            let hit = try XCTUnwrap(file.matches.first)
            XCTAssertEqual(hit.inURL, true)
            XCTAssertEqual(hit.offset, bytes.range(of: raw)?.lowerBound, name)
            XCTAssertEqual(hit.byteLength, raw.count, name)
        }

        let quoted = #"Open url="https://real.example.org/search/"private.example.net"/end" to continue"#
        let markup = #"<a href="https://a.example.org/search" title="go">one</a><a href='https://b.example.org/'>two</a>"#
        let embedded = try resource(JSONEncoder().encode([quoted, markup]))
        XCTAssertEqual(Set(embedded.matches.map(\.host)), ["real.example.org", "a.example.org", "b.example.org"])
        XCTAssertTrue(embedded.complete)

        let inner = "https://private.example.net/secret"
        for suffix in ["?next=" + inner, "?next= " + inner, "#" + inner, "/%20" + inner, "/%2C" + inner] {
            let field = "Open https://real.example.org/lookup" + suffix + " to continue"
            let file = try resource(JSONEncoder().encode([field]))
            XCTAssertEqual(file.matches.map(\.host), ["real.example.org"], suffix)
            XCTAssertEqual(file.complete, !suffix.contains(" "), suffix)
        }
    }

    func testAmbiguousPathListsQualifyAbsenceAndArraysKeepSeparateLocations() throws {
        let one = "https://one.example.org/東京", two = "https://two.example.net/b"
        let reason = "Ambiguous URL list in a structured field"
        let encoder = JSONEncoder()
        encoder.outputFormatting = .withoutEscapingSlashes
        for separator in [" ", "\t", "\n", ",", "; ", " |  "] {
            for (name, source) in [
                ("endpoints.json", try encoder.encode([one + separator + two])),
                ("endpoints.json", try encoder.encode(["Read " + one + separator + two + " to continue"])),
                ("endpoints.xml", Data(("<root>🚀 " + one + separator + two + "</root>").utf8))
            ] {
                let file = try resource(source, name: name)
                XCTAssertEqual(file.limits, [reason], name)
                XCTAssertEqual(file.matches.map(\.host), ["one.example.org"], name)
                let hit = try XCTUnwrap(file.matches.first)
                XCTAssertEqual(hit.offset, source.range(of: Data(one.utf8))?.lowerBound, name)
                XCTAssertEqual(hit.byteLength, one.utf8.count, name)
            }
        }

        let array = try encoder.encode([one, two])
        let distinct = try resource(array)
        XCTAssertTrue(distinct.complete)
        for (host, uri) in [("one.example.org", one), ("two.example.net", two)] {
            let hit = try XCTUnwrap(distinct.matches.first { $0.host == host })
            XCTAssertEqual(hit.offset, array.range(of: Data(uri.utf8))?.lowerBound)
            XCTAssertEqual(hit.byteLength, uri.utf8.count)
        }

        func evidence(_ data: Data) -> HostnameEvidence {
            let root = Fix.bundle().url
            var sample = HostnameSample()
            sample.collect(String(decoding: data, as: UTF8.self), encoding: "Text", offset: 0, jsonResource: true)
            sample.finish(data: data, fileSize: data.count)
            var index = HostnameEvidence()
            index.record(root.appendingPathComponent("Contents/Resources/endpoints.json"), in: root, executable: false, sample: sample)
            return index
        }
        for first in ["https://one.example.org?q=1", "https://one.example.org/#part", "https%3A%2F%2Fone%2Eexample.org%3Fq%3D1"] {
            for next in ["//two.example.net/y", "https%3A%2F%2Ftwo.example.net/y"] {
                let both = evidence(try encoder.encode([first, next]))
                let merged = evidence(try encoder.encode([first + " " + next]))
                let difference = IncomingCaskComparison.compare(installed: Fix.report(hostnameEvidence: both),
                                                                incoming: Fix.report(hostnameEvidence: merged)).diff
                XCTAssertEqual(difference.hostnameChanges.map(\.kind), [.earlierOnly], first)
                XCTAssertEqual(difference.hostnameChanges.map(\.host), ["two.example.net"], first)
                let xml = Data(("<w>" + first + " " + next + "</w>").utf8)
                let file = try resource(xml, name: "links.xml")
                XCTAssertEqual(file.matches.map(\.host), ["one.example.org"], first)
                XCTAssertEqual(file.matches.first?.byteLength, first.utf8.count)
                XCTAssertEqual(file.limits, [reason])
            }
        }
        let joined = "https://one.example.org/?q=first,https://payload.example.net"
        let multiple = try resource(try encoder.encode([joined + " https://two.example.net/y"]))
        XCTAssertEqual(multiple.matches.map(\.host), ["one.example.org"])
        XCTAssertEqual(multiple.matches.first?.byteLength, joined.utf8.count)
        XCTAssertEqual(multiple.limits, [reason])
        let ambiguous = try encoder.encode([one + " " + two])
        let diff = IncomingCaskComparison.compare(installed: Fix.report(hostnameEvidence: evidence(array)),
                                                  incoming: Fix.report(hostnameEvidence: evidence(ambiguous))).diff
        let row = try XCTUnwrap(diff.hostnameChanges.first { $0.host == "two.example.net" })
        XCTAssertEqual(row.kind, .earlierOnly)
        XCTAssertTrue(row.inconclusive)
        XCTAssertTrue(diff.coverageNotes.contains { $0.contains(reason) })
    }

    func testStructuredListBoundariesAcrossURLPrefixSpellings() throws {
        let reason = "Ambiguous URL list in a structured field"
        let first = "https://one.example.org/東京"
        let encoder = JSONEncoder()
        encoder.outputFormatting = .withoutEscapingSlashes
        func scan(_ values: [String]) throws -> (HostnameSample, Data) {
            let data = try encoder.encode(values)
            var sample = HostnameSample()
            sample.collect(String(decoding: data, as: UTF8.self), encoding: "Text", offset: 0, jsonResource: true)
            return (sample, data)
        }
        // Both slash positions, and the optional scheme/colon, are independently encoded.
        let slashes = ["/", #"\/"#, "%2f", "%252F"]
        for scheme in ["", "https:", "HTTPS%3a", "wss%253A"] {
            for left in slashes {
                for right in slashes {
                    let prefix = scheme + left + right
                    let second = prefix + "two.example.net/b?x=secret.example.org"
                    let (array, bytes) = try scan([first, second])
                    XCTAssertEqual(Set(array.hits.keys), ["one.example.org", "two.example.net"], prefix)
                    XCTAssertTrue(array.limits.isEmpty, prefix)
                    let rawSecond = (try encoder.encode(second)).dropFirst().dropLast()
                    XCTAssertEqual(array.hits["two.example.net"]?.offset, bytes.range(of: rawSecond)?.lowerBound, prefix)
                    XCTAssertEqual(array.hits["two.example.net"]?.byteLength, rawSecond.count, prefix)

                    for delimiter in [" ", ",", "; ", " |  ", "\u{2003}"] {
                        for prose in ["", "🚀 Read "] {
                            let scalar = prose + first + delimiter + second
                            let (sample, bytes) = try scan([scalar])
                            XCTAssertEqual(sample.limits, [reason], scalar)
                            XCTAssertEqual(Set(sample.hits.keys), ["one.example.org"], scalar)
                            XCTAssertEqual(sample.hits["one.example.org"]?.offset, bytes.range(of: Data(first.utf8))?.lowerBound, scalar)
                            XCTAssertEqual(sample.hits["one.example.org"]?.byteLength, first.utf8.count, scalar)
                        }
                    }
                    for joint in ["?next= ", "# ", "/%20", "/%252C", "/route/"] {
                        let (privateField, _) = try scan(["Read " + first + joint + second])
                        XCTAssertEqual(Set(privateField.hits.keys), ["one.example.org"], prefix + joint)
                        XCTAssertEqual(privateField.limits, joint.contains(" ") ? [reason] : [], prefix + joint)
                    }
                }
            }
        }
        for (first, query, fragment) in [
            (#"https:\/\/one.example.org\/東京"#, "?", "#"),
            ("https%3a%2f%2fone.example.org%2fTokyo", "%3f", "%23"),
            ("%252f%252fone.example.org%252fTokyo", "%253f", "%2523")
        ] {
            let second = "//two.example.net/b"
            for prose in ["", "Read "] {
                for path in ["", "/%FF"] {
                    let (array, _) = try scan([first, second + path])
                    XCTAssertEqual(Set(array.hits.keys), ["one.example.org", "two.example.net"], first)
                    let (sample, _) = try scan([prose + first + " " + second + path])
                    XCTAssertEqual(Set(sample.hits.keys), ["one.example.org"], first)
                    XCTAssertEqual(sample.limits, [reason], first)
                    XCTAssertEqual(sample.hits["one.example.org"]?.byteLength, (try encoder.encode(first)).count - 2, first)
                }
                for joint in [query + "mail=x@inner.example.org ", fragment + " "] {
                    let (privateField, _) = try scan([prose + first + joint + second])
                    XCTAssertEqual(Set(privateField.hits.keys), ["one.example.org"], first + joint)
                    XCTAssertEqual(privateField.limits, [reason], first + joint)
                }
            }
        }
        for (name, source, firstRaw) in [
            ("forms.json", #"{"urls":"Read https:\/\/one\u002eexample.org\/東京\u00a0\u002f\u002ftwo.example.net/b"}"#,
             #"https:\/\/one\u002eexample.org\/東京"#),
            ("forms.xml", "<root>Read https://one&#46;example.org/東京&#160;&#47;&#47;two.example.net/b</root>",
             "https://one&#46;example.org/東京")
        ] {
            let bytes = Data(source.utf8)
            let file = try resource(bytes, name: name)
            XCTAssertEqual(file.limits, [reason], name)
            XCTAssertEqual(file.matches.map(\.host), ["one.example.org"], name)
            XCTAssertEqual(file.matches.first?.offset, bytes.range(of: Data(firstRaw.utf8))?.lowerBound, name)
            XCTAssertEqual(file.matches.first?.byteLength, firstRaw.utf8.count, name)
        }
        let plist = try PropertyListSerialization.data(fromPropertyList: ["urls": first + " //two.example.net/b"],
                                                       format: .binary, options: 0)
        let plistFile = try resource(plist, name: "forms.plist")
        XCTAssertEqual(plistFile.limits, [reason])
        XCTAssertEqual(plistFile.matches.map(\.host), ["one.example.org"])
        XCTAssertEqual(plistFile.matches.first?.plistKey, "urls")

        for value in ["lib//private.example.net/a", "relative%2F%2Fprivate.example.net/a"] {
            let (sample, _) = try scan(["Read " + first + " " + value])
            XCTAssertEqual(Set(sample.hits.keys), ["one.example.org"], value)
            XCTAssertTrue(sample.limits.isEmpty, value)
        }
    }

    func testMongoDBSeedListsRetainOnlyValidatedAuthoritiesAndTheirSharedSpan() throws {
        let uri = "mongodb://login.example.org%40account,tenant:password.example.net%2Ckey@db1.example.org:27017,db2.example.org:27018/private.example.net?authSource=query.example.org"
        let bytes = try JSONEncoder().encode([uri])
        let file = try resource(bytes)
        XCTAssertEqual(file.limits, [])
        XCTAssertEqual(Set(file.matches.map(\.host)), ["db1.example.org", "db2.example.org"])
        let saved = try JSONDecoder().decode(HostnameEvidence.File.self, from: JSONEncoder().encode(file))
        for hit in saved.matches {
            XCTAssertEqual(hit.inURL, true)
            XCTAssertEqual(hit.count, 1)
            XCTAssertEqual(hit.offset, 2)
            XCTAssertEqual(hit.byteLength, bytes.count - 4)
            XCTAssertEqual(hit.mongoConnectionStringLocation, true)
            XCTAssertTrue(hit.locationSummary.contains("MongoDB connection string"))
        }
        let credentials = "postgresql://user.example.net,ignored.example.net:secret%40pw@real.example.org/db1.example.net,db2.example.net"
        let ordinary = try resource(JSONEncoder().encode([credentials, "mongodb+srv://cluster.example.org/db1.example.net,db2.example.net"]))
        XCTAssertEqual(Set(ordinary.matches.map(\.host)), ["real.example.org", "cluster.example.org"])
        XCTAssertTrue(ordinary.limits.isEmpty)
    }

    func testUnresolvedMultiHostFormsQualifyCoverage() throws {
        let many = (0..<129).map { "db\($0).example.net" }.joined(separator: ",")
        for (uri, reason) in [
            ("mongodb://good.example.org:123,other.example.net:99999/app", "Unresolved MongoDB seed list"),
            ("mongodb://good.example.org,,db2.example.net/app", "Unresolved MongoDB seed list"),
            ("mongodb://good.example.org,[::1]:27017/app", "Unresolved MongoDB seed list"),
            ("mongodb://user.example.org@private.example.net@db1.example.org/app", "Unresolved MongoDB seed list"),
            ("mongodb://\(many)/app", "MongoDB seed list limit"),
            ("mongodb+srv://db1.example.net,db2.example.net/app", "Unresolved MongoDB seed list"),
            ("mongodb+srv://cluster.example.org:27017/app", "Unresolved MongoDB seed list"),
            ("postgresql://db1.example.org:5432,db2.example.org:5432/app", "Unsupported multi-host URL authority")
        ] {
            let file = try resource(JSONEncoder().encode([uri]))
            XCTAssertTrue(file.limits.contains(reason), uri)
            XCTAssertFalse(file.complete, uri)
            XCTAssertTrue(file.matches.isEmpty, uri)
        }
    }
}
