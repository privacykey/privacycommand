import Foundation
import XCTest
@testable import privacycommandCore

final class GoStringEvidenceTests: XCTestCase {
    private let base = 0x100000000

    private func word(_ n: Int, _ width: Int = 4) -> Data {
        Data((0..<width).map { UInt8(truncatingIfNeeded: n >> ($0 * 8)) })
    }
    private func name(_ value: String) -> Data { Data(value.utf8) + Data(count: 16 - value.utf8.count) }
    private func segment(_ label: String, file: Range<Int>, sections: [(String, Range<Int>)]) -> Data {
        var cmd = word(0x19) + word(72 + sections.count * 80) + name(label)
        for n in [base + file.lowerBound, file.count, file.lowerBound, file.count] { cmd += word(n, 8) }
        for n in [7, 1, sections.count, 0] { cmd += word(n) }
        for (sectionName, range) in sections {
            cmd += name(sectionName) + name(label) + word(base + range.lowerBound, 8) + word(range.count, 8)
            cmd += word(range.lowerBound) + Data(count: 7 * 4)
        }
        return cmd
    }

    func testNonJSONPoolOpenersLeaveNeighboringURLAuthoritiesVisible() throws {
        let link = "https://user.example.net:password.example.net@docs.example.org/path.example.net?next=https://query.example.net"
        let docs = "See <" + link + ">"
        let openers = [#"{{range .}} "\n""#, #"[guide](help) "\n""#, #"[38;2;%p1%d "\n""#]
        for opener in openers {
            let malformed = #"{"link":"https://private.example.net\u0040real.example.org"} trailing"#
            let jsonField = #""link":"https://private.example.net\u0040login.example.org/ok?next=https://hidden.example.net""#
            let after = "Read <https://other.example.org/help> for details."
            let bytes = Data((opener + "\n" + docs + "\n{\n" + jsonField + "\n}\n" + after + "\0" + malformed + "\0").utf8)
            var info = MachOInspector.EvidenceSlice(
                slice: .init(architecture: "arm64", cpuType: 0x0100000c, cpuSubtype: 0,
                             offset: 0, length: bytes.count, headerRead: true), signatureRange: nil)
            info.isGo = true
            info.goStrings = .init(literals: 0..<bytes.count, address: 0, headerSections: [])
            let sample = BinaryStringScanner.scan(data: bytes, symbols: [], expired: nil, slices: [info]).sample
            XCTAssertEqual(Set(sample.hits.keys), ["docs.example.org", "login.example.org", "other.example.org"], opener)
            let hit = try XCTUnwrap(sample.hits["docs.example.org"])
            XCTAssertEqual(hit.inURL, true)
            XCTAssertEqual(hit.offset, opener.utf8.count + 1 + "See <".utf8.count)
            XCTAssertEqual(hit.byteLength, link.utf8.count)
            XCTAssertTrue(sample.limits.contains(HostnameEvidence.encodingNote))
        }
    }

    func testGoChainedFixupNoteRequiresADeclaredRangeBeyondTheReadPrefix() {
        let total = 512, linkedit = 384..<512
        func scan(prefix: Int, declared: Range<Int>?, go: Bool = true) -> Set<String> {
            var commands = segment("__TEXT", file: 0..<linkedit.lowerBound,
                                   sections: [(go ? "__gopclntab" : "__const", 320..<321)])
            commands += segment("__LINKEDIT", file: linkedit, sections: [])
            if let declared {
                commands += word(0x80000034) + word(16) + word(declared.lowerBound) + word(declared.count)
            }
            var image = [0xfeedfacf, 0x0100000c, 0, 2, declared == nil ? 2 : 3, commands.count, 0, 0]
                .reduce(into: Data()) { $0 += word($1) }
            image += commands
            image += Data(count: prefix - image.count)
            let slices = MachOInspector.evidenceSlices(in: image, fileSize: total)
            return BinaryStringScanner.scan(data: image, symbols: [], truncatedEnd: prefix < total, expired: nil, slices: slices).sample.limits
        }
        let general = BinaryStringScanner.packedGoScopeNote, detail = BinaryStringScanner.chainedGoScopeNote
        XCTAssertEqual(scan(prefix: 352, declared: nil), [general])
        XCTAssertEqual(scan(prefix: 448, declared: 384..<448), [general])
        XCTAssertEqual(scan(prefix: 352, declared: 384..<448), [general, detail])
        XCTAssertEqual(scan(prefix: 416, declared: 384..<448), [general, detail])
        XCTAssertEqual(scan(prefix: 352, declared: 352..<380), [general])
        XCTAssertEqual(scan(prefix: 352, declared: 384..<520), [general])
        XCTAssertEqual(scan(prefix: 352, declared: 384..<400), [general])
        XCTAssertTrue(scan(prefix: 352, declared: 384..<448, go: false).isEmpty)
    }

    func testPackedGoURLBoundariesUseScannedHeadersAndPreservePhysicalOccurrences() throws {
        let outer = "https://actual.example.org/p?next=https://nested.example.net"
        let path = "https://path.example.org/a/https://nested.example.net"
        let independent = "https://next.example.org"
        let pool = Data(("failed" + outer + independent + "suffix\0" + path + "\0").utf8)
        let poolStart = 32 + 72 * 2 + 80 * 3
        let headerStart = (poolStart + pool.count + 8) / 8 * 8
        let start = poolStart + 6
        let positions = [
            (start, outer.utf8.count), (start, outer.utf8.count),
            (start + outer.utf8.count - "https://nested.example.net".utf8.count, "https://nested.example.net".utf8.count),
            (start + outer.utf8.count, independent.utf8.count),
            (poolStart + pool.count - 1 - "https://nested.example.net".utf8.count, "https://nested.example.net".utf8.count)
        ]
        let size = headerStart + positions.count * 16
        var data = [0xfeedfacf, 0x0100000c, 0, 2, 2, poolStart - 32, 0, 0].reduce(into: Data()) { $0 += word($1) }
        data += segment("__TEXT", file: 0..<headerStart,
                        sections: [("__rodata", poolStart..<(poolStart + pool.count)),
                                   ("__gopclntab", (poolStart + pool.count)..<(poolStart + pool.count + 1))])
        data += segment("__DATA_CONST", file: headerStart..<size, sections: [("__rodata", headerStart..<size)])
        data += pool
        data += Data(count: headerStart - data.count)
        for (offset, length) in positions { data += word(base + offset, 8) + word(length, 8) }

        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: file) }
        try data.write(to: file)
        let sample = BinaryStringScanner.scan(executable: file, symbols: []).sample
        XCTAssertEqual(Set(sample.hits.keys), ["actual.example.org", "next.example.org", "path.example.org"])
        let match = try XCTUnwrap(sample.hits["actual.example.org"])
        XCTAssertEqual(match.offset, start)
        XCTAssertEqual(match.byteLength, outer.utf8.count)
        XCTAssertEqual(match.count, 1)
        XCTAssertEqual(match.slice?.architecture, "arm64")
        XCTAssertEqual(sample.hits["next.example.org"]?.byteLength, independent.utf8.count)
        XCTAssertTrue(sample.limits.contains(BinaryStringScanner.packedGoScopeNote))
        let prefix = BinaryStringScanner.scan(executable: file, symbols: [], maxBytes: headerStart + 8).sample
        XCTAssertNil(prefix.hits["actual.example.org"])
        XCTAssertNil(prefix.hits["nested.example.net"])
        XCTAssertTrue(prefix.limits.contains("Byte limit"))
        XCTAssertTrue(prefix.limits.contains(BinaryStringScanner.packedGoScopeNote))
    }
}
