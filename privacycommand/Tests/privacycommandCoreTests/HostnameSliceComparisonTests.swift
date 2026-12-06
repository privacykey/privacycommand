import Foundation
import XCTest
@testable import privacycommandCore

final class HostnameSliceComparisonTests: XCTestCase {
    private let host = "receive.example.org"
    private let path = "Contents/MacOS/Receiver"
    private let intel: UInt32 = 0x01000007
    private let arm: UInt32 = 0x0100000c

    /// Real thin headers inside a fat table, with each slice's string after its load commands.
    private func evidence(_ entries: [(UInt32, Bool)], maxBytes: Int = 4096, marker: UInt8 = 0, duplicateIntel: Bool = false, bareCPU: UInt32? = nil) throws -> HostnameEvidence {
        let sliceSize = 128
        func words(_ values: [UInt32], big: Bool = false) -> Data {
            Data(values.flatMap { value in withUnsafeBytes(of: big ? value.bigEndian : value.littleEndian) { Array($0) } })
        }
        var bytes = Data()
        if entries.count > 1 {
            var table: [UInt32] = [0xcafebabe, UInt32(entries.count)]
            for (i, entry) in entries.enumerated() {
                table += [entry.0, entry.0 == arm ? 0 : 3, UInt32(128 + i * sliceSize), UInt32(sliceSize), 0]
            }
            bytes = words(table, big: true)
            bytes.append(Data(count: 128 - bytes.count))
        }
        for (cpu, hasMatch) in entries {
            var thin = words([cpu == 7 ? 0xfeedface : 0xfeedfacf, cpu, cpu == arm ? 0 : 3, 2, 0, 0, 0, 0])
            thin.append(Data(count: 32))
            if hasMatch {
                let literal = (bareCPU == cpu ? host : "https://" + host + "/") + "\0"
                thin.append(contentsOf: literal.utf8)
                if duplicateIntel && cpu == intel { thin.append(contentsOf: literal.utf8) }
            }
            thin.append(Data(count: sliceSize - thin.count - 1))
            thin.append(marker)
            bytes.append(thin)
        }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let url = root.appendingPathComponent(path)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        try bytes.write(to: url)
        var output = HostnameEvidence()
        output.record(url, in: root, executable: true,
                      sample: BinaryStringScanner.scan(executable: url, symbols: [], maxBytes: maxBytes).sample)
        return try JSONDecoder().decode(HostnameEvidence.self, from: JSONEncoder().encode(output))
    }

    private func diff(_ earlier: HostnameEvidence, _ later: HostnameEvidence) -> ReportDiff {
        IncomingCaskComparison.compare(installed: Fix.report(hostnameEvidence: earlier),
                                       incoming: Fix.report(hostnameEvidence: later)).diff
    }

    func testSurvivingHostChangesSliceWithUniversalAndThinReceiver() throws {
        let universal = try evidence([(intel, true), (arm, true)])
        let thin = try evidence([(intel, true)])
        for (a, b, kind) in [(universal, thin, ReportDiff.HostnameChange.SliceChange.sliceDropped),
                             (thin, universal, .sliceIntroduced)] {
            let result = diff(a, b)
            XCTAssertEqual(result.hostnameChanges.count, 1)
            let row = try XCTUnwrap(result.hostnameChanges.first)
            XCTAssertEqual(row.kind, .sliceChanged)
            XCTAssertEqual(row.architecture, "arm64")
            XCTAssertEqual(row.sliceChange, kind)
            XCTAssertEqual(row.explicitAuthority, true)
            XCTAssertEqual(row.path, path)
            XCTAssertEqual(row.host, host)
            XCTAssertFalse(row.inconclusive)
            XCTAssertTrue(row.display.contains("x86_64"))
            let section = try XCTUnwrap(result.changedSections.first { $0.title == "Hostname sources" })
            XCTAssertTrue(section.added.isEmpty && section.removed.isEmpty)
            XCTAssertEqual(section.modified.count, 1)
            XCTAssertEqual(result.hostnamePreview(for: section)?.first?.display, row.display)
            let json = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(row)) as? [String: Any])
            XCTAssertEqual(json["sliceChange"] as? String, kind.rawValue)
        }
        let reordered = try evidence([(arm, true), (intel, true)], marker: 1)
        XCTAssertTrue(diff(universal, reordered).hostnameChanges.isEmpty)
    }

    func testSameHostnameSwapsFormsBetweenTwoSurvivingSlices() throws {
        let old = try evidence([(intel, true), (arm, true)], bareCPU: intel)
        let next = try evidence([(intel, true), (arm, true)], bareCPU: arm)
        let rows = diff(old, next).hostnameChanges
        XCTAssertEqual(rows.count, 2)
        let changed = try XCTUnwrap(rows.first { $0.architecture == "arm64" })
        XCTAssertEqual(changed.sliceChange, .formsChanged)
        XCTAssertEqual(changed.explicitAuthority, false)
        XCTAssertEqual(rows.first { $0.architecture == "x86_64" }?.explicitAuthority, true)
        XCTAssertEqual(changed.earlierSliceForms, ["URL authority"])
        XCTAssertEqual(changed.laterSliceForms, ["bare candidate"])
        XCTAssertEqual(changed.completeSliceForms, true)
        XCTAssertFalse(changed.inconclusive)
    }

    func testSharedSliceRequiresBothExtractionPassesAndUnambiguousAttribution() throws {
        let both = try evidence([(intel, true), (arm, true)])
        let x86Hit = try evidence([(intel, true), (arm, false)])
        XCTAssertEqual(diff(both, x86Hit).hostnameChanges.map(\.sliceChange), [.occurrenceRemoved])
        XCTAssertEqual(diff(x86Hit, both).hostnameChanges.map(\.sliceChange), [.occurrenceAdded])
        let duplicate = try evidence([(intel, true), (arm, false)], duplicateIntel: true)
        let match = try XCTUnwrap(duplicate.files.first?.matches.first { $0.host == host })
        XCTAssertEqual(match.sliceOccurrences?.first?.architecture, "x86_64")
        XCTAssertEqual(match.sliceOccurrences?.first?.count, 2)
        XCTAssertEqual(diff(both, duplicate).hostnameChanges.map(\.sliceChange), [.occurrenceRemoved])
        XCTAssertEqual(diff(duplicate, both).hostnameChanges.map(\.sliceChange), [.occurrenceAdded])
        // The prefix includes both headers and the Intel match, stopping before the ARM literal.
        let partial = try evidence([(intel, true), (arm, true)], maxBytes: 128 + 128 + 40)
        let clipped = try XCTUnwrap(diff(both, partial).hostnameChanges.first)
        XCTAssertEqual(clipped.sliceChange, .earlierOnly)
        XCTAssertTrue(clipped.inconclusive)
        XCTAssertEqual(diff(partial, both).hostnameChanges.map(\.sliceChange), [.laterOnly])

        func mutatingFile(_ index: HostnameEvidence, _ edit: (inout [String: Any]) throws -> Void) throws -> HostnameEvidence {
            var object = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(index)) as? [String: Any])
            var files = try XCTUnwrap(object["files"] as? [[String: Any]])
            try edit(&files[0])
            object["files"] = files
            return try JSONDecoder().decode(HostnameEvidence.self, from: JSONSerialization.data(withJSONObject: object))
        }
        let incompleteWide = try mutatingFile(x86Hit) { file in
            file["coverage"] = [["mode": "ASCII", "offset": 0, "length": 384],
                                ["mode": "UTF-16LE", "offset": 0, "length": 256]]
        }
        XCTAssertEqual(diff(both, incompleteWide).hostnameChanges.map(\.sliceChange), [.earlierOnly])
        let unlocated = try mutatingFile(x86Hit) { file in
            var matches = try XCTUnwrap(file["matches"] as? [[String: Any]])
            matches[0]["count"] = 2  // Could be an extra decoded match without byte coordinates.
            file["matches"] = matches
        }
        XCTAssertEqual(diff(both, unlocated).hostnameChanges.map(\.sliceChange), [.earlierOnly])
        let capped = try mutatingFile(x86Hit) { $0["limits"] = ["Occurrence limit"] }
        XCTAssertEqual(diff(both, capped).hostnameChanges.map(\.sliceChange), [.earlierOnly])
        let scoped = try mutatingFile(x86Hit) { $0["limits"] = ["Unsupported URL scheme", "Templated hostname outside scan scope"] }
        XCTAssertEqual(diff(both, scoped).hostnameChanges.map(\.sliceChange), [.occurrenceRemoved])
        XCTAssertEqual(diff(scoped, both).hostnameChanges.map(\.sliceChange), [.occurrenceAdded])

        // A byte cap in a third slice leaves the two fully searched slices comparable.
        let three = try evidence([(intel, true), (arm, true), (7, false)])
        let partialThird = try evidence([(intel, true), (arm, false), (7, false)], maxBytes: 128 * 3 + 40)
        XCTAssertEqual(diff(three, partialThird).hostnameChanges.map(\.sliceChange), [.occurrenceRemoved])
    }

    func testOlderIndexesDoNotTurnMissingSecondaryLabelsIntoLosses() throws {
        var a = try evidence([(intel, true), (arm, true)])
        var b = try evidence([(intel, true)])
        a.scannerRevision = 6
        b.scannerRevision = 6
        XCTAssertEqual(diff(a, b).hostnameChanges.map(\.sliceChange), [.sliceDropped])
        b.scannerRevision = nil
        XCTAssertTrue(diff(a, b).hostnameChanges.isEmpty)
        a.scannerRevision = nil
        XCTAssertTrue(diff(a, b).hostnameChanges.isEmpty)
    }
}
