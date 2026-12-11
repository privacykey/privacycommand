import Foundation
import XCTest
@testable import privacycommandCore

final class MachOSliceCoverageTests: XCTestCase {
    func testSubtypeLabelsSurviveLegacyReportAndVerifyOnlyTheMatchingBytes() throws {
        // Calculator on newer macOS versions ships these two subtypes.
        let cpu: UInt32 = 0x0100000c
        let armE: UInt32 = 0x80000002, armEX1: UInt32 = 0x8000000c
        let table: [UInt32] = [0xcafebabe, 2, cpu, armE, 64, 64, 0, cpu, armEX1, 128, 64, 0]
        var data = Data(table.flatMap { withUnsafeBytes(of: $0.bigEndian) { Array($0) } })
        data.append(Data(count: 64 - data.count))
        for subtype in [armE, armEX1] {
            let header: [UInt32] = [0xfeedfacf, cpu, subtype, 2, 0, 0, 0, 0]
            data.append(contentsOf: header.flatMap { withUnsafeBytes(of: $0.littleEndian) { Array($0) } })
            data.append(contentsOf: "api.example.org\0".utf8)
            data.append(Data(count: 64 - data.count % 64))
        }

        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("Main")
        try data.write(to: url)
        XCTAssertEqual(try MachOInspector.architectures(of: url), ["arm64e", "arm64e.x1"])
        XCTAssertEqual(ArchClass.classify(["arm64e.x1", "x86_64h"]), .universal)
        XCTAssertEqual(DisassemblyAnalyzer.analyse(disassembly: "Main (architecture arm64e.x1):").architecture,
                       "arm64e.x1")
        var index = HostnameEvidence()
        index.record(url, in: dir, executable: true, sample: BinaryStringScanner.scan(executable: url).sample)
        let file = try XCTUnwrap(index.files.first)
        XCTAssertEqual(StaticAnalyzer.disassemblyTargets(file.slices ?? []), ["arm64e", "arm64e.x1"])
        let hit = try XCTUnwrap(file.matches.first)
        XCTAssertEqual(hit.slice?.architecture, "arm64e")
        XCTAssertEqual(hit.otherArchitectures, ["arm64e.x1"])

        let saved = try XCTUnwrap(file.slices?.last)
        var record = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(saved)) as? [String: Any])
        func decodeSlice() throws -> HostnameEvidence.Slice {
            try JSONDecoder().decode(HostnameEvidence.Slice.self, from: JSONSerialization.data(withJSONObject: record))
        }
        record["architecture"] = "arm64"
        let legacy = try decodeSlice()
        XCTAssertEqual(legacy, saved)
        let snapshot = try file.verifiedSnapshot(in: dir, slice: legacy)
        XCTAssertEqual(try Data(contentsOf: snapshot.url), data[128..<192])
        record["architecture"] = "arm64e"
        XCTAssertThrowsError(try file.verifiedSnapshot(in: dir, slice: decodeSlice()))
        record["architecture"] = "arm64"
        record["cpuSubtype"] = armE
        XCTAssertThrowsError(try file.verifiedSnapshot(in: dir, slice: decodeSlice()))
    }

    func testUnverifiedAndUnsupportedSlicesCannotBecomeComparisonTargets() {
        func slice(_ cpu: UInt32, _ subtype: UInt32, _ verified: Bool) -> HostnameEvidence.Slice {
            .init(architecture: "arm64", cpuType: cpu, cpuSubtype: subtype, offset: 0, length: 64, headerRead: verified)
        }
        let valid = slice(0x0100000c, 12, true)
        XCTAssertTrue(StaticAnalyzer.disassemblyTargets([valid, slice(0x0100000c, 0x8000000c, false)]).isEmpty)
        XCTAssertEqual(StaticAnalyzer.disassemblyTargets([valid, slice(0x0100000c, 99, true), slice(9, 0, true)]),
                       ["arm64e.x1"])

        let unscoped = DisassemblyAnalyzer.NetworkCallSite(function: "_main", calls: [], hostHints: [])
        let report = Fix.report(callSites: [unscoped], completeCodeSlices: [])
        let comparison = IncomingCaskComparison.compare(installed: Fix.report(completeCodeSlices: []), incoming: report)
        XCTAssertFalse(comparison.diff.changedSections.contains { $0.title == "Network call sites" })
    }

    func testCappedPrimaryStillScansAComparableIntelSlice() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let xcrun = URL(fileURLWithPath: "/usr/bin/xcrun")
        func run(_ args: [String]) throws {
            let process = Process()
            process.executableURL = xcrun
            process.arguments = args
            process.currentDirectoryURL = dir
            try process.run()
            process.waitUntilExit()
            guard process.terminationStatus == 0 else {
                throw NSError(domain: "MachOSliceCoverageTests", code: Int(process.terminationStatus),
                              userInfo: [NSLocalizedDescriptionKey: "xcrun \(args.joined(separator: " ")) failed"])
            }
        }
        // The late symbol starts beyond 2 MiB of objdump output. Padding after
        // it takes the primary past 4 MiB, leaving its final function partial.
        try """
        .globl _main, _latePrimary, _partialPrimary
        .p2align 2
        _main:
        ret
        .rept 150000
        nop
        .endr
        _latePrimary:
        bl _socket
        ret
        _partialPrimary:
        bl _socket
        .rept 150000
        nop
        .endr
        ret
        """.write(to: dir.appendingPathComponent("arm.s"), atomically: true, encoding: .utf8)
        try """
        .globl _main
        _main:
        call _socket
        ret
        """.write(to: dir.appendingPathComponent("intel.s"), atomically: true, encoding: .utf8)
        try run(["clang", "-arch", "arm64", "arm.s", "-o", "arm"])
        try run(["clang", "-arch", "x86_64", "intel.s", "-o", "intel"])
        try run(["lipo", "-create", "arm", "intel", "-output", "universal"])

        let fat = dir.appendingPathComponent("universal"), thin = dir.appendingPathComponent("intel")
        func slices(_ url: URL) throws -> [HostnameEvidence.Slice] {
            let data = try Data(contentsOf: url)
            return MachOInspector.evidenceSlices(in: data, fileSize: data.count).map(\.slice)
        }
        let result = StaticAnalyzer.networkCallSites(for: fat, slices: try slices(fat))
        XCTAssertTrue(result.limit?.contains("arm64 · Disassembly output limit") == true, result.limit ?? "")
        XCTAssertEqual(result.sites.first { $0.function == "_latePrimary" }?.architecture, "arm64")
        XCTAssertEqual(result.sites.first { $0.function == "_partialPrimary" }?.incompleteBody, true)
        XCTAssertEqual(result.complete, ["x86_64"])
        let intelSites = try XCTUnwrap(result.extra["x86_64"])
        XCTAssertEqual(intelSites.first?.function, "_main")
        XCTAssertEqual(intelSites.first?.architecture, "x86_64")
        XCTAssertEqual(intelSites, StaticAnalyzer.networkCallSites(for: thin, slices: try slices(thin)).sites)

        try run(["strip", "-o", "stripped", "intel"])
        let stripped = dir.appendingPathComponent("stripped")
        let unlabelled = StaticAnalyzer.networkCallSites(for: stripped, slices: try slices(stripped))
        XCTAssertTrue(unlabelled.complete.isEmpty)
        XCTAssertTrue(unlabelled.limit?.contains("No named functions") == true, unlabelled.limit ?? "")
    }
}
