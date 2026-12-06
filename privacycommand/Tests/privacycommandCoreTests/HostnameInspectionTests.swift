import XCTest
@testable import privacycommandCore

final class HostnameInspectionTests: XCTestCase {
    func testChangedRowSelectsBuildPathAndSliceThenPinsVerifiedBytes() throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? fm.removeItem(at: root) }
        let app = root.appendingPathComponent("Probe.app")
        let macOS = app.appendingPathComponent("Contents/MacOS")
        try fm.createDirectory(at: macOS, withIntermediateDirectories: true)
        let plist = ["CFBundleExecutable": "Probe", "CFBundleIdentifier": "org.example.probe", "CFBundleVersion": "8"]
        let info = app.appendingPathComponent("Contents/Info.plist")
        try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0).write(to: info)
        let main = macOS.appendingPathComponent("Probe")
        let helper = macOS.appendingPathComponent("Helper")
        let host = "api.example.org"
        let header: [UInt32] = [0xfeedfacf, 0x0100000c, 0, 2, 0, 0, 0, 0]
        let binary = Data(header.flatMap { withUnsafeBytes(of: $0.littleEndian) { Array($0) } }) + Data((host + "\0").utf8)
        for url in [main, helper] { try binary.write(to: url) }
        var index = HostnameEvidence()
        for url in [main, helper] {
            index.record(url, in: app, executable: true, sample: BinaryStringScanner.scan(executable: url).sample)
        }
        let resourcePath = "Contents/Resources/policy.txt"
        let resource = app.appendingPathComponent(resourcePath)
        try fm.createDirectory(at: resource.deletingLastPathComponent(), withIntermediateDirectories: true)
        let resourceBytes = Data(("https://" + host + "/policy").utf8)
        try resourceBytes.write(to: resource)
        var resourceSample = HostnameSample()
        resourceSample.collect(String(decoding: resourceBytes, as: UTF8.self), encoding: "Text", offset: 0)
        resourceSample.finish(data: resourceBytes, fileSize: resourceBytes.count)
        index.record(resource, in: app, executable: false, sample: resourceSample)
        index.mainExecutablePath = "Contents/MacOS/Probe"
        let build = HostnameEvidence.InspectionBuild(Fix.report(bundle: try AppBundle.resolve(bundleURL: app), hostnameEvidence: index))
        let resourceChange = ReportDiff.HostnameChange(host: host, path: resourcePath, kind: .newInFile, metadataOnly: false, display: "")
        XCTAssertNil(build.resource(for: resourceChange, side: .earlier))
        XCTAssertNil(build.target(for: resourceChange, side: .later))
        let resourceTarget = try XCTUnwrap(build.resource(for: resourceChange, side: .later))
        XCTAssertEqual(try resourceTarget.verifiedURL(in: app).resolvingSymlinksInPath(), resource.resolvingSymlinksInPath())
        XCTAssertThrowsError(try resourceTarget.occurrence.file.verifiedSnapshot(in: app))
        try Data(repeating: 88, count: resourceBytes.count).write(to: resource)
        XCTAssertThrowsError(try resourceTarget.verifiedURL(in: app))
        let path = "Contents/MacOS/Helper"
        func change(_ kind: ReportDiff.HostnameChange.Kind) -> ReportDiff.HostnameChange {
            .init(host: host, path: path, previousPath: index.mainExecutablePath, kind: kind, metadataOnly: false, display: "")
        }
        var sliceChange = change(.sliceChanged)
        sliceChange.architecture = "arm64"
        sliceChange.sliceChange = .occurrenceRemoved
        let lostSlice = try XCTUnwrap(build.target(for: sliceChange, side: .earlier))
        XCTAssertEqual(lostSlice.slice.architecture, "arm64")
        XCTAssertNil(build.target(for: sliceChange, side: .later))
        sliceChange.architecture = "x86_64"
        XCTAssertNil(build.target(for: sliceChange, side: .earlier))
        XCTAssertNil(build.target(for: change(.removed), side: .later))
        XCTAssertNil(build.target(for: change(.laterOnly), side: .earlier))
        XCTAssertEqual(build.target(for: change(.possibleMove), side: .earlier)?.file.path, index.mainExecutablePath)
        let target = try XCTUnwrap(build.target(for: change(.newHostname), side: .later))
        XCTAssertEqual(target.file.path, path)

        let relocated = root.appendingPathComponent("Moved.app")
        try fm.moveItem(at: app, to: relocated)
        XCTAssertThrowsError(try target.verifiedSnapshot(in: app))
        let snapshot = try target.verifiedSnapshot(in: relocated)
        XCTAssertEqual(try Data(contentsOf: snapshot.url), binary)
        let changedMain = relocated.appendingPathComponent("Contents/MacOS/Probe")
        try (binary + Data([1])).write(to: changedMain)
        XCTAssertThrowsError(try target.verifiedSnapshot(in: relocated))
        try binary.write(to: changedMain)
        try (binary + Data([2])).write(to: relocated.appendingPathComponent(path))
        XCTAssertThrowsError(try target.verifiedSnapshot(in: relocated))
        try fm.removeItem(at: relocated)
        XCTAssertEqual(try Data(contentsOf: snapshot.url), binary)
    }
}
