import XCTest
@testable import privacycommandCore

final class HostnameInspectionTests: XCTestCase {
    func testFileSHA256ForEmptyAndMultiChunkFiles() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        XCTAssertThrowsError(try ProvenanceReader.sha256(of: url))
        try Data().write(to: url)
        XCTAssertEqual(try ProvenanceReader.sha256(of: url),
                       "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")

        var bytes = Data(repeating: 0x61, count: 2 * 1024 * 1024)
        bytes.append(0x62)
        try bytes.write(to: url)
        XCTAssertEqual(try ProvenanceReader.sha256(of: url),
                       "7603e6773fe035271eca09d39e22d0220145b9eaeba5ab227adca76bb2a6566c")
    }

    func testResourceReopensFromMatchingArchiveAfterOriginalAppIsGone() async throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? fm.removeItem(at: root) }
        let app = root.appendingPathComponent("Probe.app")
        try fm.createDirectory(at: app, withIntermediateDirectories: true)
        let plist = ["CFBundleIdentifier": "org.example.probe", "CFBundleExecutable": "Probe"]
        try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
            .write(to: app.appendingPathComponent("Info.plist"))
        try Data([0]).write(to: app.appendingPathComponent("Probe"))
        let resource = app.appendingPathComponent("policy.txt")
        let bytes = Data("Policy at https://api.example.org/v1".utf8)
        try bytes.write(to: resource)
        let archive = root.appendingPathComponent("Probe.zip")
        let zip = try Process.run(URL(fileURLWithPath: "/usr/bin/ditto"),
                                  arguments: ["-c", "-k", "--keepParent", app.path, archive.path])
        zip.waitUntilExit()
        XCTAssertEqual(zip.terminationStatus, 0)
        let digest = try ProvenanceReader.sha256(of: archive)
        func target() throws -> HostnameEvidence.ResourceTarget {
            var index = EmbeddedResourceScanner.scan(root: app).evidence
            index.artifactSHA256 = digest
            let build = HostnameEvidence.InspectionBuild(Fix.report(bundle: try AppBundle.resolve(bundleURL: app), hostnameEvidence: index))
            let row = ReportDiff.HostnameChange(host: "api.example.org", path: "policy.txt", kind: .newInFile, metadataOnly: false, display: "")
            return try XCTUnwrap(build.resource(for: row, side: .later))
        }
        let saved = try target()
        // Simulate an inconsistent report: right archive, stale same-sized resource bytes.
        try Data("Policy at https://api.example.org/v2".utf8).write(to: resource)
        let stale = try target()
        try fm.removeItem(at: app)
        do {
            _ = try await stale.verifiedSnapshot(fromArchive: archive)
            XCTFail("Resource mismatch should prevent reopening")
        } catch HostnameEvidence.VerificationError.resourceUnverified {}
        var snapshot: HostnameEvidence.VerifiedSnapshot? = try await saved.verifiedSnapshot(fromArchive: archive)
        let copy = try XCTUnwrap(snapshot?.url)
        XCTAssertEqual(copy.lastPathComponent, resource.lastPathComponent)
        XCTAssertEqual(snapshot?.digest, saved.occurrence.file.verifiedDigest)
        try Data("different archive".utf8).write(to: archive)
        do {
            _ = try await saved.verifiedSnapshot(fromArchive: archive)
            XCTFail("Archive mismatch should prevent extraction")
        } catch CaskArtifactFetcher.FetchError.archiveMismatch {}
        XCTAssertEqual(try Data(contentsOf: copy), bytes)
        snapshot = nil
        XCTAssertFalse(fm.fileExists(atPath: copy.path))
    }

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
