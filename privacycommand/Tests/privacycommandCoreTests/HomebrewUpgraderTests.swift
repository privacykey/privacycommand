import XCTest
@testable import privacycommandCore

final class HomebrewUpgraderTests: XCTestCase {

    func testArgumentsUpgradeOnlyTheNamedCasks() {
        XCTAssertEqual(HomebrewUpgrader.arguments(casks: ["firefox", "tower"], greedy: false),
                       ["upgrade", "--cask", "firefox", "tower"])
    }

    func testGreedyIsPassedThroughSoSelfUpdatingCasksAreIncluded() {
        XCTAssertEqual(HomebrewUpgrader.arguments(casks: ["firefox"], greedy: true),
                       ["upgrade", "--cask", "--greedy", "firefox"])
    }

    func testCommandLineIsWhatAPersonWouldType() {
        XCTAssertEqual(HomebrewUpgrader.commandLine(casks: ["firefox", "tower"], greedy: false),
                       "brew upgrade --cask firefox tower")
        XCTAssertEqual(HomebrewUpgrader.commandLine(casks: ["zoom"], greedy: true),
                       "brew upgrade --cask --greedy zoom")
    }

    func testVerifyIdentityAcceptsUnchangedVersionAndCaseInsensitiveSHA256() {
        let sha = String(repeating: "a", count: 64)
        let current = HomebrewCaskInventory.CaskIdentity(version: "2.8.0", sha256: sha.uppercased())
        XCTAssertNil(HomebrewUpgrader.verifyIdentity(
            token: "maccy", expectedVersion: "2.8.0", expectedSHA256: sha, current: current))
    }

    func testVerifyIdentityRejectsVersionChangeChecksumChangeAndMissingMetadata() {
        let sha1 = String(repeating: "a", count: 64)
        let sha2 = String(repeating: "b", count: 64)

        let missing = HomebrewUpgrader.verifyIdentity(
            token: "maccy", expectedVersion: "2.8.0", expectedSHA256: sha1, current: nil)
        XCTAssertNotNil(missing)
        XCTAssertTrue(missing?.contains("maccy") == true)

        let versionChanged = HomebrewUpgrader.verifyIdentity(
            token: "maccy", expectedVersion: "2.8.0", expectedSHA256: sha1,
            current: .init(version: "2.9.0", sha256: sha1))
        XCTAssertNotNil(versionChanged)
        XCTAssertTrue(versionChanged?.contains("2.9.0") == true)

        let versionMissing = HomebrewUpgrader.verifyIdentity(
            token: "maccy", expectedVersion: "2.8.0", expectedSHA256: sha1,
            current: .init(version: nil, sha256: sha1))
        XCTAssertNotNil(versionMissing)

        let shaChanged = HomebrewUpgrader.verifyIdentity(
            token: "maccy", expectedVersion: "2.8.0", expectedSHA256: sha1,
            current: .init(version: "2.8.0", sha256: sha2))
        XCTAssertNotNil(shaChanged)
        XCTAssertTrue(shaChanged?.contains("SHA-256") == true)

        // Fail closed when expected or current metadata is nil/empty.
        XCTAssertNotNil(HomebrewUpgrader.verifyIdentity(
            token: "maccy", expectedVersion: nil, expectedSHA256: sha1,
            current: .init(version: "2.8.0", sha256: sha1)))
        XCTAssertNotNil(HomebrewUpgrader.verifyIdentity(
            token: "maccy", expectedVersion: "2.8.0", expectedSHA256: nil,
            current: .init(version: "2.8.0", sha256: sha1)))
        XCTAssertNotNil(HomebrewUpgrader.verifyIdentity(
            token: "maccy", expectedVersion: "2.8.0", expectedSHA256: sha1,
            current: .init(version: "2.8.0", sha256: nil)))
        XCTAssertNotNil(HomebrewUpgrader.verifyIdentity(
            token: "maccy", expectedVersion: "2.8.0", expectedSHA256: "no_check",
            current: .init(version: "2.8.0", sha256: sha1)))
    }

    func testIsPinnedSHA256() {
        XCTAssertTrue(HomebrewUpgrader.isPinnedSHA256(String(repeating: "a", count: 64)))
        XCTAssertTrue(HomebrewUpgrader.isPinnedSHA256(String(repeating: "F", count: 64)))
        XCTAssertFalse(HomebrewUpgrader.isPinnedSHA256(nil))
        XCTAssertFalse(HomebrewUpgrader.isPinnedSHA256(""))
        XCTAssertFalse(HomebrewUpgrader.isPinnedSHA256("no_check"))
        XCTAssertFalse(HomebrewUpgrader.isPinnedSHA256(String(repeating: "g", count: 64)))
    }

    func testVerifyUnpinnedCacheFileChecksDigestMatchAndMismatch() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("pc-unpinned-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let file = dir.appendingPathComponent("app.dmg")
        try Data("original-bytes".utf8).write(to: file)
        let digest = try ProvenanceReader.sha256(of: file)

        XCTAssertNil(HomebrewUpgrader.verifyUnpinnedCacheFile(
            token: "chrome", cacheFile: file, analyzedSHA256: digest))
        XCTAssertNotNil(HomebrewUpgrader.verifyUnpinnedCacheFile(
            token: "chrome", cacheFile: file, analyzedSHA256: nil))
        XCTAssertNotNil(HomebrewUpgrader.verifyUnpinnedCacheFile(
            token: "chrome", cacheFile: nil, analyzedSHA256: digest))

        try Data("tampered-bytes".utf8).write(to: file)
        let mismatch = HomebrewUpgrader.verifyUnpinnedCacheFile(
            token: "chrome", cacheFile: file, analyzedSHA256: digest)
        XCTAssertNotNil(mismatch)
        XCTAssertTrue(mismatch?.contains("changed since analysis") == true)

        try FileManager.default.removeItem(at: file)
        XCTAssertNotNil(HomebrewUpgrader.verifyUnpinnedCacheFile(
            token: "chrome", cacheFile: file, analyzedSHA256: digest))
    }

    func testRunOutcomeInterruptSignalDetection() {
        XCTAssertEqual(HomebrewUpgrader.RunOutcome(status: SIGINT, uncaughtSignal: SIGINT).interruptSignal, SIGINT)
        XCTAssertEqual(HomebrewUpgrader.RunOutcome(status: SIGTERM, uncaughtSignal: SIGTERM).interruptSignal, SIGTERM)
        XCTAssertEqual(HomebrewUpgrader.RunOutcome(status: SIGHUP, uncaughtSignal: SIGHUP).interruptSignal, SIGHUP)
        // Homebrew catches Interrupt and exits normally with 130 (and shells use 143/129).
        XCTAssertEqual(HomebrewUpgrader.RunOutcome(status: 130, uncaughtSignal: nil).interruptSignal, SIGINT)
        XCTAssertEqual(HomebrewUpgrader.RunOutcome(status: 143, uncaughtSignal: nil).interruptSignal, SIGTERM)
        XCTAssertEqual(HomebrewUpgrader.RunOutcome(status: 129, uncaughtSignal: nil).interruptSignal, SIGHUP)
        // Ordinary errors or crash signals are not treated as user interrupts.
        XCTAssertNil(HomebrewUpgrader.RunOutcome(status: 0, uncaughtSignal: nil).interruptSignal)
        XCTAssertNil(HomebrewUpgrader.RunOutcome(status: 1, uncaughtSignal: nil).interruptSignal)
        XCTAssertNil(HomebrewUpgrader.RunOutcome(status: SIGSEGV, uncaughtSignal: SIGSEGV).interruptSignal)
        XCTAssertNil(HomebrewUpgrader.RunOutcome(status: SIGKILL, uncaughtSignal: SIGKILL).interruptSignal)
    }

    func testRunExecutableSharesCallerProcessGroup() throws {
        let pipe = Pipe()
        let outcome = try HomebrewUpgrader.runExecutable(
            URL(fileURLWithPath: "/bin/sh"),
            arguments: ["-c", "ps -o pgid= -p $$"],
            stdout: pipe.fileHandleForWriting
        )
        try pipe.fileHandleForWriting.close()
        let data = try pipe.fileHandleForReading.readToEnd() ?? Data()
        let childPGID = Int32(String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines))
        XCTAssertEqual(outcome.status, 0)
        XCTAssertNil(outcome.uncaughtSignal)
        XCTAssertEqual(childPGID, getpgrp())
    }
}
