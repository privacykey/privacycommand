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
    }
}
