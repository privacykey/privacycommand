import Foundation
import XCTest
@testable import privacycommandCore

final class ProcessRunnerTests: XCTestCase {
    func testCapturesBothFullPipesAndExitStatus() {
        let result = ProcessRunner.runSync(
            launchPath: "/bin/sh",
            arguments: ["-c", "/usr/bin/head -c 262144 /dev/zero >&2; /usr/bin/head -c 262145 /dev/zero; exit 17"],
            timeout: 5
        )
        XCTAssertEqual(result.exitCode, 17)
        XCTAssertEqual(result.stdout.utf8.count, 262145)
        XCTAssertEqual(result.stderr.utf8.count, 262144)
        XCTAssertTrue(result.stdout.utf8.allSatisfy { $0 == 0 })
        XCTAssertTrue(result.stderr.utf8.allSatisfy { $0 == 0 })
    }

    func testTimeoutEscalatesAndPreservesOutput() {
        let result = ProcessRunner.runSync(
            launchPath: "/bin/sh",
            arguments: ["-c", "trap '' TERM; printf ready; exec /bin/sleep 10"],
            timeout: 1
        )
        XCTAssertEqual(result.exitCode, SIGKILL)
        XCTAssertEqual(result.stdout, "ready")
    }

    func testShortProcessAndLaunchFailure() {
        XCTAssertTrue(ProcessRunner.runSync(launchPath: "/usr/bin/true", arguments: []).success)
        let missing = ProcessRunner.runSync(launchPath: "/no-such-privacycommand-executable", arguments: [])
        XCTAssertEqual(missing.exitCode, -1)
        XCTAssertFalse(missing.stderr.isEmpty)
    }
}
