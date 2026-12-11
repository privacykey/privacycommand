import Foundation
import XCTest
import privacycommandCLIKit

final class BoundedScanWorkersTests: XCTestCase {
    func testVisitsEachIndexOnceWithinLimit() {
        for count in [0, 1, 17] {
            let lock = NSLock()
            var active = 0
            var peak = 0
            var visited: [Int] = []
            BoundedScanWorkers.perform(count: count, limit: 2) { index in
                lock.withLock {
                    active += 1
                    peak = max(peak, active)
                    visited.append(index)
                }
                Thread.sleep(forTimeInterval: 0.002)
                lock.withLock { active -= 1 }
            }
            XCTAssertEqual(visited.sorted(), Array(0..<count))
            XCTAssertLessThanOrEqual(peak, 2)
            XCTAssertEqual(active, 0)
        }
    }
}
