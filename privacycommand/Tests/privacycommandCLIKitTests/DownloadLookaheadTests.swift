import Foundation
import XCTest
import privacycommandCLIKit

final class DownloadLookaheadTests: XCTestCase {
    func testOnlyNextDownloadCanStartDuringInspection() async {
        final class Recorder: @unchecked Sendable {
            let lock = NSLock()
            var events: [String] = []
            func record(_ event: String) { lock.withLock { events.append(event) } }
        }
        let recorder = Recorder()
        let inspectingFirst = DispatchSemaphore(value: 0)
        let nextStarted = DispatchSemaphore(value: 0)
        var results: [String?] = []
        await DownloadLookahead.run([0, 1, 2], prepare: { index -> String? in
            if index == 1 {
                // Actual overlap: the second download waits for the first inspection.
                XCTAssertEqual(inspectingFirst.wait(timeout: .now() + 5), .success)
            }
            recorder.record("download \(index)")
            if index == 1 { nextStarted.signal() }
            return index == 1 ? nil : "ready \(index)"
        }, consume: { index, result in
            recorder.record("inspect \(index)")
            if index == 0 {
                inspectingFirst.signal()
                XCTAssertEqual(nextStarted.wait(timeout: .now() + 5), .success)
            }
            results.append(result)
            recorder.record("finish \(index)")
        })
        XCTAssertEqual(results, ["ready 0", nil, "ready 2"])
        let events = recorder.events
        XCTAssertEqual(events.first, "download 0")
        XCTAssertLessThan(events.firstIndex(of: "download 1")!, events.firstIndex(of: "finish 0")!)
        XCTAssertLessThan(events.firstIndex(of: "finish 0")!, events.firstIndex(of: "download 2")!)
        XCTAssertLessThan(events.firstIndex(of: "finish 1")!, events.firstIndex(of: "inspect 2")!)
    }

    func testEmptyPassDoesNoWork() async {
        await DownloadLookahead.run([String](), prepare: { value in
            XCTFail("unexpected download")
            return value
        }, consume: { _, _ in XCTFail("unexpected inspection") })
    }

    func testReusesFirstPendingTaskWithoutCallingPrepareForIndexZero() async {
        final class Counter: @unchecked Sendable {
            let lock = NSLock()
            var prepared: [Int] = []
            func record(_ i: Int) { lock.withLock { prepared.append(i) } }
        }
        let counter = Counter()
        let prestarted = Task.detached { "prestarted-0" }
        var consumed: [(Int, String)] = []
        await DownloadLookahead.run([0, 1, 2], firstPending: prestarted, prepare: { index in
            counter.record(index)
            return "prepared-\(index)"
        }, consume: { index, value in
            consumed.append((index, value))
        })
        XCTAssertEqual(counter.prepared, [1, 2], "index 0 must reuse firstPending instead of re-preparing")
        XCTAssertEqual(consumed.map(\.0), [0, 1, 2])
        XCTAssertEqual(consumed.map(\.1), ["prestarted-0", "prepared-1", "prepared-2"])
    }
}
