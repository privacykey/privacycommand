import Foundation

/// Assign the next installed bundle to whichever scan worker becomes available.
public enum BoundedScanWorkers {
    public static func perform(count: Int, limit: Int, scan: (Int) -> Void) {
        precondition(count >= 0 && limit > 0)
        guard count > 0 else { return }

        let lock = NSLock()
        var next = 0
        DispatchQueue.concurrentPerform(iterations: min(count, limit)) { _ in
            while true {
                let index = lock.withLock { () -> Int? in
                    guard next < count else { return nil }
                    defer { next += 1 }
                    return next
                }
                guard let index else { return }
                autoreleasepool { scan(index) }
            }
        }
    }
}
