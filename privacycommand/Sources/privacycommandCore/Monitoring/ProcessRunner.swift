import Foundation

/// Wraps `Process` for short-lived synchronous calls (codesign, spctl) and
/// long-running streaming reads (lsof loops, fs_usage).
public enum ProcessRunner {

    public struct SyncResult {
        public let exitCode: Int32
        public let stdout: String
        public let stderr: String
        public var success: Bool { exitCode == 0 }
    }

    public static func runSync(launchPath: String, arguments: [String], timeout: TimeInterval = 10) -> SyncResult {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: launchPath)
        process.arguments = arguments
        let outPipe = Pipe()
        let errPipe = Pipe()
        process.standardOutput = outPipe
        process.standardError = errPipe

        let exited = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in exited.signal() }
        do {
            try process.run()
        } catch {
            return SyncResult(exitCode: -1, stdout: "", stderr: "Failed to launch \(launchPath): \(error)")
        }

        let output = PipeReader(outPipe)
        let errors = PipeReader(errPipe)
        var timedOut = false
        if exited.wait(timeout: .now() + timeout) == .timedOut, process.isRunning {
            timedOut = true
            process.terminate()
            if exited.wait(timeout: .now() + .milliseconds(200)) == .timedOut, process.isRunning {
                kill(process.processIdentifier, SIGKILL)
            }
            process.waitUntilExit()
        }

        // Bound pipe draining so a detached grandchild holding stdout/stderr open
        // cannot hang runSync past its timeout.
        let drainTimeout: TimeInterval = timedOut ? 0.25 : 2.0
        return SyncResult(
            exitCode: process.terminationStatus,
            stdout: output.string(timeout: drainTimeout),
            stderr: errors.string(timeout: drainTimeout)
        )
    }

    // Drain each pipe while the child runs. A full stderr must not block a
    // child while the caller is waiting for stdout or process termination.
    private final class PipeReader: @unchecked Sendable {
        private let handle: FileHandle
        private let done = DispatchSemaphore(value: 0)
        private let lock = NSLock()
        private var data = Data()

        init(_ pipe: Pipe) {
            self.handle = pipe.fileHandleForReading
            DispatchQueue.global(qos: .userInitiated).async {
                let bytes = (try? self.handle.readToEnd()) ?? Data()
                self.lock.withLock { self.data = bytes }
                self.done.signal()
            }
        }

        func string(timeout: TimeInterval) -> String {
            if done.wait(timeout: .now() + timeout) == .timedOut {
                try? handle.close()
                _ = done.wait(timeout: .now() + .milliseconds(100))
            }
            let bytes = lock.withLock { data }
            return String(decoding: bytes, as: UTF8.self)
        }
    }

    /// Runs `launchPath` with `arguments` and yields stdout lines as an
    /// `AsyncStream<String>` (one line per element). The returned `Cancel`
    /// closure terminates the process.
    public static func streamLines(
        launchPath: String,
        arguments: [String]
    ) -> (stream: AsyncStream<String>, cancel: () -> Void) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: launchPath)
        process.arguments = arguments
        let outPipe = Pipe()
        process.standardOutput = outPipe
        process.standardError = FileHandle.nullDevice

        let stream = AsyncStream<String>(bufferingPolicy: .bufferingNewest(4096)) { continuation in
            let handle = outPipe.fileHandleForReading
            let buffer = LineBuffer()

            handle.readabilityHandler = { fh in
                let data = fh.availableData
                if data.isEmpty {
                    fh.readabilityHandler = nil
                    continuation.finish()
                    return
                }
                let lines = buffer.append(data)
                for line in lines {
                    continuation.yield(line)
                }
            }

            do {
                try process.run()
            } catch {
                handle.readabilityHandler = nil
                continuation.finish()
                return
            }
            continuation.onTermination = { _ in
                handle.readabilityHandler = nil
                if process.isRunning {
                    process.terminate()
                }
            }
        }
        let cancel: () -> Void = {
            outPipe.fileHandleForReading.readabilityHandler = nil
            if process.isRunning {
                process.terminate()
            }
        }
        return (stream, cancel)
    }
}

/// Helper that buffers raw `Data` chunks into newline-delimited strings.
final class LineBuffer: @unchecked Sendable {
    private var pending = Data()
    private let queue = DispatchQueue(label: "privacycommand.LineBuffer")

    /// Appends `data` and returns any complete lines that result.
    func append(_ data: Data) -> [String] {
        queue.sync {
            pending.append(data)
            var out: [String] = []
            var cursor = pending.startIndex
            while let nl = pending[cursor...].firstIndex(of: 0x0A) {
                out.append(String(decoding: pending[cursor..<nl], as: UTF8.self))
                cursor = pending.index(after: nl)
            }
            if cursor > pending.startIndex {
                pending.removeSubrange(pending.startIndex..<cursor)
            }
            return out
        }
    }
}
