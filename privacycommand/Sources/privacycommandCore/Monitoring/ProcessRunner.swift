import Foundation
import Darwin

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

        // Start draining stdout and stderr on dedicated private serial queues
        // BEFORE waiting on process exit so full pipes never deadlock and
        // saturated global queues cannot starve pipe readers.
        let output = PipeReader(outPipe, label: "privacycommand.pipe.stdout")
        let errors = PipeReader(errPipe, label: "privacycommand.pipe.stderr")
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
        let out = output.string(timeout: drainTimeout)
        let err = errors.string(timeout: drainTimeout)
        var exitCode = process.terminationStatus
        var stderrText = err.text
        if exitCode == 0 && (!out.completed || !err.completed) {
            exitCode = -2
            if stderrText.isEmpty {
                stderrText = "Pipe drain timed out after process exit"
            }
        }
        return SyncResult(
            exitCode: exitCode,
            stdout: out.text,
            stderr: stderrText
        )
    }

    // Drain each pipe incrementally on its own private serial queue while the
    // child runs. A private serial queue cannot be starved by CPU-bound work on
    // `DispatchQueue.global`, and closing the handle strictly inside the
    // `DispatchSource` cancel handler avoids closing an fd out from under a
    // blocked `read()`.
    final class PipeReader: @unchecked Sendable {
        private let handle: FileHandle
        private let queue: DispatchQueue
        private let done = DispatchSemaphore(value: 0)
        private let lock = NSLock()
        private var data = Data()
        private var completed = false
        private var source: DispatchSourceRead?

        init(_ pipe: Pipe, label: String = "privacycommand.pipe-reader") {
            let handle = pipe.fileHandleForReading
            self.handle = handle
            let fd = handle.fileDescriptor
            let flags = fcntl(fd, F_GETFL)
            if flags >= 0 {
                _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
            }
            let queue = DispatchQueue(label: label, qos: .userInitiated)
            self.queue = queue
            let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
            self.source = src
            let doneSem = self.done

            src.setEventHandler { [weak self] in
                guard let self else { return }
                var buf = [UInt8](repeating: 0, count: 65536)
                while true {
                    let n = Darwin.read(fd, &buf, buf.count)
                    if n > 0 {
                        self.lock.withLock { self.data.append(contentsOf: buf[0..<n]) }
                    } else if n == 0 {
                        self.lock.withLock { self.completed = true }
                        self.source?.cancel()
                        return
                    } else {
                        let err = errno
                        if err == EINTR { continue }
                        if err == EAGAIN || err == EWOULDBLOCK { return }
                        self.lock.withLock { self.completed = true }
                        self.source?.cancel()
                        return
                    }
                }
            }
            src.setCancelHandler { [weak self] in
                try? handle.close()
                self?.source = nil
                doneSem.signal()
            }
            src.resume()
        }

        func finish(timeout: TimeInterval) -> (data: Data, completed: Bool) {
            if done.wait(timeout: .now() + timeout) == .timedOut {
                queue.sync {
                    self.source?.cancel()
                }
                _ = done.wait(timeout: .now() + .milliseconds(250))
            }
            return lock.withLock { (data, completed) }
        }

        func cancel() {
            _ = finish(timeout: 0)
        }

        func string(timeout: TimeInterval) -> (text: String, completed: Bool) {
            let result = finish(timeout: timeout)
            return (String(decoding: result.data, as: UTF8.self), result.completed)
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
