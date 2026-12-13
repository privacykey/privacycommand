import Darwin
import Foundation

/// Spawns `fs_usage(1)` filtered to a PID, parses the output one line at a
/// time, and emits `FileEventWire` values via the supplied callback.
///
/// `fs_usage` is the supported user-space mechanism for observing
/// file-system syscalls on macOS. Caveats inherited from the tool:
///   - SIP-restricted on Apple-signed binaries.
///   - Lossy under heavy I/O load — events can be dropped silently.
///   - Output is text. The parser here is best-effort and tolerant of new
///     formats Apple may introduce; unparseable lines are dropped.
final class FsUsageRunner {
    typealias EventHandler = (FileEventWire) -> Void
    typealias LogHandler = (String) -> Void
    typealias ExitHandler = (FsUsageRunner) -> Void

    private let pid: Int32
    private let expectedProcessName: String?
    private let onEvent: EventHandler
    private let onLog: LogHandler
    private let lock = NSLock()
    private var onExit: ExitHandler?
    private var stopped = false

    private var process: Process?
    private var outHandle: FileHandle?
    private var lineBuffer = HelperLineBuffer()

    init(pid: Int32,
         onEvent: @escaping EventHandler,
         onLog: @escaping LogHandler,
         onExit: ExitHandler? = nil) {
        self.pid = pid
        self.expectedProcessName = Self.resolveProcessName(for: pid)
        self.onEvent = onEvent
        self.onLog = onLog
        self.onExit = onExit
    }

    func start() throws {
        if lock.withLock({ stopped }) { return }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/fs_usage")
        process.arguments = ["-w", "-f", "filesys", String(pid)]
        let outPipe = Pipe()
        process.standardOutput = outPipe
        process.standardError = FileHandle.nullDevice

        let handle = outPipe.fileHandleForReading
        handle.readabilityHandler = { [weak self] fh in
            let data = fh.availableData
            if data.isEmpty {
                fh.readabilityHandler = nil
                return
            }
            guard let self else {
                fh.readabilityHandler = nil
                return
            }
            for line in self.lineBuffer.append(data) {
                self.parseAndEmit(line: line)
            }
        }
        process.terminationHandler = { [weak self] _ in
            handle.readabilityHandler = nil
            guard let self else { return }
            let exitHandler: ExitHandler? = self.lock.withLock {
                guard !self.stopped else { return nil }
                let handler = self.onExit
                self.onExit = nil
                return handler
            }
            exitHandler?(self)
        }

        try process.run()
        let alreadyStopped = lock.withLock { () -> Bool in
            if self.stopped {
                return true
            }
            self.outHandle = handle
            self.process = process
            return false
        }
        if alreadyStopped {
            handle.readabilityHandler = nil
            if process.isRunning {
                process.terminate()
            }
            return
        }
        onLog("fs_usage started for pid \(pid)")
    }

    func stop() {
        let proc: Process? = lock.withLock {
            stopped = true
            onExit = nil
            outHandle?.readabilityHandler = nil
            outHandle = nil
            let p = process
            process = nil
            return p
        }
        if let proc, proc.isRunning {
            proc.terminate()
        }
        onLog("fs_usage stopped")
    }

    // MARK: - Parsing (delegated to HelperSecurityLogic)

    private static func resolveProcessName(for pid: Int32) -> String? {
        guard pid > 0 else { return nil }
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN))
        let len = proc_name(pid, &buffer, UInt32(buffer.count))
        guard len > 0 else { return nil }
        let name = String(cString: buffer).trimmingCharacters(in: .whitespacesAndNewlines)
        return name.isEmpty ? nil : name
    }

    private func parseAndEmit(line: String) {
        guard let parsed = HelperSecurityLogic.parseFsUsageLine(
            line, expectedProcessName: expectedProcessName
        ) else { return }
        let event = FileEventWire(
            id: UUID(),
            timestamp: Date(),
            pid: pid,
            processName: parsed.processName,
            op: parsed.op,
            path: parsed.path,
            secondaryPath: nil,
            category: "unknown",
            risk: "expected",
            ruleID: nil
        )
        onEvent(event)
    }
}

/// Wire-format struct that encodes to JSON identical to `FileEvent` from
/// `privacycommandCore`. Kept separate so the helper target doesn't have
/// to link the full Core library — the encoded JSON is the only contract.
struct FileEventWire: Codable {
    let id: UUID
    let timestamp: Date
    let pid: Int32
    let processName: String
    let op: String
    let path: String
    let secondaryPath: String?
    let category: String
    let risk: String
    let ruleID: String?
}
