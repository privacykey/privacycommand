import Foundation
import Darwin

final class HelperToolListenerDelegate: NSObject, NSXPCListenerDelegate {
    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection newConnection: NSXPCConnection) -> Bool {
        // 1. Bind an audit-token-backed code-signing requirement to the
        // connection before resuming. Fail-closed in Release builds.
        guard CodeSignValidator.configureConnection(newConnection) else {
            NSLog("[privacycommandHelper] Rejecting connection: signature requirement failed")
            return false
        }

        let exportedInterface = NSXPCInterface(with: HelperToolProtocol.self)
        let remoteInterface = NSXPCInterface(with: HelperToolEventReceiver.self)

        let service = HelperToolService(connection: newConnection)
        newConnection.exportedInterface = exportedInterface
        newConnection.exportedObject = service
        newConnection.remoteObjectInterface = remoteInterface
        newConnection.invalidationHandler = { [weak service] in service?.invalidate() }
        newConnection.interruptionHandler = { [weak service] in service?.invalidate() }
        newConnection.resume()
        return true
    }
}

final class HelperToolService: NSObject, HelperToolProtocol {
    private let connection: NSXPCConnection
    private let connectionID = UUID()
    private let stateLock = NSLock()
    private var fsUsageRunner: FsUsageRunner?
    /// Shared across the helper's lifetime — a single instance owns
    /// the pf anchor file and synchronizes install/remove across clients.
    private static let killSwitch = PfctlKillSwitch()

    init(connection: NSXPCConnection) {
        self.connection = connection
        super.init()
    }

    func invalidate() {
        let runner = stateLock.withLock { () -> FsUsageRunner? in
            let r = fsUsageRunner
            fsUsageRunner = nil
            return r
        }
        runner?.stop()
        try? Self.killSwitch.removeIfLastOwner(connectionID)
    }

    private var remoteReceiver: HelperToolEventReceiver? {
        connection.remoteObjectProxy as? HelperToolEventReceiver
    }

    // MARK: - HelperToolProtocol

    func helperVersion(reply: @escaping (String, Int) -> Void) {
        reply("privacycommandHelper 0.3.0", HelperToolID.protocolVersion)
    }

    func startFileMonitor(forPID pid: Int32, reply: @escaping (Bool, String?) -> Void) {
        guard pid > 0 else {
            reply(false, "Invalid PID")
            return
        }
        // Only allow monitoring processes owned by the connecting client's user.
        // Fail closed when the target process cannot be verified.
        var info = proc_bsdinfo()
        let infoSize = Int32(MemoryLayout<proc_bsdinfo>.stride)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, infoSize) == infoSize else {
            reply(false, "Target process \(pid) could not be verified.")
            return
        }
        if info.pbi_uid != connection.effectiveUserIdentifier {
            reply(false, "Cannot monitor a process owned by another user")
            return
        }

        let alreadyRunning = stateLock.withLock { fsUsageRunner != nil }
        guard !alreadyRunning else {
            reply(false, "Already monitoring")
            return
        }
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let runner = FsUsageRunner(pid: pid,
                                   onEvent: { [weak self] event in
            guard let self else { return }
            do {
                let data = try encoder.encode(event)
                self.remoteReceiver?.helperDidEmitFileEvent(data)
            } catch {
                self.remoteReceiver?.helperDidEmitLog("encode error: \(error)")
            }
        }, onLog: { [weak self] msg in
            self?.remoteReceiver?.helperDidEmitLog(msg)
        }, onExit: { [weak self] exitedRunner in
            guard let self else { return }
            self.stateLock.withLock {
                if self.fsUsageRunner === exitedRunner {
                    self.fsUsageRunner = nil
                }
            }
        })
        stateLock.withLock { fsUsageRunner = runner }
        do {
            try runner.start()
            reply(true, nil)
        } catch {
            stateLock.withLock {
                if fsUsageRunner === runner { fsUsageRunner = nil }
            }
            reply(false, error.localizedDescription)
        }
    }

    func stopFileMonitor(reply: @escaping () -> Void) {
        let runner = stateLock.withLock { () -> FsUsageRunner? in
            let r = fsUsageRunner
            fsUsageRunner = nil
            return r
        }
        runner?.stop()
        reply()
    }

    func installNetworkKillSwitch(addresses: [String],
                                  reply: @escaping (Bool, String?) -> Void) {
        do {
            try Self.killSwitch.install(addresses: addresses, owner: connectionID)
            reply(true, nil)
        } catch {
            reply(false, error.localizedDescription)
        }
    }

    func removeNetworkKillSwitch(reply: @escaping (Bool, String?) -> Void) {
        do {
            try Self.killSwitch.remove(owner: connectionID)
            reply(true, nil)
        } catch {
            reply(false, error.localizedDescription)
        }
    }

    func uninstall(reply: @escaping () -> Void) {
        // GUI is responsible for SMAppService.unregister(); we just stop work.
        // Best-effort tear-down of any kill-switch we installed so we
        // don't leave the user with a half-blocked machine.
        try? Self.killSwitch.remove()
        invalidate()
        reply()
    }

    func runSfltoolDumpBTM(reply: @escaping (String?, String?) -> Void) {
        // We're already root inside the helper, so `sfltool dumpbtm`
        // executes without triggering Authorization Services.
        let path = "/usr/bin/sfltool"
        guard FileManager.default.isExecutableFile(atPath: path) else {
            reply(nil, "sfltool not present at \(path) (pre-macOS-13?)")
            return
        }
        let task = Process()
        task.executableURL = URL(fileURLWithPath: path)
        task.arguments = ["dumpbtm"]
        let outPipe = Pipe()
        let errPipe = Pipe()
        task.standardOutput = outPipe
        task.standardError = errPipe

        let exited = DispatchSemaphore(value: 0)
        task.terminationHandler = { _ in exited.signal() }
        do {
            try task.run()
        } catch {
            reply(nil, "sfltool launch failed: \(error.localizedDescription)")
            return
        }

        // Drain stdout and stderr concurrently while sfltool runs so large
        // BTM databases (>64 KB) cannot fill the pipe buffer and deadlock.
        final class PipeStore: @unchecked Sendable {
            let lock = NSLock()
            var outData = Data()
            var errData = Data()
        }
        let store = PipeStore()
        let drainQueue = DispatchQueue(label: "privacycommand.sfltool.drain", attributes: .concurrent)
        let group = DispatchGroup()
        group.enter()
        drainQueue.async {
            let data = (try? outPipe.fileHandleForReading.readToEnd()) ?? Data()
            store.lock.withLock { store.outData = data }
            group.leave()
        }
        group.enter()
        drainQueue.async {
            let data = (try? errPipe.fileHandleForReading.readToEnd()) ?? Data()
            store.lock.withLock { store.errData = data }
            group.leave()
        }

        var timedOut = false
        if exited.wait(timeout: .now() + 8) == .timedOut, task.isRunning {
            timedOut = true
            task.terminate()
            if exited.wait(timeout: .now() + .milliseconds(200)) == .timedOut, task.isRunning {
                kill(task.processIdentifier, SIGKILL)
            }
            task.waitUntilExit()
        }
        let drainResult = group.wait(timeout: .now() + 2)

        if timedOut {
            reply(nil, "sfltool dumpbtm timed out after 8s")
            return
        }
        guard drainResult == .success else {
            try? outPipe.fileHandleForReading.close()
            try? errPipe.fileHandleForReading.close()
            reply(nil, "sfltool dumpbtm output drain timed out")
            return
        }
        let (outData, errData) = store.lock.withLock { (store.outData, store.errData) }
        if !outData.isEmpty {
            reply(String(decoding: outData, as: UTF8.self), nil)
        } else {
            let errStr = String(decoding: errData, as: UTF8.self)
            reply(nil, errStr.isEmpty
                  ? "sfltool produced no output (status \(task.terminationStatus))"
                  : "sfltool failed: \(errStr)")
        }
    }
}
