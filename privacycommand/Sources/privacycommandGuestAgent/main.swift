import Foundation
import privacycommandGuestProtocol
import privacycommandCore

// MARK: - Entry point
//
// `privacycommand-guest` is a small daemon that runs inside the guest
// macOS VM. The host (running the main privacycommand app) connects
// to it over TCP, ships `GuestCommand`s, and consumes the
// `GuestObservation`s the agent emits as the inspected app runs.
//
// **Wiring on first deploy.** Build this target inside the guest VM
// (or build on the host as a Universal binary and copy in via shared
// folder) and add a launchd plist that boots it at login. The agent
// listens on `49374` by default; override with `--port <n>`.
//
// **Observation pipeline.** `.launchAndMonitor` links against
// `privacycommandCore` and runs the same monitors the host uses —
// `ProcessTracker` / `NetworkMonitor` / `SystemResourceMonitor` /
// `LiveProbeMonitor` — forwarding their events as `GuestObservation`s
// (see `GuestMonitorSession`). File-system events need `fs_usage`
// (root) and are out of scope, matching the host's Tier A.

// Ignore SIGPIPE so a disconnected host never terminates the daemon mid-stream.
signal(SIGPIPE, SIG_IGN)

let port = parsePort(CommandLine.arguments) ?? 49374
let bindHost = parseBind(CommandLine.arguments)
let agent = GuestAgent(listenPort: UInt16(port), bindAddress: bindHost)
// Run the blocking accept/read loop off the main thread so the main
// run loop stays free to service AppKit work — `NSWorkspace` launching
// the target app and the live-probe pollers both expect one.
Thread.detachNewThread { agent.runForever() }
dispatchMain()

// MARK: - Argument parsing

private func parsePort(_ args: [String]) -> Int? {
    var iter = args.makeIterator()
    while let a = iter.next() {
        if a == "--port", let next = iter.next(), let n = Int(next) { return n }
    }
    return nil
}

private func parseBind(_ args: [String]) -> String? {
    var iter = args.makeIterator()
    while let a = iter.next() {
        if a == "--bind", let next = iter.next(), !next.isEmpty { return next }
    }
    return nil
}

// MARK: - GuestAgent

final class GuestAgent: @unchecked Sendable {
    let listenPort: UInt16
    let bindAddress: String?

    /// The in-flight monitored run, if any. Set/cleared on the read thread;
    /// driven asynchronously.
    private var monitorSession: GuestMonitorSession?

    private var listenSocket: Int32 = -1
    /// Single-client design — there's only ever one host inspecting
    /// at a time. If a second host connects, we close the previous
    /// connection.
    private var clientSocket: Int32 = -1
    private var clientLock = NSLock()
    private let writeQueue = DispatchQueue(label: "guest-agent.write")

    private let encoder: JSONEncoder = {
        let e = JSONEncoder()
        e.dateEncodingStrategy = .iso8601
        return e
    }()
    private let decoder: JSONDecoder = {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .iso8601
        return d
    }()

    /// Whether the agent is currently running an inspected target.
    /// Bound only on the read thread.
    private var monitoring = false

    /// Whether the current client has completed a compatible `.handshake`.
    private var handshakeComplete = false

    init(listenPort: UInt16, bindAddress: String? = nil) {
        self.listenPort = listenPort
        self.bindAddress = bindAddress
    }

    func runForever() -> Never {
        log(.info, "privacycommand-guest starting on port \(listenPort)")
        listenSocket = openListener()
        guard listenSocket >= 0 else {
            FileHandle.standardError.write(
                "fatal: couldn't open listener on \(listenPort)\n".data(using: .utf8)!)
            exit(2)
        }

        while true {
            let client = acceptClient(listenSocket)
            if client < 0 {
                log(.warn, "accept() failed; retrying")
                continue
            }
            clientLock.lock()
            // Boot the previous client out — single-tenant.
            if clientSocket >= 0 { close(clientSocket) }
            clientSocket = client
            clientLock.unlock()
            log(.info, "host connected (fd=\(client))")
            handleClient(client)
            log(.info, "host disconnected")
        }
    }

    // MARK: - Socket setup

    private func openListener() -> Int32 {
        let fd = socket(AF_INET6, SOCK_STREAM, 0)
        guard fd >= 0 else { return -1 }

        // Reuse address so a quick restart of the agent doesn't bind-fail.
        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout.size(ofValue: yes)))

        var addr = sockaddr_in6()
        addr.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        addr.sin6_family = sa_family_t(AF_INET6)
        addr.sin6_port = UInt16(listenPort).bigEndian
        if let bindAddress {
            var parsed = in6_addr()
            if bindAddress.withCString({ inet_pton(AF_INET6, $0, &parsed) }) == 1 {
                addr.sin6_addr = parsed
            } else {
                var v4 = in_addr()
                guard bindAddress.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 else {
                    close(fd)
                    return -1
                }
                // Bind as IPv4-mapped IPv6 address (::ffff:a.b.c.d).
                var mapped = in6_addr()
                withUnsafeMutableBytes(of: &mapped) { raw in
                    raw[10] = 0xff
                    raw[11] = 0xff
                    withUnsafeBytes(of: v4.s_addr) { src in
                        for i in 0..<4 { raw[12 + i] = src[i] }
                    }
                }
                addr.sin6_addr = mapped
            }
        } else {
            addr.sin6_addr = in6addr_any
        }
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
            }
        }
        guard rc == 0, listen(fd, 4) == 0 else {
            close(fd)
            return -1
        }
        return fd
    }

    private func acceptClient(_ listener: Int32) -> Int32 {
        var addr = sockaddr_in6()
        var len = socklen_t(MemoryLayout<sockaddr_in6>.size)
        return withUnsafeMutablePointer(to: &addr) { ptr -> Int32 in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { rebound in
                accept(listener, rebound, &len)
            }
        }
    }

    // MARK: - Per-client read loop

    private func handleClient(_ fd: Int32) {
        var buffer = Data()
        handshakeComplete = false
        var noSigPipe: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout.size(ofValue: noSigPipe)))
        defer {
            close(fd)
            clientLock.lock()
            if clientSocket == fd { clientSocket = -1 }
            clientLock.unlock()
            handshakeComplete = false
        }
        let chunkSize = 4096
        var chunk = [UInt8](repeating: 0, count: chunkSize)

        while true {
            let n = chunk.withUnsafeMutableBufferPointer { read(fd, $0.baseAddress, chunkSize) }
            if n <= 0 {
                return
            }
            buffer.append(contentsOf: chunk.prefix(n))

            // Drain as many envelopes as the buffer holds.
            while !buffer.isEmpty {
                do {
                    guard let result = try GuestWireCodec.decodeOne(
                        from: buffer, decoder: decoder) else { break }
                    buffer.removeSubrange(buffer.startIndex..<(buffer.startIndex + result.bytesConsumed))
                    if buffer.isEmpty { buffer = Data() }
                    handleEnvelope(result.envelope)
                } catch {
                    log(.error, "decode failure: \(error.localizedDescription)")
                    return
                }
            }
        }
    }

    private func handleEnvelope(_ env: GuestEnvelope) {
        guard case .command(let cmd) = env.payload else {
            log(.warn, "ignoring non-command envelope")
            return
        }
        switch cmd {
        case .ping:
            send(.acknowledge(commandID: env.id))
        case .handshake(let hostVersion):
            guard hostVersion == GuestProtocolVersion.current else {
                send(.agentError(message: "Protocol version mismatch — host=\(hostVersion) guest=\(GuestProtocolVersion.current)"))
                return
            }
            handshakeComplete = true
            send(.agentReady(
                guestVersion: GuestProtocolVersion.current,
                agentBuild: "privacycommand-guest 0.3.0",
                hostName: ProcessInfo.processInfo.hostName,
                macOSVersion: ProcessInfo.processInfo.operatingSystemVersionString))
        case .launchAndMonitor(let path):
            guard handshakeComplete else {
                send(.agentError(message: "Handshake required before issuing commands"))
                return
            }
            send(.acknowledge(commandID: env.id))
            // Replace any previous run, then launch + monitor the target
            // using the same Core monitors the host uses (see
            // GuestMonitorSession). Live-probe monitoring is included, so
            // no separate start is required.
            let previous = monitorSession
            let session = GuestMonitorSession(bundlePath: path) { [weak self] obs in
                self?.send(obs)
            }
            monitorSession = session
            monitoring = true
            Task {
                await previous?.stop()
                await session.start()
            }
        case .stopMonitoring:
            send(.acknowledge(commandID: env.id))
            let session = monitorSession
            monitorSession = nil
            monitoring = false
            Task { await session?.stop() }
            send(.logMessage(level: .info, message: "Monitoring stopped"))
        case .startLiveProbes:
            // Live probes are already part of a monitored run; nothing extra
            // to start. Ack for protocol completeness.
            send(.acknowledge(commandID: env.id))
        case .stopLiveProbes:
            send(.acknowledge(commandID: env.id))
        case .decompileBundle(let path, let scopeKind, let cap):
            guard handshakeComplete else {
                send(.agentError(message: "Handshake required before issuing commands"))
                return
            }
            send(.acknowledge(commandID: env.id))
            Task { await self.runDecompile(path: path, scopeKind: scopeKind, cap: cap) }
        case .shutdown:
            guard handshakeComplete else {
                send(.agentError(message: "Handshake required before issuing commands"))
                return
            }
            send(.acknowledge(commandID: env.id))
            log(.info, "shutdown requested; exiting")
            exit(0)
        }
    }

    // MARK: - Decompilation (offloaded from the host)

    /// Run a whole-app decompilation inside the guest and stream the classes
    /// back one per observation, then a completion. Reuses the same
    /// `GhidraProgramDump` the host uses locally, so the guest VM image just
    /// needs a Ghidra install (see docs/GUEST_AGENT.md).
    private func runDecompile(path: String, scopeKind: String, cap: Int) async {
        guard GhidraProgramDump.isAvailable() else {
            send(.decompileFailed(
                message: GhidraProgramDump.DumpError.ghidraNotInstalled.errorDescription
                    ?? "Ghidra isn't installed in the guest VM."))
            return
        }
        let scope = DecompileScope(
            kind: DecompileScope.Kind(rawValue: scopeKind) ?? .namedClasses, cap: cap)
        do {
            let index = try await GhidraProgramDump().dump(
                binary: URL(fileURLWithPath: path), scope: scope)
            // One envelope per class keeps every frame well under the 16 MB
            // wire ceiling; the host reassembles them into a DecompilationIndex.
            for cls in index.classes {
                if let data = try? encoder.encode(cls),
                   let json = String(data: data, encoding: .utf8) {
                    send(.decompiledClass(json: json))
                }
            }
            send(.decompileComplete(truncated: index.truncated,
                                    functionCount: index.functionCount))
        } catch {
            let message = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
            send(.decompileFailed(message: message))
        }
    }

    // MARK: - Sending

    private func send(_ obs: GuestObservation) {
        let env = GuestEnvelope(payload: .observation(obs))
        do {
            let data = try GuestWireCodec.encode(env, encoder: encoder)
            writeQueue.async { [weak self] in
                guard let self else { return }
                self.clientLock.lock()
                let fd = self.clientSocket
                self.clientLock.unlock()
                guard fd >= 0 else { return }
                data.withUnsafeBytes { raw in
                    guard let base = raw.baseAddress else { return }
                    var written = 0
                    while written < raw.count {
                        let rc = write(fd, base.advanced(by: written), raw.count - written)
                        if rc <= 0 {
                            if rc < 0 && errno == EINTR { continue }
                            break
                        }
                        written += rc
                    }
                }
            }
        } catch {
            log(.error, "encode failure: \(error)")
        }
    }

    // MARK: - Logging

    private func log(_ level: LogLevel, _ message: String) {
        let line = "[\(level.rawValue)] \(message)\n"
        FileHandle.standardError.write(line.data(using: .utf8) ?? Data())
        // If we're connected, mirror the message to the host so it
        // shows up in the live event stream alongside its own logs.
        if level != .debug {
            send(.logMessage(level: level, message: message))
        }
    }
}
