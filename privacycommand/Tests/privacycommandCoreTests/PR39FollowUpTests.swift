import Darwin
import Foundation
import XCTest
@testable import privacycommandCore

final class PR39FollowUpTests: XCTestCase {

    private func le32(_ v: UInt32) -> Data {
        var x = v.littleEndian
        return Data(bytes: &x, count: 4)
    }

    private func be32(_ v: UInt32) -> Data {
        var x = v.bigEndian
        return Data(bytes: &x, count: 4)
    }

    /// Build a minimal thin 64-bit Mach-O with LC_SYMTAB and optional LC_DYSYMTAB.
    private func makeThinMachO64(
        symbols: [(name: String, nType: UInt8)],
        dysymtab: (nlocal: UInt32, nextdef: UInt32, iundef: UInt32, nundef: UInt32)? = nil,
        overrideStrOff: UInt32? = nil,
        overrideStrSize: UInt32? = nil
    ) -> Data {
        var strTab = Data([0])
        var strOffsets: [UInt32] = []
        for sym in symbols {
            strOffsets.append(UInt32(strTab.count))
            strTab.append(Data(sym.name.utf8))
            strTab.append(0)
        }

        let ncmds: UInt32 = dysymtab == nil ? 1 : 2
        let sizeofcmds: UInt32 = 24 + (dysymtab == nil ? 0 : 80)
        let symOff: UInt32 = 32 + sizeofcmds
        let strOff: UInt32 = overrideStrOff ?? (symOff + UInt32(symbols.count) * 16)
        let strSize: UInt32 = overrideStrSize ?? UInt32(strTab.count)

        var bin = Data()
        bin.append(le32(0xFEEDFACF))     // MH_MAGIC_64
        bin.append(le32(0x0100_000C))    // CPU_TYPE_ARM64
        bin.append(le32(0))              // subtype
        bin.append(le32(2))              // MH_EXECUTE
        bin.append(le32(ncmds))
        bin.append(le32(sizeofcmds))
        bin.append(le32(0))              // flags
        bin.append(le32(0))              // reserved

        // LC_SYMTAB (24 bytes)
        bin.append(le32(0x2))
        bin.append(le32(24))
        bin.append(le32(symOff))
        bin.append(le32(UInt32(symbols.count)))
        bin.append(le32(strOff))
        bin.append(le32(strSize))

        if let dy = dysymtab {
            bin.append(le32(0xB))        // LC_DYSYMTAB
            bin.append(le32(80))
            bin.append(le32(0))          // ilocalsym
            bin.append(le32(dy.nlocal))  // nlocalsym
            bin.append(le32(dy.nlocal))  // iextdefsym
            bin.append(le32(dy.nextdef)) // nextdefsym
            bin.append(le32(dy.iundef))  // iundefsym
            bin.append(le32(dy.nundef))  // nundefsym
            bin.append(Data(count: 80 - 32))
        }

        for (idx, sym) in symbols.enumerated() {
            bin.append(le32(strOffsets[idx]))
            bin.append(Data([sym.nType, 0, 0, 0]))
            bin.append(Data(count: 8))   // n_value
        }
        if overrideStrOff == nil {
            bin.append(strTab)
        }
        return bin
    }

    // MARK: - 1. Mach-O fat slice bounds & LC_DYSYMTAB fallback / large-symtab seek

    func testMachOInspectorFatSliceBoundsPreventCrossSliceSymbolLeak() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("pc-fat-bounds-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        // Slice 1 sits at [4096, 4096 + 512). Its LC_SYMTAB sets stroff = 4096,
        // which reaches file offset 8192 (the start of Slice 2) if sliceSize isn't enforced.
        let slice1Offset: UInt32 = 4096
        let slice1Size: UInt32 = 512
        let slice2Offset: UInt32 = 8192

        var slice1 = makeThinMachO64(
            symbols: [("_unused", 0x01)],
            overrideStrOff: slice2Offset - slice1Offset,
            overrideStrSize: 64
        )
        XCTAssertLessThanOrEqual(slice1.count, Int(slice1Size))
        slice1.append(Data(count: Int(slice1Size) - slice1.count))

        // Slice 2 starts with raw string data "\0_leaked_from_neighbor_slice\0" at offset 0
        // (not a valid Mach-O header, so Slice 2 itself yields no symbols; any hit must be a leak).
        var slice2 = Data("\0_leaked_from_neighbor_slice\0".utf8)
        slice2.append(Data(count: 512 - slice2.count))

        var fat = Data()
        fat.append(be32(0xCAFEBABE))     // FAT_MAGIC
        fat.append(be32(2))              // nfat_arch = 2
        // arch[0]
        fat.append(be32(0x0100_000C))    // arm64
        fat.append(be32(0))
        fat.append(be32(slice1Offset))
        fat.append(be32(slice1Size))
        fat.append(be32(12))
        // arch[1]
        fat.append(be32(0x0100_0007))    // x86_64
        fat.append(be32(3))
        fat.append(be32(slice2Offset))
        fat.append(be32(UInt32(slice2.count)))
        fat.append(be32(12))

        fat.append(Data(count: Int(slice1Offset) - fat.count))
        fat.append(slice1)
        fat.append(Data(count: Int(slice2Offset) - fat.count))
        fat.append(slice2)

        let leakURL = dir.appendingPathComponent("cross-slice-leak")
        try fat.write(to: leakURL)

        let leaked = MachOInspector.importedSymbols(of: leakURL)
        XCTAssertFalse(
            leaked.contains("_leaked_from_neighbor_slice"),
            "Slice 1 must not read string tables beyond its declared fat slice size"
        )

        // Control: a valid 2-slice universal binary with in-bounds symbols in both slices yields both.
        let validSlice1 = makeThinMachO64(symbols: [("_legit_arm64_sym", 0x01)])
        let validSlice2 = makeThinMachO64(symbols: [("_legit_x86_64_sym", 0x01)])
        var goodFat = Data()
        goodFat.append(be32(0xCAFEBABE))
        goodFat.append(be32(2))
        goodFat.append(be32(0x0100_000C)); goodFat.append(be32(0))
        goodFat.append(be32(slice1Offset)); goodFat.append(be32(UInt32(validSlice1.count))); goodFat.append(be32(12))
        goodFat.append(be32(0x0100_0007)); goodFat.append(be32(3))
        goodFat.append(be32(slice2Offset)); goodFat.append(be32(UInt32(validSlice2.count))); goodFat.append(be32(12))
        goodFat.append(Data(count: Int(slice1Offset) - goodFat.count))
        goodFat.append(validSlice1)
        goodFat.append(Data(count: Int(slice2Offset) - goodFat.count))
        goodFat.append(validSlice2)

        let goodURL = dir.appendingPathComponent("valid-universal")
        try goodFat.write(to: goodURL)
        let goodImports = Set(MachOInspector.importedSymbols(of: goodURL))
        XCTAssertEqual(goodImports, ["_legit_arm64_sym", "_legit_x86_64_sym"])
    }

    func testMachOInspectorMalformedDysymtabZeroFallsBackToFullScan() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("pc-dysymtab-zero-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        // Crafted LC_DYSYMTAB claims nundefsym = 0 while symtab holds an undefined external.
        let zeroData = makeThinMachO64(
            symbols: [("_local_fn", 0x0e), ("_hidden_when_dysymtab_zero", 0x01)],
            dysymtab: (nlocal: 2, nextdef: 0, iundef: 2, nundef: 0)
        )
        let zeroURL = dir.appendingPathComponent("dysymtab-zero")
        try zeroData.write(to: zeroURL)
        XCTAssertEqual(
            MachOInspector.importedSymbols(of: zeroURL),
            ["_hidden_when_dysymtab_zero"],
            "nundefsym == 0 must not hide undefined externals present in the symbol table"
        )

        // Mismatched partition counts (nlocal + nextdef + nundef != nsyms) must also fall back.
        let badPartData = makeThinMachO64(
            symbols: [("_local_fn", 0x0e), ("_hidden_bad_partition", 0x01)],
            dysymtab: (nlocal: 0, nextdef: 0, iundef: 0, nundef: 1)
        )
        let badPartURL = dir.appendingPathComponent("dysymtab-bad-partition")
        try badPartData.write(to: badPartURL)
        XCTAssertEqual(
            MachOInspector.importedSymbols(of: badPartURL),
            ["_hidden_bad_partition"]
        )
    }

    func testMachOInspectorLargeSparseSymtabUsesDysymtabPast32MiB() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("pc-sparse-symtab-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        // 2,200,000 * 16 = 35,200,000 bytes (> 32 MiB full-scan cap).
        // Undefined external sits at the final slot (index 2,199,999), strictly past 32 MiB.
        // Removing the LC_DYSYMTAB seek would fail this test.
        let nsyms: UInt32 = 2_200_000
        let iundef: UInt32 = nsyms - 1
        let sizeofcmds: UInt32 = 24 + 80
        let symOff: UInt32 = 32 + sizeofcmds
        let strOff: UInt32 = symOff + nsyms * 16
        let strTab = Data("\0_import_past_32mib_cap\0".utf8)

        var header = Data()
        header.append(le32(0xFEEDFACF))  // MH_MAGIC_64
        header.append(le32(0x0100_000C)) // arm64
        header.append(le32(0))
        header.append(le32(2))           // MH_EXECUTE
        header.append(le32(2))           // ncmds
        header.append(le32(sizeofcmds))
        header.append(le32(0))
        header.append(le32(0))
        // LC_SYMTAB
        header.append(le32(0x2))
        header.append(le32(24))
        header.append(le32(symOff))
        header.append(le32(nsyms))
        header.append(le32(strOff))
        header.append(le32(UInt32(strTab.count)))
        // LC_DYSYMTAB
        header.append(le32(0xB))
        header.append(le32(80))
        header.append(le32(0))           // ilocalsym
        header.append(le32(iundef))      // nlocalsym
        header.append(le32(iundef))      // iextdefsym
        header.append(le32(0))           // nextdefsym
        header.append(le32(iundef))      // iundefsym
        header.append(le32(1))           // nundefsym
        header.append(Data(count: 80 - 32))

        let sparseURL = dir.appendingPathComponent("sparse-large-symtab")
        FileManager.default.createFile(atPath: sparseURL.path, contents: nil)
        let fh = try FileHandle(forWritingTo: sparseURL)
        defer { try? fh.close() }
        try fh.write(contentsOf: header)

        // Seek directly to nlist_64[iundef] past 32 MiB (APFS keeps the hole sparse).
        try fh.seek(toOffset: UInt64(symOff) + UInt64(iundef) * 16)
        var undefEntry = Data()
        undefEntry.append(le32(1))       // n_strx = 1 -> "_import_past_32mib_cap"
        undefEntry.append(Data([0x01, 0, 0, 0])) // N_UNDF | N_EXT
        undefEntry.append(Data(count: 8))
        try fh.write(contentsOf: undefEntry)
        try fh.write(contentsOf: strTab)

        XCTAssertEqual(
            MachOInspector.importedSymbols(of: sparseURL),
            ["_import_past_32mib_cap"],
            "LC_DYSYMTAB seek must locate undefined externals beyond the 32 MiB full-scan cap"
        )
    }

    // MARK: - 2. fs_usage parser decimal process names & tab delimiters

    func testFsUsageParserHandlesDecimalsInProcessNameAndTabDelimiters() throws {
        // Version number in process name ("App 2.0 Helper")
        let v2 = try XCTUnwrap(HelperSecurityLogic.parseFsUsageLine(
            "12:00:00.123456  open              F=4    /tmp/file  0.000012   App 2.0 Helper.12345"
        ))
        XCTAssertEqual(v2.path, "/tmp/file")
        XCTAssertEqual(v2.processName, "App 2.0 Helper")

        // Process name starting with a short decimal ("1.5 App")
        let leadDec = try XCTUnwrap(HelperSecurityLogic.parseFsUsageLine(
            "12:00:00.123456  open              F=4    /Users/u/Library/secret.db    0.000012   1.5 App.99"
        ))
        XCTAssertEqual(leadDec.path, "/Users/u/Library/secret.db")
        XCTAssertEqual(leadDec.processName, "1.5 App")

        // Same with wait flag "W"
        let leadDecWait = try XCTUnwrap(HelperSecurityLogic.parseFsUsageLine(
            "12:00:00.123456  open              F=4    /Users/u/Library/secret.db    0.000012 W 1.5 App.99"
        ))
        XCTAssertEqual(leadDecWait.path, "/Users/u/Library/secret.db")
        XCTAssertEqual(leadDecWait.processName, "1.5 App")

        // Adversarial 6-digit decimal inside process name preceded by genuine elapsed + W
        let decoy6 = try XCTUnwrap(HelperSecurityLogic.parseFsUsageLine(
            "12:00:00.123456  open              F=4    /Users/u/Library/secret.db    0.000012 W 0.123456 App.99"
        ))
        XCTAssertEqual(decoy6.path, "/Users/u/Library/secret.db")
        XCTAssertEqual(decoy6.processName, "0.123456 App")

        // Missing-elapsed row whose path contains a non-6-digit decimal ("1.234")
        let noElapsed = try XCTUnwrap(HelperSecurityLogic.parseFsUsageLine(
            "12:00:00  open  /tmp/report 1.234 final  MyApp.123"
        ))
        XCTAssertEqual(noElapsed.path, "/tmp/report 1.234 final")
        XCTAssertEqual(noElapsed.processName, "MyApp")

        // Tab-delimited row before absolute path
        let tabbed = try XCTUnwrap(HelperSecurityLogic.parseFsUsageLine(
            "12:00:00.000001\topen\tF=4\t/tmp/tabbed file.txt\t0.000012\tW\tGoogle Chrome He.555"
        ))
        XCTAssertEqual(tabbed.path, "/tmp/tabbed file.txt")
        XCTAssertEqual(tabbed.processName, "Google Chrome He")
    }

    // MARK: - 3. Per-owner kill-switch table (union, atomic failed replace, scoped removal)

    func testKillSwitchOwnerTableMultiOwnerUnionFailedReplaceAndScopedRemoval() {
        var table = HelperSecurityLogic.KillSwitchOwnerTable()
        let ownerA = UUID()
        let ownerB = UUID()
        let ownerC = UUID()

        XCTAssertTrue(table.isEmpty)
        XCTAssertEqual(table.activeAddresses, [])

        // Owner A installs {1.1.1.1, 8.8.8.8}
        let proposedA = table.proposedUnion(installing: ["8.8.8.8", "1.1.1.1"], for: ownerA)
        XCTAssertEqual(proposedA, ["1.1.1.1", "8.8.8.8"])
        table.commitInstall(["8.8.8.8", "1.1.1.1"], for: ownerA)
        XCTAssertEqual(table.activeAddresses, ["1.1.1.1", "8.8.8.8"])
        XCTAssertEqual(table.ownerCount, 1)

        // Owner B proposes {2.2.2.2} -> union includes both A and B,
        // and if pfctl -T replace fails (no commit), A's active block stays completely untouched.
        let proposedB = table.proposedUnion(installing: ["2.2.2.2"], for: ownerB)
        XCTAssertEqual(proposedB, ["1.1.1.1", "2.2.2.2", "8.8.8.8"])
        XCTAssertEqual(table.activeAddresses, ["1.1.1.1", "8.8.8.8"])
        XCTAssertEqual(table.ownerCount, 1)

        // Owner B succeeds and commits.
        table.commitInstall(["2.2.2.2"], for: ownerB)
        XCTAssertEqual(table.activeAddresses, ["1.1.1.1", "2.2.2.2", "8.8.8.8"])
        XCTAssertEqual(table.ownerCount, 2)

        // Owner B disconnects or calls removeNetworkKillSwitch -> only B's addresses drop;
        // A's addresses remain active.
        let remB = table.proposedRemoval(of: ownerB)
        XCTAssertTrue(remB.wasOwner)
        XCTAssertEqual(remB.remaining, ["1.1.1.1", "8.8.8.8"])
        table.commitRemoval(of: ownerB)
        XCTAssertEqual(table.activeAddresses, ["1.1.1.1", "8.8.8.8"])
        XCTAssertEqual(table.ownerCount, 1)

        // Unknown owner C removal is a no-op.
        let remC = table.proposedRemoval(of: ownerC)
        XCTAssertFalse(remC.wasOwner)
        XCTAssertEqual(remC.remaining, ["1.1.1.1", "8.8.8.8"])

        // Owner A removes -> table becomes empty, signaling full pf anchor teardown.
        let remA = table.proposedRemoval(of: ownerA)
        XCTAssertTrue(remA.wasOwner)
        XCTAssertTrue(remA.remaining.isEmpty)
        table.commitRemoval(of: ownerA)
        XCTAssertTrue(table.isEmpty)
        XCTAssertEqual(table.activeAddresses, [])
    }

    // MARK: - 4. UpgradeScanCache true LRU mtime refresh on cache hit

    func testUpgradeScanCacheLRURefreshPreservesFrequentlyHitEntry() throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent("pc-lru-\(UUID().uuidString)")
        let probeDir = root.appendingPathComponent("probe", isDirectory: true)
        let cacheDir = root.appendingPathComponent("cache", isDirectory: true)
        try fm.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: root) }

        func makeBin(_ name: String, host: String) throws -> URL {
            let url = root.appendingPathComponent(name)
            let body = "https://\(host)/v1\0" + String(repeating: "z", count: 64) + "\(name)\0"
            try Data(body.utf8).write(to: url)
            return url
        }

        let binA = try makeBin("bin-a", host: "alpha-lru.example.org")
        let binB = try makeBin("bin-b", host: "beta-lru.example.org")
        let binC = try makeBin("bin-c", host: "gamma-lru.example.org")

        // Measure the on-disk size of one cache entry so our budget fits exactly 2 entries.
        let probeCache = try XCTUnwrap(UpgradeScanCache(directory: probeDir, revision: "lru-test"))
        var probeBudget = ExecutableIdentity.maxFileSize
        _ = BinaryStringScanner.scan(
            executable: binA, symbols: [], maxBytes: 4096, timeoutSeconds: nil,
            remainingIdentityBytes: &probeBudget, identifyWithoutHits: true, upgradeCache: probeCache
        )
        let probeFiles = try fm.contentsOfDirectory(at: probeDir, includingPropertiesForKeys: [.fileSizeKey])
            .filter { $0.pathExtension == "scan" }
        let singleSize = try XCTUnwrap(probeFiles.first.flatMap { try $0.resourceValues(forKeys: [.fileSizeKey]).fileSize })
        let twoEntryCap = singleSize * 2 + 128

        var hits: [URL] = []
        let cache = try XCTUnwrap(UpgradeScanCache(
            directory: cacheDir,
            revision: "lru-test",
            allowRead: true,
            maxTotalBytes: twoEntryCap
        ) { hits.append($0) })

        // Save A then B.
        var budget = ExecutableIdentity.maxFileSize
        _ = BinaryStringScanner.scan(
            executable: binA, symbols: [], maxBytes: 4096, timeoutSeconds: nil,
            remainingIdentityBytes: &budget, identifyWithoutHits: true, upgradeCache: cache
        )
        let filesAfterA = Set(try fm.contentsOfDirectory(at: cacheDir, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "scan" })
        XCTAssertEqual(filesAfterA.count, 1)
        let slotA = try XCTUnwrap(filesAfterA.first)

        _ = BinaryStringScanner.scan(
            executable: binB, symbols: [], maxBytes: 4096, timeoutSeconds: nil,
            remainingIdentityBytes: &budget, identifyWithoutHits: true, upgradeCache: cache
        )
        let filesAfterB = Set(try fm.contentsOfDirectory(at: cacheDir, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "scan" })
        XCTAssertEqual(filesAfterB.count, 2, "Test requires distinct 3-hex-char slots for A and B")
        let slotB = try XCTUnwrap(filesAfterB.subtracting(filesAfterA).first)

        // Backdate A further in the past than B (A = now - 120s, B = now - 60s).
        let now = Date()
        try fm.setAttributes([.modificationDate: now.addingTimeInterval(-120)], ofItemAtPath: slotA.path)
        try fm.setAttributes([.modificationDate: now.addingTimeInterval(-60)], ofItemAtPath: slotB.path)

        // Hit A: futimens(fd, nil) must refresh A's mtime to ~now (newer than B).
        _ = BinaryStringScanner.scan(
            executable: binA, symbols: [], maxBytes: 4096, timeoutSeconds: nil,
            remainingIdentityBytes: &budget, identifyWithoutHits: true, upgradeCache: cache
        )
        XCTAssertEqual(hits, [binA], "Expected cache hit on binA")

        // Now save C, exceeding twoEntryCap and triggering eviction.
        // Without LRU refresh, A would be evicted; with LRU refresh, B must be evicted instead.
        _ = BinaryStringScanner.scan(
            executable: binC, symbols: [], maxBytes: 4096, timeoutSeconds: nil,
            remainingIdentityBytes: &budget, identifyWithoutHits: true, upgradeCache: cache
        )

        XCTAssertTrue(fm.fileExists(atPath: slotA.path), "Recently hit slot A must survive LRU eviction")
        XCTAssertFalse(fm.fileExists(atPath: slotB.path), "Least-recently-used slot B must be evicted")
    }

    // MARK: - 5. FetchCleanupRegistry closing flag & process-group termination

    func testFetchCleanupRegistryClosingFlagKillsLateRegistrationsAndProcessGroups() throws {
        // A. Late process registration after cleanupAllSynchronously() is terminated immediately.
        let closingRegistry = FetchCleanupRegistry()
        closingRegistry.cleanupAllSynchronously()

        let lateProc = Process()
        lateProc.executableURL = URL(fileURLWithPath: "/bin/sleep")
        lateProc.arguments = ["30"]
        let lateExited = DispatchSemaphore(value: 0)
        lateProc.terminationHandler = { _ in lateExited.signal() }
        try lateProc.run()

        closingRegistry.registerProcess(lateProc.processIdentifier)
        XCTAssertEqual(
            lateExited.wait(timeout: .now() + 2.0), .success,
            "Process registered after shutdown started must be terminated immediately"
        )
        XCTAssertFalse(lateProc.isRunning)

        // B. Late temp directory registration after shutdown is removed immediately.
        let lateDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("pc-late-dir-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: lateDir, withIntermediateDirectories: true)
        closingRegistry.registerTempDirectory(lateDir)
        XCTAssertFalse(
            FileManager.default.fileExists(atPath: lateDir.path),
            "Temp directory registered after shutdown started must be deleted immediately"
        )

        // C. Process-group termination reaps grandchildren (e.g. curl under brew).
        let groupRegistry = FetchCleanupRegistry()
        let outPipe = Pipe()
        let parent = Process()
        parent.executableURL = URL(fileURLWithPath: "/bin/sh")
        parent.arguments = ["-c", "sleep 30 & echo $!; wait"]
        parent.standardOutput = outPipe
        let parentExited = DispatchSemaphore(value: 0)
        parent.terminationHandler = { _ in parentExited.signal() }
        try parent.run()

        // Read the grandchild PID emitted by the shell (one line).
        var pidBytes = Data()
        let deadline = Date().addingTimeInterval(2.0)
        while Date() < deadline {
            let chunk = outPipe.fileHandleForReading.availableData
            if chunk.isEmpty { break }
            pidBytes.append(chunk)
            if pidBytes.contains(0x0A) { break }
        }
        let grandchildPIDStr = String(decoding: pidBytes, as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let grandchildPID = try XCTUnwrap(pid_t(grandchildPIDStr), "Expected grandchild PID from shell")
        XCTAssertGreaterThan(grandchildPID, 0)

        groupRegistry.registerProcess(parent.processIdentifier)
        groupRegistry.cleanupAllSynchronously()

        XCTAssertEqual(parentExited.wait(timeout: .now() + 2.0), .success)
        // Give the kernel a brief moment to finish reaping the grandchild in the group.
        var grandchildGone = false
        for _ in 0..<20 {
            if Darwin.kill(grandchildPID, 0) != 0 && errno == ESRCH {
                grandchildGone = true
                break
            }
            usleep(50_000)
        }
        if !grandchildGone {
            _ = Darwin.kill(grandchildPID, SIGKILL)
        }
        XCTAssertTrue(grandchildGone, "Process-group cleanup must terminate grandchildren as well as the direct child")
    }
}
