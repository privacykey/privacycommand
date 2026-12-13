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

    private func be64(_ v: UInt64) -> Data {
        var x = v.bigEndian
        return Data(bytes: &x, count: 8)
    }

    /// Read one newline-terminated line from `handle` asynchronously without
    /// blocking the test thread past `timeout`.
    private func readLineBounded(from handle: FileHandle, timeout: TimeInterval = 3.0) -> String? {
        final class Box: @unchecked Sendable {
            let lock = NSLock()
            var data = Data()
        }
        let box = Box()
        let sem = DispatchSemaphore(value: 0)
        let q = DispatchQueue(label: "privacycommand.test.readline")
        q.async {
            while true {
                let chunk = handle.availableData
                if chunk.isEmpty { break }
                let done = box.lock.withLock { () -> Bool in
                    box.data.append(chunk)
                    return box.data.contains(0x0A)
                }
                if done { break }
            }
            sem.signal()
        }
        if sem.wait(timeout: .now() + timeout) == .timedOut {
            try? handle.close()
            return nil
        }
        let raw = box.lock.withLock { box.data }
        return String(decoding: raw, as: UTF8.self)
            .split(whereSeparator: \.isNewline)
            .first
            .map(String.init)
    }

    private func waitForProcessExit(pid: pid_t, timeout: TimeInterval = 3.0) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if Darwin.kill(pid, 0) != 0 && errno == ESRCH {
                return true
            }
            usleep(25_000)
        }
        return Darwin.kill(pid, 0) != 0 && errno == ESRCH
    }

    /// Build a minimal thin 64-bit Mach-O with LC_SYMTAB and optional LC_DYSYMTAB.
    private func makeThinMachO64(
        symbols: [(name: String, nType: UInt8)],
        dysymtab: (ilocal: UInt32, nlocal: UInt32, iextdef: UInt32, nextdef: UInt32, iundef: UInt32, nundef: UInt32)? = nil,
        overrideStrOff: UInt32? = nil,
        overrideStrSize: UInt32? = nil,
        overrideSizeOfCmds: UInt32? = nil,
        rpath: String? = nil,
        terminateStrings: Bool = true
    ) -> Data {
        var strTab = Data([0])
        var strOffsets: [UInt32] = []
        for sym in symbols {
            strOffsets.append(UInt32(strTab.count))
            strTab.append(Data(sym.name.utf8))
            if terminateStrings {
                strTab.append(0)
            }
        }

        var rpathCmd = Data()
        if let rpath {
            let pathBytes = Data((rpath + "\0").utf8)
            let rawSize = 12 + pathBytes.count
            let alignedSize = (rawSize + 7) & ~7
            rpathCmd.append(le32(0x8000_001C)) // LC_RPATH
            rpathCmd.append(le32(UInt32(alignedSize)))
            rpathCmd.append(le32(12))
            rpathCmd.append(pathBytes)
            rpathCmd.append(Data(count: alignedSize - rawSize))
        }

        let ncmds: UInt32 = 1 + (dysymtab == nil ? 0 : 1) + (rpath == nil ? 0 : 1)
        let actualSizeOfCmds: UInt32 = 24 + (dysymtab == nil ? 0 : 80) + UInt32(rpathCmd.count)
        let symOff: UInt32 = 32 + actualSizeOfCmds
        let strOff: UInt32 = overrideStrOff ?? (symOff + UInt32(symbols.count) * 16)
        let strSize: UInt32 = overrideStrSize ?? UInt32(strTab.count)

        var bin = Data()
        bin.append(le32(0xFEEDFACF))     // MH_MAGIC_64
        bin.append(le32(0x0100_000C))    // CPU_TYPE_ARM64
        bin.append(le32(0))              // subtype
        bin.append(le32(2))              // MH_EXECUTE
        bin.append(le32(ncmds))
        bin.append(le32(overrideSizeOfCmds ?? actualSizeOfCmds))
        bin.append(le32(0))              // flags
        bin.append(le32(0))              // reserved

        // Optional LC_RPATH placed AFTER LC_SYMTAB when testing sizeofcmds truncation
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
            bin.append(le32(dy.ilocal))
            bin.append(le32(dy.nlocal))
            bin.append(le32(dy.iextdef))
            bin.append(le32(dy.nextdef))
            bin.append(le32(dy.iundef))
            bin.append(le32(dy.nundef))
            bin.append(Data(count: 80 - 32))
        }

        bin.append(rpathCmd)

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

    // MARK: - 1. Mach-O fat32/fat64 slice bounds, sizeofcmds, overlap, unterminated strtab & dysymtab

    func testMachOInspectorFat32AndFat64BoundsAndOverlapPrevention() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("pc-fat-bounds-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let slice1Offset: UInt32 = 4096
        let slice1Size: UInt32 = 512
        let slice2Offset: UInt32 = 8192

        // 1a. Fat32 cross-slice stroff leak blocked AND strsize overrun clamped to slice1 end.
        var slice1 = makeThinMachO64(
            symbols: [("_unused", 0x01)],
            overrideStrOff: slice2Offset - slice1Offset,
            overrideStrSize: 64
        )
        slice1.append(Data(count: Int(slice1Size) - slice1.count))
        var slice2Raw = Data("\0_leaked_from_neighbor_slice\0".utf8)
        slice2Raw.append(Data(count: 512 - slice2Raw.count))

        var fat = Data()
        fat.append(be32(0xCAFEBABE))
        fat.append(be32(2))
        fat.append(be32(0x0100_000C)); fat.append(be32(0))
        fat.append(be32(slice1Offset)); fat.append(be32(slice1Size)); fat.append(be32(12))
        fat.append(be32(0x0100_0007)); fat.append(be32(3))
        fat.append(be32(slice2Offset)); fat.append(be32(UInt32(slice2Raw.count))); fat.append(be32(12))
        fat.append(Data(count: Int(slice1Offset) - fat.count))
        fat.append(slice1)
        fat.append(Data(count: Int(slice2Offset) - fat.count))
        fat.append(slice2Raw)

        let leakURL = dir.appendingPathComponent("cross-slice-leak")
        try fat.write(to: leakURL)
        XCTAssertFalse(MachOInspector.importedSymbols(of: leakURL).contains("_leaked_from_neighbor_slice"))

        // 1b. Fat32 strsize overrun: stroff is inside slice1 (near end), strsize extends into slice2.
        var overrunSlice1 = makeThinMachO64(
            symbols: [("_in_slice1", 0x01)],
            overrideStrOff: 256,
            overrideStrSize: 8192 // claims string table extends past slice1Size into slice2!
        )
        // Patch nlist[0].n_strx to point past slice1Size into slice2 (offset = (8192 - 4096) - 256 + 1 = 3841)
        let nlistStart = 32 + 24
        var leakStrx = UInt32(3841).littleEndian
        overrunSlice1.replaceSubrange(nlistStart..<(nlistStart + 4), with: Data(bytes: &leakStrx, count: 4))
        overrunSlice1.append(Data(count: Int(slice1Size) - overrunSlice1.count))

        var overrunFat = Data()
        overrunFat.append(be32(0xCAFEBABE))
        overrunFat.append(be32(2))
        overrunFat.append(be32(0x0100_000C)); overrunFat.append(be32(0))
        overrunFat.append(be32(slice1Offset)); overrunFat.append(be32(slice1Size)); overrunFat.append(be32(12))
        overrunFat.append(be32(0x0100_0007)); overrunFat.append(be32(3))
        overrunFat.append(be32(slice2Offset)); overrunFat.append(be32(UInt32(slice2Raw.count))); overrunFat.append(be32(12))
        overrunFat.append(Data(count: Int(slice1Offset) - overrunFat.count))
        overrunFat.append(overrunSlice1)
        overrunFat.append(Data(count: Int(slice2Offset) - overrunFat.count))
        overrunFat.append(slice2Raw)

        let overrunURL = dir.appendingPathComponent("strsize-overrun")
        try overrunFat.write(to: overrunURL)
        XCTAssertFalse(
            MachOInspector.importedSymbols(of: overrunURL).contains("_leaked_from_neighbor_slice"),
            "String table read must clamp to sliceEnd rather than reading into a neighboring slice"
        )

        // 1c. Fat64 (FAT_MAGIC_64 = 0xCAFEBABF) slice size enforcement & valid multi-slice parsing.
        let validSlice1 = makeThinMachO64(symbols: [("_fat64_arm64_sym", 0x01)])
        let validSlice2 = makeThinMachO64(symbols: [("_fat64_x86_64_sym", 0x01)])
        var fat64 = Data()
        fat64.append(be32(0xCAFEBABF))   // FAT_MAGIC_64
        fat64.append(be32(2))
        // fat_arch_64[0]: cputype(4) cpusubtype(4) offset(8) size(8) align(4) reserved(4)
        fat64.append(be32(0x0100_000C)); fat64.append(be32(0))
        fat64.append(be64(UInt64(slice1Offset))); fat64.append(be64(UInt64(validSlice1.count)))
        fat64.append(be32(12)); fat64.append(be32(0))
        // fat_arch_64[1]
        fat64.append(be32(0x0100_0007)); fat64.append(be32(3))
        fat64.append(be64(UInt64(slice2Offset))); fat64.append(be64(UInt64(validSlice2.count)))
        fat64.append(be32(12)); fat64.append(be32(0))
        fat64.append(Data(count: Int(slice1Offset) - fat64.count))
        fat64.append(validSlice1)
        fat64.append(Data(count: Int(slice2Offset) - fat64.count))
        fat64.append(validSlice2)

        let fat64URL = dir.appendingPathComponent("valid-fat64")
        try fat64.write(to: fat64URL)
        XCTAssertEqual(
            Set(MachOInspector.importedSymbols(of: fat64URL)),
            ["_fat64_arm64_sym", "_fat64_x86_64_sym"]
        )

        // 1d. Overlapping fat slices: slice 1 [4096, 8246) fits in file AND overlaps slice 2 [8192, ...).
        var overlapFat = Data()
        overlapFat.append(be32(0xCAFEBABE))
        overlapFat.append(be32(2))
        overlapFat.append(be32(0x0100_000C)); overlapFat.append(be32(0))
        overlapFat.append(be32(slice1Offset)); overlapFat.append(be32(4150)); overlapFat.append(be32(12)) // [4096, 8246)
        overlapFat.append(be32(0x0100_0007)); overlapFat.append(be32(3))
        overlapFat.append(be32(slice2Offset)); overlapFat.append(be32(UInt32(validSlice2.count))); overlapFat.append(be32(12)) // [8192, ...) overlaps!
        overlapFat.append(Data(count: Int(slice1Offset) - overlapFat.count))
        overlapFat.append(validSlice1)
        overlapFat.append(Data(count: Int(slice2Offset) - overlapFat.count))
        overlapFat.append(validSlice2)
        if overlapFat.count < Int(slice1Offset) + 4150 {
            overlapFat.append(Data(count: Int(slice1Offset) + 4150 - overlapFat.count))
        }

        let overlapURL = dir.appendingPathComponent("overlap-fat")
        try overlapFat.write(to: overlapURL)
        XCTAssertEqual(
            MachOInspector.importedSymbols(of: overlapURL),
            ["_fat64_arm64_sym"],
            "Overlapping fat arch slice must be rejected"
        )
    }

    func testMachOInspectorRespectsSizeOfCmdsAndRejectsUnterminatedStrings() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("pc-sizeofcmds-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        // 1. sizeofcmds = 0 hides LC_SYMTAB and LC_RPATH even though bytes follow header.
        let truncatedCmds = makeThinMachO64(
            symbols: [("_past_sizeofcmds", 0x01)],
            overrideSizeOfCmds: 0,
            rpath: "@loader_path/../Frameworks"
        )
        let truncURL = dir.appendingPathComponent("trunc-cmds")
        try truncatedCmds.write(to: truncURL)
        XCTAssertTrue(MachOInspector.importedSymbols(of: truncURL).isEmpty,
                      "importedSymbols must not walk past sizeofcmds")
        XCTAssertTrue(MachOInspector.loadCommands(of: truncURL).rpaths.isEmpty,
                      "loadCommands must not walk past sizeofcmds")

        // 2. Unterminated string table entry (no trailing NUL) is rejected cleanly.
        let unterminated = makeThinMachO64(
            symbols: [("_no_nul_terminator", 0x01)],
            terminateStrings: false
        )
        let untermURL = dir.appendingPathComponent("unterminated-strtab")
        try unterminated.write(to: untermURL)
        XCTAssertTrue(
            MachOInspector.importedSymbols(of: untermURL).isEmpty,
            "Unterminated strings at string-table end must not be accepted as valid symbols"
        )

        // 3. Adversarial 1 MiB NUL-free string table with 2000 undefined symbols completes in < 1s.
        let bigStrTab = Data(repeating: 0x41, count: 1024 * 1024) // no NUL bytes at all
        let nsyms: UInt32 = 2000
        let symOff: UInt32 = 32 + 24
        let strOff: UInt32 = symOff + nsyms * 16
        var dosBin = Data()
        dosBin.append(le32(0xFEEDFACF)); dosBin.append(le32(0x0100_000C))
        dosBin.append(le32(0)); dosBin.append(le32(2))
        dosBin.append(le32(1)); dosBin.append(le32(24))
        dosBin.append(le32(0)); dosBin.append(le32(0))
        dosBin.append(le32(0x2)); dosBin.append(le32(24))
        dosBin.append(le32(symOff)); dosBin.append(le32(nsyms))
        dosBin.append(le32(strOff)); dosBin.append(le32(UInt32(bigStrTab.count)))
        for idx in 0..<nsyms {
            dosBin.append(le32(idx))
            dosBin.append(Data([0x01, 0, 0, 0]))
            dosBin.append(Data(count: 8))
        }
        dosBin.append(bigStrTab)
        let dosURL = dir.appendingPathComponent("unterminated-dos")
        try dosBin.write(to: dosURL)

        let t0 = Date()
        let dosImports = MachOInspector.importedSymbols(of: dosURL)
        XCTAssertTrue(dosImports.isEmpty)
        XCTAssertLessThan(Date().timeIntervalSince(t0), 1.0,
                          "Unterminated string table must not trigger quadratic scan or OOM")
    }

    func testMachOInspectorLargeSparseSymtabHandlesValidAndMalformedDysymtabPast32MiB() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("pc-sparse-symtab-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        func buildLargeSparse(
            name: String,
            ilocal: UInt32, nlocal: UInt32,
            iextdef: UInt32, nextdef: UInt32,
            iundef: UInt32, nundef: UInt32,
            symbolName: String
        ) throws -> URL {
            let nsyms: UInt32 = 2_200_000 // 35.2 MiB > 32 MiB
            let lastIdx: UInt32 = nsyms - 1
            let sizeofcmds: UInt32 = 24 + 80
            let symOff: UInt32 = 32 + sizeofcmds
            let strOff: UInt32 = symOff + nsyms * 16
            let strTab = Data("\0\(symbolName)\0".utf8)

            var header = Data()
            header.append(le32(0xFEEDFACF)); header.append(le32(0x0100_000C))
            header.append(le32(0)); header.append(le32(2))
            header.append(le32(2)); header.append(le32(sizeofcmds))
            header.append(le32(0)); header.append(le32(0))
            // LC_SYMTAB
            header.append(le32(0x2)); header.append(le32(24))
            header.append(le32(symOff)); header.append(le32(nsyms))
            header.append(le32(strOff)); header.append(le32(UInt32(strTab.count)))
            // LC_DYSYMTAB
            header.append(le32(0xB)); header.append(le32(80))
            header.append(le32(ilocal)); header.append(le32(nlocal))
            header.append(le32(iextdef)); header.append(le32(nextdef))
            header.append(le32(iundef)); header.append(le32(nundef))
            header.append(Data(count: 80 - 32))

            let url = dir.appendingPathComponent(name)
            FileManager.default.createFile(atPath: url.path, contents: nil)
            let fh = try FileHandle(forWritingTo: url)
            defer { try? fh.close() }
            try fh.write(contentsOf: header)
            try fh.seek(toOffset: UInt64(symOff) + UInt64(lastIdx) * 16)
            var undefEntry = Data()
            undefEntry.append(le32(1))
            undefEntry.append(Data([0x01, 0, 0, 0]))
            undefEntry.append(Data(count: 8))
            try fh.write(contentsOf: undefEntry)
            try fh.write(contentsOf: strTab)
            return url
        }

        // Valid LC_DYSYMTAB past 32 MiB -> direct seek.
        let validURL = try buildLargeSparse(
            name: "sparse-valid-dysymtab",
            ilocal: 0, nlocal: 2_199_999,
            iextdef: 2_199_999, nextdef: 0,
            iundef: 2_199_999, nundef: 1,
            symbolName: "_import_past_32mib_cap"
        )
        XCTAssertEqual(MachOInspector.importedSymbols(of: validURL), ["_import_past_32mib_cap"])

        // Malformed LC_DYSYMTAB (nundef = 0) on >32 MiB table -> chunked fallback STILL finds it!
        let forgedZeroURL = try buildLargeSparse(
            name: "sparse-forged-zero",
            ilocal: 0, nlocal: 2_200_000,
            iextdef: 2_200_000, nextdef: 0,
            iundef: 2_200_000, nundef: 0,
            symbolName: "_forged_zero_past_32mib"
        )
        XCTAssertEqual(MachOInspector.importedSymbols(of: forgedZeroURL), ["_forged_zero_past_32mib"])

        // Malformed LC_DYSYMTAB (bad ilocalsym/iextdefsym pointing at empty slot 0) -> fallback finds real import!
        let badOffsetURL = try buildLargeSparse(
            name: "sparse-bad-offsets",
            ilocal: 5, nlocal: 1,
            iextdef: 9, nextdef: 0,
            iundef: 1, nundef: 2_199_999,
            symbolName: "_bad_offsets_past_32mib"
        )
        XCTAssertEqual(MachOInspector.importedSymbols(of: badOffsetURL), ["_bad_offsets_past_32mib"])
    }

    // MARK: - 2. fs_usage parser decimal filenames, decimal process names, tabs & known-comm anchoring

    func testFsUsageParserHandlesDecimalFilenamesDecimalProcessNamesAndTabs() throws {
        // Version number in process name ("App 2.0 Helper")
        let v2 = try XCTUnwrap(HelperSecurityLogic.parseFsUsageLine(
            "12:00:00.123456  open              F=4    /tmp/file  0.000012   App 2.0 Helper.12345"
        ))
        XCTAssertEqual(v2.path, "/tmp/file")
        XCTAssertEqual(v2.processName, "App 2.0 Helper")

        // Process name starting with short decimal ("1.5 App") with and without W
        let leadDec = try XCTUnwrap(HelperSecurityLogic.parseFsUsageLine(
            "12:00:00.123456  open              F=4    /Users/u/Library/secret.db    0.000012   1.5 App.99"
        ))
        XCTAssertEqual(leadDec.path, "/Users/u/Library/secret.db")
        XCTAssertEqual(leadDec.processName, "1.5 App")

        let leadDecWait = try XCTUnwrap(HelperSecurityLogic.parseFsUsageLine(
            "12:00:00.123456  open              F=4    /Users/u/Library/secret.db    0.000012 W 1.5 App.99"
        ))
        XCTAssertEqual(leadDecWait.path, "/Users/u/Library/secret.db")
        XCTAssertEqual(leadDecWait.processName, "1.5 App")

        // Regression check: filename ending in 6-digit decimal must NOT be truncated!
        let fileDec = try XCTUnwrap(HelperSecurityLogic.parseFsUsageLine(
            "12:00:00.123456  open              F=4    /Users/u/Documents/budget 0.000001    0.000012   Evil.123"
        ))
        XCTAssertEqual(fileDec.path, "/Users/u/Documents/budget 0.000001")
        XCTAssertEqual(fileDec.processName, "Evil")

        // Regression check: filename ending in `0.000001 W` before elapsed column must NOT be truncated!
        let fileDecW = try XCTUnwrap(HelperSecurityLogic.parseFsUsageLine(
            "12:00:00.123456  open              F=4    /Users/u/Documents/budget 0.000001 W    0.000012   Evil.123"
        ))
        XCTAssertEqual(fileDecW.path, "/Users/u/Documents/budget 0.000001 W")
        XCTAssertEqual(fileDecW.processName, "Evil")

        // Regression check: 6-digit decimal filename followed by real `<elapsed> W  My App.123`!
        let fileDecBeforeWait = try XCTUnwrap(HelperSecurityLogic.parseFsUsageLine(
            "12:00:00.123456 open F=4  /tmp/report 1.234567     0.000012 W  My App.123"
        ))
        XCTAssertEqual(fileDecBeforeWait.path, "/tmp/report 1.234567")
        XCTAssertEqual(fileDecBeforeWait.processName, "My App")

        // Adversarial 6-digit decimal at start of process name after `<elapsed> W `
        let decoy6 = try XCTUnwrap(HelperSecurityLogic.parseFsUsageLine(
            "12:00:00.123456  open              F=4    /Users/u/Library/secret.db    0.000012 W 0.123456 App.99"
        ))
        XCTAssertEqual(decoy6.path, "/Users/u/Library/secret.db")
        XCTAssertEqual(decoy6.processName, "0.123456 App")

        // Known process name anchoring (used by FsUsageRunner via proc_name(pid)) defeats
        // even double 6-digit decimals in process names without a W flag.
        let knownComm = try XCTUnwrap(HelperSecurityLogic.parseFsUsageLine(
            "12:00:00.123456  open  F=4  /Users/u/Documents/budget 0.000001    0.000012   0.123456 App.99",
            expectedProcessName: "0.123456 App"
        ))
        XCTAssertEqual(knownComm.path, "/Users/u/Documents/budget 0.000001")
        XCTAssertEqual(knownComm.processName, "0.123456 App")

        // Tab-delimited row before absolute path
        let tabbed = try XCTUnwrap(HelperSecurityLogic.parseFsUsageLine(
            "12:00:00.000001\topen\tF=4\t/tmp/tabbed file.txt\t0.000012\tW\tGoogle Chrome He.555"
        ))
        XCTAssertEqual(tabbed.path, "/tmp/tabbed file.txt")
        XCTAssertEqual(tabbed.processName, "Google Chrome He")
    }

    // MARK: - 3. KillSwitchStateMachine failure paths (mock pfctl runner)

    func testKillSwitchStateMachineFailureRecoveryDisconnectAndRestart() throws {
        var commands: [[String]] = []
        var failNextReplace = false
        var failNextTokenRelease = false
        var failNextRollback = false
        var rulesLoaded = true
        var rollbackCalls = 0
        var anchorWrites = 0

        var sm = HelperSecurityLogic.KillSwitchStateMachine(
            runCommand: { _, args in
                commands.append(args)
                if args.contains("-s") && args.contains("rules") {
                    return rulesLoaded
                        ? .init(status: 0, stdout: "block drop out quick from any to <killswitch_blocked>\n")
                        : .init(status: 0, stdout: "")
                }
                if args == ["-E"] {
                    return .init(status: 0, stderr: "Token : 12345678901234567890\n")
                }
                if args.first == "-X" {
                    if failNextTokenRelease {
                        failNextTokenRelease = false
                        return .init(status: 1, stderr: "pfctl: busy")
                    }
                    return .init(status: 0)
                }
                if args.contains("replace") {
                    if failNextReplace {
                        failNextReplace = false
                        return .init(status: 1, stderr: "pfctl: table error")
                    }
                    return .init(status: 0)
                }
                return .init(status: 0)
            },
            writeAnchorFile: { anchorWrites += 1 },
            ensurePfConfHook: {},
            rollbackPfConfHook: {
                rollbackCalls += 1
                if failNextRollback {
                    failNextRollback = false
                    throw NSError(domain: "test", code: 1, userInfo: [NSLocalizedDescriptionKey: "pf.conf busy"])
                }
            }
        )

        let ownerA = UUID()
        let ownerB = UUID()

        // 1. Owner A installs {1.1.1.1}
        try sm.install(addresses: ["1.1.1.1"], owner: ownerA)
        XCTAssertEqual(sm.ownerTable.activeAddresses, ["1.1.1.1"])
        XCTAssertEqual(sm.enableToken, "12345678901234567890")
        XCTAssertEqual(anchorWrites, 1)

        // 2. Owner B's -T replace fails -> A's block & token remain intact (no teardown!).
        failNextReplace = true
        XCTAssertThrowsError(try sm.install(addresses: ["2.2.2.2"], owner: ownerB))
        XCTAssertEqual(sm.ownerTable.activeAddresses, ["1.1.1.1"])
        XCTAssertEqual(sm.enableToken, "12345678901234567890")
        XCTAssertEqual(rollbackCalls, 0)

        // 3. External tool flushed anchor rules; B retries -> liveness check re-runs anchor setup!
        rulesLoaded = false
        try sm.install(addresses: ["2.2.2.2"], owner: ownerB)
        XCTAssertEqual(anchorWrites, 2, "Missing anchor rules must trigger re-setup for second owner")
        XCTAssertEqual(sm.ownerTable.activeAddresses, ["1.1.1.1", "2.2.2.2"])
        rulesLoaded = true

        // 4. Owner B disconnects and -T replace fails -> B is retired immediately (NO ghost owner!).
        failNextReplace = true
        XCTAssertThrowsError(try sm.disconnect(owner: ownerB))
        XCTAssertEqual(sm.ownerTable.activeAddresses, ["1.1.1.1"], "Dead owner B must not linger as a ghost owner")
        XCTAssertTrue(sm.needsReconcile)

        // 5. Owner A removes its switch, but pfctl -X AND rollback fail ->
        //    token is retained, needsTeardown is set, and A stays retryable!
        failNextTokenRelease = true
        failNextRollback = true
        XCTAssertThrowsError(try sm.remove(owner: ownerA))
        XCTAssertEqual(sm.enableToken, "12345678901234567890", "Failed -X must retain token for retry")
        XCTAssertTrue(sm.needsTeardown)
        XCTAssertEqual(sm.ownerTable.ownerCount, 1, "Last owner must not be cleared until teardown succeeds")

        // 6. Retry remove(owner: ownerA) succeeds -> releases token, rolls back hooks, clears table!
        try sm.remove(owner: ownerA)
        XCTAssertNil(sm.enableToken)
        XCTAssertFalse(sm.needsTeardown)
        XCTAssertTrue(sm.ownerTable.isEmpty)

        // 7. Post-restart recovery: fresh state machine with empty ownerTable receives explicit
        //    remove(owner:) from reconnected GUI -> still performs idempotent teardown!
        let rollbacksBeforeRestart = rollbackCalls
        try sm.remove(owner: UUID())
        XCTAssertEqual(rollbackCalls, rollbacksBeforeRestart + 1,
                       "Explicit remove with empty owner table must still run idempotent teardown")
    }

    // MARK: - 4. UpgradeScanCache LRU mtime refresh ONLY after validated full-digest replay

    func testUpgradeScanCacheRefreshesMtimeOnlyOnValidatedHit() throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent("pc-lru-\(UUID().uuidString)")
        let probeDir = root.appendingPathComponent("probe", isDirectory: true)
        let cacheDir = root.appendingPathComponent("cache", isDirectory: true)
        try fm.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: root) }

        func makeBin(_ name: String, host: String, tail: String = "tail-1") throws -> URL {
            let url = root.appendingPathComponent(name)
            // Make prefix > maxBytes (128 bytes) so prefix matches while tail differs!
            let prefix = "https://\(host)/v1\0" + String(repeating: "z", count: 140)
            let body = prefix + tail + "\0"
            try Data(body.utf8).write(to: url)
            return url
        }

        let binA = try makeBin("bin-a", host: "alpha-lru.example.org", tail: "tail-A1")
        let binAImpostor = try makeBin("bin-a-impostor", host: "alpha-lru.example.org", tail: "tail-A2")
        let binB = try makeBin("bin-b", host: "beta-lru.example.org", tail: "tail-B1")
        let binC = try makeBin("bin-c", host: "gamma-lru.example.org", tail: "tail-C1")

        let probeCache = try XCTUnwrap(UpgradeScanCache(directory: probeDir, revision: "lru-test"))
        var probeBudget = ExecutableIdentity.maxFileSize
        _ = BinaryStringScanner.scan(
            executable: binA, symbols: [], maxBytes: 128, timeoutSeconds: nil,
            remainingIdentityBytes: &probeBudget, identifyWithoutHits: true, upgradeCache: probeCache
        )
        let probeFiles = try fm.contentsOfDirectory(at: probeDir, includingPropertiesForKeys: [.fileSizeKey])
            .filter { $0.pathExtension == "scan" }
        let singleSize = try XCTUnwrap(probeFiles.first.flatMap { try $0.resourceValues(forKeys: [.fileSizeKey]).fileSize })
        let twoEntryCap = singleSize * 2 + 128

        var hits: [URL] = []
        let cache = try XCTUnwrap(UpgradeScanCache(
            directory: cacheDir, revision: "lru-test", allowRead: true, maxTotalBytes: twoEntryCap
        ) { hits.append($0) })

        // Save A, backdate its mtime, then scan binAImpostor (same 128-byte prefix & length,
        // different tail!) using allowRead=true on a read-only cache check: mtime must NOT advance!
        var budget = ExecutableIdentity.maxFileSize
        _ = BinaryStringScanner.scan(
            executable: binA, symbols: [], maxBytes: 128, timeoutSeconds: nil,
            remainingIdentityBytes: &budget, identifyWithoutHits: true, upgradeCache: cache
        )
        let filesAfterA = Set(try fm.contentsOfDirectory(at: cacheDir, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "scan" })
        let slotA = try XCTUnwrap(filesAfterA.first)

        let backdatedA = Date().addingTimeInterval(-120)
        try fm.setAttributes([.modificationDate: backdatedA], ofItemAtPath: slotA.path)
        let mtimeBeforeMiss = try XCTUnwrap(slotA.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate)

        // Probe with an impostor that collides on prefix/size/key (use remainingIdentityBytes=0 so
        // fullDigest is nil -> load() finds candidate, fullDigest fails to match, save() doesn't run).
        var zeroBudget = 0
        _ = BinaryStringScanner.scan(
            executable: binAImpostor, symbols: [], maxBytes: 128, timeoutSeconds: nil,
            remainingIdentityBytes: &zeroBudget, identifyWithoutHits: true, upgradeCache: cache
        )
        XCTAssertTrue(hits.isEmpty, "Impostor must not produce a replay hit")
        let mtimeAfterMiss = try XCTUnwrap(slotA.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate)
        XCTAssertEqual(mtimeAfterMiss.timeIntervalSince1970, mtimeBeforeMiss.timeIntervalSince1970, accuracy: 0.5,
                       "Unvalidated candidate load must not advance cache entry mtime")

        // Save B and backdate B newer than A (-60s vs -120s).
        _ = BinaryStringScanner.scan(
            executable: binB, symbols: [], maxBytes: 128, timeoutSeconds: nil,
            remainingIdentityBytes: &budget, identifyWithoutHits: true, upgradeCache: cache
        )
        let filesAfterB = Set(try fm.contentsOfDirectory(at: cacheDir, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "scan" })
        let slotB = try XCTUnwrap(filesAfterB.subtracting(filesAfterA).first)
        try fm.setAttributes([.modificationDate: Date().addingTimeInterval(-60)], ofItemAtPath: slotB.path)

        // Real validated hit on A -> refreshes A's mtime to ~now (newer than B).
        _ = BinaryStringScanner.scan(
            executable: binA, symbols: [], maxBytes: 128, timeoutSeconds: nil,
            remainingIdentityBytes: &budget, identifyWithoutHits: true, upgradeCache: cache
        )
        XCTAssertEqual(hits, [binA])

        // Save C -> triggers LRU eviction; B must be evicted while A survives.
        _ = BinaryStringScanner.scan(
            executable: binC, symbols: [], maxBytes: 128, timeoutSeconds: nil,
            remainingIdentityBytes: &budget, identifyWithoutHits: true, upgradeCache: cache
        )
        XCTAssertTrue(fm.fileExists(atPath: slotA.path), "Recently hit slot A must survive LRU eviction")
        XCTAssertFalse(fm.fileExists(atPath: slotB.path), "Least-recently-used slot B must be evicted")
    }

    // MARK: - 5. FetchCleanupRegistry, runTool & DMGMounter watchdog/escalation

    func testFetchCleanupRegistryRejectsPID1AndKillsOrphanedGroupAfterLeaderExit() throws {
        let registry = FetchCleanupRegistry()

        // 1. PID <= 1 must be rejected so kill(-1, ...) broadcast is impossible.
        XCTAssertFalse(registry.registerProcess(1), "PID 1 must be rejected")
        XCTAssertFalse(registry.registerProcess(0), "PID 0 must be rejected")
        XCTAssertFalse(registry.registerProcess(-42), "Negative PIDs must be rejected")

        // 2. Shell spawns a background grandchild and exits immediately!
        //    Because group ownership was captured at registration, cleanupAllSynchronously()
        //    must STILL terminate the surviving grandchild even though getpgid(parent) == -1.
        let outPipe = Pipe()
        let parent = Process()
        parent.executableURL = URL(fileURLWithPath: "/bin/sh")
        parent.arguments = ["-c", "sleep 30 >/dev/null 2>&1 & echo $!; sleep 0.2"]
        parent.standardOutput = outPipe
        let parentExited = DispatchSemaphore(value: 0)
        parent.terminationHandler = { _ in parentExited.signal() }
        try parent.run()

        XCTAssertTrue(registry.registerProcess(parent.processIdentifier))
        let pidLine = try XCTUnwrap(readLineBounded(from: outPipe.fileHandleForReading))
        let grandchildPID = try XCTUnwrap(pid_t(pidLine.trimmingCharacters(in: .whitespacesAndNewlines)))
        XCTAssertGreaterThan(grandchildPID, 1)

        // Wait for the shell leader to exit so getpgid(parent) is now -1 (ESRCH), while grandchild lives.
        XCTAssertEqual(parentExited.wait(timeout: .now() + 2.0), .success)
        XCTAssertEqual(Darwin.kill(grandchildPID, 0), 0, "Grandchild should still be running after shell exited")

        registry.cleanupAllSynchronously()
        let gone = waitForProcessExit(pid: grandchildPID, timeout: 2.0)
        if !gone { _ = Darwin.kill(grandchildPID, SIGKILL) }
        XCTAssertTrue(gone, "Verified process-group cleanup must terminate surviving descendants after leader exit")

        // 3. Late registrations after closing return false and clean up immediately.
        let lateDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("pc-late-dir-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: lateDir, withIntermediateDirectories: true)
        XCTAssertFalse(registry.registerTempDirectory(lateDir))
        XCTAssertFalse(FileManager.default.fileExists(atPath: lateDir.path))
    }

    func testRunToolDoesNotHangWhenDescendantHoldsStderrAndReapsIt() throws {
        // Parent exits immediately after spawning a background sleep that inherits stderr.
        // Bounded stderr drain must return promptly and kill the lingering group member.
        let pidFile = FileManager.default.temporaryDirectory
            .appendingPathComponent("pc-runtool-desc-\(UUID().uuidString).pid")
        defer { try? FileManager.default.removeItem(at: pidFile) }

        let t0 = Date()
        try CaskArtifactFetcher.runTool(
            "/bin/sh",
            ["-c", "sleep 30 & echo $! > '\(pidFile.path)'; exit 0"],
            registry: FetchCleanupRegistry(),
            stderrDrainTimeout: 0.3,
            failure: CaskArtifactFetcher.FetchError.extractionFailed
        )
        XCTAssertLessThan(Date().timeIntervalSince(t0), 2.5,
                          "runTool must not hang indefinitely when a descendant holds stderr")

        if let raw = try? String(contentsOf: pidFile, encoding: .utf8),
           let descPID = pid_t(raw.trimmingCharacters(in: .whitespacesAndNewlines)), descPID > 1 {
            let gone = waitForProcessExit(pid: descPID, timeout: 2.0)
            if !gone { _ = Darwin.kill(descPID, SIGKILL) }
            XCTAssertTrue(gone, "Descendant holding stderr past drain timeout should be terminated")
        }
    }

    func testDMGMounterTimeoutEscalatesToSIGKILLAndPreservesExitZeroOutput() async throws {
        // 1. SIGTERM-ignoring process is escalated to SIGKILL and throws hdiutilTimedOut.
        let t0 = Date()
        do {
            _ = try await DMGMounter.runHdiutil(
                executablePath: "/bin/sh",
                arguments: ["-c", "trap '' TERM; sleep 30"],
                timeoutSeconds: 0.25,
                graceSeconds: 0.2,
                registry: FetchCleanupRegistry()
            )
            XCTFail("Expected hdiutilTimedOut for SIGTERM-ignoring process")
        } catch let error as DMGMounter.MountError {
            if case .hdiutilTimedOut = error {
                XCTAssertLessThan(Date().timeIntervalSince(t0), 3.0)
            } else {
                XCTFail("Expected hdiutilTimedOut, got \(error)")
            }
        }

        // 2. Process that catches SIGTERM, prints valid output, and exits 0 during the grace
        //    period MUST return its stdout rather than throwing hdiutilTimedOut (no leaked mount!).
        let data = try await DMGMounter.runHdiutil(
            executablePath: "/bin/sh",
            arguments: ["-c", "trap 'printf MOUNTED_OK; exit 0' TERM; sleep 30"],
            timeoutSeconds: 0.2,
            graceSeconds: 1.0,
            registry: FetchCleanupRegistry()
        )
        XCTAssertEqual(String(decoding: data, as: UTF8.self), "MOUNTED_OK",
                       "Exit-0 attachment racing with watchdog must return output so caller can detach it")

        // 3. Leader exits on SIGTERM while leaving a SIGTERM-ignoring grandchild:
        //    watchdog escalation must STILL SIGKILL the grandchild!
        let pidFile = FileManager.default.temporaryDirectory
            .appendingPathComponent("pc-dmg-desc-\(UUID().uuidString).pid")
        defer { try? FileManager.default.removeItem(at: pidFile) }

        do {
            _ = try await DMGMounter.runHdiutil(
                executablePath: "/bin/sh",
                arguments: ["-c", "(trap '' TERM; sleep 30 >/dev/null 2>&1) & echo $! > '\(pidFile.path)'; sleep 30"],
                timeoutSeconds: 0.25,
                graceSeconds: 0.2,
                registry: FetchCleanupRegistry()
            )
            XCTFail("Expected hdiutilTimedOut")
        } catch let error as DMGMounter.MountError {
            guard case .hdiutilTimedOut = error else {
                XCTFail("Expected hdiutilTimedOut, got \(error)")
                return
            }
        }
        let descRaw = try String(contentsOf: pidFile, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let descPID = try XCTUnwrap(pid_t(descRaw))
        let gone = waitForProcessExit(pid: descPID, timeout: 2.0)
        if !gone { _ = Darwin.kill(descPID, SIGKILL) }
        XCTAssertTrue(gone, "SIGTERM-resistant descendant in hdiutil group must be reaped by SIGKILL escalation")
    }
}
