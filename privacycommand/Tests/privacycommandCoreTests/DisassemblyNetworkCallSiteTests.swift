import XCTest
@testable import privacycommandCore

/// Tests for the per-function network call-site attribution added to
/// `DisassemblyAnalyzer`. These cover the "what code could open a connection?"
/// static-capability map that backs the timeline's call-site disclosure.
final class DisassemblyNetworkCallSiteTests: XCTestCase {

    func testStoredFunctionHintsKeepOnlyHostsFromAnnotatedLiterals() throws {
        let listing = #"""
        _fetch:
        1000: bl 0x1 ; symbol stub for: _getaddrinfo
        1004: adr x1 ; literal pool for: "https://service.example.org/search/"private.example.net"/end"
        1008: adr x2 ; literal pool for: "https%3A%2F%2Fencoded.example.org%2Fv1"
        100c: adr x3 ; literal pool for: "//backup.example.org/path"
        """#
        let site = try XCTUnwrap(DisassemblyAnalyzer.analyse(disassembly: listing).networkCallSites.first)
        XCTAssertEqual(Set(site.hostHints), ["service.example.org", "encoded.example.org", "backup.example.org"])
        XCTAssertEqual(site.nearbyHostnames, site.hostHints)
        XCTAssertEqual(DisassemblyAnalyzer.references(to: "private.example.net", in: listing).total, 0)
    }

    func testSelectedAndNamedHintsReadOneDisassemblerDisplayLayer() throws {
        // Actual arm64/x86_64 literal pool annotations escape quote and backslash bytes.
        // The Objective-C annotation emits the very same JSON verbatim.
        let listing = #"""
        _look_up:
        100000500: bl 0x100 ; symbol stub for: _getaddrinfo
        10000053c: add x0, x0, #0x816 ; literal pool for: "{\"html\":\"<a href='https://code.example.org/a?next=https://secret.query.example.net/'>help</a>\"}"
        100000548: 48 8d 3d f5 00 00 00 leaq 0xf5(%rip), %rdi ## literal pool for: "{\"url\":\"https:\\/\\/slash.example.org/p/private.example.net\"}"
        100000550: leaq 0x100(%rip), %rdi ## literal pool for: "{\n\"url\":\t\"https%3A%2F%2Fencoded.example.net%2Fv1\"}"
        100000558: leaq 0x108(%rip), %rdi ## literal pool for: "https://wide\343\200\202example.net/"
        100000560: leaq 0x110(%rip), %rdi ## Objc cfstring ref: @"{"url":"https:\/\/objc.example.net/p/private.example.net"}"
        100000568: leaq 0x118(%rip), %rdi ## literal pool for: "{\\\"url\\\":\\\"https://opaque.example.net/\\\"}"
        100000570: leaq 0x120(%rip), %rdi ## Objc cfstring ref: @"{\"url\":\"https://opaque.example.net/\"}"
        documentation only: literal pool for: "https://comment.example.net/"
        """#
        let expected: [String: UInt64] = ["code.example.org": 0x10000053c, "slash.example.org": 0x100000548,
                                          "encoded.example.net": 0x100000550, "wide.example.net": 0x100000558,
                                          "objc.example.net": 0x100000560]
        let function = try XCTUnwrap(DisassemblyAnalyzer.analyse(disassembly: listing).networkCallSites.first)
        XCTAssertEqual(Set(function.nearbyHostnames), Set(expected.keys))
        XCTAssertEqual(Set(function.hostHints), Set(expected.keys))
        for (host, address) in expected {
            let refs = DisassemblyAnalyzer.references(to: host, in: listing)
            XCTAssertEqual(refs.shown.map(\.address), [address], host)
            XCTAssertEqual(refs.shown.first?.isURLAuthority, true, host)
            XCTAssertEqual(refs.shown.first?.isObjectiveCString, host == "objc.example.net", host)
        }
        for name in ["secret.query.example.net", "private.example.net", "opaque.example.net", "comment.example.net"] {
            XCTAssertEqual(DisassemblyAnalyzer.references(to: name, in: listing).total, 0, name)
        }

        let invalid = #"""
        _bad_encoding:
        1000: bl 0x1 ; symbol stub for: _getaddrinfo
        1004: adr x1 ; literal pool for: "https://secret.example.net/\377"
        1008: adr x2 ; literal pool for: "https://secret.example.net/\q"
        """#
        let partial = try XCTUnwrap(DisassemblyAnalyzer.analyse(disassembly: invalid).networkCallSites.first)
        XCTAssertEqual(partial.incompleteBody, true)
        XCTAssertTrue(partial.hostHints.isEmpty)
        XCTAssertEqual(DisassemblyAnalyzer.references(to: "secret.example.net", in: invalid).total, 0)
    }

    func testSelectedHostnameReferencesInStrippedComponent() {
        let rows = """
        10001a64d:  leaq 0x297fc(%rip), %rdx ## Objc cfstring ref: @"Please visit https://updates.example.org/help"
        10001a64d:  leaq 0x297fc(%rip), %rdx ## Objc cfstring ref: @"Please visit https://updates.example.org/help"
        10001a66c:  add x0, x0, #0x20 ; literal pool for: "UPDATES.EXAMPLE.ORG"
        10001a670:  leaq 0x297fc(%rip), %rdx ## literal pool for: "https://other.example.org/?next=updates.example.org"
        10001a674:  leaq 0x297fc(%rip), %rdx ## literal pool for: "https://sub.updates.example.org/"
        10001a678:  leaq 0x297fc(%rip), %rdx ## literal pool for: "https://updates%2Eexample%2Eorg/feed"
        10001a67c:  leaq 0x297fc(%rip), %rdx ## literal pool for: "https://other.example.org/?next=updates%2Eexample%2Eorg"
        10001a680:  leaq 0x297fc(%rip), %rdx ## literal pool for: "https://actual.example.org/path/"updates.example.org"/end"
        updates.example.org:
        """
        let refs = DisassemblyAnalyzer.references(to: "updates.example.org", in: rows)
        XCTAssertEqual(refs.shown.map(\.address), [0x10001a64d, 0x10001a66c, 0x10001a678])
        XCTAssertEqual(refs.shown.map(\.isURLAuthority), [true, false, true])
        XCTAssertEqual(refs.shown.map(\.inLongerText), [true, false, false])
        XCTAssertEqual(refs.shown.map(\.isObjectiveCString), [true, false, false])
        XCTAssertEqual(refs.total, 3)
        let site = DisassemblyAnalyzer.NetworkCallSite(function: "_review", calls: [], hostHints: [
            "https://actual.example.org/path/\"updates.example.org\"/end"
        ])
        XCTAssertEqual(site.nearbyHostnames, ["actual.example.org"])
    }

    /// A function that calls `getaddrinfo` + `connect` and references a host
    /// literal should be reported, with both symbols and the host hint, while
    /// a purely-computational neighbour is excluded.
    func testAttributesNetworkingCallsToEnclosingFunction() {
        let dis = """
        foo.o:\tfile format mach-o-arm64
        _start_network:
        100003abc:\tbl\t0x100\t; symbol stub for: _getaddrinfo
        100003ac0:\tbl\t0x108\t; symbol stub for: _connect
        100003ac4:\tadr\tx0, 0x200\t; literal pool for: "api.cloudflare.com"
        _do_math:
        100003b00:\tadd\tx0, x0, x1
        100003b04:\tbl\t0x110\t; symbol stub for: _memcpy
        _resolve_only:
        100003c00:\tbl\t0x118\t; symbol stub for: _getaddrinfo
        """

        let summary = DisassemblyAnalyzer.analyse(disassembly: dis)

        let functions = Set(summary.networkCallSites.map(\.function))
        XCTAssertTrue(functions.contains("_start_network"))
        XCTAssertTrue(functions.contains("_resolve_only"))
        XCTAssertFalse(functions.contains("_do_math"),
                       "a function with only non-networking calls must not appear")

        let net = try! XCTUnwrap(summary.networkCallSites.first { $0.function == "_start_network" })
        XCTAssertEqual(Set(net.calls.map(\.symbol)), ["_getaddrinfo", "_connect"])
        XCTAssertTrue(net.hostHints.contains("api.cloudflare.com"),
                      "the host literal inside the function should be surfaced")
    }

    /// Busiest network function ranks first.
    func testCallSitesRankedByNetworkingCallCount() {
        let dis = """
        _light:
        1000:\tbl\t0x1\t; symbol stub for: _connect
        _heavy:
        2000:\tbl\t0x2\t; symbol stub for: _connect
        2004:\tbl\t0x3\t; symbol stub for: _send
        2008:\tbl\t0x4\t; symbol stub for: _recv
        """
        let summary = DisassemblyAnalyzer.analyse(disassembly: dis)
        XCTAssertEqual(summary.networkCallSites.first?.function, "_heavy")
    }

    /// The function's start address (from the first instruction line) is
    /// captured for use as a decompile fallback.
    func testCapturesFunctionStartAddress() {
        let dis = """
        _f:
        100003abc:\tbl\t0x1\t; symbol stub for: _connect
        100003ac0:\tret
        """
        let summary = DisassemblyAnalyzer.analyse(disassembly: dis)
        XCTAssertEqual(summary.networkCallSites.first?.address, "100003abc")
    }

    /// Network.framework (`nw_*`) and legacy DNS resolvers are detected too.
    func testDetectsNetworkFrameworkAndLegacyDNS() {
        let dis = """
        _g:
        1000:\tbl\t0x1\t; symbol stub for: _nw_connection_start
        1004:\tbl\t0x2\t; symbol stub for: _gethostbyname
        1008:\tbl\t0x3\t; symbol stub for: _nw_path_create_evaluator
        """
        let summary = DisassemblyAnalyzer.analyse(disassembly: dis)
        let syms = Set(summary.networkCallSites.first?.calls.map(\.symbol) ?? [])
        XCTAssertTrue(syms.contains("_nw_connection_start"))
        XCTAssertTrue(syms.contains("_gethostbyname"))
        XCTAssertTrue(syms.contains("_nw_path_create_evaluator"), "nw_ prefix heuristic")
    }

    /// A binary with no networking stubs yields an empty map.
    func testNoNetworkingMeansNoCallSites() {
        let dis = """
        _f:
        1000:\tbl\t0x1\t; symbol stub for: _memcpy
        1004:\tbl\t0x2\t; symbol stub for: _malloc
        """
        let summary = DisassemblyAnalyzer.analyse(disassembly: dis)
        XCTAssertTrue(summary.networkCallSites.isEmpty)
    }

    /// `isHostLike` accepts hostnames/URLs and rejects assembly noise and paths.
    func testHostLikeHeuristic() {
        XCTAssertTrue(DisassemblyAnalyzer.isHostLike("api.cloudflare.com"))
        XCTAssertTrue(DisassemblyAnalyzer.isHostLike("https://example.com/path"))
        XCTAssertFalse(DisassemblyAnalyzer.isHostLike("mov x0, x1"))
        XCTAssertFalse(DisassemblyAnalyzer.isHostLike("/usr/lib/libSystem.dylib"))
        XCTAssertFalse(DisassemblyAnalyzer.isHostLike("hello"))
    }
}
