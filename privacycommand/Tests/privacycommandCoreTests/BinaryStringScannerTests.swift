import XCTest
#if SWIFT_PACKAGE
@testable import privacycommandCore
#else
@testable import privacycommand
#endif

final class BinaryStringScannerTests: XCTestCase {

    func testSymbolMatcherChecksBothBoundariesAndCustomPunctuation() {
        let symbols = ["AVCaptureDevice", "es_new_client", "com.apple.systemevents", ".watch", "watch", ""]
        let matches = "_OBJC_CLASS_$_AVCaptureDevice _es_new_client com.apple.systemevents (.watch)"
        let collisions = "xAVCaptureDevice AVCaptureDevice2 es_new_clients xcom.apple.systemevents a.watchdog"
        XCTAssertEqual(BinaryStringScanner.scan(data: Data(matches.utf8), symbols: symbols).foundFrameworkSymbols,
                       Set(symbols.filter { !$0.isEmpty }))
        XCTAssertEqual(BinaryStringScanner.scan(data: Data(collisions.utf8), symbols: symbols).foundFrameworkSymbols, [])
    }

    func testDecodedUnicodeSymbolUsesCanonicalMatchingAndCharacterBoundaries() {
        let hit = "payload:cafe\u{301}!"
        let miss = "payload:écafe\u{301}!"
        for (text, expected) in [(hit, Set(["café"])), (miss, Set<String>())] {
            let blob = Data(("padding padding padding " + text).utf8).base64EncodedString()
            XCTAssertEqual(BinaryStringScanner.scan(data: Data(blob.utf8), symbols: ["café"]).foundFrameworkSymbols,
                           expected)
        }
    }

    func testDecodedBlobEvidenceAtTruncatedEnd() {
        let source = Data("https://encoded.example.org/path".utf8)
        let base64 = source.base64EncodedString()
        let hex = source.map { String(format: "%02x", $0) }.joined()
        func scan(_ text: String) -> Bool {
            BinaryStringScanner.scan(data: Data(text.utf8), truncatedEnd: true, expired: nil)
                .sample.hits["encoded.example.org"] != nil
        }
        XCTAssertFalse(scan(base64))
        XCTAssertTrue(scan(base64 + "!"))
        XCTAssertFalse(scan(hex))
        XCTAssertTrue(scan(hex + "f")) // The odd nibble lies outside the decoded match.
        XCTAssertFalse(scan(String(repeating: "+", count: 25) + "!" + base64 + "!"))
    }

    func testEncodedBlobRangesMatchFoundationAtBoundaries() {
        let base64 = String(repeating: "+", count: 24)
        let hex = String(repeating: "aF", count: 20)
        for text in [String(base64.dropLast()), base64, base64 + "===", base64 + "!=!" + hex,
                     String(hex.dropLast()), hex, hex + "a", hex + "ab", hex + "=!" + hex,
                     "é" + base64 + "==", base64 + "\u{301}", base64 + "==\u{301}",
                     base64 + "\r\n" + hex, hex + "a" + "\u{301}"] {
            let ranges = BinaryStringScanner.encodedBlobRanges(in: text)
            XCTAssertEqual(ranges.base64, text.range(of: #"[A-Za-z0-9+/]{24,}={0,2}"#, options: .regularExpression))
            XCTAssertEqual(ranges.hex, text.range(of: #"(?:[0-9a-fA-F]{2}){20,}"#, options: .regularExpression))
        }
    }

    func testUpgradeCacheConcurrentFirstOpenAndDirectoryPermissions() throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? fm.removeItem(at: root) }
        try fm.createDirectory(at: root, withIntermediateDirectories: true)
        for round in 0..<12 {
            let directory = root.appendingPathComponent("cache-\(round)")
            let ready = DispatchGroup(), done = DispatchGroup(), start = DispatchSemaphore(value: 0)
            for _ in 0..<4 {
                ready.enter()
                done.enter()
                Thread.detachNewThread {
                    ready.leave()
                    start.wait()
                    XCTAssertNotNil(UpgradeScanCache(directory: directory, revision: "race"))
                    done.leave()
                }
            }
            ready.wait()
            for _ in 0..<4 { start.signal() }
            done.wait()
            XCTAssertEqual((try fm.attributesOfItem(atPath: directory.path)[.posixPermissions] as? NSNumber)?.intValue, 0o700)
        }

        let publicDirectory = root.appendingPathComponent("public")
        try fm.createDirectory(at: publicDirectory, withIntermediateDirectories: false)
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: publicDirectory.path)
        XCTAssertNil(UpgradeScanCache(directory: publicDirectory, revision: "race"))
        XCTAssertEqual((try fm.attributesOfItem(atPath: publicDirectory.path)[.posixPermissions] as? NSNumber)?.intValue, 0o755)
        let alias = root.appendingPathComponent("alias")
        try fm.createSymbolicLink(at: alias, withDestinationURL: root.appendingPathComponent("cache-0"))
        XCTAssertNil(UpgradeScanCache(directory: alias, revision: "race"))
    }

    func testUpgradeCacheReplaysPrivateFindingsFromVerifiedBytesAcrossInstallPaths() throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? fm.removeItem(at: root) }
        try fm.createDirectory(at: root, withIntermediateDirectories: true)
        let directory = root.appendingPathComponent("cache")
        let incoming = root.appendingPathComponent("incoming")
        let installed = root.appendingPathComponent("installed")
        let alias = root.appendingPathComponent("link")
        let changed = root.appendingPathComponent("different")
        let privateURL = "https://private.example.org/path?token=sensitive-value"
        let encoded = Data("https://encoded.example.org/encoded-secret".utf8).base64EncodedString()
        var bytes = Data(("\0" + privateURL + "\0" + encoded + "\0AVCaptureDevice\0\0").utf8)
        let wide = "/Users/fixture/private-file"
        bytes.append(contentsOf: wide.utf8.flatMap { [$0, 0] })
        bytes.append(contentsOf: [0, 0])
        try bytes.write(to: incoming)
        try fm.copyItem(at: incoming, to: installed)
        try fm.createSymbolicLink(at: alias, withDestinationURL: installed)
        var observed: [URL] = []
        func store(_ revision: String = "v1") throws -> UpgradeScanCache {
            try XCTUnwrap(UpgradeScanCache(directory: directory, revision: revision) { observed.append($0) })
        }
        func scan(_ url: URL, with cache: UpgradeScanCache?, symbols: [String] = ["AVCaptureDevice"],
                  limit: Int = 4096, timeout: TimeInterval? = nil) -> BinaryStringScanner.Result {
            var budget = ExecutableIdentity.maxFileSize
            return BinaryStringScanner.scan(executable: url, symbols: symbols, maxBytes: limit, timeoutSeconds: timeout,
                                            remainingIdentityBytes: &budget, identifyWithoutHits: true, upgradeCache: cache)
        }

        let fresh = scan(incoming, with: nil)
        XCTAssertTrue(fresh.urls.contains(privateURL))
        XCTAssertTrue(fresh.urls.contains("https://encoded.example.org/encoded-secret"))
        XCTAssertTrue(fresh.paths.contains(wide))
        XCTAssertEqual(scan(incoming, with: try store()), fresh)
        XCTAssertTrue(observed.isEmpty)
        XCTAssertEqual(scan(installed, with: try store()), fresh)
        XCTAssertEqual(scan(alias, with: try store()), fresh)
        XCTAssertEqual(observed, [installed, alias])
        let entry = try XCTUnwrap(fm.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil).first)
        let stored = try Data(contentsOf: entry)
        for privateValue in ["sensitive-value", "encoded-secret", encoded, wide, "AVCaptureDevice"] {
            XCTAssertNil(stored.range(of: Data(privateValue.utf8)))
        }
        XCTAssertEqual((try fm.attributesOfItem(atPath: entry.path)[.posixPermissions] as? NSNumber)?.intValue, 0o600)
        XCTAssertEqual((try fm.attributesOfItem(atPath: directory.path)[.posixPermissions] as? NSNumber)?.intValue, 0o700)

        observed.removeAll()
        var corrupt = stored
        corrupt[0] ^= 1
        try corrupt.write(to: entry)
        XCTAssertEqual(scan(installed, with: try store()), fresh)
        XCTAssertTrue(observed.isEmpty)
        XCTAssertEqual(scan(installed, with: try store("v2")), fresh)
        XCTAssertEqual(scan(installed, with: try store(), symbols: []), scan(installed, with: nil, symbols: []))
        XCTAssertEqual(scan(installed, with: try store(), limit: 12), scan(installed, with: nil, limit: 12))
        XCTAssertEqual(scan(installed, with: try store(), timeout: 10), fresh)
        XCTAssertTrue(observed.isEmpty)
        var replacement = bytes
        replacement[1] = 65  // same size, different content
        try replacement.write(to: changed)
        try fm.removeItem(at: alias)
        try fm.createSymbolicLink(at: alias, withDestinationURL: changed)
        XCTAssertEqual(scan(alias, with: try store()), scan(changed, with: nil))
        XCTAssertTrue(observed.isEmpty)
    }

    func testUpgradeCachePrefixNeedsFullDigestAndChargesTailOnce() throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? fm.removeItem(at: root) }
        let a = root.appendingPathComponent("a"), b = root.appendingPathComponent("b")
        var hits = [URL]()
        let cache = try XCTUnwrap(UpgradeScanCache(directory: root.appendingPathComponent("cache"), revision: "test") {
            hits.append($0)
        })
        // 'lost' ends at the extraction boundary so the truncated-URL rules apply.
        let prefix = Data("https://one.example.org/ok\0https://lost.example.org".utf8)
        try (prefix + Data("aaa".utf8)).write(to: a)
        try (prefix + Data("bbb".utf8)).write(to: b)
        func scan(_ file: URL, budget: inout Int, cache: UpgradeScanCache?) -> BinaryStringScanner.Result {
            BinaryStringScanner.scan(executable: file, symbols: [], maxBytes: prefix.count, timeoutSeconds: nil,
                                     remainingIdentityBytes: &budget, upgradeCache: cache)
        }
        var firstBudget = 3, secondBudget = 3
        let expectedA = scan(a, budget: &firstBudget, cache: nil)
        let expectedB = scan(b, budget: &secondBudget, cache: nil)
        XCTAssertNotNil(expectedA.sample.fullSHA256)
        XCTAssertNotEqual(expectedA.sample.fullSHA256, expectedB.sample.fullSHA256)
        XCTAssertEqual(expectedA.sample.sha256, expectedB.sample.sha256)
        var budget = 9
        XCTAssertEqual(scan(a, budget: &budget, cache: cache), expectedA)
        XCTAssertEqual(scan(a, budget: &budget, cache: cache), expectedA)
        XCTAssertEqual(scan(b, budget: &budget, cache: cache), expectedB)
        XCTAssertEqual(hits, [a])
        XCTAssertEqual(budget, 0)
        var short = 2, referenceShort = 2
        XCTAssertEqual(scan(b, budget: &short, cache: cache), scan(b, budget: &referenceShort, cache: nil))
        XCTAssertEqual(short, 2)
        XCTAssertEqual(hits, [a])
        var plenty = 10
        XCTAssertEqual(scan(b, budget: &plenty, cache: cache), expectedB)
        XCTAssertEqual(hits, [a, b])
        XCTAssertEqual(plenty, 7)
        try Data(repeating: 0, count: prefix.count + 3).write(to: b)
        _ = scan(b, budget: &plenty, cache: cache)
        XCTAssertEqual(plenty, 7) // an embedded executable with no hostname needs no tail identity
    }

    func testFindsURLsAndDomainsInData() throws {
        let payload = """
        00 some preamble
        https://api.example.com/v1/health
        zoom.us
        /Users/alice/Documents/secret.txt
        AVCaptureDevice
        garbage
        \0
        """
        let url = makeFixture(named: "scanner-fixture", contents: payload)

        let result = BinaryStringScanner.scan(executable: url, timeoutSeconds: 5)

        XCTAssertTrue(result.urls.contains("https://api.example.com/v1/health"),
                      "should pick up https URLs")
        XCTAssertTrue(result.domains.contains("zoom.us"),
                      "should pick up bare domains")
        XCTAssertTrue(result.paths.contains(where: { $0.contains("/Users/alice/Documents") }),
                      "should pick up user-folder paths")
        XCTAssertTrue(result.foundFrameworkSymbols.contains("AVCaptureDevice"),
                      "should find privacy-sensitive symbol references")
    }

    func testRejectsReverseDNSAndCertFieldFalsePositives() throws {
        // Mix one real domain in with the look-alikes that used to leak through.
        let payload = [
            "api.segment.io",                      // real domain — keep
            "com.apple.security.device.usb",       // entitlement key — drop
            "com.google.chrome.beta",              // bundle ID — drop
            "subject.ou",                          // cert field — drop
            "config.plist"                         // file name — drop
        ].joined(separator: "\u{0}")
        let url = makeFixture(named: "domain-fp-fixture", contents: payload)

        let result = BinaryStringScanner.scan(executable: url, timeoutSeconds: 5)

        XCTAssertEqual(result.domains, ["api.segment.io"],
                       "only the real hostname should survive; got \(result.domains.sorted())")
    }

    func testNetworkPathAndEscapedURLRetainOnlyAuthoritiesAndSourceCoordinates() throws {
        let escaped = #"https:\/\/escaped.example.org\/path.example.org?token=query.example.org"#
        let networkPath = "//user.example.net:secret.example.net@real.example.org/path.example.org?token=query.example.org"
        let cases = [networkPath, escaped, #"\/\/relative.example.org\/path.example.org?key=query.example.org"#,
                     "/path.example.org?token=relativequery.example.org", "mailto:person@example.org?body=mailbody.example.org",
                     "#user=fragment.example.org", "?next=queryonly.example.org", "wss://socket.example.org"]
        let input = "Résumé " + cases.joined(separator: " ")
        var sample = HostnameSample()
        sample.collect(input, encoding: "Text", offset: 0)
        XCTAssertEqual(Set(sample.hits.keys), ["real.example.org", "escaped.example.org", "relative.example.org", "socket.example.org"])
        for (literal, host) in [(networkPath, "real.example.org"), (escaped, "escaped.example.org")] {
            let hit = try XCTUnwrap(sample.hits[host])
            XCTAssertEqual(hit.inURL, true)
            XCTAssertEqual(hit.offset, input[..<(try XCTUnwrap(input.range(of: literal))).lowerBound].utf8.count)
            XCTAssertEqual(hit.byteLength, literal.utf8.count)
        }
    }

    func testEscapedDelimitersEncodedAuthoritiesAndRelativePathBoundaries() {
        let cases = [#"<a href=\"https://iina.io\">"#, #"https://newline.example.org\n"#,
                     #"https://tab.example.org\t"#, #"https://good.example.org\@wrong.example.net/"#,
                     "https%3A%2F%2Fpct.example.org%2Fpath%3Fq%3Dq5.example.com",
                     "lib//README.md", "//user:secret@relative.example.org/path", "https://xn--bcher-kva.example.org/"]
        let wanted: Set<String> = ["iina.io", "newline.example.org", "tab.example.org", "good.example.org",
                                   "pct.example.org", "relative.example.org", "xn--bcher-kva.example.org"]
        var resource = HostnameSample()
        resource.collect(cases.joined(separator: " "), encoding: "Text", offset: 0)
        XCTAssertEqual(Set(resource.hits.keys), wanted)
        XCTAssertTrue(resource.hits.values.allSatisfy { $0.inURL == true })
        let binary = BinaryStringScanner.scan(data: Data(cases.joined(separator: "\0").utf8))
        XCTAssertEqual(Set(binary.sample.hits.keys), wanted)
    }

    func testEscapesInsideURLPayloadKeepPrivateValuesOutOfTheIndex() throws {
        let values = [
            #"{"url":"https://real.example.org/search?q=caf\u00e9&token=hidden.example.net","next":"https://next.example.org"}"#,
            #"{"url":"https://real.example.org/search?q=café&token=hidden.example.net","next":"https://next.example.org"}"#,
            #"{"url":"https://real.example.org/search?q=\"a\"&token=hidden.example.net","next":"https://next.example.org"}"#,
            #"{"url":"https://real.example.org/a\u00e9/b?q=hidden.example.net","next":"https://next.example.org"}"#,
            #"{"url":"https://real.example.org/search#item=a\\b&token=hidden.example.net","next":"https://next.example.org"}"#
        ]
        for text in values {
            var sample = HostnameSample()
            sample.collect(text, encoding: "Text", offset: 0)
            XCTAssertEqual(Set(sample.hits.keys), ["real.example.org", "next.example.org"], text)
            let offset = try XCTUnwrap(sample.hits["next.example.org"]?.offset)
            XCTAssertTrue(text.utf8.dropFirst(offset).starts(with: "https://next.example.org".utf8))
        }
    }

    func testURISubDelimitersCannotExposeCredentialsOrPayloadAsHostnames() throws {
        // RFC 3986 sections 2.2 and 3.2.1 permit these sub-delimiters in userinfo.
        for character in "!$&'()*+,;=" {
            let encoded = String(format: "%%%02X", Int(character.asciiValue!))
            for spelling in [String(character), encoded] {
                let uri = "https://user.example.net" + spelling + "j:pass.example.net@api%2eexample.org/p/"
                    + spelling + "private.example.net" + spelling + "/?q=O" + spelling + "Reilly&token=secret.example.net"
                for (text, json) in [(uri, false), (String(decoding: try JSONEncoder().encode(["url": uri]), as: UTF8.self), true)] {
                    var sample = HostnameSample()
                    sample.collect(text, encoding: "Text", offset: 0, jsonResource: json)
                    XCTAssertEqual(Set(sample.hits.keys), ["api.example.org"], uri)
                    XCTAssertTrue(sample.hits["api.example.org"]?.inURL == true)
                }
            }
        }
        for uri in ["https://api%2Eexample%2eorg/", "https%3A%2F%2Fapi%2Eexample%2Eorg%2F",
                    "https%253A%252F%252Fapi%252Eexample%252Eorg%252F"] {
            let result = BinaryStringScanner.scan(data: Data(uri.utf8))
            XCTAssertEqual(Set(result.sample.hits.keys), ["api.example.org"], uri)
        }
        var markup = HostnameSample()
        markup.collect("<a href='https://docs.example.org'>", encoding: "Text", offset: 0)
        XCTAssertEqual(Set(markup.hits.keys), ["docs.example.org"])
    }

    func testJoinedAuthoritiesPreserveBothHostsAndDoNotExposeNestedPayloadURLs() {
        for separator in [",", ";", "|"] {
            let first = "https://one.example.org", second = "https://two.example.net"
            for text in [first + separator + second, first + ":443" + separator + second] {
                for json in [false, true] {
                    var sample = HostnameSample()
                    let input = json ? "[\"" + text + "\"]" : text
                    sample.collect(input, encoding: "Text", offset: 0, jsonResource: json)
                    XCTAssertEqual(Set(sample.hits.keys), ["one.example.org", "two.example.net"], input)
                    XCTAssertTrue(sample.hits.values.allSatisfy { $0.inURL == true })
                }
            }
            for boundary in ["/redirect/", "?to=", "#section="] {
                var sample = HostnameSample()
                sample.collect(first + boundary + "value" + separator + second, encoding: "Text", offset: 0)
                XCTAssertEqual(Set(sample.hits.keys), ["one.example.org"], boundary)
            }
        }
    }

    func testJSONQueryPayloadWithWhitespaceStaysWithinItsField() throws {
        for separator in [" ", "\n", "\t"] {
            let value = ["https://real.example.org/path?q=hello" + separator + "private.example.net https://inside.example.net",
                         "https://fresh.example.org/"]
            var sample = HostnameSample()
            let text = String(decoding: try JSONEncoder().encode(value), as: UTF8.self)
            sample.collect(text, encoding: "Text", offset: 0, jsonResource: true)
            XCTAssertEqual(Set(sample.hits.keys), ["real.example.org", "fresh.example.org"])
        }
    }

    func testHostPortInContextAndEncodedAuthorities() {
        let inputs = ["INFO connect to svc.example.org:4317 failed", "endpoint=kv.example.org:443",
                      "broker.example.org:5671,cache.example.org:6380", "api.example.org:8443/path?token=private.example.net",
                      "handler.py:42", "README.md:3", "render.cc:1234", "com.example.service.app:2",
                      "https%253A%252F%252Fdouble.example.org%252Fpath%253Fkey%253Dhidden.example.org",
                      "https%3a//mixed.example.org/path", "redis://db.example.org:6380", "socks5://proxy.example.org"]
        let result = BinaryStringScanner.scan(data: Data(inputs.joined(separator: "\0").utf8)).sample
        let explicit = result.hits.values.filter { $0.evidenceKind == .explicit }
        XCTAssertEqual(Set(explicit.map(\.host)), ["svc.example.org", "kv.example.org", "broker.example.org", "cache.example.org",
                                                  "api.example.org", "double.example.org", "mixed.example.org", "db.example.org", "proxy.example.org"])
        XCTAssertNil(result.hits["private.example.net"])
        XCTAssertNil(result.hits["hidden.example.org"])
    }

    func testNetworkProtocolsPortsAndTemplatesInMachineStrings() throws {
        let strings = ["mqtts://broker.newvendor.org:8883", "telemetry.newvendor.org:443",
                       "ftp://files.newvendor.org/private.example.net?q=private.example.net",
                       "sftp://user:secret@drop.newvendor.org/in", "%@.cdn.newvendor.org", "https://%s.template.example.org",
                       "custom://unused.example.org/path", "invalid.example.org:65536", "bad.example.org:443wrong"]
        let scan = BinaryStringScanner.scan(data: Data(strings.joined(separator: "\0").utf8))
        XCTAssertEqual(Set(scan.sample.hits.keys),
                       ["broker.newvendor.org", "telemetry.newvendor.org", "files.newvendor.org", "drop.newvendor.org"])
        XCTAssertEqual(scan.sample.hits["telemetry.newvendor.org"]?.hostWithPort, true)
        XCTAssertEqual(scan.sample.hits["telemetry.newvendor.org"]?.evidenceKind, .explicit)
        XCTAssertTrue(scan.sample.limits.contains("Templated hostname outside scan scope"))
        XCTAssertTrue(scan.sample.limits.contains("Unsupported URL scheme"))
    }

    func testEvidenceDropsHostnameCutOffByScanBudget() {
        let prefix = Data("zoom.us\0api.example.co".utf8)
        let result = BinaryStringScanner.scan(data: prefix, truncatedEnd: true, expired: { false })
        XCTAssertEqual(Set(result.sample.hits.keys), ["zoom.us"])
        XCTAssertTrue(result.domains.contains("api.example.co")) // Legacy aggregate policy.
        XCTAssertEqual(result.sample.coverage.map(\.length), [prefix.count, prefix.count])
    }

    func testDeadlineRecordsSeparatePassCoverage() {
        let payload = Data("zoom.us\0api.example.com".utf8)
        var calls = 0
        let result = BinaryStringScanner.scan(data: payload, expired: {
            calls += 1
            return calls > 15
        })
        XCTAssertEqual(Set(result.sample.hits.keys), ["zoom.us"])
        XCTAssertEqual(result.sample.coverage.map(\.length), [15, 0])
        XCTAssertTrue(result.sample.limits.contains("Scan deadline"))
    }

    func testMachOSeparatesBareStringDataFromInstructionsAndTrailingPackedData() throws {
        func little(_ value: Int, bytes: Int) -> Data {
            Data((0..<bytes).map { UInt8(truncatingIfNeeded: value >> (8 * $0)) })
        }
        func name(_ value: String) -> Data { Data(value.utf8) + Data(count: 16 - value.utf8.count) }
        let code = Data("\0scenes.ph\0https://code.example.org/help\0".utf8)
        let strings = Data("real.example.org\0".utf8)
        let commandSize = 72 + 2 * 80
        let codeStart = 32 + commandSize
        let segmentSize = codeStart + code.count + strings.count
        let header = [0xfeedfacf, 0x01000007, 3, 2, 1, commandSize, 0, 0].reduce(into: Data()) { $0 += little($1, bytes: 4) }
        var segment = little(0x19, bytes: 4) + little(commandSize, bytes: 4) + name("__TEXT")
        for value in [0, segmentSize, 0, segmentSize] { segment += little(value, bytes: 8) }
        for value in [7, 5, 2, 0] { segment += little(value, bytes: 4) }
        for (section, pos, count, flags) in [("__text", codeStart, code.count, 0x80000400),
                                              ("__cstring", codeStart + code.count, strings.count, 2)] {
            segment += name(section) + name("__TEXT") + little(pos, bytes: 8) + little(count, bytes: 8)
            for value in [pos, 0, 0, 0, flags, 0, 0, 0] { segment += little(value, bytes: 4) }
        }
        let bytes = header + segment + code + strings + Data("2l.bs\0".utf8)
        let url = makeFixture(named: "section-types", contents: "")
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
        try bytes.write(to: url)
        let hits = BinaryStringScanner.scan(executable: url).sample.hits
        XCTAssertEqual(Set(hits.keys), ["code.example.org", "real.example.org"])
        XCTAssertEqual(hits["real.example.org"]?.offset, codeStart + code.count)
        // Go readonly strings and user-defined regular data sections also hold legitimate hosts.
        for (segmentName, sectionName) in [("__TEXT", "__rodata"), ("__DATA", "__records")] {
            var variant = bytes
            let cmd = 32, second = cmd + 72 + 80
            for start in [cmd + 8, cmd + 72 + 16, second + 16] {
                variant.replaceSubrange(start..<(start + 16), with: name(segmentName))
            }
            variant.replaceSubrange(second..<(second + 16), with: name(sectionName))
            variant.replaceSubrange((second + 64)..<(second + 68), with: little(0, bytes: 4))
            try variant.write(to: url)
            XCTAssertEqual(Set(BinaryStringScanner.scan(executable: url).sample.hits.keys), Set(hits.keys))
        }
    }

    func testEvidenceIdentifiesSignatureBytesInThinSlice() throws {
        let url = makeFixture(named: "signed-slice", contents: "")
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }

        // 64-bit ARM header, one LC_CODE_SIGNATURE command, then the sample bytes.
        let words: [UInt32] = [0xfeedfacf, 0x0100000c, 0, 2, 1, 16, 0, 0,
                               0x1d, 16, 48, 16]
        var data = Data(words.flatMap { word in
            withUnsafeBytes(of: word.littleEndian) { Array($0) }
        })
        data.append(contentsOf: "updates.test.com".utf8)
        try data.write(to: url)
        let result = BinaryStringScanner.scan(executable: url)
        XCTAssertNil(result.sample.hits["updates.test.com"])
    }

    func testCMSSubblobAndEntitlementPayloadHaveDistinctRegions() throws {
        func words(_ values: [UInt32], big: Bool) -> Data {
            Data(values.flatMap { word in withUnsafeBytes(of: big ? word.bigEndian : word.littleEndian) { Array($0) } })
        }
        let dtd = #"<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">"#
        let endpoint = Data((dtd + "\n<string>webcredentials:associated.example.org</string>\0").utf8)
        let derPayload = Data("0com.apple.private.generativesearch.client.search\0t.sl\0".utf8)
        let certificate = Data("https://ocsp.example.net/index\0".utf8)
        let ent = words([0xfade7171, UInt32(8 + endpoint.count)], big: true) + endpoint
        let cms = words([0xfade0b01, UInt32(8 + certificate.count)], big: true) + certificate
        let der = words([0xfade7172, UInt32(8 + derPayload.count)], big: true) + derPayload
        let derStart = UInt32(36 + ent.count)
        let cmsStart = derStart + UInt32(der.count)
        let size = cmsStart + UInt32(cms.count)
        let signature = words([0xfade0cc0, size, 3, 5, 36, 7, derStart, 0x10000, cmsStart], big: true) + ent + der + cms
        let header = words([0xfeedfacf, 0x0100000c, 0, 2, 1, 16, 0, 0, 0x1d, 16, 48, size], big: false)
        let url = makeFixture(named: "signed", contents: "")
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
        try (header + signature).write(to: url)
        let hits = BinaryStringScanner.scan(executable: url).sample.hits
        XCTAssertEqual(hits["associated.example.org"]?.metadataOnly, false)
        XCTAssertEqual(hits["associated.example.org"]?.region, "Entitlements")
        XCTAssertEqual(hits["associated.example.org"]?.associatedDomain, true)
        XCTAssertEqual(hits["www.apple.com"]?.region, "XML document type")
        XCTAssertEqual(hits["www.apple.com"]?.metadataOnly, true)
        XCTAssertNil(hits["0com.apple.private.generativesearch.client.search"])
        XCTAssertNil(hits["t.sl"])
        XCTAssertEqual(hits["ocsp.example.net"]?.region, "CMS signature")
        XCTAssertEqual(hits["ocsp.example.net"]?.metadataOnly, true)
    }

    func testVerifiedThinSnapshotPreservesSelectedOccurrenceAndRejectsWrongSlice() throws {
        let url = makeFixture(named: "fat", contents: "")
        let root = url.deletingLastPathComponent()
        defer { try? FileManager.default.removeItem(at: root) }
        let table: [UInt32] = [0xcafebabe, 2, 0x0100000c, 0, 64, 64, 0, 0x01000007, 3, 128, 64, 0]
        var bytes = Data(table.flatMap { word in withUnsafeBytes(of: word.bigEndian) { Array($0) } })
        bytes.append(Data(count: 64 - bytes.count))
        for (cpu, subtype) in [(UInt32(0x0100000c), UInt32(0)), (UInt32(0x01000007), UInt32(3))] {
            let header: [UInt32] = [0xfeedfacf, cpu, subtype, 2, 0, 0, 0, 0]
            let start = bytes.count
            bytes.append(contentsOf: header.flatMap { word in withUnsafeBytes(of: word.littleEndian) { Array($0) } })
            bytes.append(contentsOf: "api.example.com".utf8)
            bytes.append(Data(count: 64 - (bytes.count - start)))
        }
        try bytes.write(to: url)
        var index = HostnameEvidence()
        index.record(url, in: root, executable: true, sample: BinaryStringScanner.scan(executable: url).sample)
        let file = try XCTUnwrap(index.files.first)
        let match = try XCTUnwrap(file.matches.first { $0.host == "api.example.com" })
        XCTAssertEqual(match.otherArchitectures, ["x86_64"])
        let selected = try XCTUnwrap(file.slices?.last)
        let snapshot = try file.verifiedSnapshot(in: root, slice: selected)
        XCTAssertEqual(try Data(contentsOf: snapshot.url), bytes[128..<192])
        XCTAssertEqual(snapshot.digest, try ProvenanceReader.sha256(of: snapshot.url))
        let invalid = HostnameEvidence.Slice(architecture: "x86_64", cpuType: 0x01000007, cpuSubtype: 3,
                                             offset: 64, length: 64, headerRead: true)
        XCTAssertThrowsError(try file.verifiedSnapshot(in: root, slice: invalid))
    }

    func testFatEvidenceKeepsSliceBeyondReadPrefix() throws {
        let url = makeFixture(named: "fat-prefix", contents: "")
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }

        let header: [UInt32] = [0xcafebabe, 2, 0x0100000c, 0, 64, 64, 0,
                                0x01000007, 3, 128, 64, 0]
        let armHeader: [UInt32] = [0xfeedfacf, 0x0100000c, 0, 2, 0, 0, 0, 0]
        var data = Data(header.flatMap { word in withUnsafeBytes(of: word.bigEndian) { Array($0) } })
        data.append(Data(count: 64 - data.count))
        data.append(contentsOf: armHeader.flatMap { word in withUnsafeBytes(of: word.littleEndian) { Array($0) } })
        data.append(contentsOf: "api.example.com\0".utf8)
        data.append(Data(count: 192 - data.count))
        try data.write(to: url)

        let result = BinaryStringScanner.scan(executable: url, maxBytes: 128)
        XCTAssertEqual(result.sample.hits["api.example.com"]?.slice?.architecture, "arm64")
        XCTAssertEqual(result.sample.slices.map(\.architecture), ["arm64", "x86_64"])
        XCTAssertEqual(result.sample.slices.map(\.headerRead), [true, false])
        XCTAssertEqual(result.sample.coverage.map(\.length), [128, 128])
    }

    func testTruncatedExecutableHasDistinctWholeIdentityAndRejectsChangedTail() throws {
        let url = makeFixture(named: "Updater", contents: "")
        let bundle = url.deletingLastPathComponent()
        defer { try? FileManager.default.removeItem(at: bundle) }
        let prefix = Data("updates.example.com\0".utf8)
        var bytes = prefix + Data(repeating: 65, count: 1024 * 1024 + 3)
        try bytes.write(to: url)
        let scan = BinaryStringScanner.scan(executable: url, symbols: [], maxBytes: prefix.count,
                                            captureFullIdentity: true)
        var evidence = HostnameEvidence()
        evidence.record(url, in: bundle, executable: true, sample: scan.sample)
        let json = try JSONEncoder().encode(evidence)
        let stored = try JSONDecoder().decode(HostnameEvidence.self, from: json)
        let file = try XCTUnwrap(stored.files.first)
        XCTAssertEqual(file.matches.map(\.host), ["updates.example.com"])
        XCTAssertEqual(file.bytesRead, prefix.count)
        XCTAssertTrue(file.limits.contains("Byte limit"))
        XCTAssertNotEqual(file.sha256, file.fullSHA256)
        XCTAssertEqual(file.verifiedDigest, try ProvenanceReader.sha256(of: url))
        XCTAssertEqual(try file.verifiedExecutable(in: bundle), url.resolvingSymlinksInPath())

        bytes[bytes.count - 1] = 66
        try bytes.write(to: url)
        XCTAssertThrowsError(try file.verifiedExecutable(in: bundle))
        let changed = BinaryStringScanner.scan(executable: url, symbols: [], maxBytes: prefix.count,
                                               captureFullIdentity: true)
        XCTAssertEqual(changed.sample.sha256, file.sha256)
        XCTAssertNotEqual(changed.sample.fullSHA256, file.fullSHA256)
    }

    func testTailBudgetIsOnlySpentOnMatchedEligibleExecutables() throws {
        let url = makeFixture(named: "Budget", contents: "")
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
        let prefix = Data("updates.example.com\0".utf8)
        try (Data(count: prefix.count) + Data(count: 16)).write(to: url)
        var budget = 16
        func scan() -> HostnameSample {
            BinaryStringScanner.scan(executable: url, symbols: [], maxBytes: prefix.count,
                                     timeoutSeconds: 5, remainingIdentityBytes: &budget).sample
        }
        XCTAssertNil(scan().fullSHA256)
        XCTAssertEqual(budget, 16)
        try (prefix + Data(count: 17)).write(to: url)
        let clipped = scan()
        XCTAssertNotNil(clipped.sha256)
        XCTAssertNil(clipped.fullSHA256)
        XCTAssertEqual(budget, 16)
        try (prefix + Data(count: 16)).write(to: url)
        XCTAssertNotNil(scan().fullSHA256)
        XCTAssertEqual(budget, 0)

        let handle = try FileHandle(forWritingTo: url)
        try handle.truncate(atOffset: UInt64(ExecutableIdentity.maxFileSize) + 1)
        try handle.close()
        budget = ExecutableIdentity.maxFileSize + 1
        let oversized = scan()
        XCTAssertNotNil(oversized.sha256)
        XCTAssertNil(oversized.fullSHA256)
        XCTAssertEqual(budget, ExecutableIdentity.maxFileSize + 1)
    }

    func testIdentityDetectsReplacementAtOriginalPath() throws {
        let url = makeFixture(named: "Updater", contents: "updates.example.com")
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        let identity = try XCTUnwrap(ExecutableIdentity(handle))
        let prefix = try XCTUnwrap(try handle.read(upToCount: 8))
        try Data("updates.example.net".utf8).write(to: url, options: .atomic)
        // Digest reads from the opened inode. Its old identity must never verify
        // the replacement now stored under the same path, even at the same length.
        _ = try identity.digest(on: handle, prefix: prefix)
        XCTAssertFalse(identity.stillNames(url))
    }

    func testEvidenceFindsMultipleURLsWithoutTreatingTheirContentsAsHosts() {
        let payload = Data("https://api.example.com./cdn.example.net https://uploads.example.org/path?from=tracker.example.io".utf8)
        let result = BinaryStringScanner.scan(data: payload)
        XCTAssertEqual(Set(result.sample.hits.keys), ["api.example.com", "uploads.example.org"])
    }

    func testEvidenceRoundTripsArtifactDigest() throws {
        var evidence = HostnameEvidence()
        evidence.artifactSHA256 = String(repeating: "a", count: 64)
        let encoded = try JSONEncoder().encode(evidence)
        XCTAssertEqual(try JSONDecoder().decode(HostnameEvidence.self, from: encoded), evidence)
    }

    func testEvidenceEncodesFileSliceOnceAndReadsInlineSlice() throws {
        let slice = HostnameEvidence.Slice(architecture: "arm64", cpuType: 0x0100000c,
                                           cpuSubtype: 0, offset: 0, length: 64, headerRead: true)
        var sample = HostnameSample()
        sample.slices = [slice]
        sample.hits["example.com"] = .init(host: "example.com", encoding: "ASCII", offset: 32,
                                           plistKey: nil, count: 1, slice: slice, byteLength: 11)
        var evidence = HostnameEvidence()
        let root = URL(fileURLWithPath: "/test.app")
        evidence.record(root.appendingPathComponent("helper"), in: root, executable: true, sample: sample)
        let file = try XCTUnwrap(evidence.files.first)
        let encoded = try JSONEncoder().encode(file)
        XCTAssertEqual(try JSONDecoder().decode(HostnameEvidence.File.self, from: encoded), file)

        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        var matches = try XCTUnwrap(object["matches"] as? [[String: Any]])
        XCTAssertEqual(matches[0].removeValue(forKey: "sliceIndex") as? Int, 0)
        XCTAssertNil(matches[0]["slice"])
        matches[0]["slice"] = (object["slices"] as? [[String: Any]])?.first
        object["matches"] = matches
        let inline = try JSONSerialization.data(withJSONObject: object)
        XCTAssertEqual(try JSONDecoder().decode(HostnameEvidence.File.self, from: inline), file)
    }

    func testEvidenceLimitsReportOccurrences() {
        var evidence = HostnameEvidence()
        var sample = HostnameSample()
        for i in 0..<512 {
            sample.collect("sample\(i).example.com", encoding: "ASCII")
        }
        XCTAssertEqual(sample.hits.count, 256)
        XCTAssertTrue(sample.limits.contains("Occurrence limit"))

        let root = URL(fileURLWithPath: "/test.app")
        for i in 0..<17 {
            evidence.record(root.appendingPathComponent("file\(i)"), in: root, executable: true, sample: sample)
        }
        XCTAssertEqual(evidence.files.flatMap(\.matches).count, 4096)
        XCTAssertTrue(evidence.limits.contains("Report occurrence limit"))
        XCTAssertEqual(evidence.files.filter { $0.limits.contains("Report occurrence limit") }.map(\.path), ["file16"])
    }

    private func makeFixture(named: String, contents: String) -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let url = dir.appendingPathComponent(named + ".bin")
        try? contents.data(using: .utf8)!.write(to: url)
        return url
    }
}
