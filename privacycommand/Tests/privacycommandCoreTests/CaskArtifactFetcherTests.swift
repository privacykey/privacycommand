import XCTest
@testable import privacycommandCore

/// Cache and extraction tests use local archives and a fake brew executable.
final class CaskArtifactFetcherTests: XCTestCase {

    // MARK: - detectFormat

    func testDetectFormatKnownExtensions() {
        XCTAssertEqual(CaskArtifactFetcher.detectFormat(cacheExtension: "dmg"), .dmg)
        XCTAssertEqual(CaskArtifactFetcher.detectFormat(cacheExtension: "zip"), .zip)
        XCTAssertEqual(CaskArtifactFetcher.detectFormat(cacheExtension: "pkg"), .pkg)
        XCTAssertEqual(CaskArtifactFetcher.detectFormat(cacheExtension: "mpkg"), .pkg)
    }

    func testDetectFormatIsCaseInsensitive() {
        XCTAssertEqual(CaskArtifactFetcher.detectFormat(cacheExtension: "DMG"), .dmg)
        XCTAssertEqual(CaskArtifactFetcher.detectFormat(cacheExtension: "Zip"), .zip)
    }

    func testDetectFormatUnknownExtensions() {
        XCTAssertEqual(CaskArtifactFetcher.detectFormat(cacheExtension: "tar"), .unknown("tar"))
        XCTAssertEqual(CaskArtifactFetcher.detectFormat(cacheExtension: "xz"), .unknown("xz"))
        XCTAssertEqual(CaskArtifactFetcher.detectFormat(cacheExtension: ""), .unknown(""))
    }

    func testSupportedFormats() {
        // .dmg / .zip / .pkg can be previewed; anything else is skipped (no download).
        XCTAssertTrue(CaskArtifactFetcher.Format.dmg.isSupported)
        XCTAssertTrue(CaskArtifactFetcher.Format.zip.isSupported)
        XCTAssertTrue(CaskArtifactFetcher.Format.pkg.isSupported)
        XCTAssertFalse(CaskArtifactFetcher.Format.unknown("tar").isSupported)
    }

    // MARK: - parseCachePath

    func testParseCachePathTrimsAndKeepsExtension() {
        // Real `brew --cache --cask firefox` shape: one path, trailing newline.
        let stdout = "/Users/me/Library/Caches/Homebrew/downloads/abc--Firefox 152.0.1.dmg\n"
            .data(using: .utf8)!
        let url = CaskArtifactFetcher.parseCachePath(stdout)
        XCTAssertEqual(url?.pathExtension, "dmg")
        XCTAssertEqual(url?.lastPathComponent, "abc--Firefox 152.0.1.dmg")
    }

    func testParseCachePathZip() {
        let stdout = "/Users/me/Library/Caches/Homebrew/downloads/def--Claude.zip".data(using: .utf8)!
        XCTAssertEqual(CaskArtifactFetcher.parseCachePath(stdout)?.pathExtension, "zip")
    }

    func testParseCachePathEmptyIsNil() {
        XCTAssertNil(CaskArtifactFetcher.parseCachePath(Data()))
        XCTAssertNil(CaskArtifactFetcher.parseCachePath("   \n  ".data(using: .utf8)!))
    }

    // MARK: - partialFile

    func testPartialFileMatchesBrewsIncompleteDownloadName() {
        // brew's AbstractFileDownloadStrategy writes to "#{cached_location}.incomplete".
        let cache = URL(fileURLWithPath: "/Users/me/Library/Caches/Homebrew/downloads/abc--iTerm2-3_7_4.zip")
        XCTAssertEqual(CaskArtifactFetcher.partialFile(for: cache).path,
                       "/Users/me/Library/Caches/Homebrew/downloads/abc--iTerm2-3_7_4.zip.incomplete")
    }

    // MARK: - Choosing the app

    func testPickAppPrefersInstalledNameThenNonUninstaller() {
        let app = URL(fileURLWithPath: "/m/Foo.app")
        let uninstaller = URL(fileURLWithPath: "/m/Uninstall Foo.app")
        let other = URL(fileURLWithPath: "/m/Bar.app")
        XCTAssertEqual(CaskArtifactFetcher.pickApp([uninstaller, other, app], preferredName: "foo.app"), app)
        XCTAssertEqual(CaskArtifactFetcher.pickApp([uninstaller, other], preferredName: "Foo.app"), other)
        XCTAssertEqual(CaskArtifactFetcher.pickApp([uninstaller], preferredName: nil), uninstaller)
        XCTAssertNil(CaskArtifactFetcher.pickApp([], preferredName: "Foo.app"))
    }

    func testAppBundlesSkipsSymlinksAndBundleInternals() throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent("appbundles-\(UUID().uuidString)")
        defer { try? fm.removeItem(at: root) }
        // An expanded .pkg: <component>.pkg/Payload/Applications/Foo.app
        let payload = root.appendingPathComponent("foo.pkg/Payload/Applications")
        try fm.createDirectory(at: payload.appendingPathComponent("Foo.app/Contents/Helpers/Inner.app"),
                               withIntermediateDirectories: true)
        try fm.createDirectory(at: root.appendingPathComponent("Top.app"), withIntermediateDirectories: true)
        // A DMG-style alias to the host's /Applications must not be followed.
        try fm.createSymbolicLink(at: root.appendingPathComponent("Applications"),
                                  withDestinationURL: URL(fileURLWithPath: "/Applications"))

        let found = CaskArtifactFetcher.appBundles(in: root).map(\.lastPathComponent)
        XCTAssertEqual(found, ["Top.app", "Foo.app"])   // shallowest first, no Inner.app
    }

    func testPinnedCacheUsesVerifiedCopyAndFetchesOnceOnMiss() async throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? fm.removeItem(at: root) }
        let bundle = root.appendingPathComponent("source/Fixture.app")
        try fm.createDirectory(at: bundle, withIntermediateDirectories: true)
        try Data("fixture".utf8).write(to: bundle.appendingPathComponent("marker"))
        let fresh = root.appendingPathComponent("fresh.zip")
        let cache = root.appendingPathComponent("cache.zip")
        _ = try HomebrewCaskInventory.runChecked(URL(fileURLWithPath: "/usr/bin/ditto"),
            ["-c", "-k", "--keepParent", bundle.path, fresh.path], timeout: 10)
        let digest = try ProvenanceReader.sha256(of: fresh)
        let brew = root.appendingPathComponent("brew")
        let log = root.appendingPathComponent("fetch.log")
        try Data().write(to: log)
        try """
        #!/bin/sh
        cd "$(dirname "$0")" || exit 1
        case "$1" in
        --cache) echo "$PWD/cache.zip" ;;
        fetch) echo fetch >> fetch.log && cp fresh.zip cache.zip ;;
        *) exit 2 ;;
        esac
        """.write(to: brew, atomically: true, encoding: .utf8)
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: brew.path)
        func calls() throws -> Int { try String(contentsOf: log, encoding: .utf8).split(separator: "\n").count }
        var phases: [String] = []
        var replaceOnUnpack = false
        var failInBody = false
        func run(_ pin: String?) async throws {
            phases.removeAll()
            try await CaskArtifactFetcher.withDownloadedApp(brew: brew, token: "fixture", expectedSHA256: pin,
                progress: { phase in
                    switch phase {
                    case .downloading: phases.append("downloading")
                    case .unpacking:
                        phases.append("unpacking")
                        if replaceOnUnpack { try? Data("replaced".utf8).write(to: cache, options: .atomic) }
                    }
                }) { app, scannedDigest in
                    XCTAssertEqual(scannedDigest, digest)
                    XCTAssertEqual(try String(contentsOf: app.appendingPathComponent("marker"), encoding: .utf8), "fixture")
                    if failInBody { throw CaskArtifactFetcher.FetchError.noAppInside }
                }
        }

        try await run(digest) // initially missing
        XCTAssertEqual(try calls(), 1)
        XCTAssertEqual(phases, ["downloading", "unpacking"])
        replaceOnUnpack = true
        try await run(digest.uppercased())
        XCTAssertEqual(try calls(), 1)
        XCTAssertEqual(phases, ["unpacking"])
        replaceOnUnpack = false
        try await run(digest) // stale bytes left by the observer
        XCTAssertEqual(try calls(), 2)
        XCTAssertEqual(phases, ["downloading", "unpacking"])
        failInBody = true
        do { try await run(digest); XCTFail("Expected body failure") }
        catch CaskArtifactFetcher.FetchError.noAppInside {}
        XCTAssertEqual(try calls(), 2)
        failInBody = false
        for pin in [nil, "no_check", ":no_check"] {
            try await run(pin)
            XCTAssertEqual(phases, ["downloading", "unpacking"])
        }
        XCTAssertEqual(try calls(), 5)
        for pin in ["invalid", String(repeating: "0", count: 64)] {
            do { try await run(pin); XCTFail("Expected checksum failure") }
            catch CaskArtifactFetcher.FetchError.fetchFailed {}
            XCTAssertEqual(phases, ["downloading", "unpacking"])
        }
        XCTAssertEqual(try calls(), 7)

        // Lookahead keeps its private, verified bytes across an arbitrary delay.
        // Opening the prepared app must never fetch again or reopen the cache.
        let prepared = try CaskArtifactFetcher.prepareDownload(brew: brew, token: "fixture", expectedSHA256: nil)
        XCTAssertEqual(try calls(), 8)
        try fm.removeItem(at: cache)
        try await prepared.withApp(preferredAppName: "Fixture.app", pkgPath: nil) { app, scannedDigest in
            XCTAssertEqual(scannedDigest, digest)
            XCTAssertEqual(try String(contentsOf: app.appendingPathComponent("marker"), encoding: .utf8), "fixture")
        }
        XCTAssertEqual(try calls(), 8)

        let invalidZip = Data("not a zip".utf8)
        try invalidZip.write(to: cache, options: .atomic)
        do { try await run(ProvenanceReader.sha256(of: cache)); XCTFail("Expected extraction failure") }
        catch CaskArtifactFetcher.FetchError.extractionFailed {}
        XCTAssertEqual(phases, ["unpacking"])
        XCTAssertEqual(try calls(), 8)
    }

    /// Live end-to-end `.pkg`-in-`.dmg` check (downloads GPG Suite, ~30 MB).
    /// Opt in with `AUDITCTL_LIVE_FETCH=1`.
    func testLiveFetchExpandsPkgInsideDmg() async throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["AUDITCTL_LIVE_FETCH"] == "1",
                          "set AUDITCTL_LIVE_FETCH=1 to run")
        let name = try await CaskArtifactFetcher.withDownloadedApp(
            token: "gpg-suite", preferredAppName: "GPG Keychain.app", pkgPath: "Install.pkg"
        ) { app in app.lastPathComponent }
        XCTAssertEqual(name, "GPG Keychain.app")
    }
}
