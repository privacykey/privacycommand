#if !SWIFT_PACKAGE
import AppKit
import SwiftUI
import XCTest
@testable import privacycommand

/// Host the actual inspector so a newly introduced disclosure of raw strings
/// is caught even while the disclosure is collapsed.
@MainActor
final class HostnameInspectorViewTests: XCTestCase {
    func testSelectedHostnameShowsOnlyTargetedDisassembly() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let source = root.appendingPathComponent("fixture.c")
        let binary = root.appendingPathComponent("Fixture")
        try """
        #include <stdio.h>
        #include <netdb.h>
        int main(void) {
            puts("https://user:private-token@unrelated.example.org/private-path");
            struct addrinfo *out = NULL;
            return getaddrinfo("updates.example.org", "443", NULL, &out);
        }
        """.write(to: source, atomically: true, encoding: .utf8)
        let compiler = try Process.run(URL(fileURLWithPath: "/usr/bin/xcrun"), arguments: ["clang", "-O0", source.path, "-o", binary.path])
        compiler.waitUntilExit()
        XCTAssertEqual(compiler.terminationStatus, 0)

        let enhanced = NSAccessibility.Attribute(rawValue: "AXEnhancedUserInterface")
        let previous = NSApp.accessibilityAttributeValue(enhanced) as? Bool ?? false
        NSApp.accessibilitySetValue(true, forAttribute: enhanced)
        defer { NSApp.accessibilitySetValue(previous, forAttribute: enhanced) }

        func rendered(_ host: String?, until expected: String) async -> String {
            let view = NSHostingView(rootView: DisassemblySummaryView(executableURL: binary, onClose: {}, selectedHostname: host))
            let window = NSWindow(contentRect: CGRect(x: 0, y: 0, width: 950, height: 1200),
                                  styleMask: [.borderless], backing: .buffered, defer: false)
            window.contentView = view
            window.setFrameOrigin(NSPoint(x: -10000, y: -10000))
            window.orderBack(nil)
            defer { window.orderOut(nil); window.contentView = nil }
            let deadline = Date().addingTimeInterval(20)
            var text = ""
            repeat {
                try? await Task.sleep(nanoseconds: 100_000_000)
                view.layoutSubtreeIfNeeded()
                var labels = [String]()
                var seen = Set<ObjectIdentifier>()
                func visit(_ object: Any) {
                    guard let node = object as? NSObject,
                          seen.insert(ObjectIdentifier(node)).inserted else { return }
                    // SwiftUI's virtual nodes implement the AppKit accessibility
                    // selectors without adopting NSAccessibilityProtocol.
                    func attribute(_ selector: Selector) -> AnyObject? {
                        node.responds(to: selector) ? node.perform(selector)?.takeUnretainedValue() : nil
                    }
                    if let label = attribute(#selector(NSAccessibilityProtocol.accessibilityLabel)) as? String { labels.append(label) }
                    if let value = attribute(#selector(NSAccessibilityProtocol.accessibilityValue)) as? String { labels.append(value) }
                    for child in attribute(#selector(NSAccessibilityProtocol.accessibilityChildren)) as? [Any] ?? [] { visit(child) }
                }
                visit(window)
                text = labels.joined(separator: "\n")
            } while !text.contains(expected) && Date() < deadline
            return text
        }
        let generic = await rendered(nil, until: "Embedded string literals from disassembly")
        XCTAssertTrue(generic.contains("Embedded URLs & domains"), generic)
        XCTAssertTrue(generic.contains("Embedded string literals from disassembly"), generic)
        let selected = await rendered("updates.example.org", until: "Instructions referencing a string containing")
        XCTAssertTrue(selected.contains("Instructions referencing a string containing updates.example.org"), selected)
        for forbidden in ["Embedded URLs & domains", "Embedded string literals from disassembly", "Detected patterns",
                          "What this binary can do", "unrelated.example.org", "private-token", "private-path"] {
            XCTAssertFalse(selected.contains(forbidden), selected)
        }
    }
}
#endif
