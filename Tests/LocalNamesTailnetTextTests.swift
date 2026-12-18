import AppKit
import SwiftUI
import XCTest

final class LocalNamesTailnetTextTests: XCTestCase {
    func testAppliedRowsAndResolverCaptions() throws {
        let copy = try report([route("corp.example", server: "100.64.0.53"), route("internal.example"),
                               route("public.example", server: "192.0.2.53", tailnet: false)])
        let text = present(copy, defaultTunnel: true)
        XCTAssertEqual(text.rows.map(\.detail), [
            "100.64.0.53 through Tailscale · Applied",
            "Tailscale · Applied",
            "192.0.2.53 through the default VPN route · Applied"
        ])
        XCTAssertEqual(text.rows.map(\.warning), [false, false, false])
        XCTAssertEqual(text.summary, "3 rules from your tailnet")
    }

    /// a row names the resolver and how it is reached, never an answer it has not seen.
    func testRowsNameTheResolverWithoutSayingItAnswered() throws {
        let copy = try report([route("corp.example", server: "100.64.0.53"), route("other.ts.net")])
        let text = present(copy)
        XCTAssertEqual(text.rows.map(\.detail), ["100.64.0.53 through Tailscale · Applied", "Tailscale · Applied"])
        XCTAssertFalse(text.rows.contains { $0.detail.contains("Answered") }, "\(text.rows.map(\.detail))")
    }

    func testManualOverrideAndAllDNSNamesAreNotUsed() throws {
        let copy = try report([route("."), route("child.corp.example"), route("corp.example")])
        let manual = DnsRule(names: "corp.example", server: "192.0.2.1", via: .wireGuard)
        let text = present(copy, manual: [manual])
        XCTAssertEqual(text.rows.map(\.title), ["All DNS names (.)", "child.corp.example", "corp.example"])
        XCTAssertEqual(text.rows.map(\.detail), [
            "Not applied: unbraid doesn't override all DNS",
            "Your rule for corp.example is used instead", "Your rule for corp.example is used instead"
        ])
        XCTAssertEqual(text.summary, "3 rules from your tailnet, 3 not used")
    }

    func testSignInRefusalOnlyMarksTheAffectedRule() throws {
        let copy = try report([route("."), route("corp.example"), route("lan")])
        let waiting = TsDns.publish(copy, nil, configured: nil, backendState: "NeedsLogin", live: true)
        let manual = DnsRule(names: "lan", server: "192.0.2.1", via: .wireGuard)
        let text = present(waiting, manual: [manual], signInWanted: true)
        XCTAssertEqual(text.rows.map(\.warning), [false, true, false])
        XCTAssertEqual(text.rows.map(\.detail), [
            "Not applied: unbraid doesn't override all DNS",
            "Refused until Tailscale signs in again", "Your rule for lan is used instead"
        ])
        XCTAssertEqual(text.summary, "3 rules from your tailnet, 1 not working")
        XCTAssertEqual(text.footer, "Waiting for Tailscale to sign in again. Until then these names are refused.")
    }

    func testHomeOffForcesSwitchOffAndDisablesIt() throws {
        let copy = try report([route("."), route("corp.example")])
        let text = present(copy, home: false, signInWanted: true)
        XCTAssertFalse(text.switchOn)
        XCTAssertFalse(text.switchEnabled)
        XCTAssertEqual(text.switchDetail, "Off while Home through Tailscale is off")
        XCTAssertEqual(text.rows.map(\.detail), Array(repeating: "Not used while Home through Tailscale is off", count: 2))
        XCTAssertEqual(text.rows.map(\.warning), [false, false])
        XCTAssertEqual(text.summary, "2 rules from your tailnet, not used")
        XCTAssertNil(text.footer)
    }

    func testOptOutKeepsSwitchEnabledAndRowsReadable() throws {
        let text = present(try report([route("corp.example")]), useRules: false)
        XCTAssertFalse(text.switchOn)
        XCTAssertTrue(text.switchEnabled)
        XCTAssertEqual(text.rows.first?.detail, "Not used while Use your tailnet's rules is off")
        XCTAssertEqual(text.summary, "1 rule from your tailnet, not used")
    }

    func testUnreadAndEmptyHaveDifferentFooters() throws {
        let unread = present(nil)
        let empty = present(try report([]))
        XCTAssertTrue(unread.switchOn)
        XCTAssertTrue(unread.switchEnabled)
        XCTAssertEqual(unread.switchDetail, "Set by your tailnet's admin. Read here, changed in Tailscale")
        XCTAssertEqual(unread.footer, "Not read from Tailscale yet.")
        XCTAssertEqual(empty.footer, "Your tailnet hasn't set any.")
        XCTAssertTrue(unread.rows.isEmpty)
        XCTAssertTrue(empty.rows.isEmpty)
        XCTAssertNil(unread.summary)
        XCTAssertNil(empty.summary)
    }

    func testReverseAndUnconfirmedRulesSayNotWorking() throws {
        let copy = try report([route("2.0.192.in-addr.arpa", server: "100.64.0.53"), route("corp.example")])
        let waiting = TsDns.publish(copy, nil, configured: nil, backendState: "Running", live: true, lost: true)
        let confirmed = present(copy, signInWanted: true)
        XCTAssertEqual(confirmed.rows.map(\.detail), ["Not working: reverse DNS isn't supported", "Tailscale · Applied"])
        XCTAssertEqual(confirmed.summary, "2 rules from your tailnet, 1 not working")
        XCTAssertNil(confirmed.footer)
        let unconfirmed = present(waiting)
        XCTAssertEqual(unconfirmed.rows.map(\.detail), ["Not working: reverse DNS isn't supported", "Not working: Tailscale hasn't confirmed this rule"])
        XCTAssertEqual(unconfirmed.rows.map(\.warning), [true, true])
        XCTAssertEqual(unconfirmed.summary, "2 rules from your tailnet, 2 not working")
        XCTAssertNil(unconfirmed.footer)
    }

    func testResolverFreeTSNetIsAnsweredEvenWithoutAnEffectiveRule() throws {
        let text = present(try report([route("outside.example", server: "192.0.2.53", tailnet: false),
                                       route("other.ts.net")]))
        XCTAssertEqual(text.rows.map(\.detail), [
            "Tailscale · Applied", "Not working: no DNS server is available for this rule"
        ])
        XCTAssertEqual(text.rows.map(\.warning), [false, true])
        XCTAssertEqual(text.summary, "2 rules from your tailnet, 1 not working")
    }

    func testConfiguredRulesReportLiveConnectionState() throws {
        let copy = try report([route("corp.example", server: "100.64.0.53"), route("internal.example"),
                               route("other.ts.net"), route("public.example", server: "192.0.2.53", tailnet: false)])
        let cases: [(Snapshot.Phase, TailscaleStatus?, String)] = [
            (.off, .connected, "VPN disconnected"),
            (.connecting, .stopped, "VPN connecting"),
            (.paused, .connected, "VPN paused"),
            (.on, nil, "Tailscale starting"),
            (.on, .starting, "Tailscale starting"),
            (.on, .stopped, "Tailscale stopped"),
            (.on, .signInNeeded, "Tailscale sign-in needed"),
            (.on, .awaitingApproval, "Tailscale approval needed"),
            (.on, .unknown, "Tailscale status unavailable")
        ]
        for (phase, status, detail) in cases {
            let text = present(copy, defaultTunnel: true, vpnPhase: phase, tailscaleStatus: status)
            XCTAssertEqual(text.rows.map(\.detail), [
                "100.64.0.53 through Tailscale · \(detail)",
                "Tailscale · \(detail)",
                "Tailscale · \(detail)",
                "192.0.2.53 through the default VPN route · \(detail)"
            ])
            XCTAssertEqual(text.rows.map(\.warning), [false, false, false, false])
        }
    }

    @MainActor
    func testSectionRendersAccessibleRowsAndTogglesItsBinding() throws {
        let copy = try report([route("corp.example")])
        var useRules = true
        let changed = XCTestExpectation(description: "The switch writes to its binding")
        let section = LocalNamesTailnetSection(
            report: copy, effective: DnsRules.effective(manual: [], tailnet: copy),
            homeThroughTailscale: true, signInWanted: false,
            vpnPhase: .on, tailscaleStatus: .starting,
            useTailnetRules: Binding(get: { useRules }, set: { value in
                useRules = value
                changed.fulfill()
            })
        )
        let host = NSHostingView(rootView: VStack { section }.environment(\.accessibilityEnabled, true))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 440, height: 480),
                              styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = host
        defer { window.close() }
        host.layoutSubtreeIfNeeded()

        let elements = accessibleDescendants(of: host)
        let captions = elements.flatMap { element in
            [attribute("accessibilityLabel", of: element), attribute("accessibilityValue", of: element)]
                .compactMap { $0 as? String }
        }
        XCTAssertTrue(captions.contains("From your tailnet"), "\(captions)")
        XCTAssertTrue(captions.contains("1 rule from your tailnet"), "\(captions)")
        XCTAssertTrue(captions.contains { $0.contains("corp.example") && $0.contains("Tailscale · Tailscale starting") },
                      "The name and status should be spoken together. \(captions)")
        let toggle = try XCTUnwrap(elements.first {
            attribute("accessibilityLabel", of: $0) as? String == "Use your tailnet's rules"
        }, "The switch should expose its VoiceOver label.")
        XCTAssertEqual(attribute("accessibilityHelp", of: toggle) as? String,
                       "Set by your tailnet's admin. Read here, changed in Tailscale")
        XCTAssertEqual(attribute("accessibilityValue", of: toggle) as? NSNumber, 1)
        XCTAssertTrue(try press(toggle))
        wait(for: [changed], timeout: 1)
        XCTAssertFalse(useRules)
    }

    // SwiftUI's nodes implement AppKit's accessibility selectors without adopting NSAccessibilityProtocol.
    @MainActor
    private func accessibleDescendants(of element: NSObject) -> [NSObject] {
        let children = attribute("accessibilityChildren", of: element) as? [NSObject] ?? []
        return children + children.flatMap { accessibleDescendants(of: $0) }
    }

    @MainActor
    private func attribute(_ name: String, of element: NSObject) -> Any? {
        let selector = NSSelectorFromString(name)
        guard element.responds(to: selector) else { return nil }
        return element.perform(selector)?.takeUnretainedValue()
    }

    @MainActor
    private func press(_ element: NSObject) throws -> Bool {
        let selector = NSSelectorFromString("accessibilityPerformPress")
        let implementation = try XCTUnwrap(element.responds(to: selector) ? element.method(for: selector) : nil)
        // Unlike the object-valued attributes, this AppKit selector returns a BOOL.
        typealias Press = @convention(c) (NSObject, Selector) -> ObjCBool
        return unsafeBitCast(implementation, to: Press.self)(element, selector).boolValue
    }

    private func present(_ copy: TsDns?, manual: [DnsRule] = [], home: Bool = true, useRules: Bool = true,
                         signInWanted: Bool = false, defaultTunnel: Bool = false, vpnPhase: Snapshot.Phase = .on,
                         tailscaleStatus: TailscaleStatus? = .connected) -> LocalNamesTailnetText {
        LocalNamesTailnetText(report: copy,
                              effective: DnsRules.effective(manual: manual, tailnet: copy, hasDefaultTunnel: defaultTunnel),
                              homeThroughTailscale: home, useTailnetRules: useRules, signInWanted: signInWanted,
                              vpnPhase: vpnPhase, tailscaleStatus: tailscaleStatus)
    }

    private func route(_ domain: String, server: String? = nil, tailnet: Bool = true) -> [String: Any] {
        let resolvers: [[String: Any]] = server.map {
            [["addr": $0, "tailnet": tailnet, "bootstrap": [], "useWithExitNode": false]]
        } ?? []
        return ["domain": domain, "resolvers": resolvers]
    }

    private func report(_ routes: [[String: Any]]) throws -> TsDns {
        let data = try JSONSerialization.data(withJSONObject: [
            "available": true, "controlURL": "https://controlplane.tailscale.com", "tailnet": "example.com",
            "selfUser": "userid:42", "magicDNS": true, "magicDNSSuffix": "tail1234.ts.net",
            "routes": routes, "searchDomains": []
        ])
        return try XCTUnwrap(TsDns.parse(String(decoding: data, as: UTF8.self)))
    }
}
