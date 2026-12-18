import XCTest

private let lan = DnsRule(names: "lan", server: "100.64.0.53", via: .tailscale)
private let home = DnsRule(names: "home.arpa", server: "192.168.1.1", via: .wireGuard)
private let router = WgPeer(name: "Home", privateKey: "fixture", address: ["192.168.1.2/24"], publicKey: "fixture",
                            endpoint: "router.example:51820", allowedIps: ["192.168.1.0/24"])
private var both: Setup {
    var setup = Setup()
    setup.home.tailscale = true
    setup.home.wg = router
    return setup
}
private var wireGuardOnly: Setup {
    var setup = Setup()
    setup.home.wg = router
    return setup
}
private let full = (0..<DnsRules.max).map { DnsRule(names: "rule\($0).lan", server: lan.server, via: lan.via) }
private let tailnet = DnsRules.EffectiveRule(names: "corp.example", action: .tailnet(server: "100.64.0.53"))

/// The line the Local names row shows is the page's own summary, for every state it can be in.
final class LocalNamesEntryTextTests: XCTestCase {
    func testRowLineForEverySummaryState() {
        XCTAssertEqual(entry(.home, []).caption, "None yet")
        XCTAssertEqual(entry(.home, [lan]).caption, "1 of yours")
        XCTAssertEqual(entry(.home, full).caption, "32 of yours")
        XCTAssertEqual(entry(.home, [lan, home], status: .stopped).caption, "2 of yours · 1 not working")
        XCTAssertEqual(entry(.home, [], effective: [tailnet], useTailnetRules: true).caption, "1 from your tailnet")
        XCTAssertEqual(entry(.home, [lan, home], status: .stopped, effective: [tailnet], useTailnetRules: true).caption,
                       "2 of yours · 1 from your tailnet · 2 not working")
        // The tailnet's rules count only with the page's switch on, and only while Tailscale is set up.
        XCTAssertEqual(entry(.home, [lan], effective: [tailnet]).caption, "1 of yours")
        XCTAssertEqual(entry(.home, [lan], effective: [tailnet], useTailnetRules: true).caption,
                       "1 of yours · 1 from your tailnet")
        XCTAssertEqual(entry(.home, [home], setup: wireGuardOnly, effective: [tailnet], useTailnetRules: true).caption,
                       "1 of yours")
    }

    func testEachPaneNamesItsOwnBackAndRoute() {
        XCTAssertEqual(entry(.home, []).title, "Local names")
        XCTAssertEqual(entry(.home, []).backTitle, "Home access")
        XCTAssertEqual(entry(.home, []).route, "local-names/home")
        XCTAssertEqual(entry(.tailscale, []).backTitle, "Tailscale")
        XCTAssertEqual(entry(.tailscale, []).route, "local-names/tailscale")
        XCTAssertEqual(LocalNamesEntryText.pane(route: "local-names/home"), .home)
        XCTAssertEqual(LocalNamesEntryText.pane(route: "local-names/tailscale"), .tailscale)
        for pane in LocalNamesEntryText.Pane.allCases {
            XCTAssertEqual(LocalNamesEntryText.pane(route: entry(pane, []).route), pane)
        }
        // A provider id in the same settings path is not a Local names route.
        XCTAssertNil(LocalNamesEntryText.pane(route: "mullvad"))
        XCTAssertNil(LocalNamesEntryText.pane(route: "local-names"))
        XCTAssertNil(LocalNamesEntryText.pane(route: "local-names/other"))
    }

    func testVoiceOverNamesTheRowAndItsLine() {
        XCTAssertEqual(entry(.tailscale, []).accessibilityLabel, "Local names, None yet")
        XCTAssertEqual(entry(.tailscale, [lan, home], status: .stopped).accessibilityLabel,
                       "Local names, 2 of yours · 1 not working")
    }

    private func entry(_ pane: LocalNamesEntryText.Pane, _ rules: [DnsRule], setup: Setup = both,
                       phase: Snapshot.Phase = .on, status: TailscaleStatus? = .connected,
                       effective: [DnsRules.EffectiveRule] = [],
                       useTailnetRules: Bool = false) -> LocalNamesEntryText {
        LocalNamesEntryText(pane: pane, rules: rules, setup: setup, phase: phase, tailscaleStatus: status,
                            effective: effective, useTailnetRules: useTailnetRules)
    }
}

final class LocalNamesGateTests: XCTestCase {
    func testSavedRulesKeepHomeEntryAndDeletionAfterBothTunnelsAreRemoved() {
        var setup = Setup()
        setup.prefs.dnsRules = [lan, home]
        let gate = LocalNamesGate.production
        let row = LocalNamesEntryText(pane: .home, rules: setup.prefs.dnsRules, setup: setup,
                                     phase: .on, tailscaleStatus: nil)
        XCTAssertEqual(gate.entry(row, homeThroughTailscale: false, hasSavedRules: true), row)
        XCTAssertFalse(gate.isOffered(on: .tailscale, homeThroughTailscale: false, hasSavedRules: true))
        XCTAssertFalse(gate.isOffered(homeThroughTailscale: false, hasSavedRules: false))

        let text = LocalNamesText(rules: setup.prefs.dnsRules, setup: setup, phase: .on, tailscaleStatus: nil)
        XCTAssertEqual(text.rows.map(\.status), ["Tailscale isn't set up, these names won't resolve",
                                                 "Home WireGuard isn't set up, these names won't resolve"])
        XCTAssertEqual(LocalNamesDraft.removed(lan, from: setup.prefs.dnsRules), .changed([home]))
    }

    func testProductionOpensHomeEntryForEitherTunnel() {
        let gate = LocalNamesGate.production
        XCTAssertTrue(gate.showsManualRules)
        for pane in LocalNamesEntryText.Pane.allCases {
            let row = LocalNamesEntryText(pane: pane, rules: [], setup: Setup(), phase: .off, tailscaleStatus: nil)
            XCTAssertNil(gate.entry(row, homeThroughTailscale: false))
            XCTAssertEqual(gate.entry(row, homeThroughTailscale: true), row)
            XCTAssertEqual(gate.entry(row, homeThroughTailscale: false, homeThroughWireGuard: true), pane == .home ? row : nil)
        }
    }
}
