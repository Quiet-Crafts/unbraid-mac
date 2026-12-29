import XCTest

final class LocalNamesNetbirdTextTests: XCTestCase {
    func testThePageSaysWhichRulesAreRefusedAndWhichUnused() {
        XCTAssertTrue(LocalNamesNetbirdText.pageNote.contains("Rules from Tailscale or NetBird aren't used while you don't reach that network."))
    }

    /// Names past what a configuration takes go to the usual DNS server, and their line says so.
    func testNamesLeftOutOfALongReportSaySo() throws {
        var s = setup()
        s.home.nbDns = (100..<400).map { group("n\($0).example", "100.64.0.1", privateServer: true) }
        let rows = text(s).rows
        XCTAssertEqual(rows.count, 300)
        let left = rows.filter { $0.detail == "Not applied: your network has more than 256 rules. Its names may go to your Mac's usual DNS server instead" }
        XCTAssertEqual(left.count, 44)
        XCTAssertTrue(left.allSatisfy { $0.state == .notWorking })
        // The report is checked once for the page, not again for every line.
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().appending(path: "App/Core/LocalNamesNetbirdText.swift")
        let source = try String(contentsOf: file, encoding: .utf8)
        XCTAssertEqual(source.components(separatedBy: "netbirdReports(").count, 2)
        XCTAssertFalse(try XCTUnwrap(source.range(of: "private static func line(").map { source[$0.upperBound...] }).contains("netbirdReports("))
    }

    /// A DNS server NetBird was found to reach before says nothing about the tunnel a rule names.
    func testARememberedNetbirdFilterDoesNotMakeAnotherTunnelReachIt() {
        var s = Setup(routes: [], defaultRoute: DIRECT)
        s.home = Home(nbManagementUrl: "https://netbird.example.org", nbPrivateKey: Data(repeating: 1, count: 32).base64EncodedString(), nbFilter: "10.77.0.53")
        s.home.netbird = true
        s.home.tailscale = true
        XCTAssertFalse(LocalNamesText.reaches("10.77.0.53", via: .tailscale, setup: s))
        XCTAssertFalse(LocalNamesText.reaches("10.77.0.53", via: .wireGuard, setup: s))
        XCTAssertTrue(LocalNamesText.reaches("100.64.0.53", via: .tailscale, setup: s))
    }

    func testReportLinesAndSummary() throws {
        var s = setup()
        let running = try status(#"{"state":"running","network":"100.64.0.0/16"}"#)
        let off = text(s)
        XCTAssertEqual(off.footer, "None known. They are read while NetBird is connected.")
        XCTAssertEqual(text(s, status: running).footer, "Your NetBird network hasn’t set any for particular domains. unbraid doesn’t override all DNS.")
        s.home.nbDns = [group("lab.example", "100.64.0.1", privateServer: true)]
        XCTAssertEqual(text(s, status: running).rows.first?.detail, "Answered by 100.64.0.1 · Applied")
        XCTAssertEqual(text(s, status: running).summary, "1 rule from your NetBird network, all used")
        XCTAssertEqual(text(s, phase: .off).rows.first?.detail, "Answered by 100.64.0.1 · Applied when unbraid is on")
        XCTAssertEqual(text(s).rows.first?.detail, "Answered by 100.64.0.1 · NetBird is starting")

        s.home.nbRefused = true
        XCTAssertEqual(text(s).rows.first?.detail, "Refused until you sign in to NetBird again")
        let registered = try status(#"{"state":"starting","registered":true}"#)
        XCTAssertEqual(text(s, status: registered).rows.first?.detail, "Refused until NetBird connects")
        XCTAssertEqual(text(s, status: registered).summary, "1 rule from your NetBird network, 1 not used")
        s.home.nbRefused = false
        s.prefs.netbirdDns = false
        XCTAssertEqual(text(s).rows.first?.detail, "Not used: the switch is off")
        XCTAssertNil(text(s).summary)
        s.home.netbird = false
        XCTAssertEqual(text(s).rows.first?.detail, "Not used while Reach your NetBird network is off")
        XCTAssertEqual(text(s).switchDetail, "Off while Reach your NetBird network is off")
    }

    func testPrecedenceAndUnsupportedRules() throws {
        var s = setup()
        s.home.nbDns = [
            .init(names: "device.lab.example", servers: [], applies: true),
            group("netbird.cloud", "100.64.0.1", privateServer: true),
            group("0.64.100.in-addr.arpa", "100.64.0.1", privateServer: true),
            group("com", "100.64.0.1", privateServer: true, applies: false),
            group("outside.example", "9.9.9.9", privateServer: false),
            group("remote.example", "192.168.0.1", privateServer: true)
        ]
        s.prefs.dnsRules = [.init(names: "lab.example", server: "100.64.0.1", via: .netbird)]
        let status = try self.status(#"{"state":"running","network":"100.64.0.0/16"}"#)
        let lines = Dictionary(uniqueKeysWithValues: text(s, status: status).rows.map { ($0.title, $0.detail) })
        XCTAssertEqual(lines["device.lab.example"], "Your rule for lab.example is used instead")
        XCTAssertEqual(lines["netbird.cloud"], "Not applied: NetBird answers these names itself")
        XCTAssertEqual(lines["0.64.100.in-addr.arpa"], "Not supported: reverse lookups for these addresses are refused")
        XCTAssertEqual(lines["com"], "Not applied: many unrelated websites share this ending")
        XCTAssertEqual(lines["outside.example"], "These names won't resolve: your default route is Direct")
        XCTAssertEqual(lines["remote.example"], "These names won't resolve: 192.168.0.1 isn't reached through NetBird")
        XCTAssertEqual(text(s, status: status).summary, "6 rules from your NetBird network, 6 not used")
    }

    func testTailnetWinsAndPublicResolverUsesTheDefaultTunnel() throws {
        var s = setup()
        s.home.tailscale = true
        s.defaultRoute = "default-route"
        s.routes = [Route(id: s.defaultRoute, customName: "Work")]
        s.home.nbDns = [
            group("host.tailnet.ts.net", "100.64.0.1", privateServer: true),
            group("tailnet.example.org", "100.64.0.1", privateServer: true),
            group("public.example.org", "9.9.9.9", privateServer: false),
            .init(names: "box.example.org", servers: [], applies: true)
        ]
        let status = try self.status(#"{"state":"running","network":"100.64.0.0/16"}"#)
        let tailnet: [DnsRules.EffectiveRule] = [.init(names: "tailnet.example.org", action: .tailnetResolver)]
        let view = LocalNamesNetbirdText(setup: s, phase: .on, status: status, tailnet: tailnet, hasDefaultTunnel: true)
        let lines = Dictionary(uniqueKeysWithValues: view.rows.map { ($0.title, $0.detail) })
        XCTAssertEqual(lines["host.tailnet.ts.net"], "Not applied: your tailnet's names are answered through Tailscale already")
        XCTAssertEqual(lines["tailnet.example.org"], "Your tailnet's rule for tailnet.example.org is used instead")
        XCTAssertEqual(lines["public.example.org"], "Answered by 9.9.9.9 · asked through Work")
        XCTAssertEqual(lines["box.example.org"], "Answered by NetBird · Applied")
        XCTAssertEqual(view.summary, "4 rules from your NetBird network, 2 not used")
    }

    func testWebsiteRecordsHaveTheirOriginalScope() {
        var s = setup()
        s.home.nbDns = [
            .init(names: "box.example.org", servers: [], applies: true),
            .init(names: "*.mesh.example.org", servers: [], applies: true)
        ]
        s.sites = ["box.example.org": DIRECT, "child.box.example.org": DIRECT, "child.mesh.example.org": DIRECT,
                   "mesh.example.org": DIRECT, "blocked.mesh.example.org": BLOCK]
        XCTAssertEqual(Sites.rowText("box.example.org", name: "box.example.org", route: "Direct", in: s,
                                     netbirdSupported: true).aside, "Not applied")
        XCTAssertNil(Sites.notApplied("box.example.org", in: s, netbirdSupported: false))
        XCTAssertNil(Sites.notApplied("child.box.example.org", in: s, netbirdSupported: true))
        XCTAssertNotNil(Sites.notApplied("child.mesh.example.org", in: s, netbirdSupported: true))
        XCTAssertNil(Sites.notApplied("mesh.example.org", in: s, netbirdSupported: true))
        XCTAssertNil(Sites.notApplied("blocked.mesh.example.org", in: s, netbirdSupported: true))
        s.home.nbRefused = true
        XCTAssertEqual(Sites.notApplied("box.example.org", in: s, netbirdSupported: true),
                       "Not applied: this name is refused until you sign in to NetBird again. Only the names under it take the route")
    }

    func testThroughOptionsAndPureTailscaleNeighbour() {
        var s = setup()
        s.home.tailscale = true
        XCTAssertEqual(LocalNamesDraft.tunnels(s, netbirdSupported: true), [.tailscale, .netbird])
        XCTAssertEqual(LocalNamesDraft.tunnels(s, netbirdSupported: false), [.tailscale])
        s.home.netbird = false
        XCTAssertEqual(LocalNamesDraft.tunnels(s, netbirdSupported: true), [.tailscale])
        let ts = LocalNamesTailnetText(report: nil, effective: [], homeThroughTailscale: true, useTailnetRules: true,
                                     signInWanted: false, vpnPhase: .off, tailscaleStatus: nil)
        XCTAssertEqual(ts.switchDetail, "Set by your tailnet's admin. Read here, changed in Tailscale")
        XCTAssertEqual(ts.footer, "Not read from Tailscale yet.")
    }

    private func setup() -> Setup {
        var s = Setup()
        s.defaultRoute = DIRECT
        s.home.netbird = true
        s.home.nbManagementUrl = "https://netbird.example.org"
        s.home.nbPrivateKey = "fixture"
        return s
    }

    private func status(_ raw: String) throws -> NbStatus { try XCTUnwrap(NbStatus.parse(Data(raw.utf8))) }

    private func group(_ names: String, _ address: String, privateServer: Bool, applies: Bool = true) -> TsDns.Route {
        .init(names: names, servers: [.init(addr: address, tailnet: privateServer, useWithExitNode: false)], applies: applies)
    }

    private func text(_ s: Setup, phase: Snapshot.Phase = .on, status: NbStatus? = nil) -> LocalNamesNetbirdText {
        .init(setup: s, phase: phase, status: status)
    }
}
