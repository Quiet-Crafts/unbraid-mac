import XCTest

/// When a new engine leaves the tunnel's network settings as macOS has them.
final class KeptSettingsTests: XCTestCase {
    private let one = Route(id: "one", loc: Location(provider: "example"))
    private let two = Route(id: "two", loc: Location(provider: "example"))
    private let other = Route(id: "other", loc: Location(provider: "elsewhere"))
    private var setup: Setup {
        var s = Setup(routes: [one, two, other], defaultRoute: one.id)
        s.apps = ["com.example.a": two.id, "com.example.b": other.id]
        return s
    }

    private func link(_ ip: String, dns: String) -> Link {
        let server = Server(name: ip, host: "peer.example", ip: ip, publicKey: ProviderFixtures.key, load: -1)
        return .wg(server, WgPeer(name: ip, privateKey: ProviderFixtures.priv, address: ["10.2.0.2/32"], publicKey: server.publicKey,
                                  endpoint: "\(ip):51820", allowedIps: ["0.0.0.0/0"], dns: [dns]))
    }

    /// As the extension runs it, on [block].
    private func run(_ s: Setup, first: String = "1.2.3.4", block: Int = 0) throws -> String {
        let input = Compiler.Input(setup: s, links: [one.id: link(first, dns: "10.2.0.1"), two.id: link("1.2.3.5", dns: "10.2.0.1"), other.id: link("1.2.3.6", dns: "10.64.0.1")],
                                   apps: ["com.example.a": ["^/Applications/A\\.app/"], "com.example.b": ["^/Applications/B\\.app/"]],
                                   selfPattern: Compiler.pattern(forPath: "/Applications/unbraid.app"), tsSuffix: nil)
        return try ConfigVet.fakeBlock(ConfigVet.check(Compiler.compile(input)), block)
    }

    private let network = KeptSettings.Network(mtu: 1420, addresses: ["172.19.0.1/30"], routes: [], excluded: [], resolvers: ["172.19.0.2"], search: "")

    /// Whether an engine running [next] in place of one that ran [setup] leaves the settings.
    private func keeps(_ next: String, network after: KeptSettings.Network? = nil) throws -> Bool {
        var kept = KeptSettings()
        kept.willRun(try run(setup))
        XCTAssertFalse(kept.keeps(network), "The first engine always hands them over")
        kept.handingOver()
        kept.handedOver(network)
        kept.willRun(next)
        return kept.keeps(after ?? network)
    }

    func testEverydayChangesLeaveThem() throws {
        XCTAssertTrue(try keeps(run(setup)), "The same configuration, as after a start without the app")
        XCTAssertTrue(try keeps(run(setup, first: "4.3.2.1")), "Another server for the default route")
        var s = setup
        s.apps["com.example.a"] = other.id
        XCTAssertNotEqual(try run(s), try run(setup))
        XCTAssertTrue(try keeps(run(s)), "An app on another route")
    }

    func testWhatMacOSRemembersMayBeWrong() throws {
        var s = setup
        s.defaultRoute = other.id
        XCTAssertFalse(try keeps(run(s)), "Another default route with another resolver")
        s.defaultRoute = two.id
        XCTAssertFalse(try keeps(run(s)), "Another VPN's resolver at the same address")
        s.defaultRoute = DIRECT
        XCTAssertFalse(try keeps(run(s)), "Direct as the default: the local resolver")
        s = setup
        s.prefs.lan.toggle()
        XCTAssertFalse(try keeps(run(s)), "Local names go to another resolver")
        s = setup
        s.sites = ["example.org": two.id]
        XCTAssertFalse(try keeps(run(s)), "A website with a route of its own")
        XCTAssertFalse(try keeps(run(setup, block: 1)), "Other stand-in addresses")
    }

    func testAnythingElseMacOSIsToldHandsThemOver() throws {
        let same = try run(setup)
        let changes: [(inout KeptSettings.Network) -> Void] = [
            { $0.mtu = 1280 }, { $0.addresses = ["172.19.0.1/29"] }, { $0.routes = ["10.0.0.0/8"] }, { $0.excluded = ["192.168.0.0/16"] },
            { $0.resolvers = [] }, { $0.search = "tail.example.org" },
        ]
        for change in changes {
            var after = network
            change(&after)
            XCTAssertFalse(try keeps(same, network: after), "\(after)")
        }
    }

    func testUnknownHandsThemOver() throws {
        XCTAssertFalse(try keeps("{}"))
        XCTAssertFalse(try keeps("not a configuration"))
        // macOS never confirmed the last ones (a deadline, a stop meanwhile).
        var kept = KeptSettings()
        kept.willRun(try run(setup))
        kept.handingOver()
        kept.handedOver(network)
        kept.handingOver()
        XCTAssertFalse(kept.keeps(network))
        // A configuration nobody could read ran in between: what it answered isn't known.
        kept.willRun("{}")
        kept.handedOver(network)
        kept.willRun(try run(setup))
        XCTAssertFalse(kept.keeps(network))
    }

    func testOnlyRulesMacOSsResolverCanMatchCount() {
        func answers(_ rule: String) -> String? {
            KeptSettings.answers(#"{"dns":{"servers":[{"tag":"a","type":"local"}],"rules":[\#(rule)],"final":"a"}}"#)
        }
        let none = answers("")
        XCTAssertNotNil(none)
        XCTAssertEqual(answers(#"{"process_path_regex":["^/A/"],"action":"predefined","rcode":"REFUSED"}"#), none)
        XCTAssertNotEqual(answers(#"{"process_path_regex":["^/A/","^/usr/sbin/mDNSResponder$"],"server":"a"}"#), none, "macOS's resolver has a route of its own")
        XCTAssertNotEqual(answers(#"{"process_path_regex":"^/A/","server":"a"}"#), none, "Not a list: not read, so it counts")
        XCTAssertEqual(answers(#"{"inbound":["r-one"],"action":"predefined","rcode":"REFUSED"}"#), none)
        XCTAssertNotEqual(answers(#"{"inbound":["r-one","tun"],"action":"predefined","rcode":"REFUSED"}"#), none)
        XCTAssertNotEqual(answers(#"{"inbound":"tun","action":"predefined","rcode":"REFUSED"}"#), none)
        XCTAssertNotEqual(answers(#"{"inbound":["r-one"],"invert":true,"action":"predefined","rcode":"REFUSED"}"#), none)
        XCTAssertNotEqual(answers(#"{"domain":["x.example"],"action":"predefined","rcode":"NXDOMAIN"}"#), none)
    }

    /// An OpenVPN server and a tailnet name their own resolvers: the configuration only says which tunnel to ask.
    func testAResolverTheTunnelNamesCountsWithItsTunnel() {
        func answers(_ remote: String, listed: String = "endpoints", kind: String = "openvpn") -> String? {
            KeptSettings.answers(#"{"dns":{"servers":[{"tag":"a","type":"\#(kind)","endpoint":"r-one"}],"rules":[],"final":"a"},"\#(listed)":[{"tag":"r-one","remote":"\#(remote)","key":"secret-key"}]}"#)
        }
        XCTAssertNotNil(answers("192.0.2.1"))
        XCTAssertEqual(answers("192.0.2.1"), answers("192.0.2.1"))
        XCTAssertNotEqual(answers("192.0.2.1"), answers("192.0.2.2"))
        XCTAssertNotEqual(answers("192.0.2.1", kind: "tailscale"), answers("192.0.2.2", kind: "tailscale"))
        XCTAssertFalse(answers("192.0.2.1")?.contains("secret-key") ?? true)
        XCTAssertNil(answers("192.0.2.1", listed: "nowhere"))
    }

    /// Only a resolver's address and kind are read from it: a name nothing has, or one had twice, is not guessed at.
    func testANameThatIsNotClearIsUnknown() {
        func answers(_ servers: String, _ rules: String = "[]") -> String? {
            KeptSettings.answers(#"{"dns":{"servers":\#(servers),"rules":\#(rules),"final":"a"}}"#)
        }
        XCTAssertNotNil(answers(#"[{"tag":"a","type":"local"}]"#))
        XCTAssertNil(answers(#"[{"tag":"b","type":"local"}]"#))
        XCTAssertNil(answers(#"[{"tag":"a","type":"local"},{"tag":"a","type":"udp","server":"10.2.0.1"}]"#))
        XCTAssertNil(answers(#"[{"tag":"a","type":"local"}]"#, #"[{"type":"logical","mode":"and","rules":[{"domain":["x"]}],"server":"gone"}]"#))
        XCTAssertNotEqual(answers(#"[{"tag":"a","type":"local"}]"#, #"[{"process_path_regex":["^/A/"],"invert":true,"server":"a"}]"#),
                          answers(#"[{"tag":"a","type":"local"}]"#), "A rule for every program but one is macOS's resolver's too")
    }
}
