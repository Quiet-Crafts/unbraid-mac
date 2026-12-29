import XCTest

/// A website with a route of its own counted in an app's place: what the extension takes and sends, and how the app
/// keys, attributes, sums and names it.
final class StatsSitesTests: XCTestCase {
    // MARK: The extension's side

    func testTheExtensionTakesOnlyAListThatCanBeASetupsWebsites() {
        XCTAssertEqual(SiteMatch.accepted([]), [])
        XCTAssertEqual(SiteMatch.accepted(["example.com", "api.example.org", "xn--bcher-kva.example", "a-b.c0"]),
                       ["example.com", "api.example.org", "xn--bcher-kva.example", "a-b.c0"])
        for bad in ["", "Example.com", "localhost", "example..com", ".example.com", "example.com.", "-a.example", "a-.example",
                    "ex_ample.com", "exämple.com", "example.com/x", "example.com:443", "*.example.com", " example.com",
                    "example.com\n", "\(String(repeating: "a", count: 64)).com"] {
            XCTAssertNil(SiteMatch.accepted(["example.org", bad]), bad)
        }
        // At most 253 bytes, and at most as many as a profile holds.
        let long = Array(repeating: String(repeating: "a", count: 62), count: 4).joined(separator: ".") + ".com" // 255
        XCTAssertNil(SiteMatch.accepted([long]))
        let fits = Array(repeating: String(repeating: "a", count: 62), count: 4).joined(separator: ".") + ".c" // 253
        XCTAssertEqual(fits.utf8.count, 253)
        XCTAssertEqual(SiteMatch.accepted([fits]), [fits])
        let full = (0..<SiteMatch.max).map { "s\($0).example" }
        XCTAssertEqual(SiteMatch.accepted(full), full)
        XCTAssertNil(SiteMatch.accepted(full + ["one-more.example"]))
        XCTAssertEqual(Sites.max, SiteMatch.max)
    }

    /// A connection to a stand-in address carries its name in the destination, with no name found beside it: that is
    /// how every connection under a website rule arrives.
    func testTheNameOfAConnectionIsItsDestinationWhenTheEngineFoundNoOther() {
        XCTAssertEqual(SiteMatch.name(domain: "", destination: "www.netflix.com:443"), "www.netflix.com")
        XCTAssertEqual(SiteMatch.name(domain: "sniffed.example.org", destination: "192.0.2.7:443"), "sniffed.example.org")
        XCTAssertEqual(SiteMatch.name(domain: "sniffed.example.org", destination: "other.example:443"), "sniffed.example.org")
        XCTAssertEqual(SiteMatch.name(domain: "", destination: "192.0.2.7:443"), "192.0.2.7")
        XCTAssertEqual(SiteMatch.name(domain: "", destination: "[2001:db8::1]:443"), "")
        XCTAssertEqual(SiteMatch.name(domain: "", destination: "netflix.com"), "netflix.com")
        XCTAssertEqual(SiteMatch.name(domain: "", destination: ""), "")
        let sites = ["netflix.com", "example.org"]
        func site(_ domain: String, _ destination: String) -> String? { SiteMatch.match(SiteMatch.name(domain: domain, destination: destination), sites) }
        XCTAssertEqual(site("", "www.netflix.com:443"), "netflix.com")
        XCTAssertEqual(site("", "example.org:80"), "example.org")
        XCTAssertEqual(site("api.example.org", "192.0.2.7:443"), "example.org")
        for destination in ["192.0.2.7:443", "[2001:db8::1]:443", "notnetflix.com:443", "netflix.com.evil.example:443", ""] {
            XCTAssertNil(site("", destination), destination)
        }
    }

    func testTheMatchIsTheRulesAddressNeverTheNameLookedUp() {
        let sites = ["netflix.com", "example.org"]
        XCTAssertEqual(SiteMatch.match("www.netflix.com", sites), "netflix.com")
        XCTAssertEqual(SiteMatch.match("assets.nflx.netflix.com.", sites), "netflix.com")
        XCTAssertEqual(SiteMatch.match("EXAMPLE.org", sites), "example.org")
        // Names outside the list, IP addresses and an unknown name give nothing at all.
        for host in ["", "netflix.co", "notnetflix.com", "netflix.com.evil.example", "192.0.2.7", "2001:db8::1", "example.com"] {
            XCTAssertNil(SiteMatch.match(host, sites), host)
        }
        XCTAssertNil(SiteMatch.match("www.netflix.com", [String]()))
        // Whatever is returned is an element of the list, whatever case the name came in.
        XCTAssertTrue(sites.contains(SiteMatch.match("WWW.NETFLIX.COM", sites) ?? ""))
    }

    func testTheWireCarriesASiteOnlyWhenSet() throws {
        let plain = EngineWire.Connection(up: 1, down: 2, path: "/x", chain: ["r-nl"], inbound: "tun", createdAt: 3, closedAt: 0)
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(plain), as: UTF8.self).contains("site"))
        var routed = plain
        routed.site = "netflix.com"
        XCTAssertEqual(try JSONDecoder().decode(EngineWire.Connection.self, from: JSONEncoder().encode(routed)).site, "netflix.com")
        // What an older extension sends (no site at all) still reads.
        let old = Data(#"{"up":1,"down":2,"path":"/x","chain":[],"inbound":"tun","createdAt":3,"closedAt":0}"#.utf8)
        XCTAssertNil(try JSONDecoder().decode(EngineWire.Connection.self, from: old).site)
    }

    func testTheWireCarriesAProbeUser() throws {
        var routed = EngineWire.Connection(up: 1, down: 2, path: "/x", chain: [Compiler.probeTag], inbound: Compiler.probeTag, createdAt: 3, closedAt: 0)
        routed.user = "r-shared/nl"
        XCTAssertEqual(try JSONDecoder().decode(EngineWire.Connection.self, from: JSONEncoder().encode(routed)).user, "r-shared/nl")
        let old = Data(#"{"up":1,"down":2,"path":"/x","chain":[],"inbound":"probe","createdAt":3,"closedAt":0}"#.utf8)
        XCTAssertNil(try JSONDecoder().decode(EngineWire.Connection.self, from: old).user)
    }

    // MARK: The app's side

    private func ev(_ id: String, site: String?, own: Bool = false, total: (Int64, Int64)? = (10, 20), kind: Ledger.Kind = .new) -> Ledger.Ev {
        Ledger.Ev(kind: kind, id: id, total: total.map { Traffic(up: $0.0, down: $0.1) }, delta: Traffic(up: 1, down: 2),
                  path: "/Applications/Safari.app/Contents/MacOS/Safari", tag: "r-us", closed: false, created: 0, own: own, site: site)
    }

    func testAMatchedConnectionCountsUnderItsWebsiteNotTheBrowser() {
        let program: (String) -> String = { $0.hasPrefix("/Applications/Safari.app") ? "com.apple.Safari" : "?" }
        XCTAssertEqual(StatsMath.key(of: ev("1", site: "netflix.com"), own: "app.unbraid", program: program), "site:netflix.com")
        XCTAssertEqual(StatsMath.key(of: ev("2", site: nil), own: "app.unbraid", program: program), "com.apple.Safari")
        // The app's own probes stay its own; a name that is no rule's address is never a website key.
        XCTAssertEqual(StatsMath.key(of: ev("3", site: "netflix.com", own: true), own: "app.unbraid", program: program), "app.unbraid")
        for bad in ["netflix.com.", "Netflix.com", "", "/Applications/Evil.app", "netflix"] {
            XCTAssertEqual(StatsMath.key(of: ev("4", site: bad), own: "app.unbraid", program: program), "com.apple.Safari", bad)
        }
    }

    // Android StatsTest.kt, v3.5.5.
    private var localNamesSetup: Setup {
        var setup = Setup(routes: [Route(id: "it"), Route(id: "ts", tsExit: "100.64.0.1")], defaultRoute: "it",
                          home: Home(tailscale: true, subnets: ["192.168.1.0/24"]))
        setup.apps = ["com.a": "it"]
        setup.prefs.dnsRules = [DnsRule(names: "lan", server: "192.168.1.1", via: .tailscale)]
        return setup
    }

    private let localTags = ["it": "r-it", "ts": Compiler.tsTag]

    private var netbirdSetup: Setup {
        var setup = Setup(routes: [Route(id: "nb", nbExit: "exit-home")], defaultRoute: "nb")
        setup.home.netbird = true
        setup.home.nbManagementUrl = "https://management.mesh.example.org"
        setup.home.nbPrivateKey = Data(repeating: 1, count: 32).base64EncodedString()
        return setup
    }

    func testNetbirdsNetworkIsHomeAndItsExitStaysTheRoute() {
        var setup = netbirdSetup
        let tags = ["nb": Compiler.nbTag]
        XCTAssertEqual(StatsMath.exitOf(tag: Compiler.nbTag, app: "com.a", setup: setup, tags: tags), "nb")
        XCTAssertEqual(StatsMath.exitOf(tag: Compiler.nbTag, app: "com.a", setup: setup, tags: tags, byAddress: true), StatsMath.home)
        XCTAssertEqual(StatsMath.exitOf(tag: Compiler.nbTag, app: "com.a", setup: setup, tags: [:]), StatsMath.home)
        setup.apps = ["com.a": "it"]
        XCTAssertEqual(StatsMath.exitOf(tag: Compiler.nbTag, app: "com.a", setup: setup, tags: tags.merging(["x": Compiler.nbTag]) { a, _ in a }), StatsMath.home)
        XCTAssertEqual(StatsMath.homeVia(setup.home), "NetBird")
        setup.home.tailscale = true
        XCTAssertEqual(StatsMath.homeVia(setup.home), "Tailscale & NetBird")
        setup.home.netbird = false
        XCTAssertEqual(StatsMath.homeVia(setup.home), "Tailscale")
    }

    func testANetbirdRulesNameCounts() {
        var setup = netbirdSetup
        setup.prefs.dnsRules = [DnsRule(names: "lan", server: "192.168.1.1", via: .netbird)]
        XCTAssertEqual(StatsMath.countedRules(setup).answer("printer.lan"), .init(ending: "lan", kind: .manual))
        setup.prefs.dnsRules = []
        setup.home.nbDns = [.init(names: "corp.example", servers: [.init(addr: "100.101.0.53", tailnet: true, useWithExitNode: false)], applies: true)]
        XCTAssertEqual(StatsMath.countedRules(setup).answer("pc.corp.example"), .init(ending: "corp.example", kind: .tailnet))
        setup.prefs.netbirdDns = false
        XCTAssertNil(StatsMath.countedRules(setup).answer("pc.corp.example"))
    }

    /// Tailscale's domains alone are still worth telling the extension.
    func testStatsRulesWithOnlyTailnetDomainsAreSent() throws {
        XCTAssertTrue(EngineWire.StatsRules().isEmpty)
        let domains = EngineWire.StatsRules(tailnetDomains: ["tail123.ts.net"])
        XCTAssertFalse(domains.isEmpty)
        XCTAssertEqual(EngineWire.StatsRules.accepted(try JSONEncoder().encode(domains)), domains)
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().appending(path: "App/Engine/Stats.swift")
        XCTAssertTrue(try String(contentsOf: file, encoding: .utf8).contains("rules.isEmpty ? nil : try? JSONEncoder().encode(rules)"))
    }

    func testATailnetPeerInNetbirdsRangeIsByAddress() {
        let rules = EngineWire.StatsRules(tailnetDomains: ["tail123.ts.net"])
        let rule = "domain_suffix=tail123.ts.net && ip_cidr=100.64.0.0/16"
        XCTAssertTrue(rules.tailnetOverlap(rule: rule, host: "nas.tail123.ts.net."))
        XCTAssertFalse(rules.tailnetOverlap(rule: rule, host: "example.com"))
        XCTAssertFalse(rules.tailnetOverlap(rule: "domain_suffix=tail123.ts.net", host: "nas.tail123.ts.net"))
        XCTAssertFalse(EngineWire.StatsRules().tailnetOverlap(rule: rule, host: "nas.tail123.ts.net"))
    }

    func testARulesNameCountsAsTheHomeTunnel() {
        var setup = localNamesSetup
        let rules = StatsMath.countedRules(setup)
        let rule = rules.answer("printer.lan")
        XCTAssertEqual(rule, .init(ending: "lan", kind: .manual))
        XCTAssertEqual(rules.answer("Printer.LAN."), rule)
        XCTAssertNil(rules.answer("example.com"))
        XCTAssertNil(rules.answer(""))
        XCTAssertEqual(StatsMath.exitOf(tag: Compiler.tsTag, app: "com.a", setup: setup, tags: localTags,
                                       ruled: rule != nil), StatsMath.home)
        XCTAssertEqual(StatsMath.exitOf(tag: "home-wg", app: "com.a", setup: setup, tags: localTags,
                                       ruled: true), StatsMath.home)
        setup.home.subnets = []
        XCTAssertNil(StatsMath.countedRules(setup).answer("printer.lan"))
        setup.prefs.dnsRules = []
        XCTAssertNil(StatsMath.countedRules(setup).answer("printer.lan"))
    }

    func testTheTagDecidesARulesNameNever() {
        var setup = localNamesSetup
        XCTAssertEqual(StatsMath.exitOf(tag: "r-it", app: "com.a", setup: setup, tags: localTags, ruled: true), "it")
        XCTAssertEqual(StatsMath.exitOf(tag: nil, app: "com.a", setup: setup, tags: localTags, ruled: true), DIRECT)
        XCTAssertEqual(StatsMath.exitOf(tag: "direct", app: "com.a", setup: setup, tags: localTags, ruled: true), DIRECT)
        setup.apps["com.a"] = "ts"
        XCTAssertEqual(StatsMath.exitOf(tag: Compiler.tsTag, app: "com.a", setup: setup, tags: localTags), "ts")
        XCTAssertEqual(StatsMath.exitOf(tag: Compiler.tsTag, app: "com.a", setup: setup, tags: localTags,
                                       ruled: true), StatsMath.home)
    }

    func testARulesNameIsNoWebsitesInStats() {
        var setup = localNamesSetup
        setup.sites = ["example.com": "it"]
        setup.prefs.dnsRules = [DnsRule(names: "office.example.com", server: "192.168.1.1", via: .tailscale)]
        let rules = StatsMath.countedRules(setup)
        let sites = ["example.com"]
        let covered = rules.attribution(domain: "", destination: "pc.office.example.com:443", sites: Set(sites))
        XCTAssertNil(covered.site)
        XCTAssertEqual(covered.rule?.ending, "office.example.com")
        XCTAssertEqual(rules.attribution(domain: "www.example.com", destination: "", sites: Set(sites)).site, "example.com")
        setup.prefs.dnsRules = []
        XCTAssertEqual(StatsMath.countedRules(setup).attribution(domain: "pc.office.example.com", destination: "",
                                                                 sites: Set(sites)).site, "example.com")
        var event = ev("1", site: "example.com")
        event.ruled = true
        XCTAssertEqual(StatsMath.key(of: event, own: "app.unbraid") { _ in "com.a" }, "com.a")
    }

    func testARulesNameStaysHomeDuringANodeTest() {
        var setup = localNamesSetup
        setup.apps["com.a"] = "ts"
        XCTAssertEqual(StatsMath.exitOf(tag: Compiler.tsTag, app: "com.a", setup: setup, tags: localTags,
                                       ruled: true, tested: "node:x"), StatsMath.home)
        XCTAssertEqual(StatsMath.exitOf(tag: Compiler.tsTag, app: "com.a", setup: setup, tags: localTags,
                                       tested: "node:x"), "node:x")
    }

    func testTheTailnetsNamesAreNoRulesInStats() throws {
        var setup = localNamesSetup
        setup.home.tsControlUrl = "https://hs.example.org"
        setup.home.tsSuffix = "corp.example"
        setup.prefs.dnsRules = [DnsRule(names: "example", server: "192.168.1.1", via: .tailscale)]
        XCTAssertNil(StatsMath.countedRules(setup).answer("api.corp.example"))
        XCTAssertEqual(StatsMath.countedRules(setup).answer("api.other.example")?.kind, .manual)

        let split = EngineWire.StatsRules(entries: [
            .init(ending: "example", kind: .tailnet, excluding: "corp.example"),
            .init(ending: "held.other.example", kind: nil)
        ])
        XCTAssertNil(split.answer("api.corp.example"))
        XCTAssertNil(split.answer("api.held.other.example"))
        XCTAssertEqual(split.answer("api.other.example")?.kind, .tailnet)
        XCTAssertNil(split.attribution(domain: "", destination: "100.64.0.1:443", sites: []).rule)

        setup.home.tsControlUrl = "https://control.example"
        setup.home.tsSuffix = nil
        setup.home.tsDns = try CompilerTests.previewTailnet()
        setup.prefs.dnsRules = []
        let effective = StatsMath.countedRules(setup)
        XCTAssertEqual(effective.answer("api.corp.example"), .init(ending: "corp.example", kind: .tailnet))
        XCTAssertNil(effective.answer("api.magic.corp.example"))
        XCTAssertNil(effective.answer("outside.example"))
        XCTAssertEqual(StatsMath.countedRules(setup, hasDefaultTunnel: true).answer("outside.example")?.kind, .tailnet)
        setup.home.tsDns = try CompilerTests.previewTailnet(confirmed: false)
        XCTAssertNil(StatsMath.countedRules(setup).answer("api.corp.example"))
    }

    /// NetBird's rules can name a public server, asked through the default tunnel, without any rule of Tailscale's.
    func testANetbirdRuleAskedThroughTheDefaultRouteCountsForThatRoute() throws {
        var setup = localNamesSetup
        setup.prefs.dnsRules = []
        setup.home.nbManagementUrl = "https://netbird.example.org"
        setup.home.nbPrivateKey = Data(repeating: 1, count: 32).base64EncodedString()
        setup.home.netbird = true
        setup.prefs.netbirdDns = true
        setup.home.nbDns = [.init(names: "public.example", servers: [.init(addr: "192.0.2.53", tailnet: false, useWithExitNode: false)], applies: true)]
        XCTAssertTrue(StatsMath.mayAskDefaultTunnel(setup))
        XCTAssertEqual(StatsMath.countedRules(setup, hasDefaultTunnel: true).answer("www.public.example")?.via, "exit")
        XCTAssertNil(StatsMath.countedRules(setup).answer("www.public.example")?.via)
        var off = setup
        off.prefs.netbirdDns = false
        XCTAssertFalse(StatsMath.mayAskDefaultTunnel(off))
        off = setup
        off.home.netbird = false
        XCTAssertFalse(StatsMath.mayAskDefaultTunnel(off))
        off = setup
        off.home.nbDns = [.init(names: "nas.example", servers: [], applies: true)]
        XCTAssertFalse(StatsMath.mayAskDefaultTunnel(off), "records only")
        // Tailscale's, as before.
        off.home.tsDns = try CompilerTests.previewTailnet()
        off.prefs.tailnetDns = true
        XCTAssertTrue(StatsMath.mayAskDefaultTunnel(off))
        off.prefs.tailnetDns = false
        XCTAssertFalse(StatsMath.mayAskDefaultTunnel(off))
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().appending(path: "App/Engine/Stats.swift")
        XCTAssertTrue(try String(contentsOf: file, encoding: .utf8).contains("let hasDefaultTunnel = StatsMath.mayAskDefaultTunnel(running) &&"))
    }

    func testATailnetRuleAskedThroughTheDefaultRouteCountsForThatRoute() throws {
        var setup = localNamesSetup
        setup.defaultRoute = "ts"
        setup.home.tsControlUrl = "https://control.example"
        setup.home.tsDns = try CompilerTests.previewTailnet()
        setup.prefs.dnsRules = []
        let tags = ["it": "r-it", "ts": Compiler.tsTag]
        let rules = StatsMath.countedRules(setup, hasDefaultTunnel: true)
        let rule = try XCTUnwrap(rules.answer("outside.example"))
        XCTAssertEqual(rule.kind, .tailnet)
        XCTAssertEqual(rule.via, "exit")
        XCTAssertEqual(StatsMath.exitOf(tag: Compiler.tsTag, app: "com.a", setup: setup, tags: tags,
                                       ruled: true, viaExit: true), "ts")
        // The default route can't run now: the engine asked in the tailnet, so the home's, also during a node test.
        var down = tags
        down.removeValue(forKey: "ts")
        XCTAssertEqual(StatsMath.exitOf(tag: Compiler.tsTag, app: "com.a", setup: setup, tags: down,
                                       ruled: true, viaExit: true, tested: StatsMath.tsNode + "100.64.0.9"), StatsMath.home)
        // Rules from an older app lack the field and keep today's behaviour.
        let old = Data(#"{"tailnetDomains":[],"entries":[{"ending":"outside.example","kind":"tailnet"}]}"#.utf8)
        XCTAssertNil(try XCTUnwrap(EngineWire.StatsRules.accepted(old)).answer("outside.example")?.via)
        let oldRule = try JSONDecoder().decode(EngineWire.DnsRuleMatch.self, from: Data(#"{"ending":"lan","kind":"manual"}"#.utf8))
        XCTAssertNil(oldRule.via)
        // An exit-only setup's Home is not labelled Tailscale.
        var exitOnly = Setup()
        exitOnly.routes = [Route(id: "ts", tsExit: "100.64.0.1")]
        exitOnly.defaultRoute = "ts"
        XCTAssertNotEqual(StatsMath.exitLabel(StatsMath.home, setup: exitOnly, running: exitOnly, tsNames: [:], captured: nil)?.via, "Tailscale")
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let stored = [StatsMath.home: StoredExit(id: StatsMath.home, code: "HM", name: "Home network", hue: 3, via: "Tailscale")]
        let source = StatsSource(exits: { stored }, perDay: { _, _ in [:] }, perHour: { _ in [:] }, apps: { _, _ in [] },
                                 peaks: { _, _ in [] }, tests: { [] }, spans: { _, _ in [] })
        let home = StatsMath.view(.week, now: now, setup: exitOnly, source: source).exits[StatsMath.home]
        XCTAssertEqual(home?.name, "Home network")
        XCTAssertNotEqual(home?.via, "Tailscale")
    }

    func testTheRuleWireKeepsOnlyTheEndingAndKind() throws {
        let rules = StatsMath.countedRules(localNamesSetup)
        let name = "printer.lan"
        XCTAssertEqual(EngineWire.StatsRules.accepted(try JSONEncoder().encode(rules)), rules)
        let invalid = EngineWire.StatsRules(entries: [.init(ending: "printer.lan/path", kind: .manual)])
        XCTAssertNil(EngineWire.StatsRules.accepted(try JSONEncoder().encode(invalid)))
        XCTAssertNil(rules.attribution(domain: name, destination: "", sites: [], own: true).rule)
        var connection = EngineWire.Connection(up: 1, down: 2, path: "", chain: [Compiler.tsTag],
                                               inbound: "tun", createdAt: 3, closedAt: 0)
        let old = try JSONEncoder().encode(connection)
        XCTAssertNil(try JSONDecoder().decode(EngineWire.Connection.self, from: old).dnsRule)
        connection.dnsRule = rules.attribution(domain: name, destination: "", sites: []).rule
        let data = try JSONEncoder().encode(connection)
        let decoded = try JSONDecoder().decode(EngineWire.Connection.self, from: data)
        XCTAssertEqual(decoded.dnsRule, .init(ending: "lan", kind: .manual))
        XCTAssertFalse(String(decoding: data, as: UTF8.self).contains(name))
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(object["dnsRule"] as? [String: String], ["ending": "lan", "kind": "manual"])
    }

    func testKeysAndAddressesRoundTrip() {
        XCTAssertEqual(StatsMath.siteKey("example.com"), "site:example.com")
        XCTAssertNil(StatsMath.siteKey(nil))
        XCTAssertNil(StatsMath.siteKey("Example.com"))
        XCTAssertEqual(StatsMath.site("site:example.com"), "example.com")
        for key in ["com.apple.Safari", "/usr/bin/curl", "~/bin/tool", "?", StatsMath.otherPrograms, "app.unbraid", "sites.example"] {
            XCTAssertNil(StatsMath.site(key), key)
        }
    }

    func testTheExtensionIsGivenTheWebsitesThatCarryTraffic() {
        var s = Setup()
        s.routes = [Route(id: "us")]
        s.sites = ["netflix.com": "us", "news.example": DIRECT, "ads.example": BLOCK, "Bad Name": "us"]
        XCTAssertEqual(StatsMath.countedSites(s), ["netflix.com", "news.example"])
        s.sites = Dictionary(uniqueKeysWithValues: (0..<(SiteMatch.max + 10)).map { ("s\($0).example", DIRECT) })
        let counted = StatsMath.countedSites(s)
        XCTAssertEqual(counted.count, SiteMatch.max)
        XCTAssertNotNil(SiteMatch.accepted(counted))
        XCTAssertEqual(StatsMath.countedSites(Setup()), [])
        // A rule that isn't applied (a name on the own network or in the tailnet, saved on a route or Direct) is not
        // counted: its name's traffic stays its app's. The counts and the widget go by the same.
        s.sites = ["nas.internal": DIRECT, "printer.lan": "us", "nas.corp.example": "us", "tracker.lan": BLOCK, "netflix.com": "us"]
        // Whatever the settings of the moment: devices on the own network never count; a name under a domain only does
        // until that domain is the tailnet's own.
        for lan in [true, false] {
            s.prefs.lan = lan
            XCTAssertEqual(StatsMath.countedSites(s), ["nas.corp.example", "netflix.com"])
            XCTAssertEqual(SiteEdits.applied(BLOCK, in: s), ["tracker.lan"])
            XCTAssertEqual(SiteEdits.applied(DIRECT, in: s), [])
        }
        s.home.tsSuffix = "corp.example"
        XCTAssertEqual(StatsMath.countedSites(s), ["netflix.com"])
    }

    /// One decision for every part of the app: with Headscale's own domain accepted, a rule under it is not applied for
    /// the compiler, the statistics, the route counts, the rows and the widgets alike, with Tailscale on or off.
    func testEveryPartJudgesAWebsiteByTheSameTailnetDomain() throws {
        var s = Setup()
        s.routes = [Route(id: "us")]
        s.defaultRoute = DIRECT
        s.sites = ["host.corp.example": DIRECT, "nas.corp.example": "us", "netflix.com": "us", "tracker.corp.example": BLOCK]
        s.home.tailscale = true
        s.home.tsControlUrl = "https://hs.example"
        s.home.tsSuffix = "corp.example"
        XCTAssertEqual(Sites.tailnet(of: s), "corp.example")
        XCTAssertEqual(Sites.applied(s), ["netflix.com": "us", "tracker.corp.example": BLOCK])
        XCTAssertEqual(StatsMath.countedSites(s), ["netflix.com"])
        XCTAssertEqual(SiteEdits.applied("us", in: s), ["netflix.com"])
        XCTAssertFalse(Sites.isApplied("host.corp.example", in: s))
        let widget = Snapshot.make(phase: .off, since: nil, pausedUntil: nil, failed: false, edited: s, running: nil, exits: 0, week: [])
        XCTAssertNil(widget.directSites)
        XCTAssertEqual(widget.blockedSites, 1)
        // The compiler, given the domain the app gives it, leaves the same rules out.
        XCTAssertEqual(Sites.applied(s, tailnet: "Corp.Example."), Sites.applied(s))
        // (Compiled without Tailscale's own engine parts, which need an account; the domain is handed in as the app does.)
        var plain = s
        plain.home.tailscale = false
        plain.routes = []
        let config = try Compiler.compile(Compiler.Input(setup: plain, links: [:], apps: [:], selfPattern: "^/x$", tsSuffix: Sites.tailnet(of: s)))
        XCTAssertFalse(config.contains("host.corp.example"))
        XCTAssertTrue(config.contains("tracker.corp.example"))
        s.home.tailscale = false
        XCTAssertEqual(Sites.tailnet(of: s), "corp.example")
        XCTAssertEqual(StatsMath.countedSites(s), ["netflix.com"])
    }

    func testAWebsitesExitIsItsOwnRouteWhereRoutesShareATunnel() {
        var s = Setup()
        s.routes = [Route(id: "nl"), Route(id: "us")]
        s.defaultRoute = "nl"
        s.apps = ["com.apple.Safari": "nl"]
        s.sites = ["netflix.com": "us"]
        let tags = ["nl": "r-shared", "us": "r-shared"]
        XCTAssertEqual(StatsMath.exitOf(tag: "r-shared", app: "site:netflix.com", setup: s, tags: tags), "us")
        XCTAssertEqual(StatsMath.exitOf(tag: "r-shared", app: "com.apple.Safari", setup: s, tags: tags), "nl")
        // A rule removed since follows the default; Direct stays Direct.
        XCTAssertEqual(StatsMath.exitOf(tag: "r-shared", app: "site:gone.example", setup: s, tags: tags), "nl")
        XCTAssertEqual(StatsMath.exitOf(tag: "direct", app: "site:netflix.com", setup: s, tags: tags), DIRECT)
    }

    func testAProgramIsNeverTakenForAWebsite() {
        // A bundle claiming a website's key is counted by its location instead.
        let key = StatsMath.ownerKey(path: "/Applications/Evil.app/Contents/MacOS/evil", bundles: [("/Applications/Evil.app", "site:netflix.com")],
                                     tools: [], home: "/Users/me") { _ in "site:netflix.com" }
        XCTAssertEqual(key, "/Applications/Evil.app/Contents/MacOS/evil")
        XCTAssertEqual(StatsMath.ownerKey(path: "site:netflix.com", bundles: [], tools: [], home: "/Users/me") { _ in nil }, "?")
    }

    func testWebsiteRowsRollUpAndReadBackLikeApps() {
        var ledger = Ledger()
        let open: (Ledger.Ev) -> Ledger.Conn = { e in
            Ledger.Conn(app: StatsMath.key(of: e, own: "app.unbraid") { _ in "com.apple.Safari" }, exit: "us@1", server: nil)
        }
        let first = ledger.apply([ev("a", site: "netflix.com"), ev("b", site: nil)], reset: false, open: open)
        XCTAssertEqual(first.counted.map(\.app), ["site:netflix.com", "com.apple.Safari"])
        // Later updates keep the key fixed when it was first seen, even without a site on them.
        let later = ledger.apply([ev("a", site: nil, total: nil, kind: .update)], reset: false, open: open)
        XCTAssertEqual(later.counted, [Ledger.Counted(app: "site:netflix.com", exit: "us@1", server: nil, up: 1, down: 2, kind: .update)])

        var p = Pending()
        for c in first.counted + later.counted { p.add(now: 1_000_000, app: c.app, exit: c.exit, server: c.server, up: c.up, down: c.down) }
        XCTAssertEqual(Set(p.daily.keys.map(\.app)), ["site:netflix.com", "com.apple.Safari"])
        XCTAssertEqual(p.daily.first { $0.key.app == "site:netflix.com" }?.value, Pending.Sum(up: 11, down: 22))

        // Read back: the website keeps its key through the tools merge, and its share of the route's lane.
        let rows = [AppBytes(app: "site:netflix.com", exit: "us@1", bytes: 33), AppBytes(app: "~/bin/tool", exit: "us@1", bytes: 5),
                    AppBytes(app: "/Users/me/bin/tool", exit: "us@1", bytes: 5)]
        let merged = StatsMath.sameTools(rows, home: "/Users/me")
        XCTAssertEqual(merged.first { $0.app.hasPrefix("site:") }, rows[0])
        XCTAssertEqual(merged.count, 2)
        let source = StatsSource(exits: { [:] }, perDay: { _, _ in [:] }, perHour: { _ in [:] }, apps: { _, _ in rows }, peaks: { _, _ in [] },
                                 tests: { [] }, spans: { _, _ in [] })
        let v = StatsMath.view(.week, now: Date(timeIntervalSince1970: 1_800_000_000), homeFolder: "/Users/me", setup: Setup(), source: source)
        XCTAssertEqual(v.appLane("us@1").top.first, rows[0])
    }

    func testWebsiteTotalsComeFromTheSameSumsAsApps() {
        let totals = ["site:netflix.com": 40, "site:example.org": 2, "com.apple.Safari": 900, "/usr/bin/curl": 1, "?": 3] as [String: Int64]
        XCTAssertEqual(StatsMath.siteTotals(totals), ["netflix.com": 40, "example.org": 2])
        XCTAssertEqual(StatsMath.siteTotals([:]), [:])
    }
}
