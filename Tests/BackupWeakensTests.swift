import XCTest

/// What a restore says it weakens, judged by what each app, website and the default route effectively get, and how hard
/// a passphrase is to guess: generated pairs and passphrases, plus the cases that were missed before.
final class BackupWeakensTests: XCTestCase {
    private struct RNG: RandomNumberGenerator {
        var state: UInt64
        init(_ seed: UInt64) { state = seed }
        mutating func next() -> UInt64 {
            state &+= 0x9E37_79B9_7F4A_7C15
            var z = state
            z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
            z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
            return z ^ (z >> 31)
        }
        mutating func pick<T>(_ a: [T]) -> T { a[Int.random(in: 0..<a.count, using: &self)] }
        mutating func int(_ r: ClosedRange<Int>) -> Int { Int.random(in: r, using: &self) }
        mutating func chance(_ p: Double) -> Bool { Double.random(in: 0..<1, using: &self) < p }
    }

    private let key = String(repeating: "A", count: 42) + "E=", peer = String(repeating: "B", count: 42) + "E="
    private func wg(_ endpoint: String = "203.0.113.1:51820", dns: String = "10.0.0.1") -> WgPeer {
        try! WgConf.parse("[Interface]\nPrivateKey = \(key)\nAddress = 10.0.0.2/32\nDNS = \(dns)\n[Peer]\nPublicKey = \(peer)\nEndpoint = \(endpoint)\nAllowedIPs = 0.0.0.0/0\n", name: "Work")
    }

    /// Routes: Nord (blocking on), Mullvad (blocking off), an own WireGuard server.
    private func base() -> Setup {
        var s = Setup()
        s.routes = [Route(id: "nl", loc: Location(countryId: 153, countryCode: "NL", country: "Netherlands")),
                    Route(id: "m1", loc: Location(provider: "mullvad", countryCode: "SE", country: "Sweden")),
                    Route(id: "w1", wg: wg(), own: "s1")]
        s.servers = [OwnServer(id: "s1", wg: wg())]
        s.opts = ["nord": ["protect": "on"], "mullvad": ["protect": "off"]]
        return s
    }

    // MARK: Generated pairs

    private func random(_ g: inout RNG) -> Setup {
        var s = base()
        let targets = ["nl", "m1", "w1", DIRECT, BLOCK, "gone"]
        s.defaultRoute = g.pick(["nl", "m1", "w1", DIRECT])
        for a in ["a", "b", "c", "d"] where g.chance(0.6) { s.apps["org.example.\(a)"] = g.pick(targets.filter { $0 != "gone" }) }
        for n in ["example.com", "cdn.example.com", "a.cdn.example.com", "tracker.example", "x.tracker.example", "nas.lan"] where g.chance(0.5) {
            s.sites[n] = g.pick(targets.filter { $0 != "gone" })
        }
        if g.chance(0.5) {
            s.prefs.filter = Filter(id: g.pick(["quad9", "adguard"]), routes: g.chance(0.5), direct: g.chance(0.5), directApps: g.chance(0.5),
                                    apps: g.chance(0.5) ? ["org.example.\(g.pick(["a", "b", "e"]))": g.chance(0.5)] : [:])
        }
        if g.chance(0.3) { s.opts["mullvad"] = ["protect": "on"] }
        if g.chance(0.3) { s.routes[0].filter = false }
        return s
    }

    /// Asked of the compiled configs: anything that gets weaker produces a note; a restore that makes nothing weaker,
    /// and changes no setting, produces none.
    func testEveryWeakeningIsSaidAndNothingElse() {
        var g = RNG(0x7E57)
        var problems: [String] = []
        for _ in 0..<1500 {
            let here = random(&g)
            // Half the time a small change of here, half another setup.
            var next = here
            if g.chance(0.5) { next = random(&g) } else {
                switch g.int(0...3) {
                case 0: next.apps["org.example.\(g.pick(["a", "b", "e"]))"] = g.pick(["nl", "m1", "w1", DIRECT, BLOCK])
                case 1: next.sites[g.pick(["example.com", "cdn.example.com", "x.tracker.example", "nas.lan"])] = g.pick(["nl", "m1", DIRECT, BLOCK])
                case 2: next.prefs.filter.apps["org.example.\(g.pick(["a", "c"]))"] = g.chance(0.5)
                default: next.defaultRoute = g.pick(["nl", "m1", "w1", DIRECT])
                }
            }
            let said = Backup.weakens(here, next)
            guard let l = RestoreTraffic.losses(here, next) else { problems.append("couldn't be compiled: \(here.apps) → \(next.apps)"); continue }
            let weaker = l.defaultRoute != nil || !l.apps.isEmpty || !l.sites.isEmpty || !l.home.isEmpty
            if weaker && said.isEmpty { problems.append("weaker but nothing said: \(here.apps) \(here.sites) → \(next.apps) \(next.sites)") }
            // Nothing the traffic gets changed for the worse, and no setting: nothing to say.
            if !weaker, here.prefs == next.prefs, here.opts == next.opts, here.routes == next.routes, here.servers == next.servers, !said.isEmpty {
                problems.append("nothing changed but said \(said): \(here.apps) \(here.sites) → \(next.apps) \(next.sites)")
            }
        }
        XCTAssertEqual(problems.count, 0, problems.prefix(5).joined(separator: "\n"))
    }

    /// Every nesting of website rules: "blocked" is said exactly when some name blocked here (or under one) would no
    /// longer be, by the most specific applied rule.
    func testRestoresThatOpenAHoleUnderABlockInEveryNesting() {
        var g = RNG(0x401E)
        let chain = ["n.example", "b.n.example", "c.b.n.example", "d.c.b.n.example", "o.example", "nas.lan", "x.nas.lan"]
        let probes = chain.flatMap { [$0, "zz9." + $0, "q.zz9." + $0] }
        func gets(_ name: String, _ rules: [String: String]) -> String? {
            Sites.applied(Setup(routes: [], defaultRoute: DIRECT, apps: [:], sites: rules)).filter { Sites.under(name, $0.key) }.max { $0.key.count < $1.key.count }?.value
        }
        var problems: [String] = []
        for _ in 0..<1000 {
            var here = base(), next = here
            for name in chain {
                if g.chance(0.5) { here.sites[name] = g.pick([BLOCK, BLOCK, DIRECT, "nl", "w1"]) }
                if g.chance(0.5) { next.sites[name] = g.chance(0.6) ? here.sites[name] ?? g.pick([BLOCK, DIRECT, "nl"]) : g.pick([BLOCK, DIRECT, "nl", "w1"]) }
            }
            let opened = probes.filter { gets($0, here.sites) == BLOCK && gets($0, next.sites) != BLOCK }
            let said = Backup.weakens(here, next).filter { $0.contains("blocked") }
            if !opened.isEmpty && said.isEmpty { problems.append("opens \(opened) but says nothing: \(here.sites) → \(next.sites)") }
            if opened.isEmpty && !said.isEmpty { problems.append("opens nothing but says \(said): \(here.sites) → \(next.sites)") }
        }
        XCTAssertEqual(problems.count, 0, problems.prefix(5).joined(separator: "\n"))
    }

    // MARK: Cases missed before

    /// A default route going from a VPN to Direct is said even when a website saved on both sides happens to be the
    /// name the check would use: it walks a name no saved website covers.
    func testADefaultGoingDirectIsSaidWhateverWebsitesAreSaved() throws {
        var here = base()
        here.defaultRoute = "nl"
        here.sites = [RestoreTraffic.otherName: BLOCK]
        var next = here
        next.defaultRoute = DIRECT
        XCTAssertNotEqual(RestoreTraffic.outsideName([here, next]), RestoreTraffic.otherName)
        let l = try XCTUnwrap(RestoreTraffic.losses(here, next))
        XCTAssertEqual(l.defaultRoute, .toDirect)
    }

    /// A disguised provider route as the current default: the preview's stand-in tunnel carries the hop the compiler
    /// requires (Mullvad Shadowsocks, IVPN V2Ray), so a restore to Direct is still compared and the warning is said.
    func testADisguisedDefaultGoingDirectIsStillSaid() throws {
        for (provider, opts) in [("mullvad", ["disguise": "on"]), ("mullvad", ["disguise": "shadowsocks"]), ("ivpn", ["disguise": "on"])] {
            let route = Route(id: "d", loc: Location(provider: provider, countryCode: "SE"))
            let here = Setup(routes: [route], defaultRoute: "d", apps: [:], opts: [provider: opts])
            var next = here
            next.defaultRoute = DIRECT
            let l = try XCTUnwrap(RestoreTraffic.losses(here, next), "\(provider) \(opts)")
            XCTAssertEqual(l.defaultRoute, .toDirect, "\(provider) \(opts)")
            let notes = Backup.trafficNotes(l, current: here, filterOff: false)
            XCTAssertTrue(notes.contains { $0.contains("goes from") && $0.contains("to Direct") }, "\(notes)")
        }
    }

    /// The tailnet's subtree under saved websites is probed by its apex and a name no saved website in it covers, and
    /// said once, for the closest website above it: a block saved at the usual probe name doesn't hide it, and two
    /// websites above it don't say it twice.
    func testATailnetSubtreeOpeningIsSaidOnceForTheClosestWebsite() throws {
        var here = base()
        here.routes.append(Route(id: "ts", tsExit: "100.64.0.9", tsName: "exit"))
        here.home.tsControlUrl = "https://hs.example"
        here.home.tsSuffix = "a.corp.example.org"
        here.home.tsSuffixConfirmed = true
        here.defaultRoute = DIRECT
        here.sites = ["example.org": DIRECT, "corp.example.org": DIRECT, "zz-check.a.corp.example.org": BLOCK, "video.example": "ts"]
        var next = here
        next.sites["video.example"] = "nl"
        let l = try XCTUnwrap(RestoreTraffic.losses(here, next))
        XCTAssertEqual(l.sites["corp.example.org"], .unblocked)
        XCTAssertNil(l.sites["example.org"] ?? nil)
    }

    /// The tailnet's own domain under a saved Direct website gets no answer now (Tailscale runs for an exit, with Reach
    /// your tailnet off), and would go Direct by that website after a restore that leaves the exit unused: said for the
    /// website.
    func testATailnetDomainUnderASavedWebsiteThatOpensIsSaid() throws {
        var here = base()
        here.routes.append(Route(id: "ts", tsExit: "100.64.0.9", tsName: "exit"))
        here.home.tsControlUrl = "https://hs.example"
        here.home.tsSuffix = "corp.example.org"
        here.home.tsSuffixConfirmed = true
        here.defaultRoute = DIRECT
        here.sites = ["example.org": DIRECT, "video.example": "ts"]
        var next = here
        next.sites["video.example"] = "nl"
        XCTAssertTrue(here.tailscale)
        XCTAssertFalse(next.tailscale)
        let l = try XCTUnwrap(RestoreTraffic.losses(here, next))
        XCTAssertEqual(l.sites["example.org"], .unblocked)
        XCTAssertEqual(l.partly, ["example.org"])
        XCTAssertTrue(Backup.weakens(here, next).contains("Under 1 website, names of a Tailscale network that are blocked now won't be."))
        XCTAssertFalse(Backup.weakens(here, next).contains { $0.contains("1 website that is blocked") })
    }

    /// A saved website at the tailnet's own domain under another saved website: the parent is probed under it outside
    /// that row, so the opening is said once, for the row it is, and not for the parent that worked throughout.
    func testAPrivateOpeningAtASavedRowIsSaidOnce() throws {
        var here = base()
        here.routes.append(Route(id: "ts", tsExit: "100.64.0.9", tsName: "exit"))
        here.home.tsControlUrl = "https://hs.example"
        here.home.tsSuffix = "zz-check.example.org"
        here.home.tsSuffixConfirmed = true
        here.defaultRoute = DIRECT
        here.sites = ["example.org": DIRECT, "zz-check.example.org": DIRECT, "video.example": "ts"]
        var next = here
        next.sites["video.example"] = "nl"
        let l = try XCTUnwrap(RestoreTraffic.losses(here, next))
        XCTAssertNil(l.sites["example.org"] ?? nil)
        XCTAssertEqual(Backup.weakens(here, next).filter { $0.contains("blocked now") }.count, 1)
    }

    /// The program the default route is checked with is one no app rule matches on either side, even an app installed
    /// where the usual stand-in program lies.
    func testTheDefaultProbeIsNoAssignedApp() throws {
        var here = base()
        here.defaultRoute = "nl"
        here.apps = ["/Applications/Another Program (unbraid check).app": BLOCK]
        var next = here
        next.defaultRoute = DIRECT
        let l = try XCTUnwrap(RestoreTraffic.losses(here, next))
        XCTAssertEqual(l.defaultRoute, .toDirect)
    }

    func testWebsitesByWhatTheyEffectivelyGet() {
        var here = base()
        here.defaultRoute = "nl"
        here.sites = ["example.com": "nl", "nas.lan": "nl"]
        // A child added on a route without blocking, or on Direct: the part under it loses what it had.
        XCTAssertEqual(Backup.weakens(here, here.with { $0.sites["cdn.example.com"] = "m1" }), ["1 website loses the provider's ad and tracker blocking it has now."])
        XCTAssertEqual(Backup.weakens(here, here.with { $0.sites["cdn.example.com"] = DIRECT }), ["1 website goes from a VPN route to Direct."])
        // A rule removed: it goes as its app does, here Direct.
        XCTAssertEqual(Backup.weakens(here.with { $0.defaultRoute = DIRECT }, here.with { $0.defaultRoute = DIRECT; $0.sites["example.com"] = nil }),
                       ["1 website goes from a VPN route to Direct."])
        // A rule that never applies (a name on the own network) changes no traffic: nothing said.
        XCTAssertEqual(Backup.weakens(here, here.with { $0.sites["nas.lan"] = DIRECT }), [])
    }

    func testAnAppLeavingTheFilteredDirectScopeIsSaid() {
        var here = base()
        here.defaultRoute = "nl"
        here.apps = ["com.example.browser": DIRECT]
        here.prefs.filter = Filter(id: "quad9", routes: false, directApps: true)
        XCTAssertEqual(Backup.weakens(here, here.with { $0.apps["com.example.browser"] = "m1" }), ["1 app loses the DNS filter."])
        XCTAssertEqual(Backup.weakens(here, here.with { $0.apps["com.example.browser"] = "nl" }), ["1 app loses the DNS filter."])
        XCTAssertEqual(Backup.weakens(here.with { $0.prefs.filter.routes = true }, here.with { $0.prefs.filter.routes = true; $0.apps["com.example.browser"] = "m1" }), [])
    }

    func testLongHostsAreComparedWhole() {
        let long = String(repeating: "a", count: 63) + "." + String(repeating: "b", count: 30)
        var here = base()
        here.routes.append(Route(id: "x1", ss: SsProfile(name: "Shadow", server: long + ".old.example", port: 8388, method: "chacha20-ietf-poly1305", password: "pw")))
        let next = here.with { $0.routes[3].ss?.server = long + ".new.example" }
        let said = Backup.weakens(here, next)
        XCTAssertEqual(said.count, 1)
        XCTAssertTrue(said[0].hasPrefix("\"Shadow\" connects to …"), said[0])
        XCTAssertTrue(said[0].contains("new.example instead of …"), said[0])
        // A bound route changed on its own, the server entry as it was.
        XCTAssertEqual(Backup.weakens(here, here.with { $0.routes[2].wg?.endpoint = long + ".new.example:51820" }).count, 1)
    }

    // MARK: The evaluator against the compiler

    func testRestoreWalkDoesNotInventManualDNSAnswers() {
        let home: [String: Any] = ["type": "udp", "tag": "dns-rule-0", "server": "192.0.2.53", "detour": "home-wg"]
        let scope = ["lab.example"]
        let terminal = RestoreTraffic.Config(rules: [], final: "direct", servers: ["dns-rule-0": home],
                                             defaultResolver: "local", blocking: [])
        // No cache flag: the old walker must reach the evaluate action rather than fail on an unknown field.
        terminal.dns = [["domain_suffix": scope, "query_type": ["A", "AAAA"], "action": "evaluate", "server": "dns-rule-0"]]
        XCTAssertNil(RestoreTraffic.connect(terminal, process: "/fixture", name: "host.lab.example"))

        let fakeFirst = RestoreTraffic.Config(rules: [
            ["domain_suffix": scope, "inbound": "tun", "action": "resolve", "server": "dns-rule-0", "strategy": "ipv4_only"],
            ["type": "logical", "mode": "and", "rules": [
                ["domain_suffix": scope, "inbound": "tun"], ["ip_cidr": ["0.0.0.0/0"]],
            ], "outbound": "home-wg"],
            ["domain_suffix": scope, "inbound": "tun", "action": "reject", "no_drop": true],
        ], final: "direct", servers: ["dns-rule-0": home], defaultResolver: "local", blocking: [])
        // This stand-in isolates connect-time resolution from DNS evaluation. No answer is available at this step either.
        fakeFirst.dns = [["domain_suffix": scope, "query_type": ["A", "AAAA"], "server": "fake"]]
        XCTAssertNil(RestoreTraffic.connect(fakeFirst, process: "/fixture", name: "host.lab.example"))
        XCTAssertEqual(RestoreTraffic.connect(fakeFirst, process: "/fixture", name: "outside.example"),
                       .init(exit: .direct, resolver: .local))
    }

    func testRestoreWalkPreservesUnaffectedNamesBesideManualRules() {
        let home: [String: Any] = ["type": "udp", "tag": "dns-rule-0", "server": "192.0.2.53", "detour": "home-wg"]
        let c = RestoreTraffic.Config(rules: [], final: "direct", servers: ["dns-rule-0": home], defaultResolver: "local", blocking: [])
        let scope: [String: Any] = ["domain_suffix": ["lab.example"], "query_type": ["A", "AAAA"]]
        let reply: [String: Any] = [
            "type": "logical", "mode": "and", "rules": [scope, ["match_response": true, "ip_accept_any": true]],
            "server": "fake", "rewrite_ttl": 1,
        ]
        let respond = scope.merging(["match_response": true, "action": "respond"]) { $1 }
        c.dns = [
            ["domain_suffix": ["closed.lab.example"], "action": "predefined", "rcode": "REFUSED"],
            scope.merging(["action": "evaluate", "server": "dns-rule-0", "disable_optimistic_cache": true]) { $1 },
            reply,
            respond,
            scope.merging(["action": "reject"]) { $1 },
            ["domain_suffix": ["lab.example"], "server": "dns-rule-0", "disable_cache": true],
        ]
        func walk(_ name: String?) -> RestoreTraffic.Outcome? {
            RestoreTraffic.connect(c, process: "/fixture", name: name, address: "192.0.2.55")
        }
        let ordinary = RestoreTraffic.Outcome(exit: .direct, resolver: .local)
        XCTAssertEqual(walk("outside.example"), ordinary)
        XCTAssertEqual(walk("closed.lab.example")?.exit, .rejected)
        XCTAssertEqual(walk(nil), .init(exit: .direct, resolver: nil))

        // Neither the earlier evaluator nor a later terminal reject can mask the response guard checks.
        for rule in [reply, respond] {
            c.dns = [rule]
            XCTAssertEqual(walk("outside.example"), ordinary)
            XCTAssertNil(walk("host.lab.example"))
        }
        c.dns = [["domain_suffix": ["unplaced.example"], "action": "reject"]]
        XCTAssertEqual(walk("host.unplaced.example")?.exit, .rejected)

        var malformed = reply
        malformed["mode"] = "or"
        c.dns = [malformed]
        XCTAssertNil(walk("outside.example"))
        malformed = reply
        malformed["rules"] = [scope, ["match_response": 1, "ip_accept_any": true]]
        c.dns = [malformed]
        XCTAssertNil(walk("outside.example"))
        malformed = reply
        malformed["rules"] = [scope, ["match_response": true, "ip_accept_any": true, "unsupported": true]]
        c.dns = [malformed]
        XCTAssertNil(walk("outside.example"))
    }

    func testRestoreWalkReadsGeneratedManualPreviewsConservatively() throws {
        let setup = Setup(routes: [], defaultRoute: DIRECT, home: Home(wg: wg()))
        let input = Compiler.Input(setup: setup, links: [:], apps: [:], selfPattern: "^/owner$")
        let placed = DnsRule(names: "lab.example", server: "192.0.2.53", via: .wireGuard)
        let unplaced = DnsRule(names: "unplaced.example", server: "192.0.2.53", via: .tailscale)
        let active = try Compiler.manualConnectPreview(input, rules: [unplaced, placed])
        let paused = try Compiler.manualProtectionPreview(input, rules: [unplaced, placed], mode: .paused)
        let activeConfig = try restorePreviewConfig(active), heldConfig = try restorePreviewConfig(paused)
        XCTAssertNil(RestoreTraffic.connect(activeConfig, process: "/fixture", name: "host.lab.example"))
        XCTAssertEqual(RestoreTraffic.connect(heldConfig, process: "/fixture", name: "host.lab.example")?.exit, .rejected)
        for config in [activeConfig, heldConfig] {
            XCTAssertEqual(RestoreTraffic.connect(config, process: "/fixture", name: "host.unplaced.example")?.exit, .rejected)
            XCTAssertEqual(RestoreTraffic.connect(config, process: "/fixture", name: "outside.example"),
                           .init(exit: .direct, resolver: .local))
            XCTAssertEqual(RestoreTraffic.connect(config, process: "/fixture", name: nil, address: "192.0.2.55"),
                           .init(exit: .direct, resolver: nil))
        }
    }

    private func restorePreviewConfig(_ preview: Compiler.ManualConnectPreview) throws -> RestoreTraffic.Config {
        let dns = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(preview.dnsSection.string.utf8)) as? [String: Any])
        let route = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(preview.routeSection.string.utf8)) as? [String: Any])
        var servers: [String: [String: Any]] = [:]
        for server in try XCTUnwrap(dns["servers"] as? [[String: Any]]) {
            servers[try XCTUnwrap(server["tag"] as? String)] = server
        }
        let config = try RestoreTraffic.Config(rules: XCTUnwrap(route["rules"] as? [[String: Any]]),
                                                final: XCTUnwrap(route["final"] as? String), servers: servers,
                                                defaultResolver: XCTUnwrap(route["default_domain_resolver"] as? String), blocking: [])
        config.dns = try XCTUnwrap(dns["rules"] as? [[String: Any]])
        config.dnsFinal = try XCTUnwrap(dns["final"] as? String)
        return config
    }

    func testRestoreComparisonKeepsConfirmedLossesWhenIncomplete() {
        let setup = Setup(routes: [], defaultRoute: DIRECT, apps: ["/closed": BLOCK, "/stable": DIRECT, "/unreadable": DIRECT],
                          sites: ["opened.example": BLOCK, "default-site.example": BLOCK, "unknown.example": DIRECT],
                          home: Home(tailscale: true, subnets: ["192.168.90.4/31"]))
        let apps = RestoreTraffic.patterns(setup.apps.keys)
        let ordinary = RestoreTraffic.outsideName([setup])
        let before = RestoreTraffic.Config(rules: [
            ["domain_suffix": ["opened.example"], "process_path_regex": ["^/unreadable$"], "action": "reject"],
            ["domain_suffix": ["default-site.example"], "process_path_regex": [
                Compiler.pattern(forPath: RestoreTraffic.otherProgram)
            ], "action": "reject"],
            ["domain": ["opened.example"], "process_path_regex": ["^/stable$"], "action": "unmodelled"],
            ["domain_suffix": ["unknown.example"], "action": "unmodelled"],
            ["domain": [ordinary], "process_path_regex": ["^/closed$"], "action": "reject"],
            ["domain": [ordinary], "process_path_regex": ["^/stable$"], "outbound": "direct"],
            ["domain": [ordinary], "action": "unmodelled"],
            ["ip_cidr": ["192.168.90.4/32"], "outbound": "home-wg"],
            ["ip_cidr": ["192.168.90.5/32"], "action": "unmodelled"],
        ], final: "direct", servers: [:], defaultResolver: "local", blocking: [])
        let after = RestoreTraffic.Config(rules: [], final: "direct", servers: [:], defaultResolver: "local", blocking: [])
        before.dnsFinal = "fake"
        after.dnsFinal = "fake"

        let report = RestoreTraffic.comparison(setup, setup, before: before, after: after, apps: apps)
        XCTAssertFalse(report.coverage.isComplete)
        XCTAssertTrue(report.coverage.unknownDefault)
        XCTAssertEqual(report.coverage.unknownApps, ["/unreadable"])
        XCTAssertEqual(report.coverage.unknownSites, ["opened.example", "unknown.example"])
        XCTAssertEqual(report.coverage.uncertainSiteAttribution, ["opened.example", "default-site.example"])
        XCTAssertEqual(report.coverage.unknownHome, ["192.168.90.5"])
        XCTAssertFalse(report.coverage.limitedSiteSampling)
        XCTAssertNil(report.losses.defaultRoute)
        XCTAssertEqual(report.losses.apps, ["/closed": .unblocked])
        XCTAssertEqual(report.losses.sites, ["opened.example": .unblocked, "default-site.example": .unblocked],
                       "The default program and an app with unknown ordinary traffic still have definite website results")
        XCTAssertEqual(report.losses.home, ["192.168.90.4": .homeDirect])

        let reverse = RestoreTraffic.comparison(setup, setup, before: after, after: before, apps: apps)
        var reverseCoverage = report.coverage
        reverseCoverage.uncertainSiteAttribution = []
        XCTAssertEqual(reverse.coverage, reverseCoverage)
        XCTAssertFalse(reverse.coverage.isComplete)
        XCTAssertEqual(reverse.losses, RestoreTraffic.Losses(), "No confirmed loss does not imply a complete comparison")
    }

    func testRestoreComparisonLeavesGeneratedManualPreviewUnknownWithoutInventingLoss() throws {
        let setup = Setup(routes: [], defaultRoute: DIRECT, sites: ["lab.example": DIRECT], home: Home(wg: wg()))
        let input = Compiler.Input(setup: setup, links: [:], apps: [:], selfPattern: RestoreTraffic.selfPattern)
        let rule = DnsRule(names: "lab.example", server: "192.0.2.53", via: .wireGuard)
        let active = try Compiler.manualConnectPreview(input, rules: [rule])
        let config = try restorePreviewConfig(active)
        let report = RestoreTraffic.comparison(setup, setup, before: config, after: config, apps: [:])
        XCTAssertEqual(report.losses, RestoreTraffic.Losses())
        XCTAssertEqual(report.coverage.unknownSites, ["lab.example"])
        XCTAssertFalse(report.coverage.isComplete)
        XCTAssertFalse(report.coverage.unknownDefault)
        XCTAssertTrue(report.coverage.unknownApps.isEmpty)
        XCTAssertTrue(report.coverage.unknownHome.isEmpty)
    }

    func testManualDNSPreviewKeepsAnExplicitChildAsAnExceptionToABlockedParent() throws {
        let rule = DnsRule(names: "corp.lan", server: "192.0.2.53", via: .wireGuard)
        let setup = Setup(routes: [], defaultRoute: DIRECT,
                          sites: ["corp.lan": BLOCK, "nas.corp.lan": DIRECT, "closed.nas.corp.lan": BLOCK],
                          home: Home(wg: wg()))
        let input = Compiler.Input(setup: setup, links: [:], apps: [:], selfPattern: RestoreTraffic.selfPattern)
        let preview = try Compiler.manualConnectPreview(input, rules: [rule])
        let walk = try EngineWalk("""
        {"dns":\(preview.dnsSection.string),"route":\(preview.routeSection.string)}
        """)
        XCTAssertEqual(walk.lookup("nas.corp.lan", "TXT"), "server:dns-rule-0")
        for name in ["corp.lan", "other.corp.lan", "closed.nas.corp.lan"] {
            XCTAssertEqual(walk.lookup(name, "A"), "rcode:REFUSED", name)
        }
    }

    func testCombinedRestoreComparisonGroupsSavedDNSRuleChangesBesideCoverage() {
        let removed = DnsRule(names: "old.example", server: "192.0.2.53", via: .wireGuard)
        let added = DnsRule(names: "new.example", server: "192.0.2.53", via: .wireGuard)
        let server = DnsRule(names: "server.example", server: "192.0.2.53", via: .wireGuard)
        let tunnel = DnsRule(names: "tunnel.example", server: "192.0.2.53", via: .wireGuard)
        let same = DnsRule(names: "same.example", server: "192.0.2.53", via: .wireGuard)
        var before = Setup(routes: [], defaultRoute: DIRECT)
        before.prefs.dnsRules = [removed, same, server, tunnel]
        var after = before
        after.prefs.dnsRules = [added, same,
                               DnsRule(names: server.names, server: "192.0.2.54", via: server.via),
                               DnsRule(names: tunnel.names, server: tunnel.server, via: .tailscale)]
        let config = RestoreTraffic.Config(rules: [], final: "direct", servers: [:], defaultResolver: "local", blocking: [])
        let forward = RestoreTraffic.comparison(before, after, before: config, after: config, apps: [:])
        XCTAssertEqual(forward.ruleChanges, [.added([added.names]), .removed([removed.names]), .changed([server.names, tunnel.names])])
        XCTAssertTrue(forward.incomplete.contains(.manualSuffix(added.names)))
        XCTAssertEqual(forward.losses, RestoreTraffic.Losses())

        let reverse = RestoreTraffic.comparison(after, before, before: config, after: config, apps: [:])
        XCTAssertEqual(reverse.ruleChanges, [.added([removed.names]), .removed([added.names]), .changed([server.names, tunnel.names])])

        var reordered = before
        reordered.prefs.dnsRules.reverse()
        XCTAssertTrue(RestoreTraffic.comparison(before, reordered, before: config, after: config, apps: [:]).ruleChanges.isEmpty)
    }

    func testCombinedRestoreComparisonReportsOmittedManualSuffixes() throws {
        var saved = Setup(routes: [], defaultRoute: DIRECT, sites: ["example.org": DIRECT, "unused.example.org": DIRECT],
                          home: Home(wg: wg()))
        let nested = DnsRule(names: "lab.example.org", server: "192.0.2.53", via: .wireGuard)
        let omitted = DnsRule(names: "unused.example.org", server: "192.0.2.53", via: .wireGuard)
        let otherSide = DnsRule(names: "other.example.org", server: "192.0.2.53", via: .wireGuard)
        let refused = DnsRule(names: "refused.example.org", server: "192.0.2.53", via: .tailscale)
        saved.prefs.dnsRules = [omitted, nested]
        let previewSetup = Setup(routes: [], defaultRoute: DIRECT, sites: saved.sites, home: saved.home)
        let input = Compiler.Input(setup: previewSetup, links: [:], apps: [:], selfPattern: RestoreTraffic.selfPattern)
        let before = try restorePreviewConfig(Compiler.manualConnectPreview(input, rules: [nested]))
        let after = try restorePreviewConfig(Compiler.manualConnectPreview(input, rules: [otherSide, refused]))

        for (current, next, was, now) in [(saved, previewSetup, before, after), (previewSetup, saved, after, before)] {
            let report: RestoreComparison = RestoreTraffic.comparison(current, next, before: was, after: now, apps: [:])
            XCTAssertEqual(report.incomplete.compactMap { reason in
                if case .manualSuffix(let suffix) = reason { return suffix }
                return nil
            }, [nested.names, otherSide.names, refused.names, omitted.names])
            XCTAssertEqual(report.losses, RestoreTraffic.Losses())
            XCTAssertFalse(report.isUnchanged)
        }
    }

    func testCombinedRestoreComparisonReportsUnsampledHomeAddressesBesideALoss() {
        let setup = Setup(routes: [], defaultRoute: DIRECT, home: Home(tailscale: true, subnets: [
            "192.0.2.6/29", "192.0.2.0/29", "192.0.2.8/31", "192.0.2.10/32", "fd00::/64",
            "192.0.2.16/30", "192.0.2.16/31", "192.0.2.18/31",
        ]))
        let before = RestoreTraffic.Config(rules: [["ip_cidr": ["192.0.2.1/32"], "outbound": "home-wg"]],
                                           final: "direct", servers: [:], defaultResolver: "local", blocking: [])
        let after = RestoreTraffic.Config(rules: [], final: "direct", servers: [:], defaultResolver: "local", blocking: [])
        let report = RestoreTraffic.comparison(setup, setup, before: before, after: after, apps: [:])
        XCTAssertEqual(report.incomplete, [.unsampledHomeRange("192.0.2.0/29"), .unsampledHomeRange("fd00::/64")])
        XCTAssertEqual(report.losses.home, ["192.0.2.1": .homeDirect])
        XCTAssertFalse(report.isUnchanged)
    }

    func testCombinedRestoreComparisonReportsAnOmittedCompiledAppCopy() throws {
        let key = "org.example.two-copies"
        let sampled = "/Applications/First.app"
        let omitted = "/Applications/Second.app"
        let first = Compiler.pattern(forPath: sampled, ignoringCase: false)
        let second = Compiler.pattern(forPath: omitted, ignoringCase: false)
        let setup = Setup(routes: [], defaultRoute: DIRECT, apps: [key: BLOCK])
        let was = try XCTUnwrap(RestoreTraffic.compile(setup, apps: [key: [first, second]]))
        let now = try XCTUnwrap(RestoreTraffic.compile(setup, apps: [key: [first]]))
        let report = RestoreTraffic.comparison(setup, setup, before: was, after: now, apps: [key: [first]])
        let complete = RestoreTraffic.comparison(setup, setup, before: was, after: now, apps: [key: [first, second]])

        XCTAssertEqual(complete.losses.apps, [key: .unblocked])
        XCTAssertTrue(complete.coverage.isComplete)
        XCTAssertEqual(report.losses, RestoreTraffic.Losses())
        XCTAssertFalse(report.coverage.isComplete)
        XCTAssertFalse(report.isUnchanged)
    }

    func testCombinedRestoreComparisonReportsCompiledOnlyHomeRangesInBothForms() {
        let setup = Setup(routes: [], defaultRoute: DIRECT)
        let rules: [[String: Any]] = [
            ["ip_cidr": "192.0.2.21/32", "outbound": "home-wg"],
            ["ip_cidr": ["192.0.2.22/32"], "outbound": Compiler.tsTag],
        ]
        let routed = RestoreTraffic.Config(rules: rules, final: "direct", servers: [:],
                                           defaultResolver: "local", blocking: [])
        let direct = RestoreTraffic.Config(rules: [], final: "direct", servers: [:],
                                           defaultResolver: "local", blocking: [])
        let scalarOnly = RestoreTraffic.Config(rules: [rules[0]], final: "direct", servers: [:],
                                               defaultResolver: "local", blocking: [])
        XCTAssertEqual(RestoreTraffic.connect(routed, process: RestoreTraffic.otherProgram, name: nil,
                                              address: "192.0.2.21")?.exit, .home)
        let scalarReport = RestoreTraffic.comparison(setup, setup, before: scalarOnly, after: direct, apps: [:])
        XCTAssertFalse(scalarReport.isUnchanged)
        for (before, after) in [(routed, direct), (direct, routed)] {
            let report = RestoreTraffic.comparison(setup, setup, before: before, after: after, apps: [:])
            XCTAssertEqual(report.incomplete, [.unsampledHomeRange("192.0.2.21/32"), .unsampledHomeRange("192.0.2.22/32")])
            XCTAssertEqual(report.losses, RestoreTraffic.Losses())
            XCTAssertFalse(report.isUnchanged)
        }
    }

    func testCombinedRestoreComparisonDistinguishesCompleteFromIncompleteNoLoss() {
        let empty = RestoreTraffic.Losses()
        let complete = RestoreComparison(losses: empty, coverage: .init())
        XCTAssertTrue(complete.isUnchanged)
        XCTAssertTrue(complete.incomplete.isEmpty)
        let coverage: [(RestoreTraffic.Coverage, RestoreComparison.Reason)] = [
            (.init(unknownDefault: true), .defaultRoute),
            (.init(unknownApps: ["/fixture"]), .app("/fixture")),
            (.init(unknownSites: ["site.example"]), .site("site.example")),
            (.init(uncertainSiteAttribution: ["site.example"]), .siteAttribution("site.example")),
            (.init(unknownHome: ["192.0.2.1"]), .homeAddress("192.0.2.1")),
            (.init(limitedSiteSampling: true), .limitedSiteSampling),
            (.init(omittedManualSuffixes: ["lab.example"]), .manualSuffix("lab.example")),
            (.init(unsampledHomeRanges: ["192.0.2.0/29"]), .unsampledHomeRange("192.0.2.0/29")),
        ]
        for (gap, reason) in coverage {
            let report = RestoreComparison(losses: empty, coverage: gap)
            XCTAssertEqual(report.incomplete, [reason])
            XCTAssertFalse(report.coverage.isComplete)
            XCTAssertFalse(report.isUnchanged)
        }
        let loss = RestoreComparison(losses: .init(defaultRoute: .toDirect), coverage: .init())
        XCTAssertFalse(loss.isUnchanged)

        let setup = Setup(routes: [], defaultRoute: DIRECT)
        let config = RestoreTraffic.Config(rules: [], final: "direct", servers: [:], defaultResolver: "local", blocking: [])
        let missingSamples = RestoreTraffic.comparison(setup, setup, before: config, after: config,
                                                       apps: ["catch-all": ["."], "other-copies": ["^/process[0-9]$"]])
        XCTAssertEqual(missingSamples.incomplete, [.defaultRoute, .app("catch-all"), .app("other-copies")])
        XCTAssertFalse(missingSamples.isUnchanged)
    }

    func testRestoreComparisonWithOrdinaryConfigsPreservesLegacyLosses() throws {
        let empty = Setup(routes: [], defaultRoute: DIRECT)
        let emptyConfig = try XCTUnwrap(RestoreTraffic.compile(empty, apps: [:]))
        let unchanged = RestoreTraffic.comparison(empty, empty, before: emptyConfig, after: emptyConfig, apps: [:])
        XCTAssertEqual(unchanged.losses, RestoreTraffic.Losses())
        XCTAssertTrue(unchanged.coverage.isComplete)
        XCTAssertEqual(RestoreTraffic.losses(empty, empty), unchanged.losses)

        let blocked = Setup(routes: [], defaultRoute: DIRECT, apps: ["/restricted": BLOCK], sites: ["closed.example": BLOCK])
        let apps = RestoreTraffic.patterns(blocked.apps.keys)
        let was = try XCTUnwrap(RestoreTraffic.compile(blocked, apps: apps))
        let now = try XCTUnwrap(RestoreTraffic.compile(empty, apps: apps))
        let report = RestoreTraffic.comparison(blocked, empty, before: was, after: now, apps: apps)
        XCTAssertTrue(report.coverage.isComplete)
        XCTAssertEqual(report.losses.apps, ["/restricted": .unblocked])
        XCTAssertEqual(report.losses.sites, ["closed.example": .unblocked])
        XCTAssertEqual(RestoreTraffic.losses(blocked, empty, apps: apps), report.losses)
    }

    func testRestoreComparisonReportsLimitedWebsiteSampling() {
        let sites = Dictionary(uniqueKeysWithValues: (0..<50).map { ("site\($0).example", DIRECT) })
        let setup = Setup(routes: [], defaultRoute: DIRECT, sites: sites)
        let programs = (0..<(RestoreTraffic.maxWalks / (sites.count * 2))).map { "/fixture-\($0)" }
        let apps = RestoreTraffic.patterns(programs)
        let config = RestoreTraffic.Config(rules: [], final: "direct", servers: [:], defaultResolver: "local", blocking: [])
        let report = RestoreTraffic.comparison(setup, setup, before: config, after: config, apps: apps)
        XCTAssertEqual(report.losses, RestoreTraffic.Losses())
        XCTAssertTrue(report.coverage.limitedSiteSampling)
        XCTAssertTrue(report.coverage.unknownSites.isEmpty, "The default program's sampled sites are known")
        XCTAssertFalse(report.coverage.isComplete, "The other site and app combinations could not be walked")
    }

    func testRestoreComparisonKeepsDistinctWebsiteLossWhenDetailedSamplingIsLimited() {
        let sites = Dictionary(uniqueKeysWithValues: (0..<50).map { ("site\($0).example", DIRECT) })
        let setup = Setup(routes: [], defaultRoute: DIRECT, apps: ["copies": DIRECT, "different": DIRECT], sites: sites)
        let distinct = "/fixture-distinct"
        let distinctPattern = Compiler.pattern(forPath: distinct)
        let capacity = RestoreTraffic.maxWalks / (sites.count * 2)
        let copies = (0..<(capacity - 1)).map { Compiler.pattern(forPath: "/fixture-copy-\($0)") }
        let apps = ["copies": copies, "different": [distinctPattern]]
        let ordinaryRoute: [String: Any] = ["process_path_regex": [distinctPattern], "outbound": "r-fixture"]
        let site = "site0.example"
        let refuseSite: [String: Any] = ["domain_suffix": [site], "process_path_regex": [distinctPattern], "action": "reject"]
        let before = RestoreTraffic.Config(rules: [refuseSite, ordinaryRoute], final: "direct", servers: [:],
                                           defaultResolver: "local", blocking: [])
        let after = RestoreTraffic.Config(rules: [ordinaryRoute], final: "direct", servers: [:],
                                          defaultResolver: "local", blocking: [])
        before.dnsFinal = "fake"
        after.dnsFinal = "fake"
        let ordinary = RestoreTraffic.outsideName([setup])
        XCTAssertEqual(RestoreTraffic.connect(before, process: distinct, name: ordinary)?.exit, .tunnel("r-fixture"))
        XCTAssertEqual(RestoreTraffic.connect(after, process: distinct, name: ordinary)?.exit, .tunnel("r-fixture"))
        XCTAssertEqual(RestoreTraffic.connect(before, process: RestoreTraffic.otherProgram, name: site)?.exit, .direct)
        XCTAssertEqual(RestoreTraffic.connect(before, process: distinct, name: site)?.exit, .rejected)
        XCTAssertEqual(RestoreTraffic.connect(after, process: distinct, name: site)?.exit, .tunnel("r-fixture"))

        let report = RestoreTraffic.comparison(setup, setup, before: before, after: after, apps: apps)
        XCTAssertEqual(report.losses.sites, [site: .unblocked], "Two ordinary outcome groups still fit the budget")
        XCTAssertTrue(report.losses.apps.isEmpty)
        XCTAssertNil(report.losses.defaultRoute)
        XCTAssertTrue(report.coverage.limitedSiteSampling)
        XCTAssertFalse(report.coverage.isComplete)
    }

    func testRestoreComparisonWalksOrdinaryEqualAppsSeparatelyWhenTheyFit() {
        let site = "site.example"
        let first = "/first"
        let second = "/second"
        let apps = RestoreTraffic.patterns([first, second])
        let setup = Setup(routes: [], defaultRoute: DIRECT, apps: [first: DIRECT, second: DIRECT], sites: [site: DIRECT])
        let ordinaryRoute: [String: Any] = ["process_path_regex": apps.values.flatMap { $0 }, "outbound": "r-fixture"]
        let refuseSite: [String: Any] = ["domain_suffix": [site], "process_path_regex": apps[second]!, "action": "reject"]
        let before = RestoreTraffic.Config(rules: [refuseSite, ordinaryRoute], final: "direct", servers: [:],
                                           defaultResolver: "local", blocking: [])
        let after = RestoreTraffic.Config(rules: [ordinaryRoute], final: "direct", servers: [:],
                                          defaultResolver: "local", blocking: [])
        before.dnsFinal = "fake"
        after.dnsFinal = "fake"
        let ordinary = RestoreTraffic.outsideName([setup])
        XCTAssertEqual(RestoreTraffic.connect(before, process: first, name: ordinary),
                       RestoreTraffic.connect(before, process: second, name: ordinary))
        XCTAssertEqual(RestoreTraffic.connect(after, process: first, name: ordinary),
                       RestoreTraffic.connect(after, process: second, name: ordinary))
        XCTAssertEqual(RestoreTraffic.connect(before, process: first, name: site),
                       RestoreTraffic.connect(after, process: first, name: site))
        XCTAssertEqual(RestoreTraffic.connect(before, process: second, name: site)?.exit, .rejected)
        XCTAssertEqual(RestoreTraffic.connect(after, process: second, name: site)?.exit, .tunnel("r-fixture"))

        let report = RestoreTraffic.comparison(setup, setup, before: before, after: after, apps: apps)
        XCTAssertEqual(report.losses.sites, [site: .unblocked])
        XCTAssertTrue(report.losses.apps.isEmpty)
        XCTAssertTrue(report.coverage.isComplete)
        XCTAssertFalse(report.coverage.limitedSiteSampling)
    }

    func testRestoreComparisonMarksUnobservedProxyCompanionIncomplete() {
        let helper = "/fixture-helper"
        let proxy = Socks5Profile(name: "Fixture", host: "127.0.0.1", port: 1080, username: nil,
                                  item: "00000000-0000-4000-8000-000000000001", proxyApp: helper)
        let setup = Setup(routes: [Route(id: "proxy", socks5: proxy)], defaultRoute: "proxy")
        let empty = Setup(routes: [], defaultRoute: DIRECT)
        let config = RestoreTraffic.Config(rules: [], final: "direct", servers: [:], defaultResolver: "local", blocking: [])
        for (current, next) in [(setup, empty), (empty, setup)] {
            let missing = RestoreTraffic.comparison(current, next, before: config, after: config, apps: [:])
            XCTAssertEqual(missing.coverage.unknownApps, [helper])
            XCTAssertFalse(missing.coverage.isComplete)
            XCTAssertEqual(missing.losses, RestoreTraffic.Losses())
            let observed = RestoreTraffic.comparison(current, next, before: config, after: config,
                                                       apps: RestoreTraffic.patterns([helper]))
            XCTAssertTrue(observed.coverage.isComplete)
            XCTAssertEqual(observed.losses, missing.losses)
        }
    }

    /// What the walk of a compiled config says, for cases whose outcome the compiler's own tests check by hand.
    func testTheWalkAgreesWithTheCompilersOwnRules() throws {
        var s = base()
        s.defaultRoute = "nl"
        s.apps = ["com.example.blocked": BLOCK, "com.example.direct": DIRECT, "com.example.own": "w1", "com.example.sweden": "m1"]
        s.sites = ["blocked.example": BLOCK, "direct.example": DIRECT, "sweden.example": "m1"]
        s.prefs.lan = true
        s.prefs.filter = Filter(id: "quad9", directApps: true)
        let apps = RestoreTraffic.patterns(s.apps.keys)
        let c = try XCTUnwrap(RestoreTraffic.compile(s, apps: apps))
        func app(_ key: String) -> String { RestoreTraffic.samplePath(apps[key]![0])! }
        func go(_ process: String?, _ name: String?, _ address: String = RestoreTraffic.publicAddress) -> RestoreTraffic.Outcome? {
            RestoreTraffic.connect(c, process: process, name: name, address: address)
        }
        XCTAssertEqual(go(app("com.example.blocked"), "x.example")?.exit, .rejected)
        XCTAssertEqual(go(app("com.example.direct"), "x.example"), .init(exit: .direct, resolver: .filter, filterWay: .direct))
        XCTAssertEqual(go(app("com.example.own"), "x.example")?.exit, .tunnel("r-w1"))
        XCTAssertEqual(go(app("com.example.sweden"), "x.example"), .init(exit: .tunnel("r-m1"), resolver: .route))
        XCTAssertEqual(go(RestoreTraffic.otherProgram, "x.example"), .init(exit: .tunnel("r-nl"), resolver: .provider))
        // Websites beat apps; the most specific wins; a blocked app stays blocked whatever it opens.
        XCTAssertEqual(go(RestoreTraffic.otherProgram, "a.blocked.example")?.exit, .rejected)
        XCTAssertEqual(go(RestoreTraffic.otherProgram, "direct.example"), .init(exit: .direct, resolver: .filter, filterWay: .direct))
        XCTAssertEqual(go(app("com.example.direct"), "sweden.example")?.exit, .tunnel("r-m1"))
        XCTAssertEqual(go(app("com.example.blocked"), "direct.example")?.exit, .rejected)
        // unbraid itself always direct; the local network direct with LAN access on.
        XCTAssertEqual(go("/Applications/unbraid.app/Contents/MacOS/unbraid", "x.example")?.exit, .direct)
        XCTAssertEqual(go(RestoreTraffic.otherProgram, nil, "192.168.1.20")?.exit, .direct)
        // A Home WireGuard tunnel takes its own ranges.
        var home = s
        home.home.wg = try WgConf.parse("[Interface]\nPrivateKey = \(key)\nAddress = 192.168.77.201/24\n[Peer]\nPublicKey = \(peer)\nEndpoint = home.example.org:51820\nAllowedIPs = 10.0.0.0/8\n", name: "Home")
        let h = try XCTUnwrap(RestoreTraffic.compile(home, apps: apps))
        XCTAssertEqual(RestoreTraffic.connect(h, process: RestoreTraffic.otherProgram, name: nil, address: "10.1.2.3")?.exit, .home)
        // A route waiting for its config: refused.
        var waiting = s
        waiting.routes.append(Route(id: "k1", wg: wg().withoutSecrets(), own: "sk", keyless: true))
        waiting.servers.append(OwnServer(id: "sk", wg: wg().withoutSecrets(), keyless: true))
        waiting.apps["com.example.waiting"] = "k1"
        let wa = RestoreTraffic.patterns(waiting.apps.keys)
        let w = try XCTUnwrap(RestoreTraffic.compile(waiting, apps: wa))
        XCTAssertEqual(RestoreTraffic.connect(w, process: RestoreTraffic.samplePath(wa["com.example.waiting"]![0]), name: "x.example")?.exit, .rejected)
    }

    /// The preview compiles with the app's own rule for connections without a program: walked (TCP), one is refused where
    /// the app's config refuses it, and the config holds the same refusal for UDP.
    func testTheWalkRefusesOwnerlessConnectionsAsTheAppsConfigDoes() throws {
        func refusal(_ c: RestoreTraffic.Config) -> Bool {
            c.rules.contains { r in
                r["type"] as? String == "logical" && r["action"] as? String == "reject" && ((r["rules"] as? [[String: Any]])?.first?["network"] as? [String]) == ["tcp", "udp"]
            }
        }
        var s = base()
        s.defaultRoute = "nl"
        s.apps = ["com.example.direct": DIRECT]
        let apps = RestoreTraffic.patterns(s.apps.keys)
        let vpn = try XCTUnwrap(RestoreTraffic.compile(s, apps: apps))
        XCTAssertEqual(RestoreTraffic.connect(vpn, process: nil, name: nil)?.exit, .rejected)
        XCTAssertTrue(refusal(vpn))
        // A Direct default with an app on a VPN refuses them too.
        s.defaultRoute = DIRECT
        s.apps = ["com.example.direct": "m1"]
        let split = try XCTUnwrap(RestoreTraffic.compile(s, apps: apps))
        XCTAssertEqual(RestoreTraffic.connect(split, process: nil, name: nil)?.exit, .rejected)
        XCTAssertTrue(refusal(split))
        // Every app on the VPN default: carried by it.
        s.defaultRoute = "nl"
        s.apps = ["com.example.direct": "nl"]
        let carried = try XCTUnwrap(RestoreTraffic.compile(s, apps: apps))
        XCTAssertEqual(RestoreTraffic.connect(carried, process: nil, name: nil)?.exit, .tunnel("r-nl"))
        XCTAssertFalse(refusal(carried))
    }

    /// Random setups: what the walk finds for each app and website is what the setup says it chose (for these, no
    /// nesting and no rule the walk doesn't know).
    func testTheWalkFollowsEveryChoice() throws {
        var g = RNG(0xC0DE)
        var problems: [String] = []
        for _ in 0..<500 {
            let s = random(&g)
            let apps = RestoreTraffic.patterns(s.apps.keys)
            guard let c = RestoreTraffic.compile(s, apps: apps) else { problems.append("not compiled: \(s.apps)"); continue }
            func expected(_ id: String) -> String { id == BLOCK ? "rejected" : id == DIRECT ? "direct" : "r-\(id)" }
            func got(_ o: RestoreTraffic.Outcome?) -> String {
                switch o?.exit { case .rejected: "rejected"; case .direct: "direct"; case .tunnel(let t): t; case .home: "home"; case nil: "?" }
            }
            for (key, id) in s.apps {
                let o = RestoreTraffic.connect(c, process: RestoreTraffic.samplePath(apps[key]![0]), name: RestoreTraffic.otherName)
                if got(o) != expected(id) { problems.append("app \(key) on \(id): \(got(o))") }
            }
            let rules = Sites.applied(s)
            for name in ["example.com", "a.cdn.example.com", "x.tracker.example", "z.example"] {
                let rule = rules.filter { Sites.under(name, $0.key) }.max { $0.key.count < $1.key.count }?.value ?? s.defaultRoute
                let o = RestoreTraffic.connect(c, process: RestoreTraffic.otherProgram, name: name)
                if got(o) != expected(rule) { problems.append("site \(name) on \(rule): \(got(o))") }
            }
        }
        XCTAssertEqual(problems.prefix(5), [])
    }

    // MARK: Found in the fourth review

    func testWhatTheCompiledConfigsTellApart() throws {
        var here = base()
        // A Direct website rule removed: its lookups no longer go to the filter.
        here.defaultRoute = DIRECT
        here.prefs.filter = Filter(id: "quad9", direct: false, directApps: true)
        here.sites = ["example.com": DIRECT]
        XCTAssertEqual(Backup.weakens(here, here.with { $0.sites = [:] }), ["1 website loses the DNS filter."])
        // An app nested inside another's bundle: its own filter switch counts; a block of its bundle still holds.
        let xcode = "/Applications/Xcode.app", simulator = "/Applications/Xcode.app/Contents/Developer/Applications/Simulator.app"
        let nested = ["com.apple.dt.Xcode": [Compiler.pattern(forPath: xcode, ignoringCase: true)], "com.apple.iphonesimulator": [Compiler.pattern(forPath: simulator, ignoringCase: true)]]
        var dev = here
        dev.sites = [:]
        dev.apps = ["com.apple.dt.Xcode": "nl"]
        XCTAssertEqual(Backup.weakens(dev, dev.with { $0.prefs.filter.apps["com.apple.iphonesimulator"] = false }, apps: nested), ["1 app loses the DNS filter."])
        let blocked = dev.with { $0.apps = ["com.apple.dt.Xcode": BLOCK, "com.apple.iphonesimulator": BLOCK] }
        XCTAssertEqual(Backup.weakens(blocked, blocked.with { $0.apps["com.apple.iphonesimulator"] = nil }, apps: nested), [])
        // Traffic refused now (a route waiting for its config) sent out Direct.
        var waiting = here
        waiting.sites = [:]
        waiting.routes.append(Route(id: "k1", wg: wg().withoutSecrets(), own: "sk", keyless: true))
        waiting.servers.append(OwnServer(id: "sk", wg: wg().withoutSecrets(), keyless: true))
        waiting.apps = ["org.example.a4": "k1"]
        waiting.sites = ["x.o.example": "k1", "o.example": DIRECT]
        XCTAssertEqual(Backup.weakens(waiting, waiting.with { $0.apps = [:] }),
                       ["1 app that can't connect now, because its route waits for a server's config, goes out without it."])
        XCTAssertEqual(Backup.weakens(waiting, waiting.with { $0.sites["x.o.example"] = nil }),
                       ["1 website that can't connect now, because its route waits for a server's config, goes out without it."])
        // A Home WireGuard tunnel that covers less: the addresses it no longer takes go Direct.
        var home = base()
        home.prefs.lan = true
        home.home.wg = try WgConf.parse("[Interface]\nPrivateKey = \(key)\nAddress = 192.168.77.201/24\n[Peer]\nPublicKey = \(peer)\nEndpoint = home.example.org:51820\nAllowedIPs = 10.0.0.0/8\n", name: "Home")
        let narrower = home.with { $0.home.wg?.allowedIps = ["10.20.0.0/16"] }
        XCTAssertEqual(Backup.weakens(home, narrower), ["Part of the home network goes Direct instead of through the home tunnel."])
        // OpenVPN: another of its servers, or a port it inherits.
        let config = "client\ndev tun\nproto udp\nremote primary.example 1194\nremote old.example 1194\nremote-random\nremote-cert-tls server\n<ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</ca>\n"
        var office = base()
        office.routes.append(Route(id: "o1", ovpn: OvpnProfile(name: "Office", config: config)))
        XCTAssertEqual(Backup.weakens(office, office.with { $0.routes[3].ovpn?.config = config.replacingOccurrences(of: "old.example", with: "new.example") }),
                       ["\"Office\" connects to another server at new.example."])
        let lone = "client\ndev tun\nport 1194\nremote primary.example\nremote-cert-tls server\n<ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</ca>\n"
        office.routes[3].ovpn?.config = lone
        XCTAssertEqual(Backup.weakens(office, office.with { $0.routes[3].ovpn?.config = lone.replacingOccurrences(of: "port 1194", with: "port 443") }),
                       ["\"Office\" connects to another server at primary.example."])
    }

    // MARK: Found in the fifth review

    /// A name given Direct takes an app on a VPN there too: walked from that app's program, not only the default's.
    func testAWebsiteRuleSaysWhatItDoesToEveryApp() {
        var here = base()
        here.defaultRoute = DIRECT
        here.apps = ["com.example.browser": "nl"]
        XCTAssertEqual(Backup.weakens(here, here.with { $0.sites["example.com"] = DIRECT }), ["1 website goes from a VPN route to Direct."])
    }

    /// A home range narrowed at its far end, its first address still covered: the edges of every range are walked.
    func testAHomeRangeNarrowedAtEitherEndIsSaid() throws {
        var home = base()
        home.prefs.lan = true
        home.home.wg = try WgConf.parse("[Interface]\nPrivateKey = \(key)\nAddress = 192.168.77.201/24\n[Peer]\nPublicKey = \(peer)\nEndpoint = home.example.org:51820\nAllowedIPs = 10.0.0.0/8\n", name: "Home")
        XCTAssertEqual(Backup.weakens(home, home.with { $0.home.wg?.allowedIps = ["10.0.0.0/16"] }), ["Part of the home network goes Direct instead of through the home tunnel."])
        XCTAssertEqual(Backup.weakens(home, home.with { $0.home.wg?.allowedIps = ["10.0.0.0/8", "172.16.0.0/12"] }), [])
        XCTAssertEqual(RestoreTraffic.edges("10.0.0.0/8"), ["10.0.0.1", "10.255.255.254"])
        XCTAssertEqual(RestoreTraffic.edges("192.168.1.7/32"), ["192.168.1.7"])
    }

    /// An app with two copies, one inside a blocked bundle: the other copy is walked too.
    func testEveryCopyOfAnAppIsWalked() {
        var here = base()
        here.defaultRoute = DIRECT
        here.apps = ["com.example.outer": BLOCK, "com.example.child": BLOCK]
        let apps = ["com.example.outer": [Compiler.pattern(forPath: "/Applications/Outer.app", ignoringCase: true)],
                    "com.example.child": [Compiler.pattern(forPath: "/Applications/Outer.app/Contents/Child.app", ignoringCase: true),
                                          Compiler.pattern(forPath: "/Users/someone/Applications/Child.app", ignoringCase: true)]]
        XCTAssertEqual(Backup.weakens(here, here.with { $0.apps["com.example.child"] = nil }, apps: apps), ["1 app that is blocked now won't be."])
    }

    /// The default route refused now (its route waits for its config) and Direct after: said.
    func testTheDefaultRouteLetOutIsSaid() {
        var here = base()
        here.routes.append(Route(id: "k1", wg: wg().withoutSecrets(), own: "sk", keyless: true))
        here.servers.append(OwnServer(id: "sk", wg: wg().withoutSecrets(), keyless: true))
        here.defaultRoute = "k1"
        XCTAssertEqual(Backup.weakens(here, here.with { $0.defaultRoute = DIRECT }),
                       ["The default route can't connect now, because its route waits for a server's config; after the restore its traffic goes out."])
    }

    /// Every kind of loss, for the default route, an app, a website and a home address, has a sentence.
    func testEveryLossHasASentence() {
        let here = base()
        for kind in RestoreTraffic.Loss.allCases {
            for slot in 0..<4 {
                var l = RestoreTraffic.Losses()
                switch slot { case 0: l.defaultRoute = kind; case 1: l.apps["org.example.a"] = kind; case 2: l.sites["example.com"] = kind; default: l.home["10.0.0.1"] = kind }
                XCTAssertFalse(Backup.trafficNotes(l, current: here, filterOff: false).isEmpty, "\(kind) in slot \(slot)")
            }
        }
    }

    /// Websites decided by the same rules are walked once for all of them: every one must read as when walked by itself, as
    /// the detailed comparison does.
    func testAWebsiteStandsOnlyForOthersThatGoTheSameWay() throws {
        var g = RNG(0x517E5)
        var shared = 0
        for _ in 0..<300 {
            func more(_ s: Setup) -> Setup {
                var s = s
                for n in ["one.example.org", "two.example.org", "example.org", "three.example.net", "login.tailscale.com", "tailscale.com", "a.corp.internal",
                          "x.one.example.org", "nas.lan", "tv.lan", "x.tv.lan", "a.login.tailscale.com", "b.login.tailscale.com"] where g.chance(0.6) { s.sites[n] = g.pick([BLOCK, BLOCK, DIRECT, "nl", "w1"]) }
                return s
            }
            let was = more(random(&g)), now = more(random(&g))
            let keys = Set(was.apps.keys).union(now.apps.keys).union(was.prefs.effectiveFilter.apps.keys).union(now.prefs.effectiveFilter.apps.keys)
            let apps = RestoreTraffic.patterns(keys)
            guard let quick = RestoreTraffic.losses(was, now), let a = RestoreTraffic.compile(was, apps: apps), let b = RestoreTraffic.compile(now, apps: apps) else { continue }
            let each = RestoreTraffic.comparison(was, now, before: a, after: b, apps: apps).losses
            XCTAssertEqual(quick.sites, each.sites, "\(was.sites) -> \(now.sites)")
            XCTAssertEqual(quick.partly, each.partly)
            if quick.sites.count > 2 { shared += 1 }
        }
        XCTAssertGreaterThan(shared, 100)
    }

    /// What stands for others is asked about by names of its own, however many of those a setup has given a route.
    func testTheNamesAskedAboutAreTheirOwn() throws {
        // Every name the check would try first is a website itself: the default route's is still found, and unchanged.
        var was = base()
        was.defaultRoute = DIRECT
        was.sites = Dictionary(uniqueKeysWithValues: (0...300).map { ("unbraid-check\($0 == 0 ? "" : "-\($0)").example", BLOCK) })
        var l = try XCTUnwrap(RestoreTraffic.losses(was, was.with { $0.sites = [:] }))
        XCTAssertNil(l.defaultRoute)
        XCTAssertEqual(l.sites.count, 301)
        // The names under one website open; the website itself and the one it stands for stay blocked.
        was.sites = ["a.example.org": BLOCK, "b.example.org": BLOCK]
        for i in 0...300 { was.sites["zz-check\(i == 0 ? "" : String(i)).a.example.org"] = BLOCK }
        l = try XCTUnwrap(RestoreTraffic.losses(was, was.with { s in for n in s.sites.keys where n.hasPrefix("zz-check") { s.sites[n] = DIRECT } }))
        XCTAssertNil(l.sites["a.example.org"])
        XCTAssertNil(l.sites["b.example.org"])
        XCTAssertEqual(l.sites.count, 301)
        // A website without a rule isn't one on a route named "-".
        var dash = try XCTUnwrap(was.route("nl"))
        dash.id = "-"
        was.routes.append(dash)
        was.sites = ["b.example.org": "-"]
        l = try XCTUnwrap(RestoreTraffic.losses(was, was.with { $0.sites = ["a.example.org": DIRECT, "b.example.org": DIRECT] }))
        XCTAssertNil(l.sites["a.example.org"])
        XCTAssertEqual(l.sites["b.example.org"], .toDirect)
    }

    /// A website's loss that only some apps see is found, or said to be unknown, whatever else a backup is filled with.
    func testALossIsNotHiddenAmongThousandsOfWebsites() throws {
        var was = base()
        was.defaultRoute = "nl"
        was.apps = ["org.example.direct": DIRECT, "org.example.work": "w1"]
        was.sites = Dictionary(uniqueKeysWithValues: (0..<(Sites.max - 1)).map { ("d\($0)." + ["lan", "local", "home.arpa", "internal"][$0 % 4], BLOCK) })
        was.sites["bank.example"] = "nl"
        let next = was.with { $0.sites["bank.example"] = nil }
        let unknown = "This setup is too large to check in full, so not everything that changes may be said here."
        XCTAssertEqual(try XCTUnwrap(RestoreTraffic.losses(was, next)).sites, ["bank.example": .toDirect])
        XCTAssertFalse(Backup.weakens(was, next).contains(unknown))
        // More ways through than are walked: every app and website on a route of its own.
        for i in 0..<110 {
            was.servers.append(OwnServer(id: "sx\(i)", wg: wg("203.0.113.\(i + 2):51820")))
            was.routes.append(Route(id: "x\(i)", wg: wg("203.0.113.\(i + 2):51820"), own: "sx\(i)"))
            was.apps["org.example.x\(i)"] = "x\(i)"
            was.sites["d\(i).lan"] = nil
            was.sites["x\(i).example"] = "x\(i)"
        }
        XCTAssertTrue(Backup.weakens(was, was.with { $0.sites["bank.example"] = nil }).contains(unknown))
    }

    /// A website whose way after the restore can't be told (a local-name rule answers for it) is said to be unknown when
    /// the restore changes its own rule, and not otherwise.
    func testAWebsiteWhoseChangeCannotBeToldIsNamed() throws {
        var was = base()
        was.home = Home(wg: wg())
        was.sites = ["lab.example": BLOCK, "nas.lab.example": BLOCK, "tv.lab.example": DIRECT]
        was.prefs.dnsRules = [DnsRule(names: "lab.example", server: "192.0.2.53", via: .wireGuard)]
        func unknown(_ next: Setup) -> [String] { Backup.weakens(was, next).filter { $0.contains("couldn't be worked out") } }
        XCTAssertEqual(unknown(was), [])
        XCTAssertEqual(unknown(was.with { $0.sites["lab.example"] = nil }), ["What this restore changes for lab.example couldn't be worked out."])
        XCTAssertEqual(unknown(was.with { $0.sites = [:] }), ["What this restore changes for 3 websites couldn't be worked out."])
    }

    /// The website's own rule stays, but another resolver answers for it, or for a name inside it, which no walk asks about.
    func testAWebsiteWhoseNameLookupChangesIsNamed() throws {
        var was = base()
        was.home = Home(wg: wg())
        was.sites = ["lab.example": "nl", "other.example": "nl"]
        func rule(_ names: String) -> DnsRule { DnsRule(names: names, server: "192.0.2.53", via: .wireGuard) }
        func unknown(_ next: Setup) -> [String] { Backup.weakens(was, next).filter { $0.contains("couldn't be worked out") } }
        let named = ["What this restore changes for lab.example couldn't be worked out."]
        XCTAssertEqual(unknown(was.with { $0.prefs.dnsRules = [rule("lab.example")] }), named)
        XCTAssertEqual(unknown(was.with { $0.prefs.dnsRules = [rule("pay.lab.example")] }), named, "a name inside it")
        XCTAssertEqual(unknown(was.with { $0.prefs.dnsRules = [rule("nas.home.example")] }), [], "no website is near it")
        was.prefs.dnsRules = [rule("lab.example")]
        XCTAssertEqual(unknown(was.with { $0.prefs.dnsRules = [] }), named, "the lookup rule goes")
        XCTAssertEqual(unknown(was.with { $0.sites["other.example"] = BLOCK }), [], "nothing changes for its name")
    }

    /// The largest setup a backup may hold: 5,000 websites, 20 profiles, 1,000 apps on Block, long keys, Direct default.
    /// The whole comparison stays well under a second (it runs away from the window, which shows that it checks).
    func testTheLargestSetupIsComparedQuickly() {
        var big = base()
        big.defaultRoute = DIRECT
        big.apps = Dictionary(uniqueKeysWithValues: (0..<Backup.maxApps).map { ("org.example." + String(repeating: "x", count: 200) + ".\($0)", $0 % 3 == 0 ? BLOCK : $0 % 3 == 1 ? "nl" : DIRECT) })
        big.sites = Dictionary(uniqueKeysWithValues: (0..<Sites.max).map { ("s\($0).example", $0 % 2 == 0 ? BLOCK : DIRECT) })
        big.profiles = (0..<Setup.maxProfiles).map { Profile(name: "P\($0)", defaultRoute: "nl") }
        let next = big.with { $0.apps = $0.apps.mapValues { $0 == BLOCK ? DIRECT : $0 }; $0.sites = $0.sites.mapValues { _ in "m1" } }
        let start = Date()
        let said = Backup.weakens(big, next)
        let took = Date().timeIntervalSince(start)
        print("RESTORE-CHECK largest setup: \(String(format: "%.2f", took)) s, \(said.count) notes")
        XCTAssertFalse(said.isEmpty)
        XCTAssertLessThan(took, 1 * SpeedLimit.slower)
    }

    // MARK: Passphrases

    func testThePassphraseJudge() {
        var g = RNG(0x9A55)
        var wrong: [String] = []
        let stems = ["horse", "pass", "word", "test", "summer", "london", "Pass", "ab12", "password"]
        let seps = [" ", "-", "_", ".", ",", "/", "+", "|", ":", ";", "*", "~", "", "  ", "\t", "!", "#", "@", "=", "\\"]
        for _ in 0..<4000 {
            let stem = g.pick(stems), sep = g.pick(seps), n = g.int(4...10)
            let p = (1...n).map { stem + (g.chance(0.5) ? String($0 % 10) : "") }.joined(separator: sep)
            if Backup.strength(p) == .hard { wrong.append("repeat: \(p.debugDescription)") }
        }
        let trivial = ["password1 password2 password3 password4 password5 password6 password7 password8 password9 password0",
                       "word1 word2 word3 word4 word5 word6 word7 word8", "horse1+horse2+horse3+horse4+horse5+horse6",
                       "qwertyuiop", "asdfghjkl;", "zxcvbnm,./", "1qaz2wsx3edc4rfv", "!QAZ2wsx#EDC4rfv", "zaq1xsw2cde3vfr4", "qazwsxedcrfvtgbyhn",
                       "1q2w3e4r5t6y7u8i", "qwertzuiopasdfgh", "azertyuiopqsdfgh", "poiuytrewqlkjhgf", "mnbvcxzlkjhgfdsa", "1234qwerasdfzxcv",
                       "q1w2e3r4t5y6u7i8o9p0", "aaaaaaaaaaaaaaaaaaaaaaaa", "abcabcabcabcabcabc", "Password1234!", "qwertyqwertyqwerty",
                       "unbraid unbraid unbraid unbraid", "1234567890123456", "abcdefghijklmnopqrstuvwxyz", "Aa1!Aa1!Aa1!Aa1!"]
        for p in trivial where Backup.strength(p) == .hard { wrong.append("trivial: \(p)") }
        // Canonically equivalent spellings.
        let pairs = [("caf\u{E9} cr\u{E8}me br\u{FB}l\u{E9}e na\u{EF}ve", "cafe\u{301} cre\u{300}me bru\u{302}le\u{301}e nai\u{308}ve"),
                     ("\u{1E69}\u{1E69}\u{1E69}Zebra42!", "s\u{323}\u{307}s\u{307}\u{323}\u{1E61}\u{323}Zebra42!"), ("\u{F1}and\u{FA} p\u{E9}rez", "n\u{303}andu\u{301} pe\u{301}rez")]
        for (a, b) in pairs where Backup.strength(a) != Backup.strength(b) || BackupTexts.saveCheck(a, a, keys: true) != BackupTexts.saveCheck(b, b, keys: true) {
            wrong.append("equivalent forms judged apart: \(a)")
        }
        // Random passphrases, word phrases (one word repeated), other scripts and emoji: hard.
        let alphabet = Array("abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!#$%&*+-=?@")
        let random = (0..<500).filter { _ in Backup.strength(String((0..<16).map { _ in g.pick(alphabet) })) != .hard }.count
        XCTAssertLessThan(random, 25)
        let syll = ["ba", "ko", "ri", "tem", "lu", "mor", "vash", "pel", "dri", "qua", "zon", "fi", "gut", "hes", "jor", "nix", "sal", "wey"]
        var list = Set<String>()
        while list.count < 300 { list.insert(g.pick(syll) + g.pick(syll) + (g.chance(0.5) ? g.pick(syll) : "")) }
        let words = Array(list).sorted()
        for _ in 0..<1000 {
            var phrase = (0..<g.int(5...7)).map { _ in g.pick(words) }
            phrase.insert(phrase[g.int(0...(phrase.count - 1))], at: g.int(0...phrase.count))
            let p = phrase.joined(separator: g.pick([" ", "-", " "]))
            if Backup.strength(p) != .hard { wrong.append("word phrase not hard: \(p)") }
        }
        let han = Array("春湖雲島夢舟雪鳥星野森雨月風花海山川空石竹松梅桜光")
        let flags = ["🇳🇱", "🇯🇵", "🇧🇷", "🇲🇦", "🇳🇿", "🇫🇮", "🇲🇽", "🇰🇷", "🇵🇹", "🇨🇦", "🇮🇳", "🇬🇭", "🇳🇴", "🇨🇱", "🇵🇭", "🇩🇪", "🇮🇹", "🇪🇸", "🇸🇪", "🇦🇷"]
        let cyrillic = Array("абвгдежзиклмнопрстуфхцчшщэюя")
        for _ in 0..<200 {
            let a = String((0..<16).map { _ in g.pick(han) }), b = (0..<16).map { _ in g.pick(flags) }.joined()
            let c = (0..<5).map { _ in String((0..<6).map { _ in g.pick(cyrillic) }) }.joined(separator: " ")
            for p in [a, b, c] where Backup.strength(p) != .hard { wrong.append("other script not hard: \(p)") }
        }
        XCTAssertEqual(Backup.strength("🇳🇱🇯🇵🇧🇷🇲🇦🇳🇿🇫🇮🇲🇽🇰🇷🇵🇹🇨🇦🇮🇳🇬🇭🇳🇴🇨🇱🇵🇭🇩🇪"), .hard)
        XCTAssertEqual(Backup.strength("春湖雲島夢舟雪鳥星野森雨月風花海"), .hard)
        // One character of another kind doesn't lift the rest.
        XCTAssertEqual(Backup.strength("dog€x"), .easy)
        XCTAssertEqual(Backup.strength("summer😀"), .easy)
        // Counters at a word's start, digits of another script in a row, a counter series without separators, a walk
        // with shifted digits: none hard, so none can carry keys.
        for p in ["1password 2password 3password 4password 5password 6password 7password 8password 9password 10password", "١٢٣٤٥٦٧٨٩٠",
                  "pass1pass2pass3pass4pass5pass6pass7", "word1word2word3word4word5word6word7word8", "summer1summer2summer3summer4summer5summer6summer7",
                  "Pass1Pass2Pass3Pass4Pass5Pass6Pass7Pass8", (1...20).map { "horse\($0)" }.joined(), (1...20).map { "pass\($0)" }.joined(), "!QAZ2wsx#EDC4rfv"] {
            XCTAssertNotEqual(Backup.strength(p), .hard, p)
            XCTAssertFalse(BackupTexts.saveCheck(p, p, keys: true).ready, p)
        }
        XCTAssertEqual(Backup.strength("١٢٣٤٥٦٧٨٩٠"), .easy)
        // The whole text is judged: a long repeat first doesn't hide a random part after it.
        let tail = String((0..<24).map { _ in g.pick(alphabet) })
        XCTAssertEqual(Backup.strength(String(repeating: "0", count: 300) + tail), Backup.strength("0" + tail))
        XCTAssertNotEqual(Backup.strength("summer2024€"), .hard)
        let t = Date()
        _ = Backup.strength(String(repeating: "correct horse ", count: 20_000))
        XCTAssertLessThan(Date().timeIntervalSince(t), 1 * SpeedLimit.slower)
        XCTAssertEqual(wrong.prefix(20), [])
    }

    func testATailscaleExitThatMovesToAnotherDevice() {
        func setup(_ id: String, _ ip: String, _ device: String) -> Setup {
            var route = Route(id: id, tsExit: ip)
            route.tsName = device
            return Setup(routes: [route], defaultRoute: id)
        }
        func said(_ a: Setup, _ b: Setup) -> [String] { Backup.weakens(a, b).filter { $0.contains("Tailscale exit") } }
        let nas = setup("a", "100.64.0.1", "nas")
        XCTAssertEqual(said(nas, setup("a", "100.64.0.2", "office-mac")), ["The Tailscale exit changes from nas to office-mac."])
        XCTAssertEqual(said(nas, setup("b", "100.64.0.2", "office-mac")), ["The Tailscale exit changes from nas to office-mac."], "Another Mac's route")
        XCTAssertEqual(said(nas, setup("b", "100.64.0.2", "nas")), ["The Tailscale exit changes from 100.64.0.1 to 100.64.0.2."])
        XCTAssertEqual(said(nas, setup("b", "100.64.0.1", "server")), [], "The same device under another name")
        XCTAssertEqual(said(nas, nas), [])
        var unused = setup("a", "100.64.0.2", "office-mac")
        unused.routes.append(Route(id: "c")); unused.defaultRoute = "c"
        XCTAssertEqual(said(nas, unused), [], "Nothing goes through it")
    }

    /// One Mac saved the exit by its address, the other by its name.
    func testATailscaleExitSavedByAddressAndByNameIsOneDevice() {
        func setup(_ exit: String, _ label: String?) -> Setup {
            var route = Route(id: "a", tsExit: exit)
            route.tsName = label
            return Setup(routes: [route], defaultRoute: "a")
        }
        let tailnet = [(id: "n1", ip: "100.64.0.1", name: "nas", dns: "nas.tail123.ts.net"), (id: "n2", ip: "100.64.0.2", name: "office-mac", dns: "office-mac.tail123.ts.net")]
        func said(_ a: Setup, _ b: Setup, listed: Bool = true) -> [String] {
            Backup.weakens(a, b, devices: listed ? tailnet : []).filter { $0.contains("Tailscale exit") }
        }
        let picked = setup("100.64.0.1", "Home")
        for name in ["nas", "NAS", "nas.tail123.ts.net"] {
            XCTAssertEqual(said(picked, setup(name, nil)), [])
            XCTAssertEqual(said(setup(name, nil), picked), [])
        }
        XCTAssertEqual(said(picked, setup("office-mac", nil)), ["The Tailscale exit changes from Home to office-mac."])
        XCTAssertEqual(said(setup("office-mac", nil), picked), ["The Tailscale exit changes from office-mac to Home."])
        // Labels prove nothing, whoever wrote them: the file, or this Mac's person who renamed the route.
        XCTAssertEqual(said(setup("100.64.0.2", "nas"), setup("nas", nil)), ["The Tailscale exit changes from 100.64.0.2 to nas."])
        XCTAssertEqual(said(setup("nas", nil), setup("100.64.0.2", "nas")), ["The Tailscale exit changes from nas to 100.64.0.2."])
        XCTAssertEqual(said(picked, setup("office-mac", "Home")), ["The Tailscale exit changes from Home to office-mac."])
        XCTAssertEqual(said(picked, setup("100.64.0.2", "Home")), ["The Tailscale exit changes from 100.64.0.1 to 100.64.0.2."])
        // Another tailnet's device of the same name, one that isn't listed, and no list at all.
        XCTAssertEqual(said(picked, setup("nas.tail456.ts.net", nil)), ["The Tailscale exit changes from Home to nas.tail456.ts.net."])
        XCTAssertEqual(said(setup("100.64.0.3", nil), setup("nas", nil)), ["The Tailscale exit changes from 100.64.0.3 to nas."])
        XCTAssertEqual(said(picked, setup("nas", nil), listed: false), ["The Tailscale exit changes from Home to nas."])
    }
}

private extension Setup {
    func with(_ change: (inout Setup) -> Void) -> Setup { var s = self; change(&s); return s }
}

/// NetBird in a restore, as Android's RestoreTrafficTest has it.
extension BackupWeakensTests {
    private func netbird(_ routes: [Route], defaultRoute: String = DIRECT) -> Setup {
        var s = Setup(routes: routes, defaultRoute: defaultRoute)
        s.home.netbird = true
        s.home.nbManagementUrl = "https://management.mesh.example.org"
        s.home.nbPrivateKey = Data(repeating: 1, count: 32).base64EncodedString()
        s.home.nbSuffixAllowed = "mesh.example.org"
        return s
    }

    func testARestoreWithNetbirdNamesAndRulesCanBeWorkedOut() {
        var here = netbird([Route(id: "nb", nbExit: "exit-home")], defaultRoute: "nb")
        here.apps = ["org.example.a": "nb"]
        here.sites = ["nas.mesh.example.org": "nb", "example.com": "nb"]
        here.prefs.dnsRules = [.init(names: "a.example", server: "192.168.1.1", via: .netbird)]
        XCTAssertEqual(Backup.weakens(here, here), [])
        XCTAssertEqual(Backup.weakens(here, here.with { $0.apps["org.example.a"] = DIRECT }), ["1 app goes from a VPN route to Direct."])
    }

    func testANetbirdExitThatCantSignInIsStillAVpnRoute() {
        var here = base()
        here.routes.append(Route(id: "nb", nbExit: "exit-home"))
        here.apps = ["org.example.a": "nb"]
        XCTAssertEqual(Backup.weakens(here, here.with { $0.apps["org.example.a"] = DIRECT }), ["1 app goes from a VPN route to Direct."])
    }

    func testAnOpenNetbirdSignInPageIsLeftOut() throws {
        var here = netbird([Route(id: "nb", nbExit: "exit-home")], defaultRoute: "nb")
        here.home.nbSignInHost = "login.example.net"
        XCTAssertFalse(try XCTUnwrap(RestoreTraffic.compile(here, apps: [:])).otherNames.contains("login.example.net"))
    }

    /// The networks NetBird reported last: one that leaves NetBird for the local network is said, and only then.
    func testANetbirdNetworkThatGoesDirectIsSaid() {
        var here = netbird([], defaultRoute: DIRECT)
        here.routes = base().routes
        here.defaultRoute = here.routes[0].id
        here.prefs.lan = true
        let nets = Compiler.NbNets(own: "100.101.0.0/16", routed: ["192.168.50.0/24"])
        let said = "Part of your NetBird network goes Direct instead of through NetBird."
        XCTAssertEqual(Backup.weakens(here, here, nbNets: nets), [])
        let off = here.with { $0.home.netbird = false }
        XCTAssertTrue(Backup.weakens(here, off, nbNets: nets).contains(said), "\(Backup.weakens(here, off, nbNets: nets))")
        XCTAssertFalse(Backup.weakens(here, off).contains(said), "Nothing was reported")
        XCTAssertFalse(Backup.weakens(off, here, nbNets: nets).contains(said))
        let direct = here.with { $0.defaultRoute = DIRECT }
        XCTAssertFalse(Backup.weakens(here, direct, nbNets: nets).contains(said), "The network keeps its way whatever the default is")
    }

    private func own(_ address: String) -> Filter { Filter(id: "own", value: address, routes: true, direct: true, directApps: true) }
    private var lookups: String { "The default route sends some DNS lookups Direct that don't go out Direct now." }

    /// A filter asked through a network of yours, and a public one after: the lookups leave outside it. As on Android.
    func testAFilterLeavingATunnelIsSaid() {
        let nets = Compiler.NbNets(routed: ["192.168.50.0/24"])
        var nb = netbird([])
        nb.prefs.filter = own("192.168.50.53")
        var ts = Setup(routes: [], defaultRoute: DIRECT)
        ts.home = Home(tailscale: true, subnets: ["192.168.50.0/24"])
        ts.prefs.filter = nb.prefs.filter
        var home = Setup(routes: [], defaultRoute: DIRECT)
        home.home.wg = WgPeer(name: "Home", privateKey: Data(repeating: 1, count: 32).base64EncodedString(), address: ["10.7.0.2/32"],
                              publicKey: Data(repeating: 2, count: 32).base64EncodedString(), endpoint: "203.0.113.70:51820", allowedIps: ["192.168.50.0/24"])
        home.prefs.filter = nb.prefs.filter
        for (name, here) in [("NetBird", nb), ("Tailscale", ts), ("Home WireGuard", home)] {
            let out = here.with { $0.prefs.filter = own("203.0.113.53") }
            XCTAssertEqual(Backup.weakens(here, out, nbNets: nets), [lookups], name)
            XCTAssertEqual(Backup.weakens(here, here, nbNets: nets), [], name)
            XCTAssertEqual(Backup.weakens(out, here, nbNets: nets), [], name)
            XCTAssertEqual(Backup.weakens(out, out.with { $0.prefs.filter = own("203.0.113.54") }, nbNets: nets), [], name)
            XCTAssertEqual(Backup.weakens(here, here.with { $0.prefs.filter = Filter() }, nbNets: nets), ["The DNS filter is turned off."], name)
        }
    }

    /// Apps and websites set to Direct, beside a VPN as the default whose filter stays inside its tunnel.
    func testAppsAndWebsitesWhoseLookupsLeaveATunnelAreCounted() {
        let nets = Compiler.NbNets(routed: ["192.168.50.0/24"])
        var here = netbird(base().routes, defaultRoute: "nl")
        here.prefs.filter = own("192.168.50.53")
        here.apps = ["org.example.a": DIRECT, "org.example.vpn": "m1"]
        func said(_ s: Setup) -> [String] { Backup.weakens(s, s.with { $0.prefs.filter = own("203.0.113.53") }, nbNets: nets) }
        XCTAssertEqual(said(here), ["1 app sends some DNS lookups Direct that don't go out Direct now."])
        XCTAssertEqual(said(here.with { $0.apps["org.example.b"] = DIRECT }), ["2 apps send some DNS lookups Direct that don't go out Direct now."])
        let site = here.with { $0.apps = [:]; $0.sites = ["example.com": DIRECT] }
        XCTAssertEqual(said(site), ["1 website sends some DNS lookups Direct that don't go out Direct now."])
        XCTAssertEqual(said(site.with { $0.sites["example.net"] = DIRECT }), ["2 websites send some DNS lookups Direct that don't go out Direct now."])
        XCTAssertEqual(said(site.with { $0.apps = ["org.example.a": DIRECT] }), ["1 app and 1 website send some DNS lookups Direct that don't go out Direct now."])
        XCTAssertEqual(said(here.with { $0.apps = ["org.example.vpn": "m1"] }), [], "Each route's filter goes through its VPN on both sides")
    }

    /// Nothing is said of a filter this Mac can't place: NetBird's networks aren't known, or NetBird is off.
    func testAFilterThatCantBePlacedIsNotSaid() {
        var here = netbird([])
        here.prefs.filter = own("192.168.50.53")
        XCTAssertEqual(Backup.weakens(here, here.with { $0.prefs.filter = own("203.0.113.53") }), [])
        // Found behind NetBird before: this one is known, another address inside isn't.
        here.home.nbFilter = "192.168.50.53"
        XCTAssertEqual(Backup.weakens(here, here), [])
        XCTAssertEqual(Backup.weakens(here, here.with { $0.prefs.filter = own("203.0.113.53") }), [lookups])
        for inside in ["192.168.50.54", "100.101.0.53"] {
            XCTAssertEqual(Backup.weakens(here, here.with { $0.prefs.filter = own(inside) }), [], inside)
        }
        let off = here.with { $0.home.netbird = false; $0.home.nbFilter = nil }
        XCTAssertEqual(Backup.weakens(off, off, nbNets: .init(routed: ["192.168.50.0/24"])), [])
        XCTAssertEqual(Backup.weakens(off, off.with { $0.prefs.filter = own("203.0.113.53") }), [])
    }

    /// NetBird on but never signed in has no tunnel: a filter on the local network is asked directly, for certain.
    func testANetbirdNeverSignedInHidesNoLookups() {
        var here = Setup(routes: [], defaultRoute: DIRECT)
        here.home.netbird = true
        here.home.wg = WgPeer(name: "Home", privateKey: Data(repeating: 1, count: 32).base64EncodedString(), address: ["10.7.0.2/32"],
                              publicKey: Data(repeating: 2, count: 32).base64EncodedString(), endpoint: "203.0.113.70:51820", allowedIps: ["192.168.50.0/24"])
        here.prefs.filter = own("192.168.50.53")
        XCTAssertEqual(Backup.weakens(here, here.with { $0.prefs.filter = own("192.168.60.53") }), [lookups])
    }

    /// One website that loses the filter from most apps, and whose lookups go Direct from one: the loss of the filter is said.
    func testLookupsDontHideTheLossOfTheFilter() {
        var here = Setup(routes: base().routes, defaultRoute: "nl")
        here.home.wg = WgPeer(name: "Home", privateKey: Data(repeating: 1, count: 32).base64EncodedString(), address: ["10.7.0.2/32"],
                              publicKey: Data(repeating: 2, count: 32).base64EncodedString(), endpoint: "203.0.113.70:51820", allowedIps: ["192.168.50.0/24"])
        here.prefs.filter = Filter(id: "own", value: "192.168.50.53", direct: true, directApps: true)
        here.sites = ["lab.example": DIRECT]
        let next = here.with {
            $0.sites = [:]
            $0.apps = ["org.example.browser": DIRECT]
            $0.prefs.filter.value = "203.0.113.53"
        }
        let said = Backup.weakens(here, next)
        XCTAssertTrue(said.contains("1 website loses the DNS filter."), "\(said)")
    }

    /// A website whose lookups go Direct, with a local name under it that can't be worked out: both are said.
    func testLookupsLeaveTheSentenceOfAnUnknownWebsite() {
        let nets = Compiler.NbNets(routed: ["192.168.50.0/24"])
        var here = netbird(base().routes, defaultRoute: "nl")
        here.prefs.filter = own("192.168.50.53")
        here.sites = ["lab.example": DIRECT]
        let unknown = "What this restore changes for lab.example couldn't be worked out."
        let rule = here.with { $0.prefs.dnsRules = [.init(names: "pay.lab.example", server: "192.168.50.1", via: .netbird)] }
        XCTAssertEqual(Backup.weakens(here, rule, nbNets: nets), [unknown])
        XCTAssertEqual(Backup.weakens(here, rule.with { $0.prefs.filter = own("203.0.113.53") }, nbNets: nets),
                       ["1 website sends some DNS lookups Direct that don't go out Direct now.", unknown])
    }

    /// The restore sheet compares with the networks this Mac's NetBird reported, and a restore keeps this Mac's NetBird.
    func testTheRestoreSheetKnowsNetbirdsNetworksAndKeepsItsFilter() throws {
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().appending(path: "App/UI/BackupSheets.swift")
        XCTAssertTrue(try String(contentsOf: file, encoding: .utf8).contains("devices: devices, nbNets: nets)"))
        var here = netbird([])
        here.prefs.filter = own("192.168.50.53")
        here.home.nbFilter = "192.168.50.53"
        let content = try Backup.read(Backup.export(here, app: "fixture", created: .now, keys: false))
        let restored = Backup.plan(onto: here, from: content, keepPrevious: false, now: .now, held: [], judge: false).setup
        XCTAssertEqual(restored.home.nbFilter, here.home.nbFilter)
        XCTAssertEqual(Backup.weakens(here, restored), [])
    }

    func testAnotherNetbirdDeviceAndTheDnsSwitchAreSaid() {
        let nas = Route(id: "n", nbExit: "exit-home", nbName: "nas")
        let here = netbird([nas])
        func said(_ next: Setup) -> [String] { RestoreTraffic.netbirdChanges(here, next) }
        XCTAssertEqual(said(here), [])
        XCTAssertEqual(said(here.with { $0.routes[0].nbExit = "exit-office"; $0.routes[0].nbName = "office" }),
                       ["\"office\" exits through another NetBird device: office instead of nas."])
        XCTAssertEqual(said(here.with { $0.routes[0].nbExit = "exit-office" }),
                       ["\"nas\" exits through another NetBird device: exit-office instead of exit-home."])
        XCTAssertEqual(said(here.with { $0.prefs.netbirdDns = false }), ["In Local names, \"Use your NetBird network's rules\" is turned off."])
        func on(_ id: String, _ exit: String) -> Setup {
            var s = netbird([Route(id: id, nbExit: exit)], defaultRoute: id)
            s.sites = ["a.example": id]
            return s
        }
        XCTAssertEqual(RestoreTraffic.netbirdChanges(on("a", "exit-home"), on("b", "exit-office")),
                       ["The default route and 1 website exit through another NetBird device: exit-office instead of exit-home."])
        // The same device under another route id, and a Tailscale exit, are no NetBird change.
        XCTAssertEqual(RestoreTraffic.netbirdChanges(on("a", "exit-home"), on("b", "exit-home")), [])
        let ts = Setup(routes: [Route(id: "t", tsExit: "100.64.0.1")], defaultRoute: "t")
        XCTAssertEqual(RestoreTraffic.netbirdChanges(ts, ts.with { $0.routes[0].tsExit = "100.64.0.2" }), [])
    }
}
