import XCTest

/// "Pause on trusted Wi-Fi": the branched config, what the extension accepts, when the app may vouch, and that off
/// nothing differs.
final class PauseWifiTests: XCTestCase {
    private typealias O = [String: Any]
    private let key = "aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMTI="
    private let otherKey = "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30="
    private let range = "192.168.178.0/24"

    private func peer(_ publicKey: String? = nil) -> WgPeer {
        WgPeer(name: "Home", privateKey: key, address: ["192.168.178.201/24"], publicKey: publicKey ?? otherKey,
               endpoint: "home.example.org:51820", allowedIps: [range])
    }

    /// A home tunnel, with the resolvers at home that the option asks for.
    private func setup(pause: Bool?, rules: Bool = false, filter: Bool = false) -> Setup {
        var s = Setup()
        s.routes = []; s.apps = [:]; s.sites = [:]; s.defaultRoute = DIRECT
        s.home.wg = peer()
        s.home.pauseOnWifi = pause
        if rules { s.prefs.dnsRules = [DnsRule(names: "nas.example", server: "192.168.178.53", via: .wireGuard)] }
        if filter { s.prefs.filter = Filter(id: "own", value: "192.168.178.2", routes: true, direct: true) }
        return s
    }

    private func input(_ s: Setup) -> Compiler.Input {
        Compiler.Input(setup: s, links: [:], apps: [:], selfPattern: Compiler.pattern(forPath: "/Applications/unbraid.app"))
    }
    private func compile(_ s: Setup) throws -> String { try Compiler.compile(input(s)) }
    private func object(_ c: String) throws -> O { try XCTUnwrap(JSONSerialization.jsonObject(with: Data(c.utf8)) as? O) }
    private func routeRules(_ c: O) -> [O] { (c["route"] as? O)?["rules"] as? [O] ?? [] }
    private func dnsRules(_ c: O) -> [O] { (c["dns"] as? O)?["rules"] as? [O] ?? [] }
    private func servers(_ c: O) -> [O] { (c["dns"] as? O)?["servers"] as? [O] ?? [] }
    private func isTwin(_ r: O) -> Bool { (r["rules"] as? [O])?.contains { $0["wifi_ssid"] as? [String] == [PauseOnWifi.marker] } == true }

    func testOffIsTheConfigAsBefore() throws {
        for rules in [false, true] {
            for filter in [false, true] {
                let before = try compile(setup(pause: nil, rules: rules, filter: filter))
                XCTAssertEqual(try compile(setup(pause: false, rules: rules, filter: filter)), before)
                XCTAssertFalse(before.contains("wifi_ssid"))
                var none = setup(pause: true, rules: rules, filter: filter); none.home.wg = nil
                var plain = none; plain.home.pauseOnWifi = nil
                XCTAssertEqual(try compile(none), try compile(plain), "no home tunnel, nothing to pause")
            }
        }
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(setup(pause: nil).home), as: UTF8.self).contains("pauseOnWifi"))
    }

    func testOnSendsHomeRangesDirectOnlyOnTheVouchedWifiAndAddsNothingElse() throws {
        let off = try object(compile(setup(pause: nil))), on = try object(compile(setup(pause: true)))
        let rules = routeRules(on)
        let home = rules.indices.filter { rules[$0]["outbound"] as? String == "home-wg" }
        XCTAssertFalse(home.isEmpty)
        for i in home {
            let twin = rules[i - 1]
            XCTAssertEqual(twin["outbound"] as? String, "direct")
            XCTAssertEqual((twin["rules"] as? [O])?.first?["ip_cidr"] as? [String], [range])
            XCTAssertNil((twin["rules"] as? [O])?.last?["invert"])
        }
        // The rules as they were, the tunnel's included: elsewhere nothing differs.
        XCTAssertEqual(rules.filter { !isTwin($0) } as NSArray, routeRules(off) as NSArray)
    }

    func testResolversAtHomeGetADirectTwin() throws {
        let on = try object(compile(setup(pause: true, rules: true, filter: true)))
        let detoured = servers(on).filter { $0["detour"] as? String == "home-wg" }.compactMap { $0["tag"] as? String }
        XCTAssertFalse(detoured.isEmpty)
        for tag in detoured {
            let twin = try XCTUnwrap(servers(on).first { $0["tag"] as? String == tag + "-lan" })
            XCTAssertNil(twin["detour"])
        }
        let dns = dnsRules(on)
        for (i, rule) in dns.enumerated() where detoured.contains(rule["server"] as? String ?? "") {
            XCTAssertGreaterThan(i, 0)
            XCTAssertEqual(dns[i - 1]["server"] as? String, (rule["server"] as! String) + "-lan")
            XCTAssertEqual((rule["rules"] as? [O])?.last?["invert"] as? Bool, true, "never looked up through the tunnel at home")
        }
        if let last = (on["dns"] as? O)?["final"] as? String, detoured.contains(last) {
            XCTAssertEqual(dns.last?["server"] as? String, last + "-lan")
        }
    }

    func testTheExtensionAndTheEngineTakeEveryBranchedConfig() throws {
        let engine = try ProviderFixtures.engine()
        for rules in [false, true] {
            for filter in [false, true] {
                let config = try compile(setup(pause: true, rules: rules, filter: filter))
                XCTAssertTrue(config.contains("wifi_ssid"))
                XCTAssertEqual(try ConfigVet.check(config), config, "rules \(rules) filter \(filter)")
                if let engine, let why = ProviderFixtures.engineRefusal(config, engine) {
                    XCTFail(why + " " + String(describing: dnsRules(try object(config))).replacingOccurrences(of: "\n", with: ""))
                }
            }
        }
    }

    /// Only the branches as built are taken: a changed, added or moved one is refused, and so is a real Wi-Fi name.
    func testTamperedBranchesAreRefused() throws {
        let config = try compile(setup(pause: true, rules: true, filter: true))
        func refused(_ what: String, _ edit: (inout O) -> Void) throws {
            var c = try object(config); edit(&c)
            XCTAssertThrowsError(try ConfigVet.check(XCTUnwrap(PauseOnWifi.text(c))), what)
        }
        func editRoute(_ c: inout O, _ f: (inout [O]) -> Void) {
            var route = c["route"] as! O, rules = route["rules"] as! [O]; f(&rules); route["rules"] = rules; c["route"] = route
        }
        try refused("another name") { c in
            editRoute(&c) { r in
                let i = r.firstIndex(where: isTwin)!
                var own = r[i]["rules"] as! [O]; own[own.count - 1] = ["wifi_ssid": ["Home Wi-Fi"]]; r[i]["rules"] = own
            }
        }
        try refused("a wider match") { c in editRoute(&c) { r in r[r.firstIndex(where: isTwin)!]["rules"] = [["wifi_ssid": [PauseOnWifi.marker]]] } }
        try refused("the tunnel side dropped") { c in editRoute(&c) { r in r.remove(at: r.firstIndex(where: isTwin)! + 1) } }
        try refused("an extra branch") { c in editRoute(&c) { r in r.insert(["wifi_ssid": [PauseOnWifi.marker], "outbound": "direct"], at: 0) } }
        try refused("a resolver of its own") { c in
            var dns = c["dns"] as! O, list = dns["servers"] as! [O]
            let i = list.firstIndex { ($0["tag"] as? String)?.hasSuffix("-lan") == true }!
            list[i]["server"] = "203.0.113.9"; dns["servers"] = list; c["dns"] = dns
        }
    }

    /// A home tunnel that carries everything, with a resolver out on the internet behind it: only home ranges may ever
    /// go direct, and only a resolver at home is asked directly.
    private func everything() -> Setup {
        var s = setup(pause: true)
        s.home.wg?.allowedIps = ["0.0.0.0/0"]
        s.prefs.dnsRules = [DnsRule(names: "public.example", server: "192.0.2.53", via: .wireGuard),
                            // Private, but not one of this home's ranges.
                            DnsRule(names: "other.example", server: "10.9.9.53", via: .wireGuard),
                            DnsRule(names: "nas.example", server: "192.168.178.53", via: .wireGuard)]
        return s
    }

    func testOnlyHomeRangesEverGoDirectAndOnlyAHomeResolverIsAskedDirectly() throws {
        let config = try compile(everything()), c = try object(config)
        XCTAssertEqual(try ConfigVet.check(config), config)
        if let engine = try ProviderFixtures.engine() { XCTAssertNil(ProviderFixtures.engineRefusal(config, engine)) }
        let direct = routeRules(c).filter { isTwin($0) && $0["outbound"] as? String == "direct" }
        XCTAssertFalse(direct.isEmpty)
        for rule in direct {
            let parts = try XCTUnwrap(rule["rules"] as? [O])
            let conditions = parts.compactMap { $0["ip_cidr"] as? [String] }
            XCTAssertEqual(conditions.count, 1, "one address condition: the engine can't narrow by two")
            let ranges = try XCTUnwrap(conditions.first)
            XCTAssertEqual(ranges, Compiler.homeCidrs(try XCTUnwrap(everything().home.wg)))
            for r in ranges { XCTAssertTrue(Compiler.isPrivate(r), r) }
        }
        let asked = servers(c).filter { ($0["tag"] as? String)?.hasSuffix("-lan") == true }.compactMap { $0["server"] as? String }
        XCTAssertEqual(Set(asked), ["192.168.178.53"])
        // Everything that went into the tunnel still does, for what is not a home address.
        let off = try object(compile({ var s = everything(); s.home.pauseOnWifi = nil; return s }()))
        func tunnelled(_ c: O) -> Int { routeRules(c).filter { $0["outbound"] as? String == "home-wg" }.count }
        XCTAssertEqual(tunnelled(c), tunnelled(off))
    }

    /// The extension holds the limit by itself: a direct rule that goes by the Wi-Fi names private addresses, once.
    func testADirectBranchThatCouldDialAPublicAddressIsRefused() throws {
        let config = try compile(everything())
        func refused(_ what: String, _ edit: (inout [O]) -> Void) throws {
            var c = try object(config), route = c["route"] as! O, rules = route["rules"] as! [O]
            let i = rules.firstIndex { isTwin($0) && $0["outbound"] as? String == "direct" }!
            var parts = rules[i]["rules"] as! [O]
            edit(&parts)
            rules[i]["rules"] = parts; route["rules"] = rules; c["route"] = route
            XCTAssertThrowsError(try ConfigVet.check(XCTUnwrap(PauseOnWifi.text(c))), what)
        }
        func at(_ parts: [O]) -> Int { parts.firstIndex { $0["ip_cidr"] != nil }! }
        for range in ["0.0.0.0/0", "192.0.2.0/24", "192.168.0.0/15", "100.64.0.0/10", "100.100.0.1/32"] { try refused(range) { p in p[at(p)]["ip_cidr"] = [range] } }
        try refused("two conditions") { p in p.insert(["ip_cidr": ["192.168.178.0/24"]], at: 0) }
        try refused("inverted") { p in p[at(p)]["invert"] = true }
        try refused("nested") { p in let i = at(p); p[i] = ["type": "logical", "mode": "and", "rules": [p[i]]] }
        try refused("a name beside it") { p in p[at(p)]["domain_suffix"] = ["example"] }
    }

    func testTheWifiFieldAnywhereElseIsRefused() throws {
        let off = try object(compile(setup(pause: nil, rules: true))), on = try object(compile(setup(pause: true, rules: true)))
        for base in [off, on] {
            for place in ["top", "server", "inbound", "endpoint", "dns"] {
                var c = base
                switch place {
                case "top": c["wifi_ssid"] = [PauseOnWifi.marker]
                case "dns": var d = c["dns"] as! O; d["wifi_ssid"] = [PauseOnWifi.marker]; c["dns"] = d
                case "server": var d = c["dns"] as! O, l = d["servers"] as! [O]; l[0]["wifi_ssid"] = [PauseOnWifi.marker]; d["servers"] = l; c["dns"] = d
                case "inbound": var l = c["inbounds"] as! [O]; l[0]["wifi_ssid"] = [PauseOnWifi.marker]; c["inbounds"] = l
                default: var l = c["endpoints"] as! [O]; l[0]["wifi_ssid"] = [PauseOnWifi.marker]; c["endpoints"] = l
                }
                XCTAssertThrowsError(try ConfigVet.check(XCTUnwrap(PauseOnWifi.text(c))), place)
            }
        }
        XCTAssertThrowsError(try ConfigVet.check(String(repeating: " ", count: ConfigVet.maxSize) + compile(setup(pause: true))))
    }

    func testNothingIsTrustedWhileAsleep() {
        var gate = WifiTrustGate()
        _ = gate.runs("A")
        let app = UUID()
        _ = gate.network("en0|192.0.2.1", wifi: "en0")
        _ = gate.vouch(epoch: gate.epoch, home: "A", interface: "en0", trusted: true, by: app)
        XCTAssertTrue(gate.sleep())
        XCTAssertFalse(gate.vouch(epoch: gate.epoch, home: "A", interface: "en0", trusted: true, by: app).holds, "a repeat arriving as the Mac sleeps")
        let before = gate.epoch
        gate.wake()
        XCTAssertFalse(gate.vouch(epoch: before, home: "A", interface: "en0", trusted: true, by: app).holds)
        XCTAssertTrue(gate.vouch(epoch: gate.epoch, home: "A", interface: "en0", trusted: true, by: app).holds)
    }

    func testTheLeaseHoldsWhereItIsReadAndOnlyOnTheEnginesOwnWifi() {
        var gate = WifiTrustGate()
        _ = gate.runs("A")
        let app = UUID(), start = ContinuousClock.now
        _ = gate.network("en0|192.0.2.1", wifi: "en0")
        _ = gate.vouch(epoch: gate.epoch, home: "A", interface: "en0", trusted: true, by: app, now: start)
        XCTAssertTrue(gate.trusted(now: start + WifiTrustGate.lease - .seconds(1)))
        XCTAssertFalse(gate.trusted(now: start + WifiTrustGate.lease), "no timer has to run for it to be over")
        XCTAssertFalse(gate.vouch(epoch: gate.epoch, home: "A", interface: "en1", trusted: true, by: app).holds, "read on another interface")
        // A cable beside the Wi-Fi: the engine goes by the cable.
        _ = gate.network("en5|192.0.2.1", wifi: nil)
        XCTAssertFalse(gate.vouch(epoch: gate.epoch, home: "A", interface: "en0", trusted: true, by: app).holds)
        XCTAssertFalse(gate.vouch(epoch: gate.epoch, home: "A", interface: "en5", trusted: true, by: app).holds)
    }

    /// A Wi-Fi is trusted for one home. While another home's tunnel runs (a change that waits or failed), the word
    /// counts for nothing.
    func testTheWordIsAboutTheHomeTunnelThatRuns() throws {
        var gate = WifiTrustGate()
        let app = UUID()
        _ = gate.network("a", wifi: "en0")
        func word(_ home: String) -> Bool { gate.vouch(epoch: gate.epoch, home: home, interface: "en0", trusted: true, by: app).holds }
        XCTAssertFalse(word("A"), "nothing runs yet")
        XCTAssertFalse(word(""))
        XCTAssertFalse(gate.runs("A"))
        XCTAssertTrue(word("A"))
        XCTAssertFalse(gate.runs("A"), "the same home again keeps it")
        XCTAssertTrue(gate.trusted())
        XCTAssertFalse(word("B"), "trusted for the home that is saved, not the one that runs")
        XCTAssertFalse(gate.trusted())
        XCTAssertTrue(word("A"))
        XCTAssertTrue(gate.runs("B"), "another home's tunnel ends it")
        XCTAssertFalse(gate.trusted())
        XCTAssertFalse(word("A"))
        XCTAssertTrue(word("B"))
        XCTAssertTrue(gate.runs(nil))
        XCTAssertFalse(word("B"))
        XCTAssertFalse(word(""))
        // The extension reads the home from the configuration it runs.
        for pause in [nil, true] { XCTAssertEqual(PauseOnWifi.homePeer(try compile(setup(pause: pause))), otherKey) }
        var none = setup(pause: true); none.home.wg = nil
        XCTAssertNil(PauseOnWifi.homePeer(try compile(none)))
    }

    /// Tailscale's own range is nobody's home network: with a home tunnel that covers it too, a tailnet device is never
    /// looked for on the Wi-Fi.
    func testTheTailnetsRangeNeverGoesDirect() throws {
        var s = setup(pause: true)
        s.home.wg?.allowedIps = [range, "100.64.0.0/10"]
        s.home.tailscale = true
        let config = try compile(s)
        XCTAssertEqual(try ConfigVet.check(config), config)
        let direct = routeRules(try object(config)).filter { isTwin($0) && $0["outbound"] as? String == "direct" }
        XCTAssertFalse(direct.isEmpty)
        for rule in direct { XCTAssertEqual((rule["rules"] as? [O])?.compactMap { $0["ip_cidr"] as? [String] }, [[range]]) }
        s.home.wg?.allowedIps = ["100.100.0.0/24"]
        XCTAssertFalse(try compile(s).contains("wifi_ssid"), "nothing at home to reach directly")
    }

    /// The check before a restore compares what holds on any network: the pause changes nothing it says.
    func testARestoreIsComparedWithThePauseOn() throws {
        func losses(_ pause: Bool?, rules: Bool) throws -> RestoreTraffic.Losses {
            var here = setup(pause: pause, rules: rules)
            here.routes = [Route(id: "nl", loc: Location(provider: "mullvad", countryCode: "NL"))]
            here.defaultRoute = "nl"
            here.apps = ["org.example.one": "nl"]
            var next = here
            next.apps = ["org.example.one": DIRECT]
            return try XCTUnwrap(RestoreTraffic.losses(here, next), "\(String(describing: pause)) \(rules)")
        }
        for rules in [false, true] {
            let off = try losses(nil, rules: rules), on = try losses(true, rules: rules)
            XCTAssertEqual(on.apps["org.example.one"], .toDirect)
            XCTAssertEqual(on.apps, off.apps)
        }
    }

    func testNamesMatchByteForByteAndWPA1IsNotEnoughToPause() {
        var rules = NetworkRules(salt: "s")
        rules.byName = true
        rules.trust(wifi: "Caf\u{e9}", peer: otherKey)
        rules.assign(wifi: "Caf\u{e9}", profile: "Home")
        let other = WifiNetwork(name: "Cafe\u{301}", secured: true)
        XCTAssertNil(rules.wifiKey(other))
        XCTAssertEqual(PauseWifiState.of(setup(pause: true), rules: rules, connected: true, allowed: true, wifi: other), .untrusted("Cafe\u{301}"))
        let old = WifiNetwork.read("Caf\u{e9}", .wpaPersonal)!
        XCTAssertTrue(old.secured)
        XCTAssertEqual(PauseWifiState.of(setup(pause: true), rules: rules, connected: true, allowed: true, wifi: old), .insecure("Caf\u{e9}"))
    }

    func testOnlyTheRunningAppAboutTheCurrentNetworkIsTrusted() {
        var gate = WifiTrustGate()
        _ = gate.runs("A")
        let app = UUID(), other = UUID()
        XCTAssertFalse(gate.vouch(epoch: gate.epoch, home: "A", interface: "en0", trusted: true, by: app).holds, "no network yet")
        XCTAssertFalse(gate.network("en0|192.0.2.1", wifi: "en0"))
        let old = gate.epoch
        XCTAssertTrue(gate.vouch(epoch: old, home: "A", interface: "en0", trusted: true, by: app).holds)
        XCTAssertFalse(gate.network("en0|192.0.2.1", wifi: "en0"), "the same network keeps it")
        XCTAssertTrue(gate.trusted())
        XCTAssertTrue(gate.network("en0|198.51.100.1", wifi: "en0"), "another network withdraws it")
        XCTAssertFalse(gate.vouch(epoch: old, home: "A", interface: "en0", trusted: true, by: app).holds, "a word about the last network")
        XCTAssertTrue(gate.vouch(epoch: gate.epoch, home: "A", interface: "en0", trusted: true, by: app).holds)
        XCTAssertFalse(gate.gone(other))
        XCTAssertTrue(gate.gone(app), "the app is gone")
        XCTAssertFalse(gate.trusted())
        _ = gate.vouch(epoch: gate.epoch, home: "A", interface: "en0", trusted: true, by: app)
        XCTAssertTrue(gate.changed(), "sleep")
        _ = gate.vouch(epoch: gate.epoch, home: "A", interface: "en0", trusted: true, by: app)
        XCTAssertTrue(gate.network(nil, wifi: nil), "offline")
        XCTAssertFalse(gate.vouch(epoch: gate.epoch, home: "A", interface: "en0", trusted: true, by: app).holds)
        _ = gate.network("en0|192.0.2.1", wifi: "en0")
        let start = ContinuousClock.now
        _ = gate.vouch(epoch: gate.epoch, home: "A", interface: "en0", trusted: true, by: app, now: start)
        XCTAssertFalse(gate.expire(now: start + WifiTrustGate.lease - .seconds(1)))
        XCTAssertTrue(gate.expire(now: start + WifiTrustGate.lease), "silence ends it")
        _ = gate.vouch(epoch: gate.epoch, home: "A", interface: "en0", trusted: true, by: app)
        XCTAssertEqual(gate.vouch(epoch: gate.epoch, home: "A", interface: "en0", trusted: false, by: app).changed, true)
    }

    func testTheAppVouchesOnlyWhenSure() {
        let s = setup(pause: true)
        var rules = NetworkRules(salt: "s")
        rules.trust(wifi: "Home Wi-Fi", peer: otherKey)
        let home = WifiNetwork(name: "Home Wi-Fi", secured: true)
        func state(_ s: Setup, _ r: NetworkRules, connected: Bool = true, allowed: Bool = true, _ w: WifiNetwork?) -> PauseWifiState {
            .of(s, rules: r, connected: connected, allowed: allowed, wifi: w)
        }
        XCTAssertEqual(state(s, rules, home), .paused("Home Wi-Fi"))
        XCTAssertEqual(state(setup(pause: nil), rules, home), .off)
        XCTAssertEqual(state(s, rules, connected: false, home), .notConnected)
        XCTAssertEqual(state(s, rules, allowed: false, home), .noLocation, "permission taken away")
        XCTAssertEqual(state(s, rules, nil), .notOnWifi, "name not there yet")
        XCTAssertEqual(state(s, rules, .init(name: "Home Wi-Fi", secured: false)), .insecure("Home Wi-Fi"), "open look-alike")
        XCTAssertEqual(state(s, rules, .init(name: "home wi-fi", secured: true)), .untrusted("home wi-fi"))
        var other = s; other.home.wg = peer(key)
        XCTAssertEqual(state(other, rules, home), .untrusted("Home Wi-Fi"), "trusted for another tunnel")
    }

    /// Beside "Let devices reach this Mac": each keeps its own part, and taking the way in out again (a sealed copy from
    /// when it was on) leaves the pause's branches exactly as they were.
    func testThePauseAndTheWayInTogether() throws {
        func input(_ pause: Bool?, _ address: String?) -> Compiler.Input {
            var s = setup(pause: pause, rules: true, filter: true); s.home.tailscale = true
            var i = self.input(s); i.inbound = address
            return i
        }
        func canonical(_ c: String) throws -> Data { try JSONSerialization.data(withJSONObject: object(c), options: [.sortedKeys]) }
        let both = try Compiler.compile(input(true, "100.64.0.7")), pause = try Compiler.compile(input(true, nil))
        XCTAssertTrue(PauseOnWifi.goesByWifi(both)); XCTAssertTrue(both.contains("100.64.0.7/32"))
        XCTAssertEqual(try canonical(ConfigVet.check(both)), try canonical(both))
        XCTAssertEqual(try canonical(ConfigVet.inbound(both, node: "100.64.0.7")), try canonical(both))
        XCTAssertEqual(try canonical(ConfigVet.inbound(both, node: nil)), try canonical(pause))
        XCTAssertEqual(try canonical(XCTUnwrap(PauseOnWifi.stripped(both)).rest), try canonical(Compiler.compile(input(nil, "100.64.0.7"))))
        let twins = try routeRules(object(both)).filter(isTwin)
        XCTAssertTrue(twins.contains { $0["outbound"] as? String == "direct" })
        for twin in twins {
            // Either a lookup at a home resolver, or straight to the home range: never this node's or another device's address.
            if twin["server"] != nil { XCTAssertNil(twin["outbound"]); continue }
            XCTAssertEqual(twin["outbound"] as? String, "direct")
            XCTAssertEqual((twin["rules"] as? [O])?.compactMap { $0["ip_cidr"] as? [String] }, [[range]])
        }
    }

    func testAnotherHomeTunnelSwitchesThePauseOff() {
        let s = setup(pause: true)
        XCTAssertEqual(Store.edited(s) { $0.prefs.lan.toggle() }.home.pauseOnWifi, true)
        XCTAssertNil(Store.edited(s) { $0.home.wg = self.peer(self.key) }.home.pauseOnWifi)
        XCTAssertNil(Store.edited(s) { $0.home.wg = nil }.home.pauseOnWifi)
    }

    func testBackupsHoldNeitherTheSwitchNorTheNames() throws {
        var rules = NetworkRules(salt: "s")
        rules.trust(wifi: "Home Wi-Fi", peer: otherKey)
        let data = Backup.export(setup(pause: true), app: "1", created: .now, keys: true, wifi: Backup.Wifi(rules, profiles: []))
        let text = String(decoding: data, as: UTF8.self)
        XCTAssertFalse(text.contains("pauseOnWifi")); XCTAssertFalse(text.contains("Home Wi-Fi"))
        XCTAssertNil(try Backup.read(data).setup.home.pauseOnWifi)
    }
}
