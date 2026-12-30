import CryptoKit
import XCTest

/// The Mac's emulator: the engine the app ships, run on the config `Compiler` makes from a realistic setup, with real
/// traffic sent through it — `curl` for connections, `dig` for lookups — and the engine's own log read back to say where
/// each one went. Every dial is to this Mac's loopback, and nothing of the owner's is touched; the helper that does the
/// work is `EngineSim`, and `tools/engine-sim/README.md` says what this cannot cover.
final class EngineSimTests: XCTestCase {
    private let alpha = "com.example.alpha", beta = "com.example.beta", gamma = "com.example.gamma"
    private let delta = "com.example.delta", omega = "com.example.omega"
    /// A loopback address nothing listens on, and not the one the transform stands the local network in for: what a check
    /// that must be refused aims at, so even a refusal that regressed could reach nothing but this Mac.
    private let nowhere = "127.0.0.53"
    /// Synthetic keys, the same ones `CompilerTests` uses: nothing here signs in to anything.
    private let key = "aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMTI="
    private let otherKey = "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30="

    func testTrafficLogWaitAcceptsLateRoutingDecision() {
        let inbound = EngineSim.Went(from: alpha, to: nowhere)
        for decision in [EngineSim.Went(from: alpha, to: nowhere, outbound: "direct"),
                         EngineSim.Went(from: alpha, to: nowhere, refusedBy: "ip_cidr=127.0.0.0/8")] {
            let start = ContinuousClock.now
            var now = start
            let record = EngineSim.waitForTraffic(lookup: false, now: { now },
                                                  pause: { now += .milliseconds(40) }) {
                [now < start + .seconds(6) ? inbound : decision]
            }
            XCTAssertEqual(record, decision)
            XCTAssertEqual(now, start + .seconds(6))
        }
    }

    func testTrafficLogWaitTimesOutWithoutRoutingDecision() {
        let start = ContinuousClock.now
        var now = start
        let record = EngineSim.waitForTraffic(lookup: false, now: { now },
                                              pause: { now += .milliseconds(40) }) {
            [EngineSim.Went(from: alpha, to: nowhere)]
        }
        XCTAssertNil(record)
        XCTAssertEqual(now, start + .seconds(12))
    }

    // MARK: - The setups

    /// A realistic setup: three provider routes, a VPN route as the default, an app each on a route, one blocked, one
    /// Direct, one with no route of its own, and a website on the third route.
    private func setup(killLevel: KillLevel = .internet, blocks: Bool = true) -> Setup {
        var s = Setup(
            routes: [route("a", 153, "NL", "Netherlands"), route("b", 228, "US", "United States"), route("c", 106, "IT", "Italy")],
            defaultRoute: "b",
            apps: [alpha: "a", beta: blocks ? BLOCK : "c", gamma: DIRECT, delta: "c"],
            sites: ["shop.example.test": "c"],
            favorites: [])
        s.prefs.lan = true
        s.prefs.killLevel = killLevel
        // A block needs the kill switch, as the app keeps it (`Setup.requireKillSwitchForBlocks`).
        s.requireKillSwitchForBlocks()
        return s
    }

    /// The pause's own setup, as `Connection.makePausedInput` builds it: no route, everything direct, only the blocks
    /// kept, and every app's patterns known so a blocked bundle still refuses what is inside it.
    private func paused(_ s: Setup) -> Setup {
        var prefs = s.prefs
        if s.home.wg != nil || s.home.tailscale, prefs.killLevel == .internet { prefs.killSwitchHome = true }
        return Setup(routes: [], defaultRoute: DIRECT, apps: s.apps.filter { $0.value == BLOCK },
                     sites: s.sites.filter { $0.value == BLOCK }, favorites: [], prefs: prefs)
    }

    private func route(_ id: String, _ countryId: Int, _ code: String, _ country: String) -> Route {
        Route(id: id, loc: Location(countryId: countryId, countryCode: code, country: country))
    }

    private func server(_ name: String) -> Server {
        let seed = stableId(name)
        return Server(name: "\(name) #1", host: "\(name).example-provider.test", ip: "10.9.\(seed & 0xff).\(seed >> 8 & 0xff)",
                      publicKey: otherKey, load: 10)
    }

    private func links(_ s: Setup) -> [String: Link] {
        Dictionary(uniqueKeysWithValues: s.routes.map { r in (r.id, .wg(server(r.id), Nord.peer(server(r.id), key))) })
    }

    private func app(_ name: String) -> String { Compiler.pattern(forPath: "/Applications/\(name).app") }

    /// What the app finds installed: every key of this suite's apps, each at its own path under /Applications.
    private func apps() -> [String: [String]] {
        [alpha, beta, gamma, delta, omega].reduce(into: [String: [String]]()) { $0[$1] = [app($1)] }
    }

    private func input(_ s: Setup) -> Compiler.Input {
        Compiler.Input(setup: s, links: links(s), apps: apps(), selfPattern: app("unbraid"), tsSuffix: nil, probe: nil)
    }

    // MARK: - The transform itself

    /// The test to attack first: if the transform quietly dropped, reordered or reshaped a rule, every scenario below
    /// would still pass while proving nothing. Only the matcher may change.
    func testTheTransformKeepsEveryRuleAndOnlyRenamesItsMatcher() throws {
        let s = setup()
        let compiled = try Compiler.compile(input(s))
        XCTAssertNoThrow(try ConfigVet.check(compiled), "the setup is one the app would seal")
        let names = EngineSim.channelNames(input(s))
        let bindings = EngineSim.Bindings(
            channels: Dictionary(uniqueKeysWithValues: names.enumerated().map { ($0.element, EngineSim.Channel(tcp: 40_000 + $0.offset * 2, dns: 40_001 + $0.offset * 2)) }),
            responders: Dictionary(uniqueKeysWithValues: try EngineSim.resolverTags(compiled).enumerated().map { ($0.element, 41_000 + $0.offset) }),
            patterns: EngineSim.patterns(of: input(s)))
        let before = try EngineSim.json(compiled), after = try bindings.runnable(before)
        for key in [alpha, beta, gamma, delta, omega] + [EngineSim.itself, EngineSim.unowned] {
            XCTAssertNotNil(bindings.channels[key], "a stand-in for \(key)")
        }
        // The tunnels became direct outbounds under their own tags, with a timeout that keeps a dead one quick.
        let tunnels = Set(try XCTUnwrap(before["endpoints"] as? [[String: Any]]).compactMap { $0["tag"] as? String })
        XCTAssertEqual(tunnels, ["r-a", "r-b", "r-c"])
        XCTAssertNil(after["endpoints"])
        let outbounds = try XCTUnwrap(after["outbounds"] as? [[String: Any]])
        for tag in tunnels {
            XCTAssertTrue(outbounds.contains { $0["type"] as? String == "direct" && $0["tag"] as? String == tag && $0["connect_timeout"] as? String == "2s" }, tag)
        }
        // The tun became loopback inbounds of this Mac's: none of them a tunnel, and "tun" is gone from the config.
        let inbounds = try XCTUnwrap(after["inbounds"] as? [[String: Any]])
        XCTAssertEqual(inbounds.count, names.count * 2)
        XCTAssertTrue(inbounds.allSatisfy { ($0["listen"] as? String) == "127.0.0.1" && !tunnels.contains($0["tag"] as? String ?? "") })
        XCTAssertFalse(try EngineSim.jsonText(after).contains("\"tun\""))
        // Every rule keeps its place, its action and its outbound: only the matcher reads differently, and the tunnels'
        // own refuse rule (the first of each list) has no tunnel to name any more.
        for module in ["route", "dns"] {
            let first = try XCTUnwrap(try rules(before, module).first)
            XCTAssertEqual(Set(first["inbound"] as? [String] ?? []), tunnels, "\(module): the rule that goes named the tunnels")
            var expected = shape(try rules(before, module), standingIn: true)
            expected.removeFirst()
            XCTAssertEqual(shape(try rules(after, module)), expected, "\(module): every other rule kept its place")
        }
        XCTAssertFalse(try EngineSim.jsonText(after).contains("process_path_regex"))
        // And each rule that matched a program matches exactly the stand-ins that program owns, nested rules included —
        // rule by rule and in order, so a stand-in swapped, doubled, dropped or left on the wrong rule fails here.
        for module in ["route", "dns"] {
            let was = matchers(Array(try rules(before, module).dropFirst()), "process_path_regex")
            let now = matchers(try rules(after, module), "inbound")
            let expected = try was.map { try stands($0, bindings) }
            XCTAssertEqual(now.count, expected.count, "\(module): the rules lost or gained a matcher")
            for (index, (got, want)) in zip(now, expected).enumerated() {
                XCTAssertEqual(got, want, "\(module): the matcher of the rule at \(index), after the tunnels' own")
            }
        }
        // And the rules still say what they said: the blocked app refused, the app on route a through route a.
        let afterRules = try rules(after, "route")
        XCTAssertTrue(afterRules.contains { ($0["inbound"] as? [String])?.contains(EngineSim.Bindings.inbound(beta)) == true && $0["action"] as? String == "reject" })
        XCTAssertTrue(afterRules.contains { ($0["inbound"] as? [String])?.contains(EngineSim.Bindings.inbound(alpha)) == true && $0["outbound"] as? String == "r-a" })
        // Every DNS server stands on a responder of this Mac's, under its own tag, and both finals stay as they were.
        for server in try XCTUnwrap((after["dns"] as? [String: Any])?["servers"] as? [[String: Any]]) where server["type"] as? String == "udp" {
            XCTAssertEqual(server["server"] as? String, "127.0.0.1", server["tag"] as? String ?? "")
            XCTAssertNotNil(bindings.responders[server["tag"] as? String ?? ""], "a resolver of its own")
        }
        XCTAssertEqual((after["dns"] as? [String: Any])?["final"] as? String, (before["dns"] as? [String: Any])?["final"] as? String)
        XCTAssertEqual((after["route"] as? [String: Any])?["final"] as? String, (before["route"] as? [String: Any])?["final"] as? String)
        XCTAssertEqual((after["log"] as? [String: Any])?["level"] as? String, "debug")
    }

    private func rules(_ config: [String: Any], _ module: String) throws -> [[String: Any]] {
        try XCTUnwrap((try XCTUnwrap(config[module] as? [String: Any]))["rules"] as? [[String: Any]])
    }

    /// The matcher each rule of `list` names in `field`, nested rules in place: the programs a rule matches, or the
    /// inbounds it matches, one entry per rule that names any.
    private func matchers(_ list: [[String: Any]], _ field: String) -> [[String]] {
        list.flatMap { rule -> [[String]] in
            var out: [[String]] = []
            let value = rule[field]
            out.append((value as? [String]) ?? ((value as? String).map { [$0] } ?? []))
            if let inner = rule["rules"] as? [[String: Any]] { out += matchers(inner, field) }
            return out
        }
    }

    /// The stand-in inbounds one program matcher must become: both of the app's own, or every app's for "`.`" (any
    /// program at all), sorted as the transform writes them.
    private func stands(_ patterns: [String], _ bindings: EngineSim.Bindings) throws -> [String] {
        var tags: [String] = []
        for pattern in patterns {
            let owners = pattern == "." ? bindings.channels.keys.filter { $0 != EngineSim.unowned }.sorted()
                : [bindings.patterns[pattern]].compactMap { $0 }
            guard !owners.isEmpty else { throw Fail("the test has no stand-in for \(pattern)") }
            for owner in owners { tags += [EngineSim.Bindings.inbound(owner), EngineSim.Bindings.lookup(owner)] }
        }
        return Array(Set(tags)).sorted()
    }

    /// Each rule without its matcher, in order: what the transform must leave exactly as it was. With `standingIn` the
    /// local network's ranges are stood in as loopback first, as the transform must: that side is the expected one, and
    /// the transformed config is compared unaltered, so a rule left naming a real range fails here.
    private func shape(_ rules: [[String: Any]], standingIn: Bool = false) -> [String] {
        rules.map { rule in
            var copy = rule
            copy.removeValue(forKey: "process_path_regex")
            copy.removeValue(forKey: "inbound")
            if standingIn, let cidrs = rule["ip_cidr"] {
                copy["ip_cidr"] = EngineSim.Bindings.cidrs((cidrs as? [String]) ?? ((cidrs as? String).map { [$0] } ?? []))
            }
            if let inner = rule["rules"] as? [[String: Any]] {
                copy["rules"] = shape(inner, standingIn: standingIn).joined(separator: ";")
            }
            return (try? EngineSim.jsonText(copy)) ?? ""
        }
    }

    // MARK: - A real tunnel

    func testShadowsocksHopCarriesWireGuard() throws {
        let override = ProcessInfo.processInfo.environment["UNBRAID_SING_BOX"].flatMap { $0.isEmpty ? nil : $0 }
        guard override.map(FileManager.default.fileExists(atPath:)) != false,
              let engine = try ProviderFixtures.engine() else {
            throw XCTSkip("sing-box-cli-mac not found: run tools/build-cli.sh")
        }
        let target = try EngineSim.Target(requestPrefix: "GET /a0 HTTP/1.1\r\n")
        let ports = EngineSim.freePorts(6)
        guard ports.count == 6 else { throw Fail("no loopback ports for the WireGuard spike") }
        let ssPort = ports[0], wgPort = ports[1], closedPort = ports[2]
        let loopback = "127.0.0.1", serverIP = "192.0.2.1", clientIP = "192.0.2.2"
        let innerPort = 51820, method = "aes-256-gcm", password = UUID().uuidString
        let clientKey = Curve25519.KeyAgreement.PrivateKey(), serverKey = Curve25519.KeyAgreement.PrivateKey()
        let logging: [String: Any] = ["level": "debug", "timestamp": false]

        let server: [String: Any] = [
            "log": logging,
            "inbounds": [["type": "shadowsocks", "tag": "ss-in", "listen": loopback, "listen_port": ssPort,
                          "method": method, "password": password, "network": "udp"]],
            "endpoints": [["type": "wireguard", "tag": "wg-server", "address": ["\(serverIP)/32"], "mtu": 1280,
                           "bind_interface": "lo0", "listen_port": wgPort,
                           "private_key": serverKey.rawRepresentation.base64EncodedString(),
                           "peers": [["public_key": clientKey.publicKey.rawRepresentation.base64EncodedString(),
                                      "allowed_ips": ["\(clientIP)/32"]]]]],
            "outbounds": [["type": "direct", "tag": "relay-loopback"]],
            "route": ["rules": [
                // The relay maps the fixed inner port to a free port, so another local service can own 51820.
                ["inbound": "ss-in", "network": "udp", "ip_cidr": "\(loopback)/32", "port": innerPort,
                 "action": "route", "outbound": "relay-loopback", "override_port": wgPort],
                // sing-box presents the server endpoint's own tunnel address as loopback to its router.
                ["inbound": "wg-server", "network": "tcp", "ip_cidr": "\(loopback)/32", "port": target.port,
                 "action": "route", "outbound": "relay-loopback"],
                ["action": "reject"],
            ]],
        ]
        func client(_ port: Int, throughShadowsocks: Bool) -> [String: Any] {
            var endpoint: [String: Any] = [
                "type": "wireguard", "tag": "r-spike", "mtu": 1280, "address": ["\(clientIP)/32"],
                "private_key": clientKey.rawRepresentation.base64EncodedString(),
                "peers": [["public_key": serverKey.publicKey.rawRepresentation.base64EncodedString(),
                           "address": loopback, "port": throughShadowsocks ? innerPort : closedPort,
                           "allowed_ips": ["\(serverIP)/32"]]],
            ]
            var config: [String: Any] = [
                "log": logging,
                "inbounds": [["type": "mixed", "tag": "probe", "listen": loopback, "listen_port": port]],
                "route": ["final": "r-spike"],
            ]
            if throughShadowsocks {
                endpoint["detour"] = "ss-r-spike"
                config["outbounds"] = [["type": "shadowsocks", "tag": "ss-r-spike", "server": loopback,
                                        "server_port": ssPort, "method": method, "password": password, "network": "udp"]]
            }
            config["endpoints"] = [endpoint]
            return config
        }
        func request(_ port: Int) -> (Int32, String) {
            EngineSim.command("/usr/bin/curl", ["-sS", "--noproxy", "", "--max-time", "3", "-w", "\n%{http_code}",
                                                "--proxy", "socks5://\(loopback):\(port)", "http://\(serverIP):\(target.port)/a0"])
        }
        func prove(_ sim: EngineSim, _ fragments: String...) throws {
            let log = sim.logText()
            let line = try XCTUnwrap(log.split(separator: "\n").first { line in fragments.allSatisfy { line.contains($0) } },
                                     "Missing \(fragments.joined(separator: " / ")) in:\n\(EngineSim.tail(log))")
            print("A0 \(line)")
        }

        let relay = try EngineSim.startUnmodified(server, engine: engine, target: target)
        defer { relay.stop() }
        let live = try EngineSim.startUnmodified(client(ports[3], throughShadowsocks: true), engine: engine, target: target)
        defer { live.stop() }
        let (status, response) = request(ports[3])
        XCTAssertEqual(status, 0, "\(response)\n\(EngineSim.tail(live.logText()))\n\(EngineSim.tail(relay.logText()))")
        XCTAssertEqual(response, "ok\n200")
        XCTAssertEqual(target.hits, 1)
        try prove(live, "endpoint/wireguard[r-spike]", "outbound connection to \(serverIP):\(target.port)")
        try prove(live, "outbound/shadowsocks[ss-r-spike]: outbound packet connection to \(loopback):\(innerPort)")
        try prove(relay, "inbound/shadowsocks[ss-in]: inbound packet connection to \(loopback):\(innerPort)")
        try prove(live, "endpoint/wireguard[r-spike]", "received handshake response")
        try prove(relay, "endpoint/wireguard[wg-server]: inbound connection to \(loopback):\(target.port)")
        XCTAssertFalse(live.logText().contains("outbound/direct["))
        live.stop()
        relay.stop()

        // Each control starts with fresh handshake state; the HTTP listener stays alive throughout.
        for (port, detoured, control) in [(ports[4], true, "SS stopped"), (ports[5], false, "plain WG to closed port")] {
            let probe = try EngineSim.startUnmodified(client(port, throughShadowsocks: detoured), engine: engine, target: target)
            defer { probe.stop() }
            let (status, response) = request(port)
            XCTAssertGreaterThan(status, 0, control)
            XCTAssertTrue(response.hasSuffix("\n000"), "\(control): \(response)")
            XCTAssertEqual(target.hits, 1, control)
            let log = probe.logText()
            XCTAssertFalse(log.contains("outbound/direct["), control)
            XCTAssertFalse(log.contains("received handshake response"), control)
            XCTAssertEqual(log.contains("outbound/shadowsocks[ss-r-spike]"), detoured, control)
            try prove(probe, "endpoint/wireguard[r-spike]", "sending handshake initiation")
            print("A0 \(control): HTTP 000, curl exit \(status), target hits \(target.hits)")
        }
    }

    /// The same hop as A0, but the client half is what `Compiler` writes for a Mullvad route with Shadowsocks Disguise on:
    /// it passes the extension's own `ConfigVet` and the engine's check, and the engine then carries real WireGuard through
    /// it. The one change made to the compiled config is that the hop's public server is this Mac's loopback relay.
    func testCompiledMullvadShadowsocksConfigCarriesWireGuardAndPassesVet() throws {
        let override = ProcessInfo.processInfo.environment["UNBRAID_SING_BOX"].flatMap { $0.isEmpty ? nil : $0 }
        guard override.map(FileManager.default.fileExists(atPath:)) != false,
              let engine = try ProviderFixtures.engine() else {
            throw XCTSkip("sing-box-cli-mac not found: run tools/build-cli.sh")
        }
        let target = try EngineSim.Target(requestPrefix: "GET /d2 HTTP/1.1\r\n")
        let ports = EngineSim.freePorts(4)
        guard ports.count == 4 else { throw Fail("no loopback ports for the Shadowsocks hop") }
        let ssPort = ports[0], wgPort = ports[1]
        let loopback = "127.0.0.1", serverIP = "192.0.2.1", clientIP = "192.0.2.2"
        let innerPort = 51820, method = "aes-256-gcm", password = UUID().uuidString
        let clientKey = Curve25519.KeyAgreement.PrivateKey(), serverKey = Curve25519.KeyAgreement.PrivateKey()
        let logging: [String: Any] = ["level": "debug", "timestamp": false]

        let relay: [String: Any] = [
            "log": logging,
            "inbounds": [["type": "shadowsocks", "tag": "ss-in", "listen": loopback, "listen_port": ssPort,
                          "method": method, "password": password, "network": "udp"]],
            "endpoints": [["type": "wireguard", "tag": "wg-server", "address": ["\(serverIP)/32"], "mtu": 1280,
                           "bind_interface": "lo0", "listen_port": wgPort,
                           "private_key": serverKey.rawRepresentation.base64EncodedString(),
                           "peers": [["public_key": clientKey.publicKey.rawRepresentation.base64EncodedString(),
                                      "allowed_ips": ["\(clientIP)/32"]]]]],
            "outbounds": [["type": "direct", "tag": "relay-loopback"]],
            "route": ["rules": [
                ["inbound": "ss-in", "network": "udp", "ip_cidr": "\(loopback)/32", "port": innerPort,
                 "action": "route", "outbound": "relay-loopback", "override_port": wgPort],
                ["inbound": "wg-server", "network": "tcp", "ip_cidr": "\(loopback)/32", "port": target.port,
                 "action": "route", "outbound": "relay-loopback"],
                ["action": "reject"],
            ]],
        ]

        /// What the compiler makes for one Mullvad route whose hop uses `hopPassword`, and the engine's run of its tunnel.
        func compiled(hopPassword: String, probe: Int) throws -> (config: String, run: [String: Any]) {
            var s = Setup(routes: [Route(id: "m", loc: Location(provider: "mullvad", countryId: 0, countryCode: "SE", country: "Sweden"))],
                          defaultRoute: "m", apps: [alpha: "m"], favorites: [])
            s.opts["mullvad"] = ["disguise": "on"]
            var peer = WgPeer(name: "se-d2", privateKey: clientKey.rawRepresentation.base64EncodedString(), address: ["\(clientIP)/32"],
                              publicKey: serverKey.publicKey.rawRepresentation.base64EncodedString(), endpoint: "193.138.218.220:\(innerPort)",
                              allowedIps: ["0.0.0.0/0"])
            peer.ss = SsHop(server: "149.22.83.102", port: ssPort, method: method, password: hopPassword)
            let links: [String: Link] = ["m": .wg(Server(name: "se-d2", host: "se-d2.example.test", ip: "193.138.218.220", publicKey: peer.publicKey, load: 0), peer)]
            let config = try Compiler.compile(Compiler.Input(setup: s, links: links, apps: apps(), selfPattern: app("unbraid"), tsSuffix: nil, probe: nil))
            // The extension's own check, as it runs before the engine starts, and the engine's.
            XCTAssertNoThrow(try ConfigVet.check(config), "the extension would refuse the compiler's own Mullvad Shadowsocks config")
            XCTAssertNil(ProviderFixtures.engineRefusal(config, engine))
            let object = try EngineSim.json(config)
            let endpoints = (object["endpoints"] as? [[String: Any]] ?? []).filter { $0["type"] as? String == "wireguard" }
            XCTAssertEqual(endpoints.count, 1)
            XCTAssertEqual(endpoints.first?["detour"] as? String, "ss-r-m")
            XCTAssertEqual(((endpoints.first?["peers"] as? [[String: Any]])?.first)?["address"] as? String, loopback)
            XCTAssertEqual(((endpoints.first?["peers"] as? [[String: Any]])?.first)?["port"] as? Int, innerPort)
            var outbounds = object["outbounds"] as? [[String: Any]] ?? []
            let hops = outbounds.indices.filter { outbounds[$0]["type"] as? String == "shadowsocks" }
            XCTAssertEqual(hops.count, 1)
            XCTAssertEqual(outbounds[hops[0]]["tag"] as? String, "ss-r-m")
            XCTAssertEqual(outbounds[hops[0]]["server"] as? String, "149.22.83.102")
            XCTAssertEqual(outbounds[hops[0]]["network"] as? String, "udp")
            XCTAssertTrue(outbounds.contains { $0["type"] as? String == "direct" && $0["tag"] as? String == "direct" })
            // The one change to the compiler's outbounds: the hop's public address is the loopback relay (nothing here dials
            // the internet). Its rules, resolvers, final route and Direct outbound run as written; only the tun, which needs
            // root, is replaced by a probe inbound, and the log made readable.
            outbounds[hops[0]]["server"] = loopback
            var run = object
            run["outbounds"] = outbounds
            run["inbounds"] = [["type": "mixed", "tag": "probe", "listen": loopback, "listen_port": probe]]
            run["log"] = logging
            XCTAssertEqual((run["route"] as? [String: Any])?["final"] as? String, "r-m")
            return (config, run)
        }
        func request(_ port: Int) -> (Int32, String) {
            EngineSim.command("/usr/bin/curl", ["-sS", "--noproxy", "", "--max-time", "3", "-w", "\n%{http_code}",
                                                "--proxy", "socks5://\(loopback):\(port)", "http://\(serverIP):\(target.port)/d2"])
        }

        let server = try EngineSim.startUnmodified(relay, engine: engine, target: target)
        defer { server.stop() }
        let live = try EngineSim.startUnmodified(try compiled(hopPassword: password, probe: ports[2]).run, engine: engine, target: target)
        defer { live.stop() }
        let (status, response) = request(ports[2])
        XCTAssertEqual(status, 0, "\(response)\n\(EngineSim.tail(live.logText()))\n\(EngineSim.tail(server.logText()))")
        XCTAssertEqual(response, "ok\n200")
        XCTAssertEqual(target.hits, 1)
        let log = live.logText()
        XCTAssertTrue(log.contains("outbound/shadowsocks[ss-r-m]: outbound packet connection to \(loopback):\(innerPort)"), EngineSim.tail(log))
        XCTAssertTrue(log.contains("received handshake response"), EngineSim.tail(log))
        XCTAssertTrue(server.logText().contains("inbound/shadowsocks[ss-in]: inbound packet connection to \(loopback):\(innerPort)"), EngineSim.tail(server.logText()))
        // The probe was handled by the route's own tunnel, never by Direct.
        XCTAssertTrue(log.contains("endpoint/wireguard[r-m]: outbound connection to \(serverIP):\(target.port)"), EngineSim.tail(log))
        XCTAssertFalse(log.contains("outbound/direct["), EngineSim.tail(log))
        live.stop()

        // The same config with a wrong hop password reaches nothing: the packets really go through the hop.
        let wrong = try EngineSim.startUnmodified(try compiled(hopPassword: UUID().uuidString, probe: ports[3]).run, engine: engine, target: target)
        defer { wrong.stop() }
        let (code, refused) = request(ports[3])
        XCTAssertGreaterThan(code, 0)
        XCTAssertTrue(refused.hasSuffix("\n000"), refused)
        XCTAssertEqual(target.hits, 1)
        let wrongLog = wrong.logText()
        XCTAssertFalse(wrongLog.contains("received handshake response"))
        XCTAssertTrue(wrongLog.contains("endpoint/wireguard[r-m]: outbound connection to \(serverIP):\(target.port)"), EngineSim.tail(wrongLog))
        XCTAssertFalse(wrongLog.contains("outbound/direct["), EngineSim.tail(wrongLog))
    }

    // MARK: - Where a connection goes

    func testAnAppOnAVpnRouteLeavesThroughThatRoutesTunnel() throws {
        let sim = try EngineSim.start(input(setup()))
        defer { sim.stop() }
        let standIn = try sim.standIn("alpha.test", as: alpha)
        XCTAssertTrue(EngineWalk.inCidr(standIn, "127.64.0.0/10"), "the fake pool answered: \(standIn)")
        let (went, code) = try sim.connect("alpha.test", as: alpha, address: standIn)
        XCTAssertEqual(went.from, alpha, went.described)
        XCTAssertEqual(went.outbound, "r-a", "the route's own tunnel took it: \(went.described)")
        XCTAssertEqual(code, "200", "it reached the local target through that tunnel: \(went.described)")
        XCTAssertEqual(sim.target.hits, 1)
    }

    func testADirectAppLeavesDirect() throws {
        let sim = try EngineSim.start(input(setup()))
        defer { sim.stop() }
        let (went, code) = try sim.connect("gamma.test", as: gamma, address: try sim.standIn("gamma.test", as: gamma))
        XCTAssertEqual(went.from, gamma, went.described)
        XCTAssertEqual(went.outbound, "direct", "a Direct app never enters a tunnel: \(went.described)")
        XCTAssertEqual(code, "200", went.described)
    }

    func testABlockedAppIsRefused() throws {
        let sim = try EngineSim.start(input(setup()))
        defer { sim.stop() }
        let hits = sim.target.hits
        // A loopback address nothing answers on: a block must refuse it whatever it is, and whether it was looked up.
        let (went, code) = try sim.connect(nowhere, as: beta)
        XCTAssertEqual(went.from, beta, went.described)
        XCTAssertFalse(went.refusedBy.isEmpty, "a Block app is refused: \(went.described)")
        XCTAssertEqual(went.outbound, "", "never sent anywhere: \(went.described)")
        XCTAssertEqual(code, "000", "nothing came back: \(went.described)")
        XCTAssertEqual(sim.target.hits, hits, "nothing of a Block app's reached the target")
    }

    func testAnAppWithNoRouteFollowsTheDefault() throws {
        let sim = try EngineSim.start(input(setup()))
        defer { sim.stop() }
        let (went, code) = try sim.connect("omega.test", as: omega, address: try sim.standIn("omega.test", as: omega))
        XCTAssertEqual(went.from, omega, went.described)
        XCTAssertEqual(went.outbound, "r-b", "an app with no route of its own follows the default route's tunnel: \(went.described)")
        XCTAssertEqual(code, "200", went.described)
    }

    func testAWebsiteRuleBeatsTheAppsRoute() throws {
        let sim = try EngineSim.start(input(setup()))
        defer { sim.stop() }
        let (went, code) = try sim.connect("shop.example.test", as: alpha, address: try sim.standIn("shop.example.test", as: alpha))
        XCTAssertEqual(went.from, alpha, went.described)
        XCTAssertEqual(went.outbound, "r-c", "the website's own route beats the app's: \(went.described)")
        XCTAssertEqual(code, "200", went.described)
        // And the app's own names still take the app's route.
        let own = try sim.connect("alpha.test", as: alpha, address: try sim.standIn("alpha.test", as: alpha)).went
        XCTAssertEqual(own.outbound, "r-a", own.described)
    }

    func testAnAppsIpv6IsRefusedRatherThanCarriedIntoItsV4OnlyTunnel() throws {
        let sim = try EngineSim.start(input(setup()))
        defer { sim.stop() }
        let (went, code) = try sim.connect("::1", as: alpha)
        XCTAssertEqual(went.from, alpha, went.described)
        XCTAssertFalse(went.refusedBy.isEmpty, went.described)
        XCTAssertEqual(went.outbound, "", went.described)
        XCTAssertEqual(code, "000", went.described)

        let direct = try sim.connect("::1", as: gamma)
        XCTAssertEqual(direct.went.from, gamma, direct.went.described)
        XCTAssertEqual(direct.went.refusedBy, "", direct.went.described)
        XCTAssertEqual(direct.went.outbound, "direct", direct.went.described)
    }

    // MARK: - Lookups

    private let localRule = DnsRule(names: "lab.test", server: "192.168.178.53", via: .wireGuard)
    private let coveredName = "printer.lab.test"
    private let uncoveredName = "printer.notlab.test"

    private func localNamesSetup() -> Setup {
        let home = Home(wg: WgPeer(name: "Lab", privateKey: key, address: ["192.168.178.1/24"],
                                   publicKey: otherKey, endpoint: "192.0.2.1:51820", allowedIps: ["192.168.178.0/24"]))
        var setup = Setup(routes: [], defaultRoute: DIRECT, home: home)
        setup.prefs.dnsRules = [localRule]
        return setup
    }

    private func localResolverTag(in config: String) throws -> String {
        let dns = try XCTUnwrap(try EngineSim.json(config)["dns"] as? [String: Any])
        let servers = try XCTUnwrap(dns["servers"] as? [[String: Any]])
        let server = try XCTUnwrap(servers.first { $0["server"] as? String == localRule.server })
        XCTAssertEqual(server["type"] as? String, "udp")
        XCTAssertEqual(server["detour"] as? String, "home-wg")
        return try XCTUnwrap(server["tag"] as? String)
    }

    func testLocalNameLookupUsesItsCompiledHomeResolver() throws {
        let input = input(localNamesSetup())
        let config = try ConfigVet.check(Compiler.compile(input))
        let tag = try localResolverTag(in: config)
        let fixedAddress = "192.168.178.70"
        let responder = try EngineSim.Responder(tag: tag, answerAddress: fixedAddress)
        let sim = try EngineSim.start(config: config, input: input, responderOverrides: [tag: responder])
        defer { sim.stop() }

        let covered = try sim.lookup(coveredName)
        XCTAssertEqual(responder.received, 1, "The covered query reached its own resolver once")
        XCTAssertTrue(sim.logText().split(separator: "\n").contains {
            $0.contains("exchanged A \(coveredName). ") && $0.hasSuffix(" IN A \(fixedAddress)")
        }, "sing-box received the fixed A record for the covered name")
        // The compiler gives the client a stand-in address so later connections retain the requested name.
        XCTAssertEqual(covered.went.server, "fake")
        XCTAssertNotNil(covered.answer.wholeMatch(of: /127\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.\d+\.\d+/))

        let uncovered = try sim.lookup(uncoveredName)
        XCTAssertEqual(uncovered.went.server, "fake")
        XCTAssertFalse(uncovered.answer.isEmpty)
        XCTAssertEqual(responder.received, 1, "The uncovered query never went to the local resolver")
    }

    func testLocalNameConnectionUsesHomeAndUncoveredNameFollowsDefault() throws {
        var setup = localNamesSetup()
        setup.routes = [route("b", 228, "US", "United States")]
        setup.defaultRoute = "b"
        // The extra AllowedIPs range only matches the named rule, never the ordinary private Home subnet rule.
        // Both resolvers return the same loopback IP, so the address alone cannot explain a different outbound.
        let extraRange = "203.0.113.0/24"
        setup.home.wg?.allowedIps.append(extraRange)
        let input = input(setup)
        let config = try ConfigVet.check(Compiler.compile(input))
        let tag = try localResolverTag(in: config)
        let responder = try EngineSim.Responder(tag: tag)
        let sim = try EngineSim.start(config: config, input: input, cidrStandIns: [extraRange: ["127.0.0.1/32"]],
                                      responderOverrides: [tag: responder])
        defer { sim.stop() }

        let covered = try sim.standIn(coveredName)
        let uncovered = try sim.standIn(uncoveredName)
        XCTAssertEqual(responder.received, 1, "Only the covered lookup reached the Home resolver")
        XCTAssertNotEqual(covered, uncovered, "The names must have distinct fake addresses")
        for (address, outbound, domain) in [(covered, "home-wg", coveredName), (uncovered, "r-b", uncoveredName)] {
            guard EngineWalk.inCidr(address, "127.64.0.0/10") else {
                XCTFail("Expected an address in the simulator's fake pool")
                continue
            }
            // Dial the IP alone. The engine has to recover the name from its earlier DNS answer.
            let result = try sim.connect(address)
            XCTAssertEqual(result.went.outbound, outbound, result.went.described)
            XCTAssertEqual(result.went.domain, domain, result.went.described)
            XCTAssertEqual(result.code, "200", result.went.described)
        }
    }

    func testEmergencyDirectRefusesCoveredLocalNames() throws {
        var setup = Setup(routes: [], defaultRoute: DIRECT)
        setup.prefs.dnsRules = [localRule]
        let input = Compiler.Input(setup: setup, links: [:], apps: [:], selfPattern: app("unbraid"))
        let config = try ConfigVet.check(Compiler.fallback(prefs: setup.prefs, selfPattern: input.selfPattern))
        XCTAssertTrue(ConfigVet.isFallback(config))
        let sim = try EngineSim.start(config: config, input: input)
        defer { sim.stop() }

        XCTAssertEqual(try sim.lookupStatus(coveredName), "REFUSED")
        XCTAssertEqual(try sim.lookupStatus(uncoveredName), "NOERROR")
        XCTAssertEqual(try sim.lookup(uncoveredName, "TXT").answer, "resolver-local")
    }

    private func assertLocalNamesRefused(_ sim: EngineSim, as key: String = EngineSim.unowned,
                                         file: StaticString = #filePath, line: UInt = #line) throws {
        XCTAssertEqual(try sim.lookupStatus(coveredName, as: key), "REFUSED", file: file, line: line)
        XCTAssertEqual(try sim.lookupStatus(coveredName, "TXT", as: key), "REFUSED", file: file, line: line)
        XCTAssertEqual(try sim.lookupStatus(uncoveredName, as: key), "NOERROR", file: file, line: line)
        XCTAssertEqual(try sim.lookup(uncoveredName, "TXT", as: key).answer, "resolver-local", file: file, line: line)
    }

    func testPausedRefusesCoveredLocalNames() throws {
        let sim = try EngineSim.start(Compiler.pausedInput(input(localNamesSetup())))
        defer { sim.stop() }
        try assertLocalNamesRefused(sim)
    }

    func testDenyAllRefusesCoveredLocalNamesForDirectApps() throws {
        var setup = setup()
        let local = localNamesSetup()
        setup.home = local.home
        setup.prefs.dnsRules = local.prefs.dnsRules
        let input = input(setup)
        let sim = try EngineSim.start(config: try Compiler.denyAll(input), input: input)
        defer { sim.stop() }
        try assertLocalNamesRefused(sim, as: gamma)
    }

    func testStaleFallbackRefusesCoveredLocalNames() throws {
        let setup = localNamesSetup()
        let input = input(setup)
        let config = try Compiler.staleFallback(setup, selfPattern: input.selfPattern, apps: input.apps)
        let sim = try EngineSim.start(config: config, input: input)
        defer { sim.stop() }
        try assertLocalNamesRefused(sim)
    }

    func testLookupsComeFromTheRouteResolvers() throws {
        let sim = try EngineSim.start(input(setup()))
        defer { sim.stop() }
        // An app's own lookup: its route's resolver, through that route's tunnel.
        let mine = try sim.lookup("alpha.test", "TXT", as: alpha)
        XCTAssertEqual(mine.went.server, "dns-r-a", "the route's resolver answered: \(mine.went.described)")
        XCTAssertEqual(mine.went.outbound, "r-a", "the lookup left through the route's tunnel: \(mine.went.described)")
        XCTAssertEqual(mine.answer, "resolver-dns-r-a")
        // Traffic with no program behind it (the system resolver's, which the compiler lets follow the default): the
        // default VPN's resolver, never this Mac's, so no lookup of a VPN default's leaves here.
        let common = try sim.lookup("omega.test", "TXT")
        XCTAssertEqual(common.went.server, "dns-r-b", "the default route's resolver answered: \(common.went.described)")
        XCTAssertEqual(common.went.outbound, "r-b")
        XCTAssertNotEqual(common.went.server, "local", "no lookup left through this Mac")
        // A Direct app's lookups: this Mac's own resolver, as its route says.
        let direct = try sim.lookup("gamma.test", "TXT", as: gamma)
        XCTAssertEqual(direct.went.server, "local", "a Direct app's lookups are this Mac's: \(direct.went.described)")
        XCTAssertEqual(direct.answer, "resolver-local")
        // A Block app's lookups are refused, whatever is asked: at the routing layer, for the packet to port 53, since
        // the kill switch's Internet level lets a blocked app reach the home network but never a resolver on it.
        let blocked = try sim.lookup("beta.test", "TXT", as: beta)
        XCTAssertFalse(blocked.went.refusedBy.isEmpty, "a Block app asks nothing: \(blocked.went.described)")
        XCTAssertFalse(blocked.answer.contains("resolver-"), "and no resolver answered it: \(blocked.answer)")
    }

    // MARK: - The local network at each kill-switch level

    func testLanAddressesAtEachKillSwitchLevel() throws {
        // At the Internet level a Block app keeps the home network, but never a resolver on it.
        let internet = try EngineSim.start(input(setup(killLevel: .internet)))
        defer { internet.stop() }
        let vpnOnLan = try internet.lan(alpha)
        XCTAssertEqual(vpnOnLan.outbound, "direct", "a VPN app's LAN traffic goes direct: \(vpnOnLan.described)")
        let blockedOnLan = try internet.lan(beta)
        XCTAssertEqual(blockedOnLan.outbound, "direct", "a Block app keeps the LAN at the Internet level: \(blockedOnLan.described)")
        let blockedDns = try internet.lan(beta, port: 53)
        XCTAssertFalse(blockedDns.refusedBy.isEmpty, "but never a resolver on it: \(blockedDns.described)")
        // At the Home level the home network is the tunnel's: a Block app reaches none of it.
        let home = try EngineSim.start(input(setup(killLevel: .home)))
        defer { home.stop() }
        let vpnHomeLan = try home.lan(alpha)
        XCTAssertEqual(vpnHomeLan.outbound, "direct", "a VPN app's LAN traffic still goes direct: \(vpnHomeLan.described)")
        let blockedHomeLan = try home.lan(beta)
        XCTAssertFalse(blockedHomeLan.refusedBy.isEmpty, "a Block app reaches no LAN at the Home level: \(blockedHomeLan.described)")
        let blockedHomeDns = try home.lan(beta, port: 53)
        XCTAssertFalse(blockedHomeDns.refusedBy.isEmpty, "and no resolver of it: \(blockedHomeDns.described)")
        // With the kill switch off nothing is blocked (a block turns it on), and the LAN stays direct for everyone.
        let off = try EngineSim.start(input(setup(killLevel: .off, blocks: false)))
        defer { off.stop() }
        let vpnOffLan = try off.lan(alpha)
        XCTAssertEqual(vpnOffLan.outbound, "direct", "a VPN app's LAN traffic goes direct: \(vpnOffLan.described)")
        let directOffLan = try off.lan(gamma)
        XCTAssertEqual(directOffLan.outbound, "direct", "and a Direct app's too: \(directOffLan.described)")
    }

    // MARK: - The configs that are not the running setup

    func testDenyAllRefusesVpnApps() throws {
        let s = setup()
        let sim = try EngineSim.start(config: try Compiler.denyAll(input(s)), input: input(s))
        defer { sim.stop() }
        // An app that would go through a VPN is refused: connections and lookups alike.
        let (vpn, code) = try sim.connect(nowhere, as: alpha)
        XCTAssertFalse(vpn.refusedBy.isEmpty, "an app that would go through a VPN is refused: \(vpn.described)")
        XCTAssertEqual(vpn.outbound, "")
        XCTAssertEqual(code, "000")
        let looked = try sim.lookup("alpha.test", "TXT", as: alpha)
        XCTAssertFalse(looked.went.refusedBy.isEmpty, "and it asks nothing: \(looked.went.described)")
        // A Direct app keeps its own way out, and reaches it.
        let (direct, directCode) = try sim.connect("gamma.test", as: gamma, address: try sim.standIn("gamma.test", as: gamma))
        XCTAssertEqual(direct.outbound, "direct", direct.described)
        XCTAssertEqual(directCode, "200", direct.described)
        // And so does unbraid itself: its own updates and sign-ins never depend on a tunnel.
        let itself = try sim.connect(nowhere, as: EngineSim.itself, seconds: 1).went
        XCTAssertEqual(itself.outbound, "direct", itself.described)
    }

    /// **Batch B06 (the audit's H3).** A copy sealed before the route setting existed runs `Compiler.staleFallback`, which
    /// keeps the blocks but has no route at all: an app that was on a VPN is held offline there rather than leaving Direct
    /// from this Mac's own address — one on a route of its own and one that merely follows a VPN default alike — while an
    /// app set to Direct still goes out as it did.
    func testTheStaleSealFallbackHoldsAVpnAppOffline() throws {
        let s = setup()
        let i = input(s)
        let sim = try EngineSim.start(config: try Compiler.staleFallback(s, selfPattern: i.selfPattern, apps: i.apps), input: i)
        defer { sim.stop() }
        // An app on a VPN route of its own is refused, and nothing reaches a target through it.
        let (routed, routedCode) = try sim.connect(nowhere, as: alpha)
        XCTAssertFalse(routed.refusedBy.isEmpty, "an app that was on a VPN is held offline: \(routed.described)")
        XCTAssertEqual(routed.outbound, "")
        XCTAssertEqual(routedCode, "000", routed.described)
        // So is an app with no route of its own, which only follows a VPN default.
        let (follower, followerCode) = try sim.connect(nowhere, as: omega)
        XCTAssertFalse(follower.refusedBy.isEmpty, "an app that only followed a VPN default is held offline too: \(follower.described)")
        XCTAssertEqual(followerCode, "000", follower.described)
        // What the fallback keeps: a Block app stays refused, and an app set to Direct goes out as it did.
        let (blocked, _) = try sim.connect(nowhere, as: beta)
        XCTAssertFalse(blocked.refusedBy.isEmpty, "a Block app stays blocked: \(blocked.described)")
        let (direct, directCode) = try sim.connect("gamma.test", as: gamma, address: try sim.standIn("gamma.test", as: gamma))
        XCTAssertEqual(direct.outbound, "direct", "an app set to Direct still leaves by its own way: \(direct.described)")
        XCTAssertEqual(directCode, "200", direct.described)
    }

    func testFallbackRefusesLANForProxyAppsAndDefaultFollowers() throws {
        for level in [KillLevel.home, .internet] {
            var s = setup(killLevel: level)
            s.routes.append(Route(id: "proxy", socks5: Socks5Profile(name: "Proxy", host: "203.0.113.1", port: 1080, item: "test-proxy"), hue: 4))
            s.apps[alpha] = "proxy"
            s.defaultRoute = "proxy"
            let i = input(s)
            let config = try Compiler.staleFallback(s, selfPattern: i.selfPattern, apps: i.apps)
            let sim = try EngineSim.start(config: config, input: i)
            defer { sim.stop() }
            for app in [alpha, omega] {
                let result = try sim.lan(app)
                XCTAssertFalse(result.refusedBy.isEmpty, "\(level) \(app): \(result.described)")
                XCTAssertEqual(result.outbound, "")
            }
            XCTAssertEqual(try sim.lan(delta).outbound, "direct", "the VPN app keeps the LAN")
        }
    }

    func testFallbackRefusesRemoteHomeForExplicitBlock() throws {
        var s = setup(killLevel: .internet)
        s.defaultRoute = DIRECT
        s.apps = [beta: BLOCK]
        // This Home subnet also matches the simulator's ordinary LAN address.
        s.home.wg = WgPeer(name: "Home", privateKey: "", address: [], publicKey: "", endpoint: "home.example:51820", allowedIps: ["192.168.0.0/16"])
        let i = input(s)
        let config = try Compiler.staleFallback(s, selfPattern: i.selfPattern, apps: i.apps)
        let sim = try EngineSim.start(config: config, input: i)
        defer { sim.stop() }
        let result = try sim.lan(beta)
        XCTAssertFalse(result.refusedBy.isEmpty, result.described)
        XCTAssertEqual(result.outbound, "")
        XCTAssertEqual(try sim.lan(gamma).outbound, "direct", "an app on Direct can reach this LAN address")
    }

    @MainActor
    func testRefreshedFallbackHoldsVpnDnsAndRemoteHomeButKeepsLan() async throws {
        var s = setup()
        s.prefs.dnsRules = [localRule]
        s.home.wg = WgPeer(name: "Home", privateKey: "", address: [], publicKey: "", endpoint: "home.example:51820",
                           allowedIps: ["192.168.77.0/24"])
        var i = input(s)
        let stamp = "same-setup"
        let publisher = SetupNote()
        var notes: [(stamp: String, fallback: String)] = []
        func send(_ stamp: String, _ fallback: String) async -> Bool {
            notes.append((stamp, fallback))
            return true
        }
        _ = await publisher.publish(stamp: stamp, setup: s, apps: i.apps, selfPattern: i.selfPattern, send: send)
        // A rescan finds a different executable path for the same app id without changing the saved setup.
        i.apps[alpha] = [Compiler.pattern(forPath: "/Applications/Relocated.app")]
        _ = await publisher.publish(stamp: stamp, setup: s, apps: i.apps, selfPattern: i.selfPattern, send: send)
        _ = await publisher.publish(stamp: stamp, setup: s, apps: i.apps, selfPattern: i.selfPattern, send: send)
        XCTAssertEqual(notes.map(\.stamp), [stamp, stamp])
        let published = try XCTUnwrap(notes.dropFirst().first)
        let note = try XCTUnwrap(SetupStamp.encode(stamp: published.stamp, fallback: published.fallback).flatMap(SetupStamp.decode))
        XCTAssertEqual(note.stamp, stamp)
        XCTAssertNotEqual(note.fallback, notes.first?.fallback)

        let home = "127.0.0.10"
        let standIns = ["192.168.0.0/16": [EngineSim.Bindings.lanCidr, "\(home)/32"],
                        "192.168.77.0/24": ["\(home)/32"]]
        let sim = try EngineSim.start(config: note.fallback, input: i, cidrStandIns: standIns)
        defer { sim.stop() }
        try assertLocalNamesRefused(sim)
        for app in [alpha, omega] {
            try assertRefused(sim, app: app)
            XCTAssertEqual(try sim.lan(app).outbound, "direct")
            for port in [53, 853] {
                let dns = try sim.lan(app, port: port)
                XCTAssertFalse(dns.refusedBy.isEmpty, dns.described)
                XCTAssertEqual(dns.outbound, "")
            }
            let remote = try sim.connect(home, as: app, seconds: 1).went
            XCTAssertFalse(remote.refusedBy.isEmpty, remote.described)
            XCTAssertEqual(remote.outbound, "")
        }
        try assertConnection(sim, app: gamma, outbound: "direct", resolver: "local")
        sim.stop()

        i.setup.defaultRoute = DIRECT
        let directConfig = try Compiler.staleFallback(i.setup, selfPattern: i.selfPattern, apps: i.apps)
        let directDefault = try EngineSim.start(config: directConfig, input: i)
        defer { directDefault.stop() }
        try assertConnection(directDefault, app: omega, outbound: "direct", resolver: "local")
    }

    func testBlankProviderPinHoldsBothAppsUntilARepickRestoresIt() async throws {
        let source = try Mullvad.parse(Fixture.data("mullvad_relays.json"))
        let missing = try XCTUnwrap(source.usable.first { $0.location == "nl-ams" })
        let healthy = try XCTUnwrap(source.usable.first { $0.location == "se-got" && $0.ip != missing.ip })
        let account = Mullvad.Account(account: "1234567890123456", privateKey: key, ipv4Address: "10.66.12.34/32", deviceId: "test")
        let accounts = ["mullvad": JSON.encode(account)]
        func pin(_ id: String, _ relay: Mullvad.Relay) -> Route {
            let server = Server(name: relay.hostname, host: relay.hostname, ip: relay.ip, publicKey: relay.publicKey, load: 0)
            return Route(id: id, loc: Location(provider: "mullvad", pinned: server))
        }
        let s = Setup(routes: [pin("a", missing), pin("b", missing), pin("c", healthy)], defaultRoute: DIRECT,
                      apps: [alpha: "a", beta: "b", delta: "c", gamma: DIRECT])
        defer { Mullvad.owned.reset() }
        func pick(key: String, last: [String: Link] = [:]) async throws -> LinkPicker.Result {
            let live = Mullvad.RelayList(locations: source.locations, wireguard: .init(relays: [
                .init(hostname: missing.hostname, location: missing.location, ip: missing.ip, publicKey: key),
                healthy
            ]))
            var provider = Mullvad()
            provider.catalogue = { live }
            return try await LinkPicker.pick(s, keep: [:], applied: nil, appliedAccounts: [:], accounts: accounts, last: last) { _ in provider }
        }
        let cached = try await pick(key: missing.publicKey)
        XCTAssertEqual(Set(cached.remember.keys), Set(s.routes.map { LinkPicker.cacheKey($0, account: accounts["mullvad"]) }))
        for restored in [false, true] {
            let picked = try await pick(key: restored ? missing.publicKey : "", last: cached.remember)
            var i = input(s)
            i.links = picked.links
            i.blocked = Set(picked.blocked.keys)
            XCTAssertEqual(i.blocked, restored ? [] : ["a", "b"])
            let sim = try EngineSim.start(i)
            defer { sim.stop() }
            for app in [alpha, beta] {
                if restored {
                    try assertConnection(sim, app: app, outbound: "r-a", resolver: app == alpha ? "dns-r-a" : "dns-r-b")
                } else {
                    try assertRefused(sim, app: app)
                }
            }
            try assertConnection(sim, app: delta, outbound: "r-c", resolver: "dns-r-c")
            try assertConnection(sim, app: gamma, outbound: "direct", resolver: "local")
        }
    }

    func testKeylessRestoreRefusesProxyAndProfileSwitchUsesRestoredAssignments() async throws {
        var saved = setup()
        saved.routes = [Route(id: "a", loc: Location(provider: "mullvad", countryCode: "NL", country: "Netherlands")),
            Route(id: "proxy", socks5: Socks5Profile(name: "Proxy", host: "203.0.113.1", port: 1080,
                                                     username: "test", item: UUID().uuidString), hue: 4)]
        saved.defaultRoute = DIRECT
        saved.apps = [alpha: "proxy", delta: "a", gamma: DIRECT]
        saved.sites = [:]
        saved.profiles = [Profile(name: "Other", defaultRoute: DIRECT, apps: [alpha: "a", delta: DIRECT, gamma: "proxy"])]
        let backup = try Backup.read(Backup.export(saved, app: "1.4.3", created: .now, keys: false))
        var restored = Backup.restored(onto: Setup(), from: backup, keepPrevious: false, now: .now)
        XCTAssertTrue(restored.route("proxy")?.keyless == true)
        XCTAssertTrue(backup.passwords.isEmpty)
        let relays = try Mullvad.parse(Fixture.data("mullvad_relays.json"))
        var provider = Mullvad()
        provider.catalogue = { relays }
        defer { Mullvad.owned.reset() }
        let account = Mullvad.Account(account: "1234567890123456", privateKey: key, ipv4Address: "10.66.12.34/32", deviceId: "test")
        let accounts = ["mullvad": JSON.encode(account)]
        for name in [nil, "Other"] as [String?] {
            if let name { restored.use(name) }
            let picked = try await LinkPicker.pick(restored, keep: [:], applied: nil, appliedAccounts: [:], accounts: accounts, last: [:]) { _ in provider }
            var i = input(restored)
            i.links = picked.links
            i.socks5 = [:]
            let sim = try EngineSim.start(i)
            defer { sim.stop() }
            try assertRefused(sim, app: name == nil ? alpha : gamma)
            try assertConnection(sim, app: name == nil ? delta : alpha, outbound: "r-a", resolver: "dns-r-a")
            try assertConnection(sim, app: name == nil ? gamma : delta, outbound: "direct", resolver: "local")
        }
    }

    @MainActor
    func testAppExitRestoresOnlyItsOwnTrial() throws {
        let provider = TrialProvider()
        let run = try XCTUnwrap(try provider.startTrial())
        XCTAssertNil(provider.staging.cancelTrial(ownedBy: UUID()))
        XCTAssertTrue(provider.staging.mayCheckTrial(run.ticket, running: run, authorized: provider.authorized))
        XCTAssertEqual(provider.config, "candidate")

        let ticket = try XCTUnwrap(provider.staging.cancelTrial(ownedBy: provider.basis.session))
        XCTAssertEqual(ticket, run.ticket)
        try provider.restoreIfNeeded(ticket)
        try provider.restoreIfNeeded(ticket)
        XCTAssertEqual(provider.config, "predecessor")
        XCTAssertEqual(provider.restorations, 1)
    }

    @MainActor
    func testIneligibleEngineLifecyclesNeverPropose() async throws {
        enum Event: CaseIterable { case pause, restart, recovery, unattendedStart }
        for event in Event.allCases {
            let fixture = try await disguiseFixture()
            var trial = fixture.healthTrial()
            let initialCheck = await trial.beginConfirmedCheck()
            let check = try XCTUnwrap(initialCheck)
            let failure = await check.probeForTesting { false }
            let proposal = await trial.resolveConfirmed(check, result: try XCTUnwrap(failure))
            XCTAssertNotNil(proposal, "An attended baseline is eligible")
            let before = try fixture.identity()

            switch event {
            case .pause, .recovery:
                // The protective config has no eligible group evidence.
                fixture.engine.current = nil
            case .restart:
                // A fresh engine process cannot reuse the observation from before restart.
                fixture.engine.current = try fixture.identity(processSession: UUID())
            case .unattendedStart:
                // A sealed start can have an install stamp without an attended observation.
                fixture.engine.current = try fixture.identity(processSession: before.installed.stamp.processSession, starts: 2)
                fixture.engine.observed = nil
            }

            let staleInstall = await trial.beginInstall(try XCTUnwrap(proposal))
            let newCheck = await trial.beginConfirmedCheck()
            XCTAssertNil(staleInstall, "\(event)")
            XCTAssertNil(newCheck, "\(event)")
        }
    }

    @MainActor
    func testUnknownTrialAnswerExpiresAndRestoresPredecessor() async throws {
        let fixture = try await disguiseFixture()
        let predecessor = try XCTUnwrap(fixture.engine.current)
        var trial = fixture.healthTrial()
        _ = try await DisguiseTrialTests.installHealthTrial(fixture, in: &trial)
        let installed = try XCTUnwrap(fixture.engine.current)
        let check = try DisguiseTrialTests.trialCheck(&trial)
        let answer = await check.probeForTesting { nil }
        var history = MullvadRecovery.FailureHistory()
        XCTAssertEqual(trial.resolveTrial(check, result: try XCTUnwrap(answer), history: &history), .retry)
        XCTAssertEqual(fixture.engine.current, installed)

        try await fixture.expireTrialInProvider()

        let restored = try XCTUnwrap(fixture.engine.current)
        XCTAssertEqual(restored.publication, predecessor.publication)
        XCTAssertEqual(restored.installed.revision, predecessor.installed.revision)
        XCTAssertEqual(restored.installed.stamp.starts, installed.installed.stamp.starts + 1)
        XCTAssertEqual(trial.beginTrialCheck(), .trialEnded)
        XCTAssertEqual(fixture.publicationAttempts, 0)
    }

    @MainActor
    func testFailedTrialSwapRestoresAuthorizedPredecessor() throws {
        for superseded in [false, true] {
            let provider = TrialProvider()
            XCTAssertThrowsError(try provider.startTrial(install: { _ in
                provider.config = nil
                if superseded {
                    provider.authorized = .init(namespace: UUID(), generation: 1, nonce: UUID())
                    provider.config = "winner"
                }
                throw Fail("Simulated native swap failure")
            }))
            XCTAssertEqual(provider.config, superseded ? "winner" : "predecessor")
            XCTAssertEqual(provider.restorations, superseded ? 0 : 1)
            if !superseded { XCTAssertNotNil(try provider.startTrial()) }
        }
    }

    @MainActor
    func testNoOpTrialSwapCannotClaimAnInstall() throws {
        let provider = TrialProvider()
        XCTAssertNil(try provider.startTrial { _ in provider.basis.install })
        XCTAssertEqual(provider.config, "predecessor")
        XCTAssertEqual(provider.restorations, 0)
        XCTAssertNotNil(try provider.startTrial())
    }

    @MainActor
    private func disguiseFixture() async throws -> DisguiseTrialTests.Fixture {
        let fixture = try await DisguiseTrialTests.Fixture.make()
        addTeardownBlock { try await fixture.cleanUp() }
        let committed = await fixture.authority.commit(fixture.receipt)
        XCTAssertTrue(committed)
        return fixture
    }

    /// The provider's serial queue is represented by the main actor. No real engine or connection is opened.
    @MainActor
    private final class TrialProvider {
        let staging = Staging()
        var basis = Staging.TrialBasis.testing(session: UUID(), uid: 424242,
            install: .init(processSession: UUID(), starts: 1),
            publication: .init(namespace: UUID(), generation: 1, nonce: UUID()))
        lazy var authorized = Optional(basis.publication)
        var config: String? = "predecessor"
        private(set) var restorations = 0
        private var run: Staging.TrialRun?

        func startTrial(install: ((Staging.Entry) throws -> InstallStamp)? = nil) throws -> Staging.TrialRun? {
            let staged = try XCTUnwrap(staging.stageTrial("candidate", replacing: basis, epoch: staging.epoch(for: basis.uid)))
            XCTAssertTrue(staging.takeTrial(staged.token, ticket: staged.ticket, current: basis))
            run = try staging.swapTrial(staged.ticket, current: basis, authorized: { authorized },
                                        install: install ?? installCandidate, restore: restore)
            return run
        }

        private func installCandidate(_ entry: Staging.Entry) -> InstallStamp {
            config = entry.config
            return .init(processSession: basis.install.processSession, starts: basis.install.starts + 1)
        }

        func restoreIfNeeded(_ ticket: Staging.TrialTicket) throws {
            if let predecessor = staging.takeTrialRestoration(ticket, running: run, authorized: authorized) {
                try restore(predecessor)
            }
        }

        private func restore(_ predecessor: Staging.TrialBasis) throws {
            XCTAssertEqual(predecessor, basis)
            restorations += 1
            config = "predecessor"
            run = nil
            basis = .testing(session: predecessor.session, uid: predecessor.uid,
                             install: .init(processSession: predecessor.install.processSession, starts: predecessor.install.starts + 1),
                             publication: predecessor.publication)
        }
    }

    private func assertRefused(_ sim: EngineSim, app: String, file: StaticString = #filePath, line: UInt = #line) throws {
        let tcp = try sim.connect(nowhere, as: app)
        XCTAssertEqual(tcp.code, "000", tcp.went.described, file: file, line: line)
        XCTAssertFalse(tcp.went.refusedBy.isEmpty, tcp.went.described, file: file, line: line)
        XCTAssertEqual(tcp.went.outbound, "", tcp.went.described, file: file, line: line)
        let dns = try sim.lookup("\(app).test", "TXT", as: app)
        XCTAssertTrue(!dns.went.refusedBy.isEmpty || dns.went.server == "REFUSED",
                      "\(dns.went.described), DNS: \(dns.went.server)", file: file, line: line)
        XCTAssertFalse(dns.answer.contains("resolver-"), dns.answer, file: file, line: line)
    }

    private func assertConnection(_ sim: EngineSim, app: String, outbound: String, resolver: String,
                                  file: StaticString = #filePath, line: UInt = #line) throws {
        let host = "\(app).test"
        let tcp = try sim.connect(host, as: app, address: try sim.standIn(host, as: app))
        XCTAssertEqual(tcp.code, "200", tcp.went.described, file: file, line: line)
        XCTAssertEqual(tcp.went.outbound, outbound, tcp.went.described, file: file, line: line)
        let dns = try sim.lookup(host, "TXT", as: app)
        XCTAssertEqual(dns.went.server, resolver, dns.went.described, file: file, line: line)
        if resolver != "local" { XCTAssertEqual(dns.went.outbound, outbound, dns.went.described, file: file, line: line) }
        XCTAssertEqual(dns.answer, "resolver-\(resolver)", file: file, line: line)
    }

    func testAPauseConfigKeepsBlockedAppsBlocked() throws {
        let s = setup()
        let sim = try EngineSim.start(input(paused(s)))
        defer { sim.stop() }
        // Traffic leaves without the VPN meanwhile; what was blocked stays blocked.
        let (blocked, _) = try sim.connect(nowhere, as: beta)
        XCTAssertFalse(blocked.refusedBy.isEmpty, "a Block app stays blocked through a pause: \(blocked.described)")
        let (vpn, code) = try sim.connect("alpha.test", as: alpha, address: try sim.standIn("alpha.test", as: alpha))
        XCTAssertEqual(vpn.outbound, "direct", "an app that was on a VPN leaves this Mac: \(vpn.described)")
        XCTAssertEqual(code, "200", vpn.described)
        let (other, _) = try sim.connect(nowhere, as: omega)
        XCTAssertEqual(other.outbound, "direct", other.described)
    }
}

private extension EngineSim {
    /// A connection to the local network: the transform stands the compiler's local ranges in as a loopback address of
    /// this Mac's where nothing answers, so the owner's router is never dialled and the dial itself is allowed to fail.
    /// The route the engine gave the connection is the proof; a resolver on the network is refused before any dial.
    func lan(_ key: String, port: Int? = nil) throws -> Went {
        try connect(Bindings.lanAddress, port: port ?? target.port, as: key, seconds: 1).went
    }
}

extension EngineSimTests {
    // MARK: - Pause on trusted Wi-Fi

    /// The branched config as the command-line engine can run it, on a Wi-Fi that is vouched for: one local inbound, the
    /// Wi-Fi condition standing as "always" (inverted: never), and the direct and tunnel outbounds as recorders, so
    /// nothing is dialled for real.
    private func paused(_ config: String, inbound: Int, outbounds: [String: Int], resolvers: [String: Int]) throws -> [String: Any] {
        var c = try EngineSim.json(config)
        let tunnels = Set(((c["endpoints"] as? [[String: Any]]) ?? []).compactMap { $0["tag"] as? String })
        func stand(_ rule: [String: Any]) -> [String: Any]? {
            var r = rule
            if let named = r["inbound"] as? [String], !named.isEmpty, named.allSatisfy(tunnels.contains) { return nil }
            if r["inbound"] != nil { r["inbound"] = ["in"] }
            if r.removeValue(forKey: "wifi_ssid") != nil { r["inbound"] = ["in"] }
            if let own = r["rules"] as? [[String: Any]] { r["rules"] = own.compactMap(stand) }
            return r
        }
        c["log"] = ["level": "debug", "timestamp": false]
        c["experimental"] = nil
        c["endpoints"] = nil
        c["inbounds"] = [["type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": inbound]]
        c["outbounds"] = outbounds.map { ["type": "socks", "tag": $0.key, "server": "127.0.0.1", "server_port": $0.value] as [String: Any] }
        var dns = try XCTUnwrap(c["dns"] as? [String: Any])
        dns["servers"] = try XCTUnwrap(dns["servers"] as? [[String: Any]]).map { server -> [String: Any] in
            guard server["type"] as? String != "fakeip" else { return server }
            let tag = server["tag"] as? String ?? ""
            return ["type": "udp", "tag": tag, "server": "127.0.0.1", "server_port": resolvers[tag] ?? 1]
        }
        dns["rules"] = (dns["rules"] as? [[String: Any]] ?? []).compactMap(stand)
        c["dns"] = dns
        var route = try XCTUnwrap(c["route"] as? [String: Any])
        route["rules"] = (route["rules"] as? [[String: Any]] ?? []).compactMap(stand)
        route["auto_detect_interface"] = nil
        c["route"] = route
        return c
    }

    /// Paused, only home addresses leave the tunnel: a name that answers with a home address and a public one, in either
    /// order, is dialled directly at the home one only, also when that one doesn't answer.
    func testAPausedHomeRuleNeverDialsAPublicAddressDirectly() throws {
        guard let engine = try ProviderFixtures.engine() else { throw XCTSkip("sing-box-cli-mac not found: run tools/build-cli.sh") }
        let home = "192.168.178.70", public_ = "203.0.113.5", second = "198.51.100.9"
        // The home network's own rule, with no name rule: names are resolved at the default route's resolver.
        var plain = localNamesSetup()
        plain.prefs.dnsRules = []
        plain.routes = [route("b", 228, "US", "United States")]
        plain.defaultRoute = "b"
        plain.home.pauseOnWifi = true
        let networkOnly = try ConfigVet.check(Compiler.compile(input(plain)))
        for answer in ["\(home),\(public_)", "\(public_),\(home)", "\(public_),\(second)"] {
            let direct = try EngineSim.Recorder(), tunnel = try EngineSim.Recorder(), route = try EngineSim.Recorder()
            let responders = try EngineSim.resolverTags(networkOnly).map { try EngineSim.Responder(tag: $0, answerAddress: answer) }
            let ports = Dictionary(uniqueKeysWithValues: try responders.map { ($0.tag, try $0.listening()) })
            let inbound = try XCTUnwrap(EngineSim.freePorts(1).first)
            let run = try paused(networkOnly, inbound: inbound, outbounds: ["direct": direct.port, "home-wg": tunnel.port, "r-b": route.port], resolvers: ports)
            let sim = try EngineSim.startUnmodified(run, engine: engine, target: EngineSim.Target())
            defer { sim.stop() }
            _ = EngineSim.command("/usr/bin/curl", ["-s", "-m", "3", "-o", "/dev/null", "-x", "socks5h://127.0.0.1:\(inbound)", "http://nas.example/"])
            let what = "network rule, answers \(answer): direct \(direct.asked), tunnel \(tunnel.asked), route \(route.asked)"
            XCTAssertEqual(direct.asked, answer.contains(home) ? [home] : [], what + "\n" + EngineSim.tail(sim.logText()))
            _ = responders
        }
        for full in [false, true] {
            var setup = localNamesSetup()
            setup.prefs.dnsRules = [DnsRule(names: "example", server: "192.168.178.53", via: .wireGuard)]
            setup.home.pauseOnWifi = true
            // A tunnel that carries everything gives the name's own rule every address to carry.
            if full { setup.home.wg?.allowedIps = ["0.0.0.0/0"] }
            let config = try ConfigVet.check(Compiler.compile(input(setup)))
            for (answer, directly) in [("\(home),\(public_)", [home]), ("\(public_),\(home)", [home]), ("\(public_),\(second)", [])] {
                let direct = try EngineSim.Recorder(), tunnel = try EngineSim.Recorder()
                let responders = try EngineSim.resolverTags(config).map { try EngineSim.Responder(tag: $0, answerAddress: answer) }
                let ports = Dictionary(uniqueKeysWithValues: try responders.map { ($0.tag, try $0.listening()) })
                let inbound = try XCTUnwrap(EngineSim.freePorts(1).first)
                let run = try paused(config, inbound: inbound, outbounds: ["direct": direct.port, "home-wg": tunnel.port], resolvers: ports)
                let sim = try EngineSim.startUnmodified(run, engine: engine, target: EngineSim.Target())
                defer { sim.stop() }
                _ = EngineSim.command("/usr/bin/curl", ["-s", "-m", "3", "-o", "/dev/null", "-x", "socks5h://127.0.0.1:\(inbound)", "http://nas.example/"])
                let what = "full \(full), answers \(answer): direct \(direct.asked), tunnel \(tunnel.asked)"
                XCTAssertEqual(direct.asked, directly, what + "\n" + EngineSim.tail(sim.logText()))
                if directly.isEmpty { XCTAssertEqual(Set(tunnel.asked), full ? [public_, second] : [], what) }
                _ = responders
            }
        }
    }
}
