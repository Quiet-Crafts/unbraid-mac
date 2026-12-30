import CoreFoundation
import XCTest

/// What the tunnel extension requires of every configuration it runs, beyond refusing what the compiler never writes.
final class ConfigVetTests: XCTestCase {
    func testOnlyAccountFoldersPass() throws {
        let (input, _) = manualPreviewInput()
        let config = try ConfigVet.check(Compiler.compile(input))
        let before = #""state_directory":"tailscale""#
        XCTAssertTrue(config.contains(before))
        for bad in ["tailscale-x", "tailscale-123456789", "tailscale-ABCDEF00", "tailscale-../12345", "tailscale-501"] {
            XCTAssertThrowsError(try ConfigVet.check(config.replacingOccurrences(of: before, with: #""state_directory":"\#(bad)""#)))
        }
    }

    // MARK: The offline local-name previews (E-2a3)

    /// Setups that between them write every shape the previews have: each home tunnel alone and both, a name no tunnel
    /// carries, a name under another, a blocked website with a Direct name and a local name under it, a blocked app (the
    /// ownerless refusal), a running proxy's helper and client (process scopes), the LAN, the app's probe, and a tailnet
    /// suffix of the user's own with Tailscale on and off (trusted names).
    private func manualPreviewCases() -> [(label: String, input: Compiler.Input, rules: [DnsRule])] {
        var out: [(label: String, input: Compiler.Input, rules: [DnsRule])] = []
        for (wireGuard, tailscale) in [(true, false), (false, true), (true, true)] {
            let (input, rules) = manualPreviewInput(wireGuard: wireGuard, tailscale: tailscale)
            out.append(("WireGuard \(wireGuard), Tailscale \(tailscale)", input, rules))
        }
        var (rich, rules) = manualPreviewInput()
        rules += [DnsRule(names: "lab.wg.example", server: "192.168.178.54", via: .wireGuard),
                  DnsRule(names: "dead.example", server: "192.0.2.53", via: .tailscale)]
        rich.setup.sites = ["blocked.example": BLOCK, "ok.blocked.example": DIRECT]
        rich.setup.apps["blocked"] = BLOCK
        rich.apps["blocked"] = ["^/blocked$"]
        rich.setup.prefs.lan = true
        rich.probe = (40123, "fixture")
        let proxy = Socks5Profile(name: "Fixture", host: "127.0.0.1", port: 1080, username: nil,
                                  item: "00000000-0000-4000-8000-000000000001", proxyApp: "helper")
        rich.setup.routes.append(Route(id: "proxy", socks5: proxy))
        rich.links["proxy"] = .socks5(Server(name: "proxy #1", host: "proxy.example", ip: "10.9.0.1", publicKey: "", load: 1), proxy)
        rich.socks5 = [:]
        rich.setup.apps["proxy-client"] = "proxy"
        rich.apps["proxy-client"] = ["^/client$"]
        rich.apps["helper"] = ["^/helper$"]
        out.append(("blocking, proxy, LAN, probe", rich, rules))
        // Two routes on one tunnel: each leg of a combined speed test has its own user on the probe.
        var twins = rich
        let twinServer = Server(name: "twin #1", host: "twin.example", ip: "10.9.0.3", publicKey: Data(repeating: 4, count: 32).base64EncodedString(), load: 1)
        let twinLink: Link = .wg(twinServer, Nord.peer(twinServer, Data(repeating: 3, count: 32).base64EncodedString()))
        for id in ["twin-a", "twin-b"] {
            twins.setup.routes.append(Route(id: id, loc: Location(countryId: 153, countryCode: "NL", country: "Netherlands")))
            twins.setup.apps[id] = id
            twins.apps[id] = ["^/\(id)$"]
            twins.links[id] = twinLink
        }
        out.append(("two routes on one tunnel, probe", twins, rules))
        var trusted = rich
        trusted.setup.home.tsControlUrl = "https://control.example"
        trusted.setup.home.tsSuffix = "tail.wg.example"
        trusted.setup.home.tsSuffixConfirmed = true
        trusted.tsSuffix = "tail.wg.example"
        out.append(("own tailnet suffix", trusted, rules))
        var away = trusted
        away.setup.home.tailscale = false
        out.append(("own tailnet suffix, Tailscale off", away, rules))
        // The kill switch at its Internet level with the LAN on: blocked apps keep the local network, before the groups.
        var lanKill = rich
        lanKill.setup.prefs.killLevel = .internet
        out.append(("blocked apps reach the LAN", lanKill, rules))
        // A tailnet suffix the compiler takes though it ends in "arpa" (`Compiler.tsSuffix`).
        var arpa = trusted
        arpa.setup.home.tsSuffix = "home.arpa"
        arpa.tsSuffix = "home.arpa"
        out.append(("tailnet suffix home.arpa", arpa, rules))
        // A blocked app that is only remembered (not on this Mac now): its refusal is written, so is the ownerless one.
        var (gone, goneRules) = manualPreviewInput(wireGuard: true, tailscale: false)
        gone.setup.apps["gone"] = BLOCK
        gone.apps["gone"] = ["^/gone$"]
        gone.remembered = ["gone"]
        out.append(("remembered blocked app", gone, goneRules))
        // A remembered app on a held route (no Block anywhere): its route's refusal is written, so is the ownerless one.
        var (held, heldRules) = manualPreviewInput(wireGuard: true, tailscale: false)
        let heldProxy = Socks5Profile(name: "Held", host: "127.0.0.1", port: 1081, username: nil,
                                      item: "00000000-0000-4000-8000-000000000002", proxyApp: nil)
        held.setup.routes.append(Route(id: "held", socks5: heldProxy))
        held.links["held"] = .socks5(Server(name: "held #1", host: "held.example", ip: "10.9.0.2", publicKey: "", load: 1), heldProxy)
        held.socks5 = [:]
        held.blocked = ["held"]
        held.setup.apps["held-client"] = "held"
        held.apps["held-client"] = ["^/held-client$"]
        held.remembered = ["held-client"]
        out.append(("remembered app on a held route", held, heldRules))
        // A local name that is the tailnet's own suffix: the tailnet answers it, its connections are refused
        // (`ManualPolicy.protectedNames`), with Tailscale on and off.
        for (label, base) in [("local name is the tailnet suffix", trusted), ("local name is the tailnet suffix, Tailscale off", away)] {
            out.append((label, base, rules + [DnsRule(names: "tail.wg.example", server: "192.168.178.53", via: .wireGuard)]))
        }
        return out
    }

    /// The probe's rule may name a tunnel's own routes only, never another tunnel's user.
    func testAProbeRuleNamesOnlyItsOwnTunnel() throws {
        let (_, input, rules) = try XCTUnwrap(manualPreviewCases().first { $0.label == "two routes on one tunnel, probe" })
        let config = try object(manualConfig(input, rules))
        func changed(_ change: ([String]) -> [String]) throws -> String {
            var config = config, route = try XCTUnwrap(config["route"] as? [String: Any]), touched = 0
            route["rules"] = (route["rules"] as? [[String: Any]] ?? []).map { rule in
                guard let users = rule["auth_user"] as? [String], users.count > 1 else { return rule }
                var rule = rule
                rule["auth_user"] = change(users)
                touched += 1
                return rule
            }
            XCTAssertGreaterThan(touched, 0)
            config["route"] = route
            return try configText(config)
        }
        XCTAssertNoThrow(try ConfigVet.check(changed { $0 }, allowManualPreview: true))
        XCTAssertThrowsError(try ConfigVet.check(changed { $0 + ["r-other/x"] }, allowManualPreview: true))
        XCTAssertThrowsError(try ConfigVet.check(changed { $0 + [$0[1]] }, allowManualPreview: true))
        XCTAssertThrowsError(try ConfigVet.check(changed { [$0[0], $0[0] + "/"] }, allowManualPreview: true))
    }

    func testManualPreviewsPassPreviewVet() throws {
        var shapes: Set<String> = []
        for (label, input, rules) in manualPreviewCases() {
            let config = try manualConfig(input, rules)
            let checked = try ConfigVet.check(config, allowManualPreview: true)
            XCTAssertEqual(Data(try ConfigVet.check(checked, allowManualPreview: true).utf8), Data(checked.utf8), label)
            XCTAssertThrowsError(try ConfigVet.check(config), "\(label): production vet stays closed to the previews")
            // The DNS preview is the connect preview's DNS section byte for byte, so it is vetted with it; alone, its
            // names would have no connection rules, which is refused.
            XCTAssertEqual(Data(try Compiler.manualDNSPreview(input, rules: rules).section.string.utf8),
                           Data(try Compiler.manualConnectPreview(input, rules: rules).dnsSection.string.utf8), label)
            XCTAssertThrowsError(try ConfigVet.check(dnsOnlyConfig(input, rules), allowManualPreview: true), "\(label): DNS side only")
            // Without rules the previews are the compiled config, which both modes take alike.
            let empty = try manualConfig(input, [])
            XCTAssertEqual(Data(try ConfigVet.check(empty, allowManualPreview: true).utf8), Data(try ConfigVet.check(empty).utf8), label)
            shapes.formUnion(try previewShapes(object(checked)))
        }
        XCTAssertEqual(shapes, ["evaluate", "stand-in", "process scope", "ownerless", "trusted", "no tunnel", "Tailscale pin",
                                "blocked app's LAN", "probe"])
    }

    func testManualPreviewsPassThePinnedEngine() throws {
        guard let engine = try ProviderFixtures.engine() else { throw XCTSkip("sing-box-cli-mac not found: run tools/build-cli.sh") }
        for (label, input, rules) in manualPreviewCases() {
            let config = try manualConfig(input, rules)
            XCTAssertNil(ProviderFixtures.engineRefusal(config, engine), label)
            XCTAssertNil(ProviderFixtures.engineRefusal(try ConfigVet.check(config, allowManualPreview: true), engine), label)
        }
    }

    private func effectivePreviewConfig(confirmed: Bool = true) throws -> String {
        var (input, rules) = manualPreviewInput()
        input = try withDefaultTunnel(input)
        input.setup.home.tsControlUrl = "https://control.example"
        rules.append(.init(names: "manual.example", server: "192.168.178.53", via: .wireGuard))
        let preview = try Compiler.manualConnectPreview(input, rules: rules, tailnet: CompilerTests.previewTailnet(confirmed: confirmed))
        var config = try object(Compiler.compile(input))
        config["dns"] = try object(preview.dnsSection.string)
        config["route"] = try object(preview.routeSection.string)
        return try configText(config)
    }

    private func withDefaultTunnel(_ input: Compiler.Input) throws -> Compiler.Input {
        var input = input
        var wg = try XCTUnwrap(input.setup.home.wg)
        wg.privateKey = Data(repeating: 3, count: 32).base64EncodedString()
        wg.endpoint = "192.0.2.2:51820"
        let route = Route(id: "exit", loc: Location(countryId: 1, countryCode: "NL", country: "Netherlands"), hue: 0)
        input.setup.routes = [route]
        input.setup.defaultRoute = route.id
        input.links[route.id] = .wg(Server(name: "Fixture", host: "192.0.2.1", ip: "192.0.2.1", publicKey: "", load: 0), wg)
        return input
    }

    func testPreviewVetRefusesExclusionsOnManualWireGuardRules() throws {
        var (input, _) = manualPreviewInput(tailscale: false)
        input.setup.sites = [:]
        let name = "manual.example"
        let baseline = try manualConfig(input, [.init(names: name, server: "192.168.178.53", via: .wireGuard)])
        XCTAssertNoThrow(try ConfigVet.check(baseline, allowManualPreview: true))
        var config = try object(baseline)
        let actions = ["action", "server", "rcode", "outbound", "rewrite_ttl", "no_drop", "strategy", "disable_cache", "disable_optimistic_cache"]
        for (section, expectedCount) in [("dns", 6), ("route", 3)] {
            var count = 0
            rules(&config, section) { rules in
                for i in rules.indices {
                    var match = rules[i]
                    let children = match["rules"] as? [[String: Any]] ?? []
                    guard ([match] + children).contains(where: { $0["domain_suffix"] as? [String] == [name] }) else { continue }
                    var carved: [String: Any] = ["type": "logical", "mode": "and"]
                    for action in actions { carved[action] = match.removeValue(forKey: action) }
                    carved["rules"] = [match, ["domain_suffix": ["child.manual.example"], "invert": true]]
                    rules[i] = carved
                    count += 1
                }
            }
            XCTAssertEqual(count, expectedCount, section)
        }
        XCTAssertThrowsError(try ConfigVet.check(configText(config), allowManualPreview: true))
    }

    func testPreviewVetRefusesDefaultTunnelResolverWithoutTailnetAccess() throws {
        let (source, _) = manualPreviewInput(tailscale: false)
        let input = try withDefaultTunnel(source)
        let baseline = try manualConfig(input, [.init(names: "outside.example", server: "192.168.178.53", via: .wireGuard)])
        XCTAssertNoThrow(try ConfigVet.check(baseline, allowManualPreview: true))
        var config = try object(baseline)
        var dns = try XCTUnwrap(config["dns"] as? [String: Any])
        var servers = try XCTUnwrap(dns["servers"] as? [[String: Any]])
        let resolver = try XCTUnwrap(servers.firstIndex { $0["tag"] as? String == "dns-rule-0" })
        servers[resolver]["server"] = "192.0.2.53"
        servers[resolver]["detour"] = "r-exit"
        dns["servers"] = servers
        config["dns"] = dns
        var route = try XCTUnwrap(config["route"] as? [String: Any])
        var rules = try XCTUnwrap(route["rules"] as? [[String: Any]])
        let pin = try XCTUnwrap(rules.firstIndex { $0["outbound"] as? String == "home-wg" && $0["type"] as? String == "logical" })
        var children = try XCTUnwrap(rules[pin]["rules"] as? [[String: Any]])
        children[1]["ip_cidr"] = ["0.0.0.0/0"]
        rules[pin]["rules"] = children
        rules[pin]["outbound"] = "r-exit"
        route["rules"] = rules
        config["route"] = route
        XCTAssertThrowsError(try ConfigVet.check(configText(config), allowManualPreview: true))
    }

    func testEffectivePreviewPassesVetAndThePinnedEngine() throws {
        for confirmed in [true, false] {
            let config = try effectivePreviewConfig(confirmed: confirmed)
            let checked = try ConfigVet.check(config, allowManualPreview: true)
            let walk = try EngineWalk(checked)
            XCTAssertEqual(walk.lookup("corp.example", "TXT"), confirmed ? "server:dns-tailnet" : "rcode:REFUSED")
            XCTAssertEqual(checked, try ConfigVet.check(checked, allowManualPreview: true))
            XCTAssertThrowsError(try ConfigVet.check(config))
            let engine = try XCTUnwrap(ProviderFixtures.engine())
            XCTAssertNil(ProviderFixtures.engineRefusal(config, engine))
            XCTAssertNil(ProviderFixtures.engineRefusal(checked, engine))
        }
    }

    func testProductionManualRulesUseThePreviewAndRequireWholeGroups() throws {
        for (label, source, manual) in manualPreviewCases() {
            var input = source
            input.setup.prefs.dnsRules = manual
            input.tailnetDNSEnabled = false
            let preview = try Compiler.manualConnectPreview(input, rules: manual)
            let config = try Compiler.compile(input)
            let baseline = try object(config)
            XCTAssertEqual(baseline["dns"] as? NSDictionary,
                           try JSONSerialization.jsonObject(with: Data(preview.dnsSection.string.utf8)) as? NSDictionary, label)
            var expectedRoute = try object(preview.routeSection.string)
            var expectedRules = try XCTUnwrap(expectedRoute["rules"] as? [[String: Any]])
            let guardIndex = try XCTUnwrap(expectedRules.firstIndex { $0["inbound"] as? String == "tun"
                && $0["network"] as? String == "tcp" && $0["port"] as? Int == 53 }, label)
            expectedRules[guardIndex]["inbound"] = ["tun"]
            expectedRoute["rules"] = expectedRules
            XCTAssertEqual(baseline["route"] as? NSDictionary, expectedRoute as NSDictionary, label)
            let checked = try ConfigVet.check(config, tailnetDNSEnabled: false, hasTailnetDNSCopy: false)
            XCTAssertEqual(checked, try ConfigVet.check(checked), label)
            let walk = try EngineWalk(checked)
            let dns = try XCTUnwrap(baseline["dns"] as? [String: Any])
            let servers = try XCTUnwrap(dns["servers"] as? [[String: Any]])
            for (suffix, tunnel, available) in [
                ("wg.example", "home-wg", input.setup.home.wg != nil),
                ("ts.example", "home-ts", input.setup.home.tailscale),
            ] {
                let name = "printer.\(suffix)"
                let answer = walk.lookup(name, "TXT")
                if available {
                    let resolver = try XCTUnwrap(servers.first { answer == "server:" + ($0["tag"] as? String ?? "") }, label)
                    XCTAssertEqual(resolver["server"] as? String, "192.168.178.53", label)
                    XCTAssertEqual(resolver["detour"] as? String, tunnel, label)
                } else {
                    XCTAssertEqual(answer, "rcode:REFUSED", label)
                }
                XCTAssertEqual(walk.dial(RestoreTraffic.otherProgram, name: name, answer: ["192.168.178.70"]),
                               available ? "exit:\(tunnel) 192.168.178.70" : "reject", label)
            }

            var damaged = baseline
            rules(&damaged, "route") { $0.remove(at: guardIndex) }
            XCTAssertThrowsError(try ConfigVet.check(configText(damaged)), label)
        }
    }

    func testProductionVetAcceptsOnlyCompleteTailnetDNSGroups() throws {
        var (input, _) = manualPreviewInput()
        input = try withDefaultTunnel(input)
        input.setup.home.tsControlUrl = "https://control.example"
        input.setup.home.tsDns = try CompilerTests.previewTailnet()
        input.setup.prefs.tailnetDns = false
        let legacy = try Compiler.compile(input)
        XCTAssertNoThrow(try ConfigVet.check(legacy), "Legacy home-ts and dns-tailnet still work")
        input.setup.prefs.tailnetDns = true
        let text = try Compiler.compile(input)
        XCTAssertNotEqual(text, legacy)
        XCTAssertNoThrow(try ConfigVet.check(text), "The extension must accept the production config")
        XCTAssertThrowsError(try ConfigVet.check(text, tailnetDNSEnabled: false, hasTailnetDNSCopy: true))
        XCTAssertThrowsError(try ConfigVet.check(text, tailnetDNSEnabled: true, hasTailnetDNSCopy: false))
        func check(_ config: String) throws -> String {
            try ConfigVet.check(config)
        }
        let checked = try check(text)
        XCTAssertEqual(checked, try check(checked))
        let engine = try XCTUnwrap(ProviderFixtures.engine())
        XCTAssertNil(ProviderFixtures.engineRefusal(checked, engine))

        var config = try object(text)
        var dns = try XCTUnwrap(config["dns"] as? [String: Any])
        var servers = try XCTUnwrap(dns["servers"] as? [[String: Any]])
        let index = try XCTUnwrap(servers.firstIndex { $0["server"] as? String == "192.0.2.53" })
        servers[index]["detour"] = "direct"
        dns["servers"] = servers
        config["dns"] = dns
        XCTAssertThrowsError(try check(configText(config)))

        config = try object(text)
        var route = try XCTUnwrap(config["route"] as? [String: Any])
        var rules = try ruleList(config, "route")
        let resolution = try XCTUnwrap(rules.firstIndex { $0["action"] as? String == "resolve" && $0["domain_suffix"] as? [String] == ["outside.example"] })
        rules.remove(at: resolution)
        route["rules"] = rules
        config["route"] = route
        XCTAssertThrowsError(try check(configText(config)))
    }

    func testEffectivePreviewVetRequiresWholeGroups() throws {
        let text = try effectivePreviewConfig()
        XCTAssertNoThrow(try ConfigVet.check(text, allowManualPreview: true))
        let baseline = try object(text)
        var tested = 0
        for section in ["dns", "route"] {
            let original = try XCTUnwrap(baseline[section] as? [String: Any])
            let rules = try XCTUnwrap(original["rules"] as? [[String: Any]])
            for i in rules.indices {
                let rule = rules[i]
                let json = try configText(rule)
                guard json.contains("\"corp.example\""), !json.contains("manual.example") else { continue }
                tested += 1
                for key in rule.keys.sorted() {
                    for value: Any? in [nil, 42] {
                        var changed = rules
                        changed[i][key] = value
                        var config = baseline
                        var part = original
                        part["rules"] = changed
                        config[section] = part
                        XCTAssertThrowsError(try ConfigVet.check(configText(config), allowManualPreview: true),
                                             "\(section)[\(i)].\(key) = \(String(describing: value))")
                    }
                }
            }
        }
        XCTAssertEqual(tested, 9)

        var config = baseline
        var route = try XCTUnwrap(config["route"] as? [String: Any])
        var rules = try XCTUnwrap(route["rules"] as? [[String: Any]])
        let pin = try XCTUnwrap(rules.firstIndex { $0["outbound"] as? String == "r-exit"
            && (try? configText($0).contains("\"outside.example\"")) == true })
        rules[pin]["outbound"] = "direct"
        route["rules"] = rules
        config["route"] = route
        XCTAssertThrowsError(try ConfigVet.check(configText(config), allowManualPreview: true))

        var dns = try XCTUnwrap(baseline["dns"] as? [String: Any])
        rules = try XCTUnwrap(dns["rules"] as? [[String: Any]])
        let carved = try XCTUnwrap(rules.firstIndex { (try? configText($0).contains("\"magic.corp.example\"")) == true })
        var children = try XCTUnwrap(rules[carved]["rules"] as? [[String: Any]])
        children[1]["domain_suffix"] = ["other.corp.example"]
        rules[carved]["rules"] = children
        dns["rules"] = rules
        config = baseline
        config["dns"] = dns
        XCTAssertThrowsError(try ConfigVet.check(configText(config), allowManualPreview: true))
    }

    /// Without local names, the preview mode is the production check: the same answer for every golden config, and the
    /// same refusal for each one made invalid.
    func testPreviewVetIsProductionVetWithoutLocalNames() throws {
        let dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appending(path: "Fixtures/golden")
        let files = try FileManager.default.contentsOfDirectory(atPath: dir.path).filter { $0.hasSuffix(".json") }.sorted()
        XCTAssertGreaterThanOrEqual(files.count, 30)
        for file in files {
            let text = try String(contentsOf: dir.appending(path: file), encoding: .utf8)
            XCTAssertEqual(try ConfigVet.check(text, allowManualPreview: true), try ConfigVet.check(text), file)
            var broken = try object(text)
            rules(&broken, "route") { $0.removeFirst() }
            XCTAssertThrowsError(try ConfigVet.check(configText(broken)), file)
            XCTAssertThrowsError(try ConfigVet.check(configText(broken), allowManualPreview: true), file)
            var unknown = try object(text)
            edit(&unknown, "dns") { $0["reverse_mapping"] = true }
            XCTAssertThrowsError(try ConfigVet.check(configText(unknown)), file)
            XCTAssertThrowsError(try ConfigVet.check(configText(unknown), allowManualPreview: true), file)
        }
    }

    /// Every rule and resolver the previews add, with any one field taken out or any flag turned false, at its top level
    /// or in its own rules: never accepted, whatever ordinary rule it now looks like.
    func testEveryFieldOfEveryPreviewRuleIsRequired() throws {
        var tried = 0
        for (label, input, rules) in manualPreviewCases() {
            let text = try manualConfig(input, rules)
            let base = try object(text)
            let ordinary = try object(Compiler.compile(input))
            XCTAssertNoThrow(try ConfigVet.check(text, allowManualPreview: true), label)
            for section in ["dns", "route"] {
                let known = Set(try ruleList(ordinary, section).map(canonical))
                for (index, rule) in try ruleList(base, section).enumerated() where !known.contains(try canonical(rule)) {
                    for (change, variant) in variants(rule) {
                        var config = base
                        self.rules(&config, section) { $0[index] = variant }
                        tried += 1
                        XCTAssertThrowsError(try ConfigVet.check(configText(config), allowManualPreview: true),
                                             "\(label): \(section) rule \(index) \(change)")
                    }
                }
            }
            let servers = ((base["dns"] as? [String: Any])?["servers"] as? [[String: Any]]) ?? []
            for (index, server) in servers.enumerated() where (server["tag"] as? String)?.hasPrefix("dns-rule-") == true {
                for (change, variant) in variants(server) {
                    var config = base
                    edit(&config, "dns") { dns in
                        var list = dns["servers"] as? [[String: Any]] ?? []
                        list[index] = variant
                        dns["servers"] = list
                    }
                    tried += 1
                    XCTAssertThrowsError(try ConfigVet.check(configText(config), allowManualPreview: true), "\(label): resolver \(index) \(change)")
                }
            }
        }
        XCTAssertGreaterThan(tried, 300)
    }

    /// The previews' own malformed shapes, from both reviews of the first attempt (E-2a2) and the ways a name's rules
    /// must fit together: each refused.
    func testMalformedManualShapeIsStillRefused() throws {
        let cases = manualPreviewCases()
        let chosen = try XCTUnwrap(cases.first { $0.label == "own tailnet suffix" })
        let (input, entries) = (chosen.input, chosen.rules)
        let base = try object(manualConfig(input, entries))
        XCTAssertNoThrow(try ConfigVet.check(configText(base), allowManualPreview: true))

        func refuses(_ label: String, _ mutate: (inout [String: Any]) throws -> Void) throws {
            var config = base
            try mutate(&config)
            XCTAssertNotEqual(try canonical(config), try canonical(base), "\(label): nothing changed")
            XCTAssertThrowsError(try ConfigVet.check(configText(config), allowManualPreview: true), label)
        }
        /// Changes the first rule of [section] that [matches].
        func refuses(_ section: String, _ label: String, where matches: @escaping ([String: Any]) -> Bool,
                     _ mutate: @escaping (inout [String: Any]) -> Void) throws {
            try refuses(label) { config in
                var found = false
                self.rules(&config, section) { list in
                    guard let index = list.firstIndex(where: matches) else { return }
                    found = true
                    mutate(&list[index])
                }
                XCTAssertTrue(found, label)
            }
        }
        func named(_ name: String) -> ([String: Any]) -> Bool { { ($0["domain_suffix"] as? [String]) == [name] } }
        func named(_ name: String, _ action: String) -> ([String: Any]) -> Bool { { named(name)($0) && $0["action"] as? String == action } }
        let wg = "wg.example"
        let isEvaluate: ([String: Any]) -> Bool = { $0["action"] as? String == "evaluate" }
        let isTerminal: ([String: Any]) -> Bool = { $0["disable_cache"] != nil }
        let isResolve: ([String: Any]) -> Bool = { $0["action"] as? String == "resolve" && $0["inbound"] as? String == "tun" }
        let isStandIn: ([String: Any]) -> Bool = { rule in
            (rule["rules"] as? [[String: Any]])?.contains { $0["ip_accept_any"] != nil } == true
        }
        let isGuard: ([String: Any]) -> Bool = { $0["network"] as? String == "tcp" && $0["port"] as? Int == 53 }
        /// The first rule of a carried name's DNS group.
        let groupStart: ([String: Any]) -> Bool = {
            Set($0.keys) == ["domain_suffix", "query_type", "action", "rcode"] && $0["query_type"] as? [String] == ["HTTPS", "SVCB"]
        }
        let servers = ((base["dns"] as? [String: Any])?["servers"] as? [[String: Any]]) ?? []
        let home = servers.filter { ($0["tag"] as? String)?.hasPrefix("dns-rule-") == true }
        func tag(_ rule: [String: Any]) -> String? { rule["server"] as? String }
        /// The resolver of the other home tunnel.
        func other(_ tag: Any?) -> String {
            let detour = home.first { $0["tag"] as? String == tag as? String }?["detour"] as? String
            return home.first { $0["detour"] as? String != detour }?["tag"] as? String ?? ""
        }
        XCTAssertEqual(Set(home.compactMap { $0["detour"] as? String }), ["home-wg", "home-ts"])
        let resolverOfWG = try XCTUnwrap(try ruleList(base, "dns").first { named(wg)($0) && isEvaluate($0) }.flatMap(tag))

        // First attempt, as tested there.
        try refuses("dns", "disable_optimistic_cache must be a true flag", where: isEvaluate) { $0["disable_optimistic_cache"] = 1 }
        try refuses("dns", "evaluate must use its home resolver", where: isEvaluate) { $0["server"] = "local" }
        try refuses("dns", "respond must match an evaluated reply", where: { $0["action"] as? String == "respond" }) { $0["match_response"] = false }
        try refuses("dns", "DNS rejection needs a name scope", where: { $0["action"] as? String == "reject" && $0["domain_suffix"] != nil }) {
            $0.removeValue(forKey: "domain_suffix")
        }
        try refuses("dns", "disable_cache is a boolean", where: isTerminal) { $0["disable_cache"] = "true" }
        try refuses("dns", "ip_accept_any requires match_response", where: isStandIn) { rule in
            var children = rule["rules"] as? [[String: Any]] ?? []
            children[1].removeValue(forKey: "match_response")
            rule["rules"] = children
        }
        try refuses("route", "strategy must be ipv4_only", where: isResolve) { $0["strategy"] = "prefer_ipv6" }
        try refuses("route", "resolve must skip the optimistic cache", where: isResolve) { $0["disable_optimistic_cache"] = false }
        try refuses("route", "TCP 53 guard cannot target another address", where: isGuard) { $0["ip_cidr"] = ["0.0.0.0/0"] }
        try refuses("route", "no_drop cannot be attached to a logical OR", where: { $0["type"] as? String == "logical" && $0["no_drop"] != nil }) {
            $0["mode"] = "or"
        }
        for section in ["dns", "route"] {
            try refuses(section, "\(section): a nested name predicate must be a logical AND", where: { rule in
                rule["action"] as? String == "reject" && (rule["rules"] as? [[String: Any]])?.contains { $0["type"] as? String == "logical" } == true
            }) { rule in
                var children = rule["rules"] as? [[String: Any]] ?? []
                if let nested = children.firstIndex(where: { $0["type"] as? String == "logical" }) { children[nested]["mode"] = "or" }
                rule["rules"] = children
            }
        }
        // Review 1: a removed safeguard, or a rule moved to the other tunnel's resolver.
        try refuses("route", "resolve cannot drop both safeguards", where: isResolve) {
            $0.removeValue(forKey: "strategy")
            $0.removeValue(forKey: "disable_optimistic_cache")
        }
        try refuses("dns", "terminal rule cannot drop disable_cache", where: isTerminal) { $0.removeValue(forKey: "disable_cache") }
        try refuses("dns", "evaluate and terminal share the route's resolver", where: { named(wg)($0) && isEvaluate($0) }) { $0["server"] = other($0["server"]) }
        try refuses("dns", "terminal shares the evaluate resolver", where: { named(wg)($0) && isTerminal($0) }) { $0["server"] = other($0["server"]) }
        try refuses("route", "route resolve shares the DNS resolver", where: { named(wg)($0) && isResolve($0) }) { $0["server"] = other($0["server"]) }
        try refuses("route", "suffix-only no_drop needs a nonempty scope", where: named(wg, "reject")) { $0["domain_suffix"] = [String]() }
        // Review 2: evidence removed, the terminal resolver turned local.
        try refuses("dns", "a stand-in needs the evaluated answer as evidence", where: isStandIn) { rule in
            rule["rules"] = Array((rule["rules"] as? [[String: Any]] ?? []).prefix(1))
        }
        try refuses("dns", "terminal resolver cannot become local", where: { named(wg)($0) && isTerminal($0) }) {
            $0.removeValue(forKey: "disable_cache")
            $0["server"] = "local"
        }
        try refuses("route", "route resolve cannot become local", where: { named(wg)($0) && isResolve($0) }) {
            $0.removeValue(forKey: "strategy")
            $0.removeValue(forKey: "disable_optimistic_cache")
            $0["server"] = "local"
        }
        // How a name's rules fit together.
        try refuses("respond before its evaluation") { config in
            self.rules(&config, "dns") { list in
                guard let e = list.firstIndex(where: { named(wg)($0) && isEvaluate($0) }) else { return XCTFail("no evaluate") }
                list.swapAt(e, e + 2)
            }
        }
        try refuses("a name's answer taken before its group") { config in
            self.rules(&config, "dns") { list in
                guard let tailnet = list.firstIndex(where: { $0["server"] as? String == "dns-tailnet" }) else { return XCTFail("no tailnet rule") }
                list.insert(["domain_suffix": [wg], "server": "dns-tailnet"], at: tailnet)
            }
        }
        try refuses("a name's connection taken before its group") { config in
            self.rules(&config, "route") { list in
                guard let resolve = list.firstIndex(where: isResolve) else { return XCTFail("no resolve") }
                list.insert(["domain_suffix": [wg], "outbound": "direct"], at: resolve - 1)
            }
        }
        // Before the groups only the shapes the compiler writes there: none of these, which ordinary validation takes,
        // may take a local name's lookups or connections (a parent's, a child's, every app's) before its group does.
        func beforeGroups(_ section: String, _ label: String, _ rule: [String: Any]) throws {
            try refuses(label) { config in
                self.rules(&config, section) { list in
                    let first = section == "dns" ? list.firstIndex(where: groupStart) : list.firstIndex(where: isGuard)
                    guard let first else { return XCTFail("\(label): no group") }
                    list.insert(rule, at: first)
                }
            }
            var plain = base
            rules(&plain, section) { $0.append(rule) }
            XCTAssertNoThrow(try ConfigVet.check(configText(plain), allowManualPreview: true), "\(label): after the groups it is ordinary")
        }
        let addresses = ["A", "AAAA"]
        try beforeGroups("dns", "a parent's stand-in before the groups",
                         ["domain_suffix": ["example"], "query_type": addresses, "server": "fake", "rewrite_ttl": 1])
        try beforeGroups("dns", "a child's stand-in before the groups",
                         ["domain_suffix": ["deep.\(wg)"], "query_type": addresses, "server": "fake", "rewrite_ttl": 1])
        try beforeGroups("dns", "a second tailnet rule taking a parent", ["domain_suffix": ["example"], "server": "dns-tailnet"])
        try beforeGroups("route", "every app sent direct before the groups", ["process_path_regex": ["."], "outbound": "direct"])
        try beforeGroups("route", "every app's stand-ins sent direct before the groups",
                         ["process_path_regex": ["."], "ip_cidr": ["198.18.0.0/15"], "outbound": "direct"])
        try beforeGroups("route", "a parent sent direct for one app before the groups",
                         ["process_path_regex": ["^/client$"], "domain_suffix": ["example"], "outbound": "direct"])
        try refuses("an ordinary rule naming a home resolver") { config in
            self.rules(&config, "dns") { $0.append(["query_type": ["TXT"], "server": resolverOfWG]) }
        }
        try refuses("a group split by an ordinary rule") { config in
            self.rules(&config, "dns") { list in
                guard let second = list.lastIndex(where: groupStart)
                else { return XCTFail("no group") }
                list.insert(["query_type": ["PTR"], "server": "local"], at: second)
            }
        }
        try refuses("two groups out of order") { config in
            self.rules(&config, "dns") { list in
                guard let first = list.firstIndex(where: groupStart)
                else { return XCTFail("no group") }
                let group = Array(list[first..<(first + 6)])
                list.removeSubrange(first..<(first + 6))
                list.insert(contentsOf: group, at: first + 6)
            }
        }
        try refuses("dns", "a group's HTTPS answer is part of it", where: { named(wg)($0) && $0["rcode"] as? String == "NOERROR" }) {
            $0["rcode"] = "REFUSED"
        }
        try refuses("a carried name keeps its final refusal") { config in
            self.rules(&config, "route") { list in list.removeAll { named(wg, "reject")($0) } }
        }
        try refuses("route", "a carried name stays in the resolver's tunnel", where: { $0["outbound"] as? String == "home-wg" && $0["type"] != nil }) {
            $0["outbound"] = "home-ts"
        }
        try refuses("route", "a carried name never goes direct", where: { $0["outbound"] as? String == "home-wg" && $0["type"] != nil }) {
            $0["outbound"] = "direct"
        }
        try refuses("the guard comes with the names") { config in self.rules(&config, "route") { $0.removeAll(where: isGuard) } }
        try refuses("the guard comes before DNS is taken") { config in
            self.rules(&config, "route") { list in
                guard let g = list.firstIndex(where: isGuard) else { return XCTFail("no guard") }
                list.swapAt(g, g + 1)
            }
        }
        try refuses("the trusted names keep their refusal") { config in
            self.rules(&config, "route") { list in
                list.removeAll { rule in
                    (rule["rules"] as? [[String: Any]])?.contains { child in
                        (child["rules"] as? [[String: Any]])?.contains { $0["domain_suffix"] as? [String] == ["tail.wg.example"] && $0["invert"] == nil } == true
                    } == true
                }
            }
        }
        try refuses("the scope names every local name") { config in
            self.rules(&config, "dns") { list in
                guard let i = list.firstIndex(where: { rule in
                    rule["action"] as? String == "reject" && (rule["rules"] as? [[String: Any]])?.contains { $0["process_path_regex"] != nil } == true
                }) else { return XCTFail("no process scope") }
                var children = list[i]["rules"] as? [[String: Any]] ?? []
                var scope = children[0]
                var parts = scope["rules"] as? [[String: Any]] ?? []
                parts[0]["domain_suffix"] = Array((parts[0]["domain_suffix"] as? [String] ?? []).dropFirst())
                scope["rules"] = parts
                children[0] = scope
                list[i]["rules"] = children
            }
        }
        try refuses("the scope trusts only the tailnet's own names") { config in
            self.rules(&config, "route") { list in
                for i in list.indices {
                    guard var children = list[i]["rules"] as? [[String: Any]] else { continue }
                    for c in children.indices {
                        guard var parts = children[c]["rules"] as? [[String: Any]], parts.count == 2,
                              parts[1]["domain_suffix"] as? [String] == ["tail.wg.example"] else { continue }
                        parts[1]["domain_suffix"] = ["wg.example"]
                        children[c]["rules"] = parts
                    }
                    list[i]["rules"] = children
                }
            }
        }
        // Review E-2a3: the guard before every DNS interception, with the UDP one right after the other.
        try refuses("the guard comes before every DNS interception") { config in
            self.rules(&config, "route") { list in
                guard let g = list.firstIndex(where: isGuard) else { return XCTFail("no guard") }
                list.insert(["protocol": "dns", "action": "hijack-dns"], at: g)
            }
        }
        try refuses("the UDP interception follows") { config in
            self.rules(&config, "route") { list in
                guard let g = list.firstIndex(where: isGuard) else { return XCTFail("no guard") }
                XCTAssertEqual(list[g + 2]["network"] as? String, "udp")
                list.remove(at: g + 2)
            }
        }
        // Review E-2a3: trusted names only as the compiler takes a tailnet suffix (two labels at least, not a country's
        // public suffix, not ts.net itself).
        for suffix in ["wg", "co.uk"] {
            try refuses("trusted names as \(suffix)") { config in replacing("tail.wg.example", with: suffix, in: &config) }
        }
        // With Tailscale off the suffix is refused (NXDOMAIN): ts.net itself is never one.
        let away = try XCTUnwrap(cases.first { $0.label == "own tailnet suffix, Tailscale off" })
        let awayBase = try object(manualConfig(away.input, away.rules))
        XCTAssertNoThrow(try ConfigVet.check(configText(awayBase), allowManualPreview: true))
        for suffix in ["wg", "co.uk", "ts.net"] {
            var config = awayBase
            replacing("tail.wg.example", with: suffix, in: &config)
            XCTAssertNotEqual(try canonical(config), try canonical(awayBase), suffix)
            XCTAssertThrowsError(try ConfigVet.check(configText(config), allowManualPreview: true), "Tailscale off, trusted names as \(suffix)")
        }
        try refuses("one ownerless refusal") { config in
            self.rules(&config, "route") { list in
                guard let i = list.firstIndex(where: { rule in
                    rule["inbound"] == nil && (rule["rules"] as? [[String: Any]])?.contains { $0["network"] != nil } == true && rule["no_drop"] != nil
                }) else { return XCTFail("no ownerless refusal") }
                list.insert(list[i], at: i)
            }
        // Review E-2a3: with a blocked app, the local names' ownerless refusal is there; without one, it isn't.
        let isOwnerless: ([String: Any]) -> Bool = { rule in
            rule["no_drop"] != nil && (rule["rules"] as? [[String: Any]])?.contains { $0["network"] != nil } == true
        }
        try refuses("the ownerless refusal comes with a blocked app") { config in
            self.rules(&config, "route") { list in
                XCTAssertEqual(list.filter(isOwnerless).count, 1)
                list.removeAll(where: isOwnerless)
            }
        }
        let plainCase = try XCTUnwrap(cases.first { $0.label == "WireGuard true, Tailscale false" })
        let plain = try object(manualConfig(plainCase.input, plainCase.rules))
        var unblocked = plain
        rules(&unblocked, "route") { list in
            XCTAssertFalse(list.contains(where: isOwnerless))
            // The blocked website's refusal carries the scope; the ownerless refusal goes right after it, as the compiler
            // writes it with a blocked app.
            guard let site = list.lastIndex(where: { rule in
                rule["no_drop"] != nil && (rule["rules"] as? [[String: Any]]).map { $0.count >= 3 && $0[1]["domain"] != nil } == true
            }), let scope = (list[site]["rules"] as? [[String: Any]])?[2] else { return XCTFail("no blocked website") }
            list.insert(["type": "logical", "mode": "and", "action": "reject", "no_drop": true,
                         "rules": [["inbound": "tun"], scope, ["network": ["tcp", "udp"]], ["process_path_regex": ["."], "invert": true]]],
                        at: site + 1)
        }
        XCTAssertThrowsError(try ConfigVet.check(configText(unblocked), allowManualPreview: true), "an ownerless refusal with no blocked app")
        }
        func resolver(_ change: @escaping (inout [String: Any]) -> Void) -> (inout [String: Any]) throws -> Void {
            { config in
                self.edit(&config, "dns") { dns in
                    var list = dns["servers"] as? [[String: Any]] ?? []
                    guard let i = list.firstIndex(where: { $0["tag"] as? String == resolverOfWG }) else { return XCTFail("no resolver") }
                    change(&list[i])
                    dns["servers"] = list
                }
            }
        }
        try refuses("a home resolver takes no port", resolver { $0["server_port"] = 53 })
        try refuses("a home resolver stays in its tunnel", resolver { $0["detour"] = "home-ts" })
        try refuses("a home resolver never goes direct", resolver { $0["detour"] = "direct" })
        try refuses("a home resolver is an address", resolver { $0["server"] = "resolver.example" })
        // Review E-2a3: a home resolver is an address a local-name rule may store (`DnsRules.server`).
        for address in ["127.0.0.1", "0.0.0.0", "224.0.0.53", "255.255.255.255", "100.100.100.100"] {
            try refuses("a home resolver at \(address)", resolver { $0["server"] = address })
        }
        try refuses("no spare home resolver") { config in
            self.edit(&config, "dns") { dns in
                var list = dns["servers"] as? [[String: Any]] ?? []
                list.append(["type": "udp", "tag": "dns-rule-9", "server": "192.168.178.53", "detour": "home-wg"])
                dns["servers"] = list
            }
        }
        try refuses("a home resolver keeps its entry's tag") { config in
            let renamed = "dns-rule-x"
            try resolver { $0["tag"] = renamed }(&config)
            for section in ["dns", "route"] {
                self.rules(&config, section) { list in
                    for i in list.indices where list[i]["server"] as? String == resolverOfWG { list[i]["server"] = renamed }
                }
            }
        }
    }

    /// [config]'s DNS and routing sections with every string [old] (at any depth) replaced by [new].
    private func replacing(_ old: String, with new: String, in config: inout [String: Any]) {
        func swap(_ v: Any) -> Any {
            if let s = v as? String { return s == old ? new : s }
            if let a = v as? [Any] { return a.map(swap) }
            if let o = v as? [String: Any] { return o.mapValues(swap) }
            return v
        }
        for section in ["dns", "route"] { config[section] = config[section].map(swap) }
    }

    /// A local name that is the tailnet's suffix: the tailnet's rule names it before the groups (the one rule there that may),
    /// and only in the compiler's shape, with the trusted names' refusal in routing.
    func testTailnetSuffixAsLocalNameKeepsItsExactShape() throws {
        let chosen = try XCTUnwrap(manualPreviewCases().first { $0.label == "local name is the tailnet suffix" })
        let base = try object(manualConfig(chosen.input, chosen.rules))
        XCTAssertNoThrow(try ConfigVet.check(configText(base), allowManualPreview: true))
        let suffix = "tail.wg.example"
        let isTailnet: ([String: Any]) -> Bool = { $0["server"] as? String == "dns-tailnet" && $0["domain_suffix"] as? [String] == [suffix] }
        func refuses(_ label: String, _ section: String, _ change: (inout [[String: Any]]) -> Void) throws {
            var config = base
            rules(&config, section, change)
            XCTAssertNotEqual(try canonical(config), try canonical(base), label)
            XCTAssertThrowsError(try ConfigVet.check(configText(config), allowManualPreview: true), label)
        }
        try refuses("without the trusted names' refusal", "route") { list in
            list.removeAll { rule in
                rule["no_drop"] != nil && (rule["rules"] as? [[String: Any]]).map { $0.count == 2 && $0[1]["type"] != nil } == true
            }
        }
        try refuses("the tailnet's rule naming another local name", "dns") { list in
            guard let i = list.firstIndex(where: isTailnet) else { return XCTFail("no tailnet rule") }
            list[i]["domain_suffix"] = [suffix, "wg.example"]
        }
        try refuses("a second rule naming the suffix before the groups", "dns") { list in
            guard let i = list.firstIndex(where: isTailnet) else { return XCTFail("no tailnet rule") }
            list.insert(["domain_suffix": [suffix], "action": "predefined", "rcode": "NXDOMAIN"], at: i + 1)
        }
    }

    /// The extension can't see the compiler or the stored rules: its copies of their rules stay the same.
    func testPreviewVetMirrorsTheCompilersRules() {
        XCTAssertEqual(ConfigVet.tailnetReverse, Compiler.tailnetReverse)
        let suffixes = ["tail.wg.example", "home.arpa", "a.ts.net", "x.in-addr.arpa", "wg", "ts.net", "co.uk", "com.br", "ac.jp",
                        "example.co.uk", "Tail.example", "tail.example.", ".tail.example", "a..b", "-a.b", "a-.b", "a_b.c", "1.2",
                        String(repeating: "a", count: 63) + ".b", String(repeating: "a", count: 64) + ".b", " a.b", "co.ukx", "xco.uk"]
        for s in suffixes { XCTAssertEqual(ConfigVet.tailnetSuffix(s), Compiler.tsSuffix(s) == s, s) }
        let servers = ["192.168.178.53", "10.0.0.1", "1.1.1.1", "0.1.2.3", "127.0.0.1", "126.255.255.255", "128.0.0.1", "223.255.255.255",
                       "224.0.0.1", "239.255.255.255", "240.0.0.1", "255.255.255.254", "255.255.255.255", "100.100.100.100",
                       "100.100.100.101", "01.2.3.4", "1.2.3", "1.2.3.4.5", "1.2.3.256", " 1.2.3.4", "1.2.3.4 ", "", "a.b.c.d", "1.2.3.+4"]
        for s in servers { XCTAssertEqual(ConfigVet.localNameServer(s), DnsRules.server(s) == s, s) }
    }

    func testProtectionPreviewsStayOutsidePreviewVet() throws {
        let (input, entries) = manualPreviewInput()
        let preview = try Compiler.manualProtectionPreview(input, rules: entries, mode: .staleFallback)
        let legacy = try Compiler.staleFallback(input.setup, selfPattern: input.selfPattern, apps: input.apps)
        XCTAssertTrue(ConfigVet.isFallback(try ConfigVet.check(legacy), blocks: true))
        var config = try object(legacy)
        config["dns"] = try JSONSerialization.jsonObject(with: Data(preview.dnsSection.string.utf8))
        config["route"] = try JSONSerialization.jsonObject(with: Data(preview.routeSection.string.utf8))
        XCTAssertThrowsError(try ConfigVet.check(configText(config)))
        XCTAssertThrowsError(try ConfigVet.check(configText(config), allowManualPreview: true))
    }

    /// Which of the previews' optional shapes [config] holds, read from its rules.
    private func previewShapes(_ config: [String: Any]) throws -> Set<String> {
        var out: Set<String> = []
        func children(_ rule: [String: Any]) -> [[String: Any]] { rule["rules"] as? [[String: Any]] ?? [] }
        for rule in try ruleList(config, "dns") {
            if rule["action"] as? String == "evaluate" { out.insert("evaluate") }
            if children(rule).contains(where: { $0["ip_accept_any"] != nil }) { out.insert("stand-in") }
            if Set(rule.keys) == ["domain_suffix", "action"] { out.insert("no tunnel") }
        }
        for rule in try ruleList(config, "route") {
            if Set(rule.keys) == ["process_path_regex", "ip_cidr", "outbound"] { out.insert("blocked app's LAN") }
            if rule["auth_user"] != nil { out.insert("probe") }
        }
        for rule in try ruleList(config, "route") where rule["type"] != nil {
            let own = children(rule)
            if rule["outbound"] as? String == "home-ts" { out.insert("Tailscale pin") }
            guard rule["no_drop"] != nil else { continue }
            if own.contains(where: { $0["process_path_regex"] != nil && $0["invert"] == nil }) { out.insert("process scope") }
            if own.contains(where: { $0["network"] != nil }) { out.insert("ownerless") }
            if own.count == 2, children(own[1]).last.map({ $0["invert"] == nil }) == true { out.insert("trusted") }
        }
        return out
    }

    private func manualPreviewInput(wireGuard: Bool = true, tailscale: Bool = true) -> (Compiler.Input, [DnsRule]) {
        let peer = WgPeer(name: "Home", privateKey: Data(repeating: 1, count: 32).base64EncodedString(),
                          address: ["192.168.178.1/24"], publicKey: Data(repeating: 2, count: 32).base64EncodedString(),
                          endpoint: "192.0.2.1:51820", allowedIps: ["192.168.178.0/24"])
        var setup = Setup(routes: [], defaultRoute: DIRECT,
                          home: Home(tailscale: tailscale, subnets: ["192.168.178.0/24"], wg: wireGuard ? peer : nil))
        setup.sites = ["blocked.example": BLOCK]
        let input = Compiler.Input(setup: setup, links: [:], apps: [:], selfPattern: "^/Applications/unbraid[.]app/")
        let rules = [
            DnsRule(names: "wg.example", server: "192.168.178.53", via: .wireGuard),
            DnsRule(names: "ts.example", server: "192.168.178.53", via: .tailscale),
            DnsRule(names: "child.blocked.example", server: "192.168.178.53", via: .wireGuard),
        ]
        return (input, rules)
    }

    /// The compiled config with the connect preview's DNS and routing sections.
    private func manualConfig(_ input: Compiler.Input, _ rules: [DnsRule]) throws -> String {
        let preview = try Compiler.manualConnectPreview(input, rules: rules)
        var config = try object(Compiler.compile(input))
        config["dns"] = try JSONSerialization.jsonObject(with: Data(preview.dnsSection.string.utf8))
        config["route"] = try JSONSerialization.jsonObject(with: Data(preview.routeSection.string.utf8))
        return try configText(config)
    }

    /// The compiled config with the DNS preview's section and the ordinary routing.
    private func dnsOnlyConfig(_ input: Compiler.Input, _ rules: [DnsRule]) throws -> String {
        var config = try object(Compiler.compile(input))
        config["dns"] = try JSONSerialization.jsonObject(with: Data(Compiler.manualDNSPreview(input, rules: rules).section.string.utf8))
        return try configText(config)
    }

    private func object(_ text: String) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
    }

    private func ruleList(_ config: [String: Any], _ section: String) throws -> [[String: Any]] {
        try XCTUnwrap((config[section] as? [String: Any])?["rules"] as? [[String: Any]])
    }

    private func canonical(_ value: Any) throws -> String {
        String(decoding: try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]), as: UTF8.self)
    }

    /// [item] with one field taken out, or one flag turned false: at its top level and in its own rules, two deep.
    private func variants(_ item: [String: Any]) -> [(String, [String: Any])] {
        var out: [(String, [String: Any])] = []
        for key in item.keys.sorted() {
            var without = item
            without.removeValue(forKey: key)
            out.append(("without \(key)", without))
            if let flag = item[key] as? NSNumber, CFGetTypeID(flag) == CFBooleanGetTypeID(), flag.boolValue {
                var off = item
                off[key] = false
                out.append(("\(key) false", off))
            }
            if key == "rules", let children = item[key] as? [[String: Any]] {
                for (i, child) in children.enumerated() {
                    for (change, variant) in variants(child) {
                        var list = children
                        list[i] = variant
                        var changed = item
                        changed[key] = list
                        out.append(("rules[\(i)] \(change)", changed))
                    }
                }
            }
        }
        return out
    }

    private func configText(_ config: [String: Any]) throws -> String {
        String(decoding: try JSONSerialization.data(withJSONObject: config), as: UTF8.self)
    }

    func testTailscaleOutputStaysPrivateForEntireProducerLifetime() throws {
        let unaffected = try ConfigVet.check(Fixture.text("golden/openvpn.json"))
        let directWithTailnet = try ConfigVet.check(Fixture.text("golden/direct-default.json"))
        XCTAssertTrue(EngineOutput.protects(directWithTailnet))
        var config = try golden("tailscale-exit")
        var endpoints = try XCTUnwrap(config["endpoints"] as? [[String: Any]])
        let index = try XCTUnwrap(endpoints.firstIndex { $0["type"] as? String == "tailscale" })
        let first = EngineOutput()
        let independent = EngineOutput()
        let delayed = {
            first.trace("old-observed-admin-canary")
        }
        XCTAssertEqual(try first.prepare(unaffected), unaffected)
        XCTAssertTrue(first.rawTextAllowed)
        let engine = try ProviderFixtures.engine()
        var engineChecks = 0
        for name in ["a", "direct", "synthetic-privacy-canary", "unbraid"] {
            endpoints[index]["hostname"] = name
            config["endpoints"] = endpoints
            let bytes = try JSONSerialization.data(withJSONObject: config)
            let stored = try ConfigVet.check(String(decoding: bytes, as: UTF8.self))
            let run = try first.prepare(stored)
            XCTAssertFalse(first.rawTextAllowed)
            let actual = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(run.utf8)) as? [String: Any])
            let log = try XCTUnwrap(actual["log"] as? [String: Any])
            let disabled = try XCTUnwrap(log["disabled"] as? NSNumber)
            XCTAssertEqual(CFGetTypeID(disabled), CFBooleanGetTypeID())
            XCTAssertTrue(disabled.boolValue)
            var expected = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(stored.utf8)) as? [String: Any])
            expected["log"] = ["disabled": true]
            XCTAssertTrue((actual as NSDictionary).isEqual(expected as NSDictionary), "Only the log sink should change")
            XCTAssertThrowsError(try ConfigVet.check(run))
            XCTAssertEqual(EngineOutput.failure("could not start \(name)", protect: !first.rawTextAllowed, category: .start),
                           "The tunnel couldn't start. Try again.")
            if let engine {
                XCTAssertNil(ProviderFixtures.engineRefusal(run, engine))
                engineChecks += 1
            }

            // A cold server cannot replay an older server's text, and a restored Tailscale config is private again.
            let restarted = EngineOutput()
            XCTAssertTrue(restarted.rawTextAllowed)
            _ = try restarted.prepare(stored)
            XCTAssertFalse(restarted.rawTextAllowed)
        }
        if engine != nil {
            XCTAssertEqual(engineChecks, 4)
            print("Checked \(engineChecks) private runtime configurations with the engine")
        }
        // Losing the initial reply, then removing Tailscale from that server, cannot reopen any old callback.
        let resetRun = try first.prepare(unaffected)
        XCTAssertNotEqual(resetRun, unaffected)
        XCTAssertNil(delayed())
        XCTAssertEqual(EngineOutput.failure("old-observed-admin-canary", protect: !first.rawTextAllowed, category: .reload),
                       "The tunnel couldn't apply the change.")
        XCTAssertEqual(try independent.prepare(unaffected), unaffected)
        XCTAssertTrue(independent.rawTextAllowed)
        XCTAssertEqual(independent.trace("ordinary local trace"), "ordinary local trace")
        let unstarted = EngineOutput()
        unstarted.restrict(for: directWithTailnet)
        XCTAssertNil(unstarted.trace("failed-before-start-canary"))
        XCTAssertEqual(EngineOutput.failure("test failure", protect: !independent.rawTextAllowed, category: .start), "test failure")

        let uncertain = EngineOutput()
        XCTAssertThrowsError(try uncertain.prepare("unreadable"))
        XCTAssertFalse(uncertain.rawTextAllowed)
    }

    func testTailscaleOutputProtectionCoversEngineKeyCasingAndMalformedLists() {
        for protected in [
            #"{"ENDPOINTS":[{"TyPe":"TailScale"}]}"#,
            #"{"OUTBOUNDS":[{"type":"TAILSCALE"}]}"#,
            #"{"endpoints":null}"#,
            #"{"endpoints":["wireguard"]}"#,
            #"{"endpoints":[{"type":42}]}"#,
            #"{"endpoints":[{"type":"wireguard","Type":"tailscale"}]}"#,
            "unreadable",
        ] {
            XCTAssertTrue(EngineOutput.protects(protected), protected)
        }
        for independent in [
            #"{"endpoints":[],"outbounds":[]}"#,
            #"{"ENDPOINTS":[{"TyPe":"WireGuard"}]}"#,
        ] {
            XCTAssertFalse(EngineOutput.protects(independent), independent)
        }
    }

    func testTailscaleNativeBoundaryPreservesGuidanceAndCacheClassification() throws {
        let config = try ConfigVet.check(Fixture.text("golden/tailscale-exit.json"))
        let producer = EngineOutput()
        let appText = "Open unbraid and connect once to update the saved connection."
        let address = "native-private-canary"
        let native = NSError(domain: "synthetic.engine", code: 72, userInfo: [
            NSLocalizedDescriptionKey: "initialize cache-file: \(FakePool.damagedCache): \(address)",
        ])
        var classified: Bool?
        var ran = false
        XCTAssertThrowsError(try producer.runConfiguration(config, .reload, cacheRefused: { classified = $0 }) { runtime in
            ran = true
            XCTAssertFalse(producer.rawTextAllowed)
            let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(runtime.utf8)) as? [String: Any])
            XCTAssertEqual((json["log"] as? [String: Bool])?["disabled"], true)
            throw native
        }) { error in
            XCTAssertEqual(error.localizedDescription, "The tunnel couldn't apply the change.")
            XCTAssertEqual((error as NSError).code, 72)
            XCTAssertNil((error as NSError).userInfo[NSUnderlyingErrorKey])
        }
        XCTAssertTrue(ran)
        XCTAssertEqual(classified, true)

        // The same Swift error type is safe or private depending on which side of the native call threw it.
        func attempt(preflight: () throws -> Void, start: () throws -> Void) throws {
            try preflight()
            try producer.native(.start, start)
        }
        XCTAssertThrowsError(try attempt(preflight: { throw Fail(appText) }, start: { XCTFail("Start must not run") })) {
            XCTAssertEqual(Redact.clean($0.localizedDescription), appText)
        }
        XCTAssertThrowsError(try attempt(preflight: {}, start: { throw Fail(address) })) {
            XCTAssertEqual(Redact.clean($0.localizedDescription), "The tunnel couldn't start. Try again.")
        }
        XCTAssertThrowsError(try EngineOutput().native(.start) { throw native }) {
            XCTAssertEqual(($0 as NSError).domain, "synthetic.engine")
            XCTAssertEqual(($0 as NSError).code, 72)
        }
    }

    func testDirectDefaultSplitGoldenRefusesOwnerlessConnectionsAndPassesVet() throws {
        let text = Fixture.text("golden/direct-default.json")
        XCTAssertNoThrow(try ConfigVet.check(text))
        let config = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
        let route = try XCTUnwrap(config["route"] as? [String: Any])
        XCTAssertEqual(route["final"] as? String, "direct")
        let rules = try XCTUnwrap(route["rules"] as? [[String: Any]])
        let ownerless = try XCTUnwrap(rules.first { $0["type"] as? String == "logical" })
        XCTAssertEqual(ownerless["action"] as? String, "reject")
        XCTAssertEqual(ownerless["mode"] as? String, "and")
    }

    private func goldens() throws -> [(String, String)] {
        let dir = try XCTUnwrap(Bundle(for: Fixture.self).resourceURL).appending(path: "Fixtures/golden")
        let names = try FileManager.default.contentsOfDirectory(atPath: dir.path).filter { $0.hasSuffix(".json") }.sorted()
        XCTAssertFalse(names.isEmpty)
        return names.map { ($0, Fixture.text("golden/\($0)")) }
    }

    private func example() throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: Data(Fixture.text("golden/example.json").utf8)) as? [String: Any])
    }

    private func refused(_ change: (inout [String: Any]) -> Void) throws -> Bool {
        var c = try example()
        change(&c)
        let text = String(decoding: try JSONSerialization.data(withJSONObject: c), as: UTF8.self)
        return (try? ConfigVet.check(text)) == nil
    }

    private func edit(_ c: inout [String: Any], _ section: String, _ f: (inout [String: Any]) -> Void) {
        var o = c[section] as? [String: Any] ?? [:]
        f(&o)
        c[section] = o
    }

    /// An OpenVPN tunnel's pushed resolver is named after the tunnel, not a route, so routes sharing it share one.
    /// Junk packets before a WireGuard handshake: a count the engine takes, 0 to 16, never anything else.
    func testJunkCountIsOneTheEngineTakes() throws {
        let text = Fixture.text("golden/wireguard-junk.json")
        XCTAssertNoThrow(try ConfigVet.check(text))
        func with(_ value: Any) throws -> Bool {
            var c = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
            var e = try XCTUnwrap(c["endpoints"] as? [[String: Any]])
            for i in e.indices where e[i]["type"] as? String == "wireguard" { e[i]["junk"] = value }
            c["endpoints"] = e
            return (try? ConfigVet.check(String(decoding: try JSONSerialization.data(withJSONObject: c), as: UTF8.self))) != nil
        }
        XCTAssertTrue(try with(0)); XCTAssertTrue(try with(16))
        for bad in [-1, 17, 1000] as [Any] + ["5", true, 2.5] { XCTAssertFalse(try with(bad), "\(bad)") }
    }

    /// Via: a WireGuard endpoint may go through another WireGuard endpoint that goes straight out, and through nothing else.
    func testAViaIsOnlyAnEndpointGoingThroughAnotherWireGuardEndpoint() throws {
        func vet(_ golden: String, _ change: (inout [[String: Any]]) -> Void) throws -> Bool {
            var c = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(Fixture.text("golden/\(golden).json").utf8)) as? [String: Any])
            var e = c["endpoints"] as? [[String: Any]] ?? []
            change(&e)
            c["endpoints"] = e
            return (try? ConfigVet.check(String(decoding: try JSONSerialization.data(withJSONObject: c), as: UTF8.self))) != nil
        }
        func set(_ e: inout [[String: Any]], _ tag: String, _ f: (inout [String: Any]) -> Void) {
            for i in e.indices where e[i]["tag"] as? String == tag { f(&e[i]) }
        }
        XCTAssertTrue(try vet("via") { e in XCTAssertEqual(e.first { $0["tag"] as? String == "r-us" }?["detour"] as? String, "r-it") })
        // Not itself, not a loop, not a tunnel that has a detour of its own (so a tunnel is inside one other at most).
        XCTAssertFalse(try vet("via") { e in set(&e, "r-us") { $0["detour"] = "r-us" } })
        XCTAssertFalse(try vet("via") { e in set(&e, "r-it") { $0["detour"] = "r-us" } })
        XCTAssertFalse(try vet("via") { e in set(&e, "r-nl") { $0["detour"] = "r-us" } })
        // Only to a tunnel that is there, and to a WireGuard one.
        XCTAssertFalse(try vet("via") { e in set(&e, "r-us") { $0["detour"] = "r-nowhere" } })
        XCTAssertFalse(try vet("via") { e in set(&e, "r-us") { $0["detour"] = "direct" } })
        XCTAssertFalse(try vet("via") { e in set(&e, "r-us") { $0["detour"] = 5 } })
        // Behind another tunnel, a peer is a plain address.
        XCTAssertFalse(try vet("via") { e in set(&e, "r-us") { $0["peers"] = [["address": "us.example.net", "port": 51820, "public_key": "x", "allowed_ips": ["0.0.0.0/0"]]] } })
        // Another kind of endpoint is no way through, and takes none.
        XCTAssertFalse(try vet("home-wireguard-and-exit") { e in
            let ts = e.first { $0["type"] as? String == "tailscale" }?["tag"] as? String ?? "none"
            set(&e, "home-wg") { $0["detour"] = ts }
        })
        // Disguise and Via are never combined: the disguised tunnel (inside V2Ray) is no entry.
        XCTAssertFalse(try vet("ivpn-disguise") { e in set(&e, "r-nl") { $0["detour"] = "r-iv" } })
        XCTAssertTrue(try vet("ivpn-disguise") { _ in })
        // The provider's own multi-hop is a plain tunnel to another address.
        XCTAssertTrue(try vet("native-multihop") { _ in })
    }

    /// IVPN's V2Ray hop: accepted as a WireGuard endpoint's detour in the shape the compiler writes, and as nothing else.
    func testV2RayHopIsOnlyAWireGuardDetour() throws {
        let text = Fixture.text("golden/ivpn-disguise.json")
        XCTAssertNoThrow(try ConfigVet.check(text))
        func vet(_ change: (inout [String: Any]) -> Void) throws -> Bool {
            var c = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
            change(&c)
            return (try? ConfigVet.check(String(decoding: try JSONSerialization.data(withJSONObject: c), as: UTF8.self))) != nil
        }
        func hop(_ c: inout [String: Any], _ f: (inout [String: Any]) -> Void) {
            var o = c["outbounds"] as? [[String: Any]] ?? []
            for i in o.indices where o[i]["type"] as? String == "vmess" { f(&o[i]) }
            c["outbounds"] = o
        }
        func rules(_ c: inout [String: Any], _ f: (inout [[String: Any]]) -> Void) {
            var route = c["route"] as? [String: Any] ?? [:]
            var r = route["rules"] as? [[String: Any]] ?? []
            f(&r)
            route["rules"] = r
            c["route"] = route
        }
        XCTAssertTrue(try vet { _ in })
        // Never an exit: not a rule's outbound, not the final route, not a resolver's detour.
        XCTAssertFalse(try vet { c in rules(&c) { $0.append(["outbound": "v2-r-iv", "ip_cidr": ["1.2.3.4/32"]]) } })
        XCTAssertFalse(try vet { c in rules(&c) { r in for i in r.indices where r[i]["outbound"] as? String == "r-iv" { r[i]["outbound"] = "v2-r-iv" } } })
        XCTAssertFalse(try vet { c in var route = c["route"] as? [String: Any] ?? [:]; route["final"] = "v2-r-iv"; c["route"] = route })
        XCTAssertFalse(try vet { c in
            var dns = c["dns"] as? [String: Any] ?? [:]
            var servers = dns["servers"] as? [[String: Any]] ?? []
            for i in servers.indices where servers[i]["detour"] != nil { servers[i]["detour"] = "v2-r-iv" }
            dns["servers"] = servers; c["dns"] = dns
        })
        // Every hop is one endpoint's detour, and a detour is a hop.
        XCTAssertFalse(try vet { c in
            var e = c["endpoints"] as? [[String: Any]] ?? []
            for i in e.indices { e[i]["detour"] = nil }
            c["endpoints"] = e
        })
        XCTAssertFalse(try vet { c in
            var e = c["endpoints"] as? [[String: Any]] ?? []
            for i in e.indices where e[i]["type"] as? String == "wireguard" && e[i]["detour"] == nil { e[i]["detour"] = "direct"; break }
            c["endpoints"] = e
        })
        // A hop's server is on the internet, never this Mac or a local network.
        for local in ["127.0.0.1", "192.168.1.1", "10.0.0.1", "100.64.0.1", "198.18.0.5", "0.0.0.0"] {
            XCTAssertFalse(try vet { c in hop(&c) { $0["server"] = local } }, local)
        }
        // Behind a hop, a peer is a plain address, never a name looked up on the network's own resolver.
        XCTAssertFalse(try vet { c in
            var e = c["endpoints"] as? [[String: Any]] ?? []
            for i in e.indices where e[i]["detour"] != nil {
                var peers = e[i]["peers"] as? [[String: Any]] ?? []
                for j in peers.indices { peers[j]["address"] = "nl1.wg.ivpn.net" }
                e[i]["peers"] = peers
            }
            c["endpoints"] = e
        })
        // A hop is as the compiler writes it.
        XCTAssertFalse(try vet { c in hop(&c) { $0["server"] = "relay.example" } })
        XCTAssertFalse(try vet { c in hop(&c) { $0["server"] = "127.0.0.1" ; $0["server_port"] = 0 } })
        XCTAssertFalse(try vet { c in hop(&c) { $0["uuid"] = "not-an-id" } })
        XCTAssertFalse(try vet { c in hop(&c) { $0["security"] = "aes-128-gcm" } })
        XCTAssertFalse(try vet { c in hop(&c) { $0["tls"] = ["enabled": true] } })
        XCTAssertFalse(try vet { c in hop(&c) { $0["detour"] = "direct" } })
        XCTAssertFalse(try vet { c in hop(&c) { $0["transport"] = ["type": "ws", "path": "/"] } })
        XCTAssertFalse(try vet { c in hop(&c) { var t = $0["transport"] as? [String: Any] ?? [:]; t["path"] = "/etc/passwd"; $0["transport"] = t } })
        XCTAssertFalse(try vet { c in hop(&c) { var t = $0["transport"] as? [String: Any] ?? [:]; t["headers"] = ["X-Other": "1"]; $0["transport"] = t } })
        // And the path allowance is for that hop only: an HTTP transport's "/" is no way to name a file elsewhere.
        XCTAssertFalse(try vet { c in
            var o = c["outbounds"] as? [[String: Any]] ?? []
            o.append(["type": "direct", "tag": "d2", "path": "/"])
            c["outbounds"] = o
        })
    }

    /// Mullvad's Shadowsocks hop, written by hand in the shape the A0 spike proved (a UDP outbound named for the one
    /// WireGuard endpoint that detours through it, whose peer is loopback): accepted, and refused in every other shape.
    func testShadowsocksHopIsOnlyAWireGuardDetour() throws {
        let hopTag = "ss-r-iv"
        func vet(_ change: (inout [String: Any]) -> Void = { _ in }) throws -> Bool {
            var c = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(Fixture.text("golden/ivpn-disguise.json").utf8)) as? [String: Any])
            var o = c["outbounds"] as? [[String: Any]] ?? []
            o.removeAll { $0["type"] as? String == "vmess" }
            o.append(["type": "shadowsocks", "tag": hopTag, "server": "149.22.83.102", "server_port": 8388, "method": "aes-256-gcm",
                      "password": "test-password", "network": "udp"])
            c["outbounds"] = o
            var e = c["endpoints"] as? [[String: Any]] ?? []
            for i in e.indices where e[i]["tag"] as? String == "r-iv" {
                e[i]["detour"] = hopTag
                e[i]["peers"] = [["address": "127.0.0.1", "port": 51820, "public_key": "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=",
                                  "allowed_ips": ["0.0.0.0/0"], "persistent_keepalive_interval": 25]]
            }
            c["endpoints"] = e
            change(&c)
            return (try? ConfigVet.check(String(decoding: try JSONSerialization.data(withJSONObject: c), as: UTF8.self))) != nil
        }
        func hop(_ c: inout [String: Any], _ f: (inout [String: Any]) -> Void) {
            var o = c["outbounds"] as? [[String: Any]] ?? []
            for i in o.indices where o[i]["tag"] as? String == hopTag { f(&o[i]) }
            c["outbounds"] = o
        }
        func endpoint(_ c: inout [String: Any], _ tag: String, _ f: (inout [String: Any]) -> Void) {
            var e = c["endpoints"] as? [[String: Any]] ?? []
            for i in e.indices where e[i]["tag"] as? String == tag { f(&e[i]) }
            c["endpoints"] = e
        }
        func rules(_ c: inout [String: Any], _ f: (inout [[String: Any]]) -> Void) {
            var route = c["route"] as? [String: Any] ?? [:]
            var r = route["rules"] as? [[String: Any]] ?? []
            f(&r)
            route["rules"] = r
            c["route"] = route
        }
        XCTAssertTrue(try vet())
        for method in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"] {
            XCTAssertTrue(try vet { c in hop(&c) { $0["method"] = method } }, method)
        }
        // UDP only: a hop that is TCP, both, or silent about it (the engine's default is both) is refused.
        for network in ["tcp", "udp,tcp", "UDP", ""] { XCTAssertFalse(try vet { c in hop(&c) { $0["network"] = network } }, network) }
        XCTAssertFalse(try vet { c in hop(&c) { $0["network"] = nil } })
        XCTAssertFalse(try vet { c in hop(&c) { $0["network"] = ["udp"] } })
        // No plugin (it would run a program), and nothing the schema doesn't know.
        XCTAssertFalse(try vet { c in hop(&c) { $0["plugin"] = "obfs-local" } })
        XCTAssertFalse(try vet { c in hop(&c) { $0["plugin_opts"] = "obfs=http" } })
        XCTAssertFalse(try vet { c in hop(&c) { $0["detour"] = "direct" } })
        XCTAssertFalse(try vet { c in hop(&c) { $0["udp_over_tcp"] = true } })
        // The server is a public IPv4 on a real port, the cipher an AEAD one, the password there.
        for local in ["127.0.0.1", "192.168.1.1", "10.0.0.1", "100.64.0.1", "198.18.0.5", "0.0.0.0", "relay.example", "2001:db8::1", "149.022.83.102", "192.0.0.8", "192.0.2.5", "198.51.100.5", "203.0.113.5"] {
            XCTAssertFalse(try vet { c in hop(&c) { $0["server"] = local } }, local)
        }
        for port: Any in [0, 65536, "8388", true, 8388.5] { XCTAssertFalse(try vet { c in hop(&c) { $0["server_port"] = port } }, "\(port)") }
        for method in ["aes-256-cfb", "none", "2022-blake3-aes-256-gcm", ""] { XCTAssertFalse(try vet { c in hop(&c) { $0["method"] = method } }, method) }
        XCTAssertFalse(try vet { c in hop(&c) { $0["password"] = "" } })
        XCTAssertFalse(try vet { c in hop(&c) { $0["password"] = nil } })
        // Named for its owner: a tag that is not ss-r-... is no hop, but a server, and a server has no `network`.
        XCTAssertFalse(try vet { c in
            hop(&c) { $0["tag"] = "ss-other" }
            endpoint(&c, "r-iv") { $0["detour"] = "ss-other" }
        })
        // The wrong owner: the endpoint that uses it is another one.
        XCTAssertFalse(try vet { c in
            endpoint(&c, "r-iv") { $0["detour"] = nil; $0["peers"] = [["address": "10.9.54.135", "port": 15351, "public_key": "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=", "allowed_ips": ["0.0.0.0/0"]]] }
            endpoint(&c, "r-nl") { $0["detour"] = hopTag; $0["peers"] = [["address": "127.0.0.1", "port": 51820, "public_key": "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=", "allowed_ips": ["0.0.0.0/0"]]] }
        })
        // Missing (no endpoint uses it) or doubled (two do).
        XCTAssertFalse(try vet { c in endpoint(&c, "r-iv") { $0["detour"] = nil } })
        XCTAssertFalse(try vet { c in endpoint(&c, "r-nl") { $0["detour"] = hopTag; $0["peers"] = [["address": "127.0.0.1", "port": 51820, "public_key": "x", "allowed_ips": ["0.0.0.0/0"]]] } })
        // A second hop nobody uses.
        XCTAssertFalse(try vet { c in
            var o = c["outbounds"] as? [[String: Any]] ?? []
            o.append(["type": "shadowsocks", "tag": "ss-r-nl", "server": "149.22.83.103", "server_port": 8388, "method": "aes-256-gcm", "password": "p", "network": "udp"])
            c["outbounds"] = o
        })
        // Never an exit: not a rule's outbound, not the final route, not a resolver's detour.
        XCTAssertFalse(try vet { c in rules(&c) { $0.append(["outbound": hopTag, "ip_cidr": ["1.2.3.4/32"]]) } })
        XCTAssertFalse(try vet { c in rules(&c) { r in for i in r.indices where r[i]["outbound"] as? String == "r-iv" { r[i]["outbound"] = hopTag } } })
        XCTAssertFalse(try vet { c in var route = c["route"] as? [String: Any] ?? [:]; route["final"] = hopTag; c["route"] = route })
        XCTAssertFalse(try vet { c in
            var dns = c["dns"] as? [String: Any] ?? [:]
            var servers = dns["servers"] as? [[String: Any]] ?? []
            for i in servers.indices where servers[i]["detour"] != nil { servers[i]["detour"] = hopTag }
            dns["servers"] = servers; c["dns"] = dns
        })
        // The peer behind it is this Mac's loopback on a real port, nothing else (a name or a public address is no relay).
        for address in ["10.9.54.135", "149.22.83.102", "127.0.0.2", "localhost", "relay.example"] {
            XCTAssertFalse(try vet { c in endpoint(&c, "r-iv") { var p = $0["peers"] as? [[String: Any]] ?? []; p[0]["address"] = address; $0["peers"] = p } }, address)
        }
        for port: Any in [0, 65536, "51820", true] {
            XCTAssertFalse(try vet { c in endpoint(&c, "r-iv") { var p = $0["peers"] as? [[String: Any]] ?? []; p[0]["port"] = port; $0["peers"] = p } }, "\(port)")
        }
        XCTAssertFalse(try vet { c in endpoint(&c, "r-iv") { var p = $0["peers"] as? [[String: Any]] ?? []; p[0]["port"] = nil; $0["peers"] = p } })
        // Not a Via, and not combined with one: the entry's tunnel is no way into a hop, nor is the hop one for a Via.
        XCTAssertFalse(try vet { c in endpoint(&c, "r-nl") { $0["detour"] = "r-iv" } })
        XCTAssertFalse(try vet { c in endpoint(&c, "r-iv") { $0["detour"] = "r-us" } })
        // An imported server's own outbound keeps its schema: no `network`, and its plugin checks stay.
        XCTAssertFalse(try vet { c in
            var o = c["outbounds"] as? [[String: Any]] ?? []
            o.append(["type": "shadowsocks", "tag": "r-imp", "server": "ss.example.net", "server_port": 8388, "method": "aes-256-gcm", "password": "p", "network": "udp"])
            c["outbounds"] = o
        })
        XCTAssertFalse(try vet { c in
            var o = c["outbounds"] as? [[String: Any]] ?? []
            o.append(["type": "shadowsocks", "tag": "r-imp", "server": "ss.example.net", "server_port": 8388, "method": "aes-256-gcm", "password": "p", "plugin": "obfs-local", "plugin_opts": "cert=/etc/x"])
            c["outbounds"] = o
        })
        XCTAssertTrue(try vet { c in
            var o = c["outbounds"] as? [[String: Any]] ?? []
            o.append(["type": "shadowsocks", "tag": "r-imp", "server": "ss.example.net", "server_port": 8388, "method": "chacha20-ietf-poly1305", "password": "p", "plugin": "obfs-local", "plugin_opts": "obfs=http;obfs-host=example.com", "network": "tcp"])
            c["outbounds"] = o
        })
        // Both kinds of hop on one endpoint, or one kind of hop standing in for the other, is refused.
        XCTAssertFalse(try vet { c in
            var o = c["outbounds"] as? [[String: Any]] ?? []
            o.append(["type": "vmess", "tag": "v2-r-iv", "server": "149.22.83.102", "server_port": 80, "uuid": "27de860d-5601-412d-8b71-baa048a94b98",
                      "security": "none", "alter_id": 0, "transport": ["type": "http", "method": "GET", "path": "/", "host": ["www.inet-telecom.com"], "headers": ["Pragma": "no-cache"]]])
            c["outbounds"] = o
        })
    }

    func testProtectionServerShapesAndReferences() throws {
        var config = try example()
        var dns = try XCTUnwrap(config["dns"] as? [String: Any])
        var servers = try XCTUnwrap(dns["servers"] as? [[String: Any]])
        servers.append(["type": "https", "tag": "filter-test", "server": "9.9.9.9", "server_port": 443,
                        "path": "/dns-query", "tls": ["enabled": true, "server_name": "dns.quad9.net"]])
        dns["servers"] = servers; config["dns"] = dns
        func check(_ value: [String: Any]) throws { _ = try ConfigVet.check(String(decoding: JSONSerialization.data(withJSONObject: value), as: UTF8.self)) }
        XCTAssertNoThrow(try check(config))
        servers[servers.count - 1]["domain_resolver"] = "missing"
        dns["servers"] = servers; config["dns"] = dns
        XCTAssertThrowsError(try check(config))
        servers[servers.count - 1].removeValue(forKey: "domain_resolver")
        servers[servers.count - 1]["tls"] = ["enabled": true, "server_name": "dns.quad9.net", "insecure": true]
        dns["servers"] = servers; config["dns"] = dns
        XCTAssertThrowsError(try check(config))
        // Its TLS switch is a true, not a number that Foundation would read as one.
        for enabled: Any in [1, 1.0] {
            servers[servers.count - 1]["tls"] = ["enabled": enabled, "server_name": "dns.quad9.net"]
            dns["servers"] = servers; config["dns"] = dns
            XCTAssertThrowsError(try check(config), "\(enabled)")
        }
        servers[servers.count - 1]["tls"] = ["enabled": true, "server_name": "dns.quad9.net"]
        dns["servers"] = servers; config["dns"] = dns
        XCTAssertNoThrow(try check(config))
    }

    func testSharedOpenVpnResolverTagIsAccepted() throws {
        let config = try golden("openvpn")
        let dns = try XCTUnwrap(config["dns"] as? [String: Any])
        let servers = try XCTUnwrap(dns["servers"] as? [[String: Any]])
        let resolver = try XCTUnwrap(servers.first { $0["type"] as? String == "openvpn" })
        XCTAssertEqual(resolver["tag"] as? String, "dns-ovpn-\(resolver["endpoint"] as? String ?? "")")
        let data = try JSONSerialization.data(withJSONObject: config)
        XCTAssertNoThrow(try ConfigVet.check(String(decoding: data, as: UTF8.self)))
    }

    func testTailscaleLoginRulesAreAccepted() throws {
        var config = try golden("tailscale-exit")
        var route = try XCTUnwrap(config["route"] as? [String: Any])
        var rules = try XCTUnwrap(route["rules"] as? [[String: Any]])
        rules.append(["domain_suffix": ["tailscale.com", "tailscale.io"], "outbound": "direct",
                      "process_path_regex": ["^/Applications/test.app/"]])
        rules.append(["domain": ["hs.example.com"], "outbound": "direct"])
        route["rules"] = rules; config["route"] = route
        let text = String(decoding: try JSONSerialization.data(withJSONObject: config), as: UTF8.self)
        XCTAssertNoThrow(try ConfigVet.check(text))
    }

    func testEveryCompiledShapePassesAndCheckingTwiceChangesNothing() throws {
        // Direct-only, paused (blocking only), probe, OpenVPN, Tailscale, Shadowsocks, custom WireGuard: all of them.
        for (name, config) in try goldens() {
            let checked = try ConfigVet.check(config)
            // The sealed copy is the checked one: its revision must be the one the app was given.
            XCTAssertEqual(try ConfigVet.check(checked), checked, name)
        }
    }

    func testFakeBlocksRotateAndLegacyConfigsAreRewritten() throws {
        var legacy = try golden("example")
        var dns = try XCTUnwrap(legacy["dns"] as? [String: Any])
        var servers = try XCTUnwrap(dns["servers"] as? [[String: Any]])
        let index = try XCTUnwrap(servers.firstIndex { $0["type"] as? String == "fakeip" })
        servers[index]["inet4_range"] = "198.18.0.0/15"
        dns["servers"] = servers
        legacy["dns"] = dns
        var route = try XCTUnwrap(legacy["route"] as? [String: Any])
        route["rules"] = (route["rules"] as? [[String: Any]] ?? []).filter { $0["no_drop"] == nil }
        legacy["route"] = route
        let old = try ConfigVet.check(String(decoding: JSONSerialization.data(withJSONObject: legacy), as: UTF8.self))
        var block = 0
        for _ in 0..<16 {
            let rewritten = try ConfigVet.fakeBlock(old, block)
            let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(rewritten.utf8)) as? [String: Any])
            let dns = try XCTUnwrap(json["dns"] as? [String: Any])
            let servers = try XCTUnwrap(dns["servers"] as? [[String: Any]])
            XCTAssertEqual(servers.first { $0["type"] as? String == "fakeip" }?["inet4_range"] as? String, ConfigVet.fakeRanges[block])
            XCTAssertNoThrow(try ConfigVet.check(rewritten))
            XCTAssertEqual(try ConfigVet.fakeBlock(rewritten, block), rewritten)
            block = ConfigVet.nextFakeBlock(block)
        }
        XCTAssertEqual(block, 0)
        XCTAssertThrowsError(try ConfigVet.fakeBlock(old, 8))
    }

    func testFakeBlockRequiresItsExactGuard() throws {
        var config = try golden("example")
        rules(&config, "route") { rules in
            let index = rules.firstIndex { $0["no_drop"] != nil }!
            rules[index]["ip_cidr"] = Array(ConfigVet.fakeRanges.dropLast())
        }
        XCTAssertFalse(passes(config))
        var missing = try golden("example")
        rules(&missing, "route") { $0.removeAll { $0["no_drop"] != nil } }
        XCTAssertFalse(passes(missing))
        for range in ["198.18.0.0/16", "198.18.1.0/18", "198.20.0.0/18"] {
            XCTAssertFalse(passes(try item("example", "dns.servers", "fakeip") { $0["inet4_range"] = range }))
        }
    }

    func testNoDropRefusalsSurviveFakeBlockRotation() throws {
        var config = try golden("example")
        let refusals: [[String: Any]] = [
            ["process_path_regex": ["^/Applications/test.app/"], "action": "reject", "no_drop": true],
            ["action": "reject", "no_drop": true],
            ["ip_cidr": ["0.0.0.0/32", "::/128"], "action": "reject", "no_drop": true],
        ]
        rules(&config, "route") { $0.append(contentsOf: refusals) }
        let text = String(decoding: try JSONSerialization.data(withJSONObject: config), as: UTF8.self)
        let checked = try ConfigVet.check(text)
        let rotated = try ConfigVet.fakeBlock(checked, 1)
        let result = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(rotated.utf8)) as? [String: Any])
        let route = try XCTUnwrap(result["route"] as? [String: Any])
        let resultRules = try XCTUnwrap(route["rules"] as? [[String: Any]])
        for refusal in refusals { XCTAssertTrue(resultRules.contains { $0 as NSDictionary == refusal as NSDictionary }) }
        let unspecified: [String: Any] = ["ip_cidr": ["0.0.0.0/32", "::/128"], "action": "reject", "no_drop": true]
        XCTAssertTrue(resultRules.contains { $0 as NSDictionary == unspecified as NSDictionary })
        XCTAssertEqual(resultRules.filter { $0 as NSDictionary == unspecified as NSDictionary }.count,
                       ((config["route"] as? [String: Any])?["rules"] as? [[String: Any]] ?? []).filter { $0 as NSDictionary == unspecified as NSDictionary }.count)
        for bad: [String: Any] in [
            ["action": "reject", "no_drop": false],
            ["action": "reject", "no_drop": true, "port": 53],
            ["action": "resolve", "server": "local", "no_drop": true],
        ] {
            var invalid = config
            rules(&invalid, "route") { $0.append(bad) }
            XCTAssertFalse(passes(invalid))
        }
    }

    func testOnlyTheExactUnspecifiedAddressRefusalIsAccepted() throws {
        var config = try golden("example")
        let refusal: [String: Any] = ["ip_cidr": ["0.0.0.0/32", "::/128"], "action": "reject", "no_drop": true]
        rules(&config, "route") { $0.append(refusal) }
        XCTAssertTrue(passes(config))
        for ranges in [["0.0.0.0/32", "::1/128"], ["0.0.0.0/32", "::/128", "1.1.1.1/32"], ["0.0.0.0/32", "0.0.0.0/32"]] {
            var invalid = config
            rules(&invalid, "route") { $0[$0.count - 1]["ip_cidr"] = ranges }
            XCTAssertFalse(passes(invalid))
        }
    }

    func testOpenVPNFallbackMustBeIPv4() throws {
        XCTAssertTrue(passes(try item("openvpn", "dns.servers", "openvpn") { $0["fallback_server"] = "9.9.9.9" }))
        for bad: Any in ["example.com", "::1", "1.2.3.999", "01.2.3.4", true] {
            XCTAssertFalse(passes(try item("openvpn", "dns.servers", "openvpn") { $0["fallback_server"] = bad }))
        }
    }

    func testAnEmptyOrHeadlessConfigIsRefused() throws {
        for text in ["{}", #"{"inbounds":[{"type":"tun","tag":"tun"}]}"#, #"{"route":{"final":"direct"},"outbounds":[{"type":"direct","tag":"direct"}]}"#] {
            XCTAssertThrowsError(try ConfigVet.check(text), text)
        }
    }

    func testExactlyOneTun() throws {
        XCTAssertTrue(try refused { $0["inbounds"] = [] })
        XCTAssertTrue(try refused { $0["inbounds"] = nil })
        XCTAssertTrue(try refused { c in
            let tun = (c["inbounds"] as! [[String: Any]])[0]
            c["inbounds"] = [tun, tun]
        })
        XCTAssertFalse(try refused { _ in })
    }

    func testTheFinalRouteMustNameAnExit() throws {
        XCTAssertTrue(try refused { edit(&$0, "route") { $0["final"] = nil } })
        XCTAssertTrue(try refused { edit(&$0, "route") { $0["final"] = "" } })
        XCTAssertTrue(try refused { edit(&$0, "route") { $0["final"] = "attacker" } })
        XCTAssertTrue(try refused { edit(&$0, "route") { $0["final"] = 1 } })
        // Endpoints count as exits too.
        XCTAssertFalse(try refused { edit(&$0, "route") { $0["final"] = "home-ts" } })
        XCTAssertFalse(try refused { edit(&$0, "route") { $0["final"] = "direct" } })
    }

    func testExitTagsArePresentAndUnique() throws {
        XCTAssertTrue(try refused { c in
            var o = c["outbounds"] as! [[String: Any]]
            o.append(["type": "direct", "tag": "direct"])
            c["outbounds"] = o
        })
        XCTAssertTrue(try refused { c in
            var o = c["outbounds"] as! [[String: Any]]
            o.append(["type": "direct"])
            c["outbounds"] = o
        })
    }

    func testResolversAndEveryNameForThemMustExist() throws {
        XCTAssertTrue(try refused { edit(&$0, "dns") { $0["servers"] = [] } })
        XCTAssertTrue(try refused { $0["dns"] = nil })
        XCTAssertTrue(try refused { edit(&$0, "dns") { $0["final"] = nil } })
        XCTAssertTrue(try refused { edit(&$0, "dns") { $0["final"] = "attacker" } })
        XCTAssertTrue(try refused { edit(&$0, "dns") { d in
            var s = d["servers"] as! [[String: Any]]
            s.append(["type": "local", "tag": "local"])
            d["servers"] = s
        } })
        // A resolver that leaves through an exit that doesn't exist.
        XCTAssertTrue(try refused { edit(&$0, "dns") { d in
            var s = d["servers"] as! [[String: Any]]
            s.append(["type": "udp", "tag": "x", "server": "10.0.0.1", "detour": "attacker"])
            d["servers"] = s
        } })
        XCTAssertTrue(try refused { edit(&$0, "dns") { d in
            var s = d["servers"] as! [[String: Any]]
            s.append(["type": "tailscale", "tag": "x", "endpoint": "nowhere"])
            d["servers"] = s
        } })
        // Rules, logical ones included, and the route's own lookups.
        XCTAssertTrue(try refused { edit(&$0, "dns") { d in
            d["rules"] = (d["rules"] as! [[String: Any]]) + [["domain_suffix": ["x"], "server": "attacker"]]
        } })
        XCTAssertTrue(try refused { edit(&$0, "dns") { d in
            d["rules"] = (d["rules"] as! [[String: Any]]) + [["type": "logical", "mode": "or", "rules": [["domain_suffix": ["x"], "server": "attacker"]]]]
        } })
        XCTAssertTrue(try refused { edit(&$0, "dns") { $0["rules"] = "x" } })
        XCTAssertTrue(try refused { edit(&$0, "route") { $0["default_domain_resolver"] = "attacker" } })
        XCTAssertTrue(try refused { edit(&$0, "route") { r in
            r["rules"] = (r["rules"] as! [[String: Any]]) + [["action": "resolve", "server": "attacker"]]
        } })
        // A resolver's own "server" is its address, not a name.
        XCTAssertFalse(try refused { edit(&$0, "dns") { d in
            var s = d["servers"] as! [[String: Any]]
            s.append(["type": "udp", "tag": "x", "server": "10.0.0.1", "detour": "direct"])
            d["servers"] = s
        } })
        // Rules that name no resolver (a refusal) are fine.
        XCTAssertFalse(try refused { edit(&$0, "dns") { d in
            var rules = d["rules"] as! [[String: Any]]
            rules.insert(["domain_suffix": ["x"], "action": "predefined", "rcode": "REFUSED"], at: 1)
            d["rules"] = rules
        } })
    }

    func testEachUsersEngineKeepsTailscaleInItsOwnFolder() throws {
        func tailscale(_ json: String) throws -> [[String: Any]] {
            let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
            return root.filter { ["endpoints", "outbounds"].contains($0.key.lowercased()) }.flatMap { ($0.value as? [[String: Any]]) ?? [] }
                .filter { ($0.first { $0.key.lowercased() == "type" }?.value as? String)?.lowercased() == "tailscale" }
        }
        var seen = 0
        for (name, golden) in try goldens() {
            let checked = try ConfigVet.check(golden)
            let owned = try ConfigVet.owned(checked, by: 501)
            let before = try tailscale(checked), after = try tailscale(owned)
            XCTAssertEqual(before.count, after.count, name)
            for ts in after { XCTAssertEqual(ts["state_directory"] as? String, "tailscale-501", name) }
            seen += after.count
            // Nothing else changes: put the folder back and it is the checked config again.
            var back = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(owned.utf8)) as? [String: Any])
            for section in ["endpoints", "outbounds"] {
                back[section] = (back[section] as? [[String: Any]])?.map { o in
                    var o = o
                    if (o["type"] as? String) == "tailscale" { o["state_directory"] = "tailscale" }
                    return o
                }
            }
            let text = String(decoding: try JSONSerialization.data(withJSONObject: back, options: [.withoutEscapingSlashes, .sortedKeys]), as: UTF8.self)
            XCTAssertEqual(text, checked, name)
            if before.isEmpty { XCTAssertEqual(owned, checked, name) }
        }
        XCTAssertGreaterThan(seen, 0)
        // Names in any case, the engine's way of reading them; one without a folder gets one (the engine's default is shared).
        let odd = #"{"Endpoints":[{"Type":"Tailscale","tag":"ts","State_Directory":"tailscale"},{"type":"tailscale","tag":"ts2"}],"outbounds":[{"type":"direct","tag":"direct"}]}"#
        let owned = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(ConfigVet.owned(odd, by: 0).utf8)) as? [String: Any])
        let eps = try XCTUnwrap(owned["Endpoints"] as? [[String: Any]])
        XCTAssertEqual(eps[0]["state_directory"] as? String, "tailscale-0")
        XCTAssertNil(eps[0]["State_Directory"])
        XCTAssertEqual(eps[1]["state_directory"] as? String, "tailscale-0")
        XCTAssertNil((owned["outbounds"] as? [[String: Any]])?.first?["state_directory"])
        XCTAssertThrowsError(try ConfigVet.owned("not json", by: 501))
    }

    /// What runs when a change and its rollback both fail: the tunnel stays, nothing leaves but unbraid itself and
    /// what the rules before it send direct; every other connection is refused and every other lookup too. The extension
    /// must accept that shape.
    func testADenyAllConfigurationPasses() throws {
        var c = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(Fixture.text("golden/paused.json").utf8)) as? [String: Any])
        edit(&c, "route") { r in r["rules"] = (r["rules"] as? [Any] ?? []) + [["action": "reject"]] }
        edit(&c, "dns") { d in d["rules"] = (d["rules"] as? [Any] ?? []) + [["action": "predefined", "rcode": "REFUSED"]] }
        let text = String(decoding: try JSONSerialization.data(withJSONObject: c), as: UTF8.self)
        XCTAssertNoThrow(try ConfigVet.check(text))
    }

    func testBlockedRouteRefusalShapesPassWithoutRelaxingInboundGuards() throws {
        var c = try example()
        edit(&c, "route") { r in r["rules"] = (r["rules"] as? [Any] ?? []) + [["process_path_regex": ["^/app$"], "action": "reject"], ["action": "reject"]] }
        edit(&c, "dns") { d in d["rules"] = (d["rules"] as? [Any] ?? []) + [["process_path_regex": ["^/app$"], "action": "predefined", "rcode": "REFUSED"], ["action": "predefined", "rcode": "REFUSED"]] }
        func text(_ c: [String: Any]) throws -> String { String(decoding: try JSONSerialization.data(withJSONObject: c), as: UTF8.self) }
        XCTAssertNoThrow(try ConfigVet.check(text(c)))
        edit(&c, "route") { r in
            var rules = r["rules"] as? [[String: Any]] ?? []
            rules.insert(["action": "reject"], at: 0)
            r["rules"] = rules
        }
        XCTAssertThrowsError(try ConfigVet.check(text(c)))
    }

    /// One sealed Tailscale state per user: a second node would overwrite the first one's.
    func testAtMostOneTailscaleNode() throws {
        let name = try XCTUnwrap(try goldens().first { $0.1.contains("\"tailscale\"") && $0.1.contains("\"endpoints\"") }?.0)
        var c = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(Fixture.text("golden/\(name)").utf8)) as? [String: Any])
        var endpoints = try XCTUnwrap(c["endpoints"] as? [[String: Any]])
        var ts = try XCTUnwrap(endpoints.first { $0["type"] as? String == "tailscale" })
        XCTAssertNoThrow(try ConfigVet.check(String(decoding: try JSONSerialization.data(withJSONObject: c), as: UTF8.self)))
        ts["tag"] = "second-ts"
        endpoints.append(ts)
        c["endpoints"] = endpoints
        XCTAssertThrowsError(try ConfigVet.check(String(decoding: try JSONSerialization.data(withJSONObject: c), as: UTF8.self)))
    }

    // MARK: Only what the compiler writes

    private func golden(_ name: String) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: Data(Fixture.text("golden/\(name).json").utf8)) as? [String: Any])
    }

    private func passes(_ c: [String: Any]) -> Bool {
        guard let data = try? JSONSerialization.data(withJSONObject: c) else { return false }
        return (try? ConfigVet.check(String(decoding: data, as: UTF8.self))) != nil
    }

    /// [golden] with [change] made to the first item of [type] in [section] ("inbounds", "endpoints", "outbounds" or
    /// "dns.servers").
    private func item(_ name: String, _ section: String, _ type: String, _ change: (inout [String: Any]) -> Void) throws -> [String: Any] {
        var c = try golden(name)
        let path = section.split(separator: ".").map(String.init)
        var parent = path.count == 2 ? c[path[0]] as? [String: Any] ?? [:] : c
        var list = try XCTUnwrap(parent[path.last!] as? [[String: Any]], "\(name) \(section)")
        let i = try XCTUnwrap(list.firstIndex { $0["type"] as? String == type }, "\(name) has no \(type)")
        change(&list[i])
        parent[path.last!] = list
        if path.count == 2 { c[path[0]] = parent } else { c = parent }
        return c
    }

    private func rules(_ c: inout [String: Any], _ section: String, _ f: (inout [[String: Any]]) -> Void) {
        edit(&c, section) { s in
            var r = s["rules"] as? [[String: Any]] ?? []
            f(&r)
            s["rules"] = r
        }
    }

    /// The engine has a way in for devices of the tailnet. It opens on a call of its own, made in one place in the
    /// extension; the app, the widgets and the shared code never call the engine for it.
    func testOnlyTheExtensionOpensTheWayIn() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        var read = 0
        for folder in ["App", "Shared", "Tunnel", "Widgets"] {
            let files = try XCTUnwrap(FileManager.default.enumerator(at: root.appending(path: folder), includingPropertiesForKeys: nil))
            for case let file as URL in files where file.pathExtension == "swift" {
                read += 1
                let text = try String(contentsOf: file, encoding: .utf8)
                XCTAssertEqual(text.contains("openTailnetInbound("), file.lastPathComponent == "PacketTunnelProvider.swift", file.lastPathComponent)
                if folder != "Tunnel" { XCTAssertFalse(text.contains("TailnetInbound"), file.lastPathComponent) }
            }
        }
        XCTAssertGreaterThan(read, 50)
    }

    /// Every field the engine takes but the compiler never writes, risky or not, is refused wherever it
    /// appears; the same item without it passes.
    func testEveryFieldTheCompilerNeverWritesIsRefused() throws {
        let cases: [(golden: String, section: String, type: String, field: String, value: Any)] = [
            ("example", "endpoints", "tailscale", "inbound", true),
            ("example", "endpoints", "tailscale", "relay_server_port", 40000),
            ("example", "endpoints", "tailscale", "relay_server_static_endpoints", ["0.0.0.0:40000"]),
            // The compiler writes it on a tailscale endpoint of its own (`testTheEngineOffersItselfAsAnExitNodeOnlyAsTheCompilerWritesIt`); with an exit node in use it is still refused.
            ("tailscale-exit", "endpoints", "tailscale", "advertise_exit_node", true),
            ("example", "endpoints", "tailscale", "advertise_routes", ["0.0.0.0/0"]),
            ("example", "endpoints", "tailscale", "advertise_tags", ["tag:x"]),
            ("example", "endpoints", "tailscale", "ssh_server", true),
            ("example", "endpoints", "tailscale", "system_interface", true),
            ("example", "endpoints", "tailscale", "system_interface_name", "utun9"),
            ("example", "endpoints", "tailscale", "udp_timeout", "5m"),
            ("example", "endpoints", "tailscale", "detour", "direct"),
            ("example", "endpoints", "wireguard", "system", true),
            ("example", "endpoints", "wireguard", "name", "utun9"),
            ("example", "endpoints", "wireguard", "listen_port", 51820),
            ("example", "endpoints", "wireguard", "detour", "direct"),
            ("openvpn", "endpoints", "openvpn-client", "system", true),
            ("openvpn", "endpoints", "openvpn-client", "detour", "direct"),
            ("openvpn", "endpoints", "openvpn-client", "bind_interface", "en0"),
            ("probe", "inbounds", "mixed", "set_system_proxy", true),
            ("probe", "inbounds", "mixed", "tls", ["enabled": true]),
            ("probe", "inbounds", "mixed", "detour", "probe"),
            ("example", "inbounds", "tun", "platform", ["http_proxy": ["enabled": true]]),
            ("example", "inbounds", "tun", "include_uid", [0]),
            ("example", "outbounds", "direct", "bind_interface", "en0"),
            ("example", "outbounds", "direct", "detour", "direct"),
            ("shadowsocks-plugin", "outbounds", "shadowsocks", "udp_over_tcp", true),
            ("shadowsocks-plugin", "outbounds", "shadowsocks", "multiplex", ["enabled": true]),
            ("example", "dns.servers", "local", "detour", "direct"),
            ("example", "dns.servers", "udp", "client_subnet", "1.2.3.0/24"),
        ]
        for c in cases {
            XCTAssertTrue(passes(try item(c.golden, c.section, c.type) { _ in }), "\(c.golden) as it is")
            XCTAssertFalse(passes(try item(c.golden, c.section, c.type) { $0[c.field] = c.value }), "\(c.type).\(c.field)")
            // Names in any case, as the engine reads them.
            XCTAssertFalse(passes(try item(c.golden, c.section, c.type) { $0[c.field.uppercased()] = c.value }), "\(c.type).\(c.field)")
        }
        // Nested objects too.
        XCTAssertFalse(passes(try item("example", "endpoints", "wireguard") { e in
            var peers = e["peers"] as! [[String: Any]]
            peers[0]["reserved"] = [1, 2, 3]
            e["peers"] = peers
        }))
        XCTAssertFalse(passes(try item("openvpn", "endpoints", "openvpn-client") { e in
            var tls = e["tls"] as! [String: Any]
            tls["certificate_path"] = "/etc/x"
            e["tls"] = tls
        }))
        XCTAssertFalse(passes(try item("openvpn", "endpoints", "openvpn-client") { e in
            var tls = e["tls"] as! [String: Any]
            tls["utls"] = ["enabled": true]
            e["tls"] = tls
        }))
        XCTAssertFalse(passes(try item("probe", "inbounds", "mixed") { e in
            var users = e["users"] as! [[String: Any]]
            users[0]["uuid"] = "x"
            e["users"] = users
        }))
        func nested(_ key: String, _ change: (inout [String: Any]) -> Void) throws -> [String: Any] {
            try item("openvpn", "endpoints", "openvpn-client") { e in
                if var list = e[key] as? [[String: Any]] {
                    change(&list[0])
                    e[key] = list
                } else {
                    var o = e[key] as? [String: Any] ?? [:]
                    change(&o)
                    e[key] = o
                }
            }
        }
        let openvpn = try golden("openvpn")
        XCTAssertTrue(passes(openvpn))
        // The OpenVPN golden must hold each of these, or the checks below prove nothing.
        let ovpn = try XCTUnwrap((openvpn["endpoints"] as? [[String: Any]])?.first { $0["type"] as? String == "openvpn-client" && $0["servers"] != nil })
        XCTAssertNotNil(ovpn["pull_filters"]); XCTAssertNotNil((ovpn["tls"] as? [String: Any])?["control_wrap"])
        XCTAssertFalse(passes(try nested("servers") { $0["detour"] = "direct" }))
        XCTAssertFalse(passes(try nested("pull_filters") { $0["script"] = "x" }))
        XCTAssertFalse(passes(try nested("tls") { t in
            var w = t["control_wrap"] as! [String: Any]
            w["key_path"] = "x"
            t["control_wrap"] = w
        }))
        XCTAssertFalse(passes(try nested("tls") { t in
            var w = t["control_wrap"] as! [String: Any]
            w["extra"] = "x"
            t["control_wrap"] = w
        }))
        // Names in any case at any depth, but never two that differ only in case.
        XCTAssertTrue(passes(try nested("servers") { $0["Server_Port"] = $0.removeValue(forKey: "server_port") }))
        XCTAssertFalse(passes(try nested("servers") { $0["Server_Port"] = 1 }))
        XCTAssertTrue(passes(try nested("tls") { $0["Server_Name"] = $0.removeValue(forKey: "server_name") }))
        XCTAssertFalse(passes(try nested("tls") { $0["Server_Name"] = "x" }))
        var dnsOptimistic = try example()
        edit(&dnsOptimistic, "dns") { $0["optimistic"] = ["enabled": true, "timeout": "1h", "stale": true] }
        XCTAssertFalse(passes(dnsOptimistic))
        edit(&dnsOptimistic, "dns") { $0["optimistic"] = ["Enabled": true, "timeout": "1h"] }
        XCTAssertTrue(passes(dnsOptimistic))
        edit(&dnsOptimistic, "dns") { $0["optimistic"] = true }
        XCTAssertFalse(passes(dnsOptimistic))
        // Sections and their own fields.
        for (section, field, value) in [("route", "dhcp_lease_files", ["/var/db/dhcpd_leases"]), ("route", "find_neighbor", true),
                                        ("route", "rule_set", [["type": "inline"]]), ("route", "default_interface", "en0"),
                                        ("route", "override_android_vpn", true), ("dns", "reverse_mapping", true), ("dns", "independent_cache", true),
                                        ("dns", "fakeip", ["enabled": true]), ("log", "output", "x.log"), ("log", "disabled", true),
                                        ("experimental", "clash_api", ["external_controller": "127.0.0.1:9090"]), ("experimental", "v2ray_api", ["listen": "127.0.0.1:1"])] as [(String, String, Any)] {
            var c = try example()
            edit(&c, section) { $0[field] = value }
            XCTAssertFalse(passes(c), "\(section).\(field)")
        }
        for (field, value) in [("services", [["type": "resolved"]]), ("certificate", ["store": "system"]), ("ntp", ["enabled": true]),
                               ("providers", [[String: Any]]())] as [(String, Any)] {
            var c = try example()
            c[field] = value
            XCTAssertFalse(passes(c), field)
        }
        var c = try example()
        edit(&c, "experimental") { e in e["cache_file"] = ["enabled": true, "path": "cache.db", "store_rdrc": true] }
        XCTAssertFalse(passes(c))
        // A null is never what the compiler writes either.
        XCTAssertFalse(passes(try item("example", "outbounds", "direct") { $0["tag"] = NSNull() }))
    }

    func testSharedNetworkRangesAndSealedCopies() throws {
        let a = "10.42.0.0/24", b = "172.20.0.0/16"
        XCTAssertEqual(LocalNetworks.range(address: "10.42.0.7", mask: "255.255.255.0"), a)
        XCTAssertNil(LocalNetworks.range(address: "10.42.0.7", mask: "255.0.255.0"))
        for range in ["10.0.0.0/8", "192.168.0.0/16", "172.19.0.4/30", b] { XCTAssertTrue(LocalNetworks.valid(range)) }
        for range in ["10.42.0.1/24", "10.042.0.0/24", "10.42.0.0/024", "172.16.0.0/12", "172.19.0.0/30",
                      "172.32.0.0/16", "192.168.0.0/15", "10.0.0.0/31", "10.0.0.0/7", "192.0.2.0/24", "::/0"] {
            XCTAssertFalse(LocalNetworks.valid(range), range)
        }
        func config(_ value: Any) throws -> [String: Any] {
            try item("example", "endpoints", "tailscale") { $0["advertise_routes"] = value }
        }
        for value in [a, [], [b, a], [a, a], [a, "10.42.0.0/25"], [true], (0...16).map { "10.\($0).0.0/16" }.sorted()] as [Any] {
            XCTAssertFalse(passes(try config(value)))
        }
        XCTAssertFalse(passes(try item("example", "endpoints", "wireguard") { $0["advertise_routes"] = [a] }))
        let sealed = try ConfigVet.check(String(decoding: JSONSerialization.data(withJSONObject: config([a, b])), as: UTF8.self))
        XCTAssertEqual(ConfigVet.sharesNetworks(try ConfigVet.sharedNetworks(sealed, allowed: [b])), [b])
        XCTAssertFalse(try ConfigVet.sharedNetworks(sealed, allowed: []).contains("advertise_routes"))
    }

    /// Tailscale's port comes from the range the compiler picks from, never a port another service answers on.
    func testTailscalesPortComesFromItsOwnRange() throws {
        XCTAssertTrue(passes(try item("example", "endpoints", "tailscale") { $0["listen_port"] = 50_000 }))
        for value in [0, 53, 49_151, 65_536, true, "50000", [50_000]] as [Any] {
            XCTAssertFalse(passes(try item("example", "endpoints", "tailscale") { $0["listen_port"] = value }), "\(value)")
        }
    }

    /// Only an imported Shadowsocks server behind a plugin is TCP only, and only its lookups go over plain TCP.
    func testOnlyAPluginServerIsTcpOnly() throws {
        XCTAssertTrue(passes(try item("shadowsocks-plugin", "outbounds", "shadowsocks") { $0["network"] = "tcp" }))
        XCTAssertFalse(passes(try item("shadowsocks-plugin", "outbounds", "shadowsocks") { $0["network"] = "udp" }))
        XCTAssertFalse(passes(try item("shadowsocks-plugin", "outbounds", "shadowsocks") { $0["plugin"] = nil; $0["plugin_opts"] = nil }))
        XCTAssertFalse(passes(try item("shadowsocks-plugin", "outbounds", "shadowsocks") { $0["network"] = nil }))
        // An older version's copy: the plugin without the restriction, whatever its lookups go over.
        func copy(_ lookup: String, restricted: Bool) throws -> [String: Any] {
            var c = try item("shadowsocks-plugin", "outbounds", "shadowsocks") { if !restricted { $0["network"] = nil } }
            var dns = try XCTUnwrap(c["dns"] as? [String: Any])
            var servers = try XCTUnwrap(dns["servers"] as? [[String: Any]])
            let i = try XCTUnwrap(servers.firstIndex { $0["tag"] as? String == "dns-r-s1" })
            servers[i]["type"] = lookup
            if lookup == "tls" { servers[i]["server_port"] = 853; servers[i]["tls"] = ["enabled": true] }
            dns["servers"] = servers
            c["dns"] = dns
            return c
        }
        for lookup in ["udp", "tcp", "tls"] { XCTAssertFalse(passes(try copy(lookup, restricted: false)), lookup) }
        for lookup in ["tcp", "tls"] { XCTAssertTrue(passes(try copy(lookup, restricted: true)), lookup) }
    }

    /// The engine offers this Mac as an exit node only as the compiler writes it: a flag with the value true, on a
    /// Tailscale endpoint that uses no exit node of its own.
    func testTheEngineOffersItselfAsAnExitNodeOnlyAsTheCompilerWritesIt() throws {
        XCTAssertTrue(passes(try item("example", "endpoints", "tailscale") { $0["advertise_exit_node"] = true }))
        for value in [1, "true", [true]] as [Any] {
            XCTAssertFalse(passes(try item("example", "endpoints", "tailscale") { $0["advertise_exit_node"] = value }), "Only the flag true")
        }
        XCTAssertFalse(passes(try item("example", "endpoints", "tailscale") { $0["advertise_exit_node"] = false }))
        XCTAssertFalse(passes(try item("tailscale-exit", "endpoints", "tailscale") { $0["advertise_exit_node"] = true }), "With an exit node in use")
        XCTAssertFalse(passes(try item("example", "endpoints", "wireguard") { $0["advertise_exit_node"] = true }), "Only on a Tailscale endpoint")
        XCTAssertFalse(passes(try item("example", "endpoints", "tailscale") { $0["advertise_routes"] = ["0.0.0.0/0", "::/0"] }), "Never an exit node by another name")
    }

    /// The engine's cache is the file the extension removes before each start: any other name would keep lookups past
    /// the connection, or have the engine replace a file of its own there (a crash report) with a database.
    func testOnlyTheCompilersCacheFile() throws {
        func cache(_ change: (inout [String: Any]) -> Void) throws -> Bool {
            var c = try example()
            edit(&c, "experimental") { e in
                var f = e["cache_file"] as? [String: Any] ?? [:]
                change(&f)
                e["cache_file"] = f
            }
            return passes(c)
        }
        XCTAssertTrue(try cache { _ in })
        XCTAssertTrue(try cache { $0["path"] = nil })
        // The stand-in addresses live in it: a reload without it would start the same block with an empty table.
        XCTAssertFalse(try cache { $0["store_fakeip"] = false })
        XCTAssertFalse(try cache { $0["store_fakeip"] = nil })
        XCTAssertFalse(try cache { $0["store_fakeip"] = 1 })
        XCTAssertFalse(try cache { $0["enabled"] = false })
        XCTAssertFalse(try cache { $0["enabled"] = nil })
        XCTAssertTrue(try cache { $0["path"] = ConfigVet.cacheFile })
        for path in ["x.db", "CrashReport-1.log", "PlatformMetadata-1.json", ".", "", "Cache.db", "cache.db-wal", "cache.db/", "../cache.db"] {
            XCTAssertFalse(try cache { $0["path"] = path }, path)
        }
        XCTAssertFalse(try cache { $0["path"] = 1 })
        // Without the cache file the engine keeps the table in memory, and loses it at every reload.
        var c = try example()
        c["experimental"] = nil
        XCTAssertFalse(passes(c))
        c = try example()
        edit(&c, "experimental") { $0["cache_file"] = nil }
        XCTAssertFalse(passes(c))
    }

    /// What the compiler writes the same every time is required as it writes it.
    func testTheCompilersFixedValues() throws {
        XCTAssertTrue(passes(try example()))
        func section(_ name: String, _ key: String, _ value: Any?) throws -> Bool {
            var c = try example()
            edit(&c, name) { $0[key] = value }
            return passes(c)
        }
        for level: Any in ["info", "trace", "error", "WARN", "", 1, NSNull()] as [Any] {
            XCTAssertFalse(try section("log", "level", level), "\(level)")
        }
        XCTAssertFalse(try section("log", "level", nil))
        var c = try example()
        c["log"] = nil
        XCTAssertFalse(passes(c))
        // Debug builds may log at debug level (DebugHooks.engineConfig); release builds never.
        #if DEBUG
        XCTAssertTrue(try section("log", "level", "debug"))
        #else
        XCTAssertFalse(try section("log", "level", "debug"))
        #endif
        for strategy: String? in ["prefer_ipv4", "prefer_ipv6", "ipv6_only", "as_is", nil] {
            XCTAssertFalse(try section("dns", "strategy", strategy), "\(String(describing: strategy))")
        }
        XCTAssertFalse(try section("route", "auto_detect_interface", false))
        XCTAssertFalse(try section("route", "auto_detect_interface", 1))
        XCTAssertFalse(try section("route", "auto_detect_interface", nil))
        XCTAssertFalse(try section("route", "default_domain_resolver", "fake"))
        XCTAssertFalse(try section("route", "default_domain_resolver", nil))
        for range: String? in ["0.0.0.0/1", "172.19.0.0/30", "198.18.0.0/16", "10.0.0.0/8", nil] {
            XCTAssertFalse(passes(try item("example", "dns.servers", "fakeip") { $0["inet4_range"] = range }), "\(String(describing: range))")
        }
        XCTAssertTrue(passes(try item("example", "dns.servers", "fakeip") { _ in }))
    }

    /// Each protocol only in its own section.
    func testEndpointsAndOutboundsStayInTheirSections() throws {
        var c = try example()
        var endpoints = c["endpoints"] as! [[String: Any]], outbounds = c["outbounds"] as! [[String: Any]]
        let wg = endpoints.remove(at: try XCTUnwrap(endpoints.firstIndex { $0["type"] as? String == "wireguard" }))
        let tag = wg["tag"] as! String
        outbounds.append(wg)
        c["endpoints"] = endpoints
        c["outbounds"] = outbounds
        // Kept out of rule 0's list too, so it is refused for its section alone.
        rules(&c, "route") { r in r[0]["inbound"] = (r[0]["inbound"] as! [String]).filter { $0 != tag } }
        rules(&c, "dns") { r in r[0]["inbound"] = (r[0]["inbound"] as! [String]).filter { $0 != tag } }
        XCTAssertFalse(passes(c))
        c = try example()
        c["endpoints"] = (c["endpoints"] as! [[String: Any]]) + [["type": "direct", "tag": "d2"]]
        XCTAssertFalse(passes(c))
        // Protocols the compiler never uses, in either section.
        for type in ["vless", "vmess", "trojan", "hysteria2", "tuic", "ssh", "tor", "socks", "http", "selector", "urltest", "anytls", "naive"] {
            c = try example()
            c["outbounds"] = (c["outbounds"] as! [[String: Any]]) + [["type": type, "tag": "x"]]
            XCTAssertFalse(passes(c), type)
        }
        for type in ["shadowsocks", "socks", "http", "tproxy", "redirect", "direct", "naive", "hysteria2", "vless"] {
            c = try example()
            c["inbounds"] = (c["inbounds"] as! [[String: Any]]) + [["type": type, "tag": "x", "listen": "127.0.0.1"]]
            XCTAssertFalse(passes(c), type)
        }
    }

    func testTheProxyIsLoopbackOnlyWithPasswordsAndAtMostOne() throws {
        XCTAssertTrue(passes(try item("probe", "inbounds", "mixed") { _ in }))
        XCTAssertFalse(passes(try item("probe", "inbounds", "mixed") { $0["users"] = [] }))
        XCTAssertFalse(passes(try item("probe", "inbounds", "mixed") { $0["users"] = nil }))
        XCTAssertFalse(passes(try item("probe", "inbounds", "mixed") { e in
            var users = e["users"] as! [[String: Any]]
            users[0]["password"] = ""
            e["users"] = users
        }))
        XCTAssertFalse(passes(try item("probe", "inbounds", "mixed") { e in
            var users = e["users"] as! [[String: Any]]
            users[0]["username"] = ""
            e["users"] = users
        }))
        XCTAssertFalse(passes(try item("probe", "inbounds", "mixed") { e in
            var users = e["users"] as! [[String: Any]]
            users[0]["password"] = nil
            e["users"] = users
        }))
        for listen in ["0.0.0.0", "::", "::1", "localhost", "192.168.1.2"] {
            XCTAssertFalse(passes(try item("probe", "inbounds", "mixed") { $0["listen"] = listen }), listen)
        }
        // On a port the app picks (Connection.freePort: 0 or from 20000), never a privileged one only root could take.
        for port: Int? in [0, 1024, 20_000, 40_123, 65_535, nil] {
            XCTAssertTrue(passes(try item("probe", "inbounds", "mixed") { $0["listen_port"] = port }), "\(String(describing: port))")
        }
        for port in [53, 631, 1, 1023, 65_536, -1, 1.5, "40000", true, false] as [Any] {
            XCTAssertFalse(passes(try item("probe", "inbounds", "mixed") { $0["listen_port"] = port }), "\(port)")
        }
        var c = try golden("probe")
        let mixed = try XCTUnwrap((c["inbounds"] as! [[String: Any]]).first { $0["type"] as? String == "mixed" })
        var second = mixed
        second["tag"] = "probe2"
        second["listen_port"] = 40124
        c["inbounds"] = (c["inbounds"] as! [[String: Any]]) + [second]
        XCTAssertFalse(passes(c))
    }

    func testTheTunIsTheCompilersOwn() throws {
        func tun(_ change: (inout [String: Any]) -> Void) throws -> Bool { passes(try item("example", "inbounds", "tun", change)) }
        XCTAssertTrue(try tun { _ in })
        XCTAssertTrue(try passes(item("lan-off", "inbounds", "tun") { _ in }))
        XCTAssertFalse(try tun { $0["stack"] = "system" })
        XCTAssertFalse(try tun { $0["stack"] = "mixed" })
        XCTAssertFalse(try tun { $0["stack"] = nil })
        XCTAssertFalse(try tun { $0["udp_mapping"] = nil })
        XCTAssertFalse(try tun { $0["udp_mapping"] = "endpoint_independent" })
        XCTAssertFalse(try tun { $0["auto_route"] = false })
        XCTAssertFalse(try tun { $0["auto_route"] = nil })
        XCTAssertFalse(try tun { $0["auto_route"] = 1 })
        XCTAssertFalse(try tun { $0["auto_route"] = 1.0 })
        XCTAssertFalse(try tun { $0["address"] = ["10.0.0.1/30"] })
        XCTAssertFalse(try tun { $0["address"] = ["172.19.0.1/30"] })
        XCTAssertFalse(try tun { $0["route_address"] = nil })
        XCTAssertFalse(try tun { $0["route_address"] = ["1.2.3.4/32"] })
        for missing in ["0.0.0.0/0", "::/0", "172.19.0.0/30"] {
            XCTAssertFalse(try tun { t in t["route_address"] = (t["route_address"] as! [String]).filter { $0 != missing } }, missing)
        }
        // Only local networks may be left out of it.
        XCTAssertTrue(try tun { $0["route_exclude_address"] = ["10.0.0.0/8", "fe80::/10"] })
        XCTAssertFalse(try tun { $0["route_exclude_address"] = ["0.0.0.0/1", "128.0.0.0/1"] })
        XCTAssertFalse(try tun { $0["route_exclude_address"] = ["10.0.0.0/8", "8.8.8.8/32"] })
        XCTAssertFalse(try tun { $0["route_exclude_address"] = "10.0.0.0/8" })
    }

    /// Rules hold only what their action takes; routes and resolvers they name exist.
    func testRulesHoldOnlyWhatTheirActionTakes() throws {
        func route(_ rule: [String: Any]) throws -> Bool {
            var c = try example()
            rules(&c, "route") { $0.insert(rule, at: 2) }
            return passes(c)
        }
        func dns(_ rule: [String: Any]) throws -> Bool {
            var c = try example()
            rules(&c, "dns") { $0.insert(rule, at: 1) }
            return passes(c)
        }
        XCTAssertTrue(try route(["domain": ["x"], "outbound": "direct"]))
        XCTAssertTrue(try route(["domain": ["x"], "action": "route", "outbound": "direct"]))
        XCTAssertTrue(try route(["port": 22, "action": "reject"]))
        XCTAssertTrue(try route(["network": "icmp", "action": "reject"]))
        XCTAssertTrue(try route(["action": "resolve", "server": "local"]))
        XCTAssertFalse(try route(["action": "resolve"]))
        XCTAssertFalse(try route(["action": "resolve", "server": "local", "strategy": "prefer_ipv6"]))
        XCTAssertFalse(try route(["domain": ["x"], "outbound": "attacker"]))
        XCTAssertFalse(try route(["domain": ["x"]]))
        XCTAssertFalse(try route(["action": "reject", "method": "drop"]))
        XCTAssertFalse(try route(["action": "reject", "outbound": "direct"]))
        XCTAssertFalse(try route(["action": "sniff"]))
        XCTAssertFalse(try route(["action": "route-options", "udp_timeout": "1h"]))
        XCTAssertFalse(try route(["action": "bypass"]))
        XCTAssertFalse(try route(["action": 1]))
        XCTAssertFalse(try route(["rule_set": ["x"], "outbound": "direct"]))
        XCTAssertFalse(try route(["source_ip_cidr": ["0.0.0.0/0"], "outbound": "direct"]))
        XCTAssertFalse(try route(["invert": true, "outbound": "direct"]))
        XCTAssertFalse(try route(["type": "default", "outbound": "direct"]))
        // Logical rules: their own rules only match, one level deep.
        let ownerless: [String: Any] = ["type": "logical", "mode": "and", "action": "reject",
                                        "rules": [["network": ["tcp", "udp"]], ["process_path_regex": ["."], "invert": true]]]
        XCTAssertTrue(try route(ownerless))
        var nested = ownerless
        nested["rules"] = [["type": "logical", "mode": "or", "rules": [["network": "tcp"]]]]
        XCTAssertFalse(try route(nested))
        var acting = ownerless
        acting["rules"] = [["network": "tcp", "outbound": "direct"]]
        XCTAssertFalse(try route(acting))
        var empty = ownerless
        empty["rules"] = [[String: Any]]()
        XCTAssertFalse(try route(empty))
        var xor = ownerless
        xor["mode"] = "xor"
        XCTAssertFalse(try route(xor))
        var matching = ownerless
        matching["network"] = "tcp"
        XCTAssertFalse(try route(matching))

        XCTAssertTrue(try dns(["domain_suffix": ["x"], "server": "local"]))
        XCTAssertTrue(try dns(["query_type": ["TXT"], "server": "local", "rewrite_ttl": 1]))
        for rcode in ["REFUSED", "NXDOMAIN", "NOERROR"] { XCTAssertTrue(try dns(["action": "predefined", "rcode": rcode]), rcode) }
        XCTAssertFalse(try dns(["action": "predefined", "rcode": "SERVFAIL"]))
        XCTAssertFalse(try dns(["action": "predefined", "rcode": "NOERROR", "answer": ["x. IN A 1.2.3.4"]]))
        XCTAssertFalse(try dns(["action": "predefined", "rcode": "REFUSED", "server": "local"]))
        XCTAssertFalse(try dns(["domain_suffix": ["x"]]))
        XCTAssertFalse(try dns(["domain_suffix": ["x"], "server": "local", "client_subnet": "1.2.3.0/24"]))
        XCTAssertFalse(try dns(["domain_suffix": ["x"], "action": "reject"]))
        // A website's rules name it exactly and by suffix; no other way of matching names is taken.
        XCTAssertTrue(try dns(["domain": ["x.example"], "domain_suffix": [".x.example"], "server": "local"]))
        XCTAssertTrue(try dns(["domain": ["x.example"], "domain_suffix": [".x.example"], "action": "predefined", "rcode": "NXDOMAIN"]))
        XCTAssertFalse(try dns(["domain_keyword": ["x"], "server": "local"]))
        XCTAssertFalse(try dns(["domain_regex": ["x"], "server": "local"]))
        XCTAssertFalse(try dns(["type": "logical", "mode": "or", "rules": [["domain_suffix": ["x"]]], "server": "local"]))
        // A blocked website's lookups but those of a name under it with a rule of its own: "and", with the inverse.
        XCTAssertTrue(try dns(["type": "logical", "mode": "and", "rules": [["domain": ["x.example"], "domain_suffix": [".x.example"], "query_type": ["A"]],
                                                                         ["domain": ["y.x.example"], "domain_suffix": [".y.x.example"], "invert": true]], "server": "local"]))
        XCTAssertFalse(try dns(["type": "logical", "mode": "and", "rules": [["domain_regex": ["x"]]], "server": "local"]))
        // A tunnel's resolver asks through an endpoint of its own kind.
        XCTAssertFalse(passes(try item("example", "dns.servers", "tailscale") { $0["endpoint"] = "direct" }))
        XCTAssertFalse(passes(try item("openvpn", "dns.servers", "openvpn") { $0["endpoint"] = "home-ts" }))
    }

    func testTailscaleTalksToItsControlServerOverHttpsOnly() throws {
        let name = "headscale"
        XCTAssertTrue(passes(try item(name, "endpoints", "tailscale") { _ in }))
        XCTAssertTrue(passes(try item(name, "endpoints", "tailscale") { $0["control_url"] = "https://hs.example.com:8443/path" }))
        for url in ["http://hs.example.com", "hs.example.com", "https://", "https://user:pw@hs.example.com", "file:///etc/x", ""] {
            XCTAssertFalse(passes(try item(name, "endpoints", "tailscale") { $0["control_url"] = url }), url)
        }
    }

    // MARK: Nothing comes in through a tunnel

    /// With any endpoint, rule 0 of routing and of DNS refuses what arrives through every one of them, exactly as the
    /// compiler writes it: a copy sealed by an older version without those rules is refused, until the app seals a new one.
    func testWithAnEndpointRuleZeroRefusesWhatComesInThroughIt() throws {
        var checked = 0
        for (file, _) in try goldens() {
            let name = String(file.dropLast(".json".count)), c = try golden(name)
            let endpoints = (c["endpoints"] as? [[String: Any]]) ?? []
            guard !endpoints.isEmpty else { continue }
            checked += 1
            let tags = endpoints.map { $0["tag"] as! String }
            XCTAssertTrue(passes(c), name)
            func refused(_ f: (inout [String: Any]) -> Void) -> Bool {
                var c = c
                f(&c)
                return !passes(c)
            }
            // An older version's: neither rule.
            XCTAssertTrue(refused { rules(&$0, "route") { $0.removeFirst() }; rules(&$0, "dns") { $0.removeFirst() } }, name)
            for section in ["route", "dns"] {
                XCTAssertTrue(refused { rules(&$0, section) { $0.removeFirst() } }, "\(name) \(section) without")
                XCTAssertTrue(refused { rules(&$0, section) { r in r.swapAt(0, 1) } }, "\(name) \(section) moved")
                XCTAssertTrue(refused { rules(&$0, section) { r in r[0]["inbound"] = Array(tags.dropLast()) } }, "\(name) \(section) a tag short")
                XCTAssertTrue(refused { rules(&$0, section) { r in r[0]["inbound"] = tags + ["tun"] } }, "\(name) \(section) a tag more")
                XCTAssertTrue(refused { rules(&$0, section) { r in r[0]["inbound"] = tags.first } }, "\(name) \(section) one as text")
                XCTAssertTrue(refused { rules(&$0, section) { r in r[0]["network"] = "tcp" } }, "\(name) \(section) narrowed")
                XCTAssertTrue(refused { rules(&$0, section) { r in r.insert(["action": "reject"], at: 0) } }, "\(name) \(section) after another")
                // Any order of the same tags.
                XCTAssertFalse(refused { rules(&$0, section) { r in r[0]["inbound"] = Array(tags.reversed()) } }, "\(name) \(section) reordered")
            }
            XCTAssertTrue(refused { rules(&$0, "route") { r in r[0]["action"] = "hijack-dns" } }, name)
            XCTAssertTrue(refused { rules(&$0, "dns") { r in r[0]["rcode"] = "NOERROR" } }, name)
            XCTAssertTrue(refused { rules(&$0, "dns") { r in r[0]["action"] = "route"; r[0]["rcode"] = nil; r[0]["server"] = "local" } }, name)
        }
        XCTAssertGreaterThan(checked, 10)
        // Without an endpoint there is nothing to refuse: a deny-all, a pause and Direct alone need neither rule.
        XCTAssertTrue(passes(try golden("paused")))
        XCTAssertTrue(passes(try golden("empty")))
    }
}

extension ConfigVetTests {
    /// A whole config around [exit] (an endpoint or outbound as the app writes it): the tun, the local resolver, and for an
    /// endpoint the rules that refuse what comes in through it. For checking that the extension takes what Manual imports.
    static func around(_ exit: J) throws -> String {
        var c = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(Fixture.text("golden/paused.json").utf8)) as? [String: Any])
        let item = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(exit.string.utf8)) as? [String: Any])
        if ["wireguard", "openvpn-client", "tailscale"].contains(item["type"] as? String) {
            let tag = try XCTUnwrap(item["tag"] as? String)
            c["endpoints"] = [item]
            for (section, rule) in [("route", ["inbound": [tag], "action": "reject"]), ("dns", ["inbound": [tag], "action": "predefined", "rcode": "REFUSED"])] {
                var s = c[section] as? [String: Any] ?? [:]
                s["rules"] = [rule] + (s["rules"] as? [Any] ?? [])
                c[section] = s
            }
        } else {
            c["outbounds"] = (c["outbounds"] as? [Any] ?? []) + [item]
        }
        return String(decoding: try JSONSerialization.data(withJSONObject: c), as: UTF8.self)
    }
}

/// The configuration the extension seals in place of a removed copy while Connect on Demand couldn't be turned off.
final class FallbackConfigTests: XCTestCase {
    private let me = Compiler.pattern(forPath: "/Applications/unbraid.app/Contents/MacOS/unbraid", ignoringCase: true)

    /// Every kill-switch and local-network setting the user can have, and a custom resolver.
    private var prefs: [Prefs] {
        var out: [Prefs] = []
        for kill in [KillLevel.off, .internet, .home] {
            for lan in [true, false] {
                var p = Prefs()
                p.killLevel = kill
                p.lan = lan
                p.alwaysOn = true
                out.append(p)
            }
        }
        var dns = Prefs()
        dns.customDns = ["9.9.9.9"]
        out.append(dns)
        return out
    }

    func testTheFallbackPassesTheExtensionsChecksHoldsNoAccountAndSendsEverythingDirect() throws {
        let engine = try ProviderFixtures.engine()
        for p in prefs {
            let json = try Compiler.fallback(prefs: p, selfPattern: me)
            let checked = try ConfigVet.check(json)
            XCTAssertTrue(ConfigVet.isFallback(checked), "\(p)")
            let c = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(checked.utf8)) as? [String: Any])
            XCTAssertEqual((c["endpoints"] as? [Any])?.count ?? 0, 0)
            XCTAssertEqual((c["outbounds"] as? [[String: Any]])?.map { $0["type"] as? String }, ["direct"])
            XCTAssertEqual((c["inbounds"] as? [[String: Any]])?.map { $0["type"] as? String }, ["tun"])
            let route = try XCTUnwrap(c["route"] as? [String: Any])
            XCTAssertEqual(route["final"] as? String, "direct")
            // IPv6, stale fake addresses and unspecified addresses are refused; no app is blocked.
            let rejects = (route["rules"] as? [[String: Any]] ?? []).filter { $0["action"] as? String == "reject" }
            XCTAssertEqual(rejects.count, 4, "\(p)")
            XCTAssertEqual(rejects.filter { $0["ip_version"] as? Int == 6 }.count, 1)
            XCTAssertEqual(rejects.filter { $0["no_drop"] as? Bool == true }.count, 3)
            XCTAssertFalse(checked.contains("auth_key") || checked.contains("private_key") || checked.contains("password"))
            if let engine { XCTAssertNil(ProviderFixtures.engineRefusal(checked, engine), "\(p)") }
        }
    }

    func testFallbackKeepsDirectChildOfHeldWebsite() throws {
        var s = Setup()
        s.sites = ["example.com": s.defaultRoute, "login.example.com": DIRECT, "private.login.example.com": BLOCK]
        let config = try ConfigVet.check(Compiler.staleFallback(s, selfPattern: me, apps: [:]))
        XCTAssertTrue(ConfigVet.isFallback(config, blocks: true))
        let walk = try EngineWalk(config)
        for name in ["login.example.com", "www.login.example.com"] {
            XCTAssertTrue(walk.connect(nil, name: name, ip: EngineWalk.fake).hasPrefix("exit:direct"), name)
            XCTAssertEqual(walk.lookup(name, "A"), "server:fake", name)
            XCTAssertEqual(walk.lookup(name, "TXT"), "server:local", name)
        }
        for name in ["example.com", "shop.example.com", "private.login.example.com"] {
            XCTAssertEqual(walk.connect(nil, name: name, ip: EngineWalk.fake), "reject", name)
            XCTAssertEqual(walk.lookup(name, "TXT"), "rcode:REFUSED", name)
        }
    }

    func testOversizedStaleFallbackCannotBePublished() {
        var s = Setup()
        s.apps = ["app": BLOCK]
        // One synthetic pattern crosses the wire limit without a quadratic catalog-size fixture.
        let pattern = "^/Applications/" + String(repeating: "a", count: ConfigVet.maxSize) + "$"
        XCTAssertThrowsError(try Compiler.staleFallback(s, selfPattern: me, apps: ["app": [pattern]]))
    }

    func testAStaleCopysFallbackKeepsBlocksAndHoldsNoAccount() throws {
        let engine = try ProviderFixtures.engine()
        for p in prefs {
            var setup = Setup()
            setup.prefs = p
            setup.apps = ["com.example.blocked": BLOCK, "com.example.routed": setup.defaultRoute]
            setup.sites = ["blocked.example": BLOCK, "routed.example": setup.defaultRoute]
            let json = try Compiler.staleFallback(setup, selfPattern: me, apps: ["com.example.blocked": ["^/Applications/Blocked\\.app/"], "com.example.routed": ["^/Applications/Routed\\.app/"]])
            let checked = try ConfigVet.check(json)
            XCTAssertTrue(ConfigVet.isFallback(checked, blocks: true), "\(p)\n\(checked)")
            // Only the stale fallback refuses: the sign-out fallback never does.
            XCTAssertFalse(ConfigVet.isFallback(checked), "\(p)")
            XCTAssertTrue(checked.contains("Blocked"), "\(p)")
            // The app on the default route is held as a Block is: with a VPN default it must not go out from the Mac's own
            // address. What it holds is a refusal, not a route: no endpoint, no server, no login (checked below).
            XCTAssertTrue(checked.contains("Routed") && checked.contains("routed.example"), "\(p)")
            let c = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(checked.utf8)) as? [String: Any])
            XCTAssertEqual((c["endpoints"] as? [Any])?.count ?? 0, 0)
            XCTAssertEqual((c["route"] as? [String: Any])?["final"] as? String, "direct")
            if let engine { XCTAssertNil(ProviderFixtures.engineRefusal(checked, engine), "\(p)") }
        }
        // Without blocks it is the plain fallback, which both checks take.
        let plain = try ConfigVet.check(Compiler.staleFallback(Setup(), selfPattern: me, apps: [:]))
        XCTAssertTrue(ConfigVet.isFallback(plain) && ConfigVet.isFallback(plain, blocks: true))
        // Never a refusal of everything, nor anything that reaches a server.
        let base = try Compiler.fallback(prefs: Prefs(), selfPattern: me)
        func with(_ change: (inout [String: Any]) -> Void) throws -> String {
            var c = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(base.utf8)) as? [String: Any])
            change(&c)
            return String(decoding: try JSONSerialization.data(withJSONObject: c), as: UTF8.self)
        }
        let refused: [(inout [String: Any]) -> Void] = [
            { var r = $0["route"] as? [String: Any] ?? [:]; r["rules"] = [["action": "reject"]] + (r["rules"] as? [Any] ?? []); $0["route"] = r },
            { var r = $0["route"] as? [String: Any] ?? [:]; r["rules"] = [["action": "reject", "no_drop": true]] + (r["rules"] as? [Any] ?? []); $0["route"] = r },
            { var r = $0["route"] as? [String: Any] ?? [:]; r["rules"] = [["ip_version": 4, "action": "reject"]]; $0["route"] = r },
            { var r = $0["route"] as? [String: Any] ?? [:]; r["rules"] = [["ip_cidr": ["0.0.0.0/0"], "action": "reject"]]; $0["route"] = r },
            { var r = $0["route"] as? [String: Any] ?? [:]; r["rules"] = [["network": "tcp", "action": "reject"]]; $0["route"] = r },
            { var d = $0["dns"] as? [String: Any] ?? [:]; d["rules"] = [["action": "predefined", "rcode": "REFUSED"]]; $0["dns"] = d },
            // A program and its inverse, between them everything.
            { var r = $0["route"] as? [String: Any] ?? [:]
              r["rules"] = [["type": "logical", "mode": "or", "action": "reject",
                             "rules": [["process_path_regex": ["."]], ["process_path_regex": ["."], "invert": true]]]] + (r["rules"] as? [Any] ?? []); $0["route"] = r },
            { $0["endpoints"] = [["type": "wireguard", "tag": "w"]] },
            { $0["outbounds"] = [["type": "direct", "tag": "direct", "password": "x"]] },
        ]
        for (i, change) in refused.enumerated() { XCTAssertFalse(ConfigVet.isFallback(try with(change), blocks: true), "change \(i)") }
    }

    /// A stale copy's fallback refuses the apps and websites of a proxy server route as it refuses blocked ones (the proxy
    /// can't run without its password, which only the open app has), and still holds no account, server or login.
    func testAStaleCopysFallbackRefusesProxyServerApps() throws {
        // A VPN route, a proxy server route and a block, each with an app and a website.
        func stale(_ p: Prefs, proxy: Bool) -> Setup {
            var s = Setup()
            s.prefs = p
            s.routes = [Route(id: "nl", loc: Location(countryId: 153, countryCode: "NL", country: "Netherlands"))]
            if proxy { s.routes.append(Route(id: "p1", socks5: Socks5Profile(name: "Office proxy", host: "203.0.113.20", port: 1080, username: "me", item: "0F6C7A44-5B1E-4B7C-9D0A-3E2B1C4D5E6F"), hue: 4)) }
            s.apps = ["com.example.blocked": BLOCK, "com.example.routed": "nl"]
            s.sites = ["blocked.example": BLOCK, "routed.example": "nl"]
            if proxy { s.apps["com.example.proxied"] = "p1"; s.sites["proxied.example"] = "p1" }
            return s
        }
        let staleApps = ["com.example.blocked": ["^/Applications/Blocked\\.app/"], "com.example.routed": ["^/Applications/Routed\\.app/"],
                         "com.example.proxied": ["^/Applications/Proxied\\.app/"]]
        let engine = try ProviderFixtures.engine()
        for p in prefs {
            let checked = try ConfigVet.check(Compiler.staleFallback(stale(p, proxy: true), selfPattern: me, apps: staleApps))
            XCTAssertTrue(ConfigVet.isFallback(checked, blocks: true), "\(p)\n\(checked)")
            XCTAssertFalse(checked.contains("203.0.113.20") || checked.contains("socks") || checked.contains("username") || checked.contains("0F6C7A44"), "\(p)")
            let walk = try EngineWalk(checked)
            XCTAssertEqual(walk.connect("/Applications/Proxied.app/Contents/MacOS/Proxied", name: nil, ip: EngineWalk.publicAddress), "reject", "\(p)")
            XCTAssertEqual(walk.connect("/Applications/Other.app/Contents/MacOS/Other", name: "proxied.example", ip: EngineWalk.fake), "reject", "\(p)")
            XCTAssertEqual(walk.connect("/Applications/Blocked.app/Contents/MacOS/Blocked", name: nil, ip: EngineWalk.publicAddress), "reject", "\(p)")
            if let engine { XCTAssertNil(ProviderFixtures.engineRefusal(checked, engine), "\(p)") }
        }
    }

    /// A stale copy's fallback holds every app and website whose route isn't Direct offline: one the user put on a VPN
    /// route of its own, and — with a VPN default — every app that merely follows it and was never assigned anything.
    /// Unbraid itself, the system resolver and the apps set to Direct keep going out, and nothing reaches a server.
    func testAStaleCopysFallbackHoldsEveryAppWhoseRouteIsNotDirect() throws {
        var s = Setup()
        s.routes = [Route(id: "nl", loc: Location(countryId: 153, countryCode: "NL", country: "Netherlands"))]
        s.defaultRoute = "nl"
        s.apps = ["com.example.vpn": "nl", "com.example.direct": DIRECT, "com.example.blocked": BLOCK]
        s.sites = ["routed.example": "nl", "direct.example": DIRECT]
        // Every installed app's patterns, as `Compiler.fallbackKeys` chooses them: the followed default is not in `apps`.
        let apps = ["com.example.vpn": ["^/Applications/Vpn\\.app/"],
                    "com.example.direct": ["^/Applications/Direct\\.app/"],
                    "com.example.blocked": ["^/Applications/Blocked\\.app/"],
                    "com.example.follower": ["^/Applications/Follower\\.app/"]]
        let checked = try ConfigVet.check(Compiler.staleFallback(s, selfPattern: me, apps: apps))
        XCTAssertTrue(ConfigVet.isFallback(checked, blocks: true), checked)
        XCTAssertFalse(checked.contains("203.0.113") || checked.contains("socks") || checked.contains("username"), checked)
        let walk = try EngineWalk(checked)
        // On a route of its own, following the VPN default, or on a VPN website: all refused.
        XCTAssertEqual(walk.connect("/Applications/Vpn.app/Contents/MacOS/Vpn", name: nil, ip: EngineWalk.publicAddress), "reject")
        XCTAssertEqual(walk.connect("/Applications/Follower.app/Contents/MacOS/Follower", name: nil, ip: EngineWalk.publicAddress), "reject")
        XCTAssertEqual(walk.connect("/Applications/Follower.app/Contents/MacOS/Follower", name: "routed.example", ip: EngineWalk.fake), "reject")
        // A Direct app, unbraid itself and the system resolver go out: refusing them would cut off the app that fixes this.
        XCTAssertTrue(walk.connect("/Applications/Direct.app/Contents/MacOS/Direct", name: nil, ip: EngineWalk.publicAddress).hasPrefix("exit:direct"))
        XCTAssertTrue(walk.connect("/Applications/Direct.app/Contents/MacOS/Direct", name: "direct.example", ip: EngineWalk.fake).hasPrefix("exit:direct"))
        XCTAssertTrue(walk.connect("/Applications/unbraid.app/Contents/MacOS/unbraid", name: nil, ip: EngineWalk.publicAddress).hasPrefix("exit:direct"))
        XCTAssertTrue(walk.connect("/usr/sbin/mDNSResponder", name: nil, ip: EngineWalk.publicAddress).hasPrefix("exit:direct"))
        // With Direct as the default only an app on a route of its own is held; a follower is not, and nothing is refused
        // wholesale (no `route.final` of its own): the fallback is never a deny-all.
        var d = s
        d.defaultRoute = DIRECT
        let direct = try ConfigVet.check(Compiler.staleFallback(d, selfPattern: me, apps: apps))
        XCTAssertEqual((try XCTUnwrap(JSONSerialization.jsonObject(with: Data(direct.utf8)) as? [String: Any])["route"] as? [String: Any])?["final"] as? String, "direct")
        let plain = try EngineWalk(direct)
        XCTAssertEqual(plain.connect("/Applications/Vpn.app/Contents/MacOS/Vpn", name: nil, ip: EngineWalk.publicAddress), "reject")
        XCTAssertTrue(plain.connect("/Applications/Follower.app/Contents/MacOS/Follower", name: nil, ip: EngineWalk.publicAddress).hasPrefix("exit:direct"))
    }

    /// Without a proxy server too, a stale copy's fallback holds the apps and websites on a VPN route offline: what the
    /// user ruled out with the route never leaves from the Mac's own address. With Direct as the default only what the
    /// setup puts on a route of its own is held, so an app that merely follows a Direct default still goes out.
    func testAStaleCopysFallbackHoldsVpnAppsWithoutAProxyToo() throws {
        // A VPN route, a proxy server route and a block, each with an app and a website.
        func stale(_ p: Prefs, proxy: Bool) -> Setup {
            var s = Setup()
            s.prefs = p
            s.routes = [Route(id: "nl", loc: Location(countryId: 153, countryCode: "NL", country: "Netherlands"))]
            if proxy { s.routes.append(Route(id: "p1", socks5: Socks5Profile(name: "Office proxy", host: "203.0.113.20", port: 1080, username: "me", item: "0F6C7A44-5B1E-4B7C-9D0A-3E2B1C4D5E6F"), hue: 4)) }
            s.apps = ["com.example.blocked": BLOCK, "com.example.routed": "nl"]
            s.sites = ["blocked.example": BLOCK, "routed.example": "nl"]
            if proxy { s.apps["com.example.proxied"] = "p1"; s.sites["proxied.example"] = "p1" }
            return s
        }
        let staleApps = ["com.example.blocked": ["^/Applications/Blocked\\.app/"], "com.example.routed": ["^/Applications/Routed\\.app/"],
                         "com.example.proxied": ["^/Applications/Proxied\\.app/"]]
        for p in prefs {
            let walk = try EngineWalk(try ConfigVet.check(Compiler.staleFallback(stale(p, proxy: false), selfPattern: me, apps: staleApps)))
            XCTAssertEqual(walk.connect("/Applications/Routed.app/Contents/MacOS/Routed", name: nil, ip: EngineWalk.publicAddress), "reject", "\(p)")
            XCTAssertEqual(walk.connect("/Applications/Other.app/Contents/MacOS/Other", name: "routed.example", ip: EngineWalk.fake), "reject", "\(p)")
            // With a proxy too, the VPN app is refused the same way: the proxy's apps are no longer the only ones added.
            let proxied = try EngineWalk(try ConfigVet.check(Compiler.staleFallback(stale(p, proxy: true), selfPattern: me, apps: staleApps)))
            XCTAssertEqual(proxied.connect("/Applications/Routed.app/Contents/MacOS/Routed", name: nil, ip: EngineWalk.publicAddress), "reject", "\(p)")
            // A Direct default holds only what the setup puts on a route of its own: an app that follows it still goes out.
            var d = stale(p, proxy: false)
            d.defaultRoute = DIRECT
            let plain = try EngineWalk(try ConfigVet.check(Compiler.staleFallback(d, selfPattern: me, apps: staleApps)))
            XCTAssertTrue(plain.connect("/Applications/Other.app/Contents/MacOS/Other", name: nil, ip: EngineWalk.publicAddress).hasPrefix("exit:direct"), "\(p)")
            XCTAssertEqual(plain.connect("/Applications/Routed.app/Contents/MacOS/Routed", name: nil, ip: EngineWalk.publicAddress), "reject", "\(p)")
        }
    }

    /// A held app keeps the local network. A stale copy's fallback holds every app whose route isn't Direct, and with
    /// local access on such an app reached the printer had its route run: a hold is not a Block the user set. A Block the
    /// user set stays blocked on the local network at the kill switch's Home level, and a held app's own lookups are
    /// refused whatever it may reach.
    func testAFallbacksHeldAppsKeepTheLocalNetworkWhileItsBlocksDont() throws {
        var p = Prefs()
        p.killLevel = .home
        func stale(lan: Bool) -> Setup {
            var s = Setup()
            s.prefs = p
            s.prefs.lan = lan
            s.routes = [Route(id: "nl", loc: Location(countryId: 153, countryCode: "NL", country: "Netherlands"))]
            s.defaultRoute = "nl"
            s.apps = ["com.example.vpn": "nl", "com.example.blocked": BLOCK]
            return s
        }
        let apps = ["com.example.vpn": ["^/Applications/Vpn\\.app/"], "com.example.blocked": ["^/Applications/Blocked\\.app/"],
                    "com.example.follower": ["^/Applications/Follower\\.app/"]]
        let checked = try ConfigVet.check(Compiler.staleFallback(stale(lan: true), selfPattern: me, apps: apps))
        let walk = try EngineWalk(checked)
        // The printer on the local network: what an app on a route that runs reaches, a held app reaches too.
        XCTAssertTrue(walk.connect("/Applications/Vpn.app/Contents/MacOS/Vpn", name: nil, ip: "192.168.1.10").hasPrefix("exit:direct"), checked)
        XCTAssertTrue(walk.connect("/Applications/Follower.app/Contents/MacOS/Follower", name: nil, ip: "192.168.1.10").hasPrefix("exit:direct"), checked)
        // The internet, and a Block the user set on the local network: refused, as before.
        XCTAssertEqual(walk.connect("/Applications/Vpn.app/Contents/MacOS/Vpn", name: nil, ip: EngineWalk.publicAddress), "reject", checked)
        XCTAssertEqual(walk.connect("/Applications/Blocked.app/Contents/MacOS/Blocked", name: nil, ip: "192.168.1.10"), "reject", checked)
        var nested = stale(lan: true)
        nested.apps["com.example.child"] = BLOCK
        var overlapping = apps
        overlapping["com.example.child"] = ["^/Applications/Vpn\\.app/Contents/Helpers/Child$"]
        let nestedWalk = try EngineWalk(try ConfigVet.check(Compiler.staleFallback(nested, selfPattern: me, apps: overlapping)))
        XCTAssertEqual(nestedWalk.connect("/Applications/Vpn.app/Contents/Helpers/Child", name: nil, ip: "192.168.1.10"), "reject")
        // Never DNS, though: a resolver on the local network would answer, a channel to the internet.
        let rules = ((try JSONSerialization.jsonObject(with: Data(checked.utf8)) as? [String: Any])?["route"] as? [String: Any])?["rules"] as? [[String: Any]] ?? []
        XCTAssertTrue(rules.contains { ($0["port"] as? [Int]) == [53, 853] && ($0["process_path_regex"] as? [String])?.contains { $0.contains("Vpn") } == true }, checked)
        XCTAssertTrue(ConfigVet.isFallback(checked, blocks: true), checked)
        // A remote Home subnet must win over the overlapping local-network rule at both kill levels.
        for level in [KillLevel.internet, .home] {
            var remote = stale(lan: true)
            remote.prefs.killLevel = level
            remote.home.wg = WgPeer(name: "Home", privateKey: "", address: ["10.0.0.2/32"], publicKey: "", endpoint: "example.com:51820", allowedIps: ["192.168.10.0/24"])
            let guarded = try EngineWalk(try ConfigVet.check(Compiler.staleFallback(remote, selfPattern: me, apps: apps)))
            XCTAssertEqual(guarded.connect("/Applications/Follower.app/Contents/MacOS/Follower", name: nil, ip: "192.168.10.5"), "reject")
            XCTAssertTrue(guarded.connect("/Applications/Follower.app/Contents/MacOS/Follower", name: nil, ip: "192.168.1.10").hasPrefix("exit:direct"))
        }
        // With local access off, nothing is let out there either.
        let off = try EngineWalk(try ConfigVet.check(Compiler.staleFallback(stale(lan: false), selfPattern: me, apps: apps)))
        XCTAssertEqual(off.connect("/Applications/Vpn.app/Contents/MacOS/Vpn", name: nil, ip: "192.168.1.10"), "reject")
    }

    /// A held website is one whose rule applies: the fallback blocks the websites whose rules normal compilation uses, so
    /// a saved rule it ignores (a name on the own network, `printer.lan`) must not become an active Block there.
    func testAFallbacksHeldSitesAreOnlyTheRulesNormalCompilationApplies() throws {
        var s = Setup()
        s.routes = [Route(id: "nl", loc: Location(countryId: 153, countryCode: "NL", country: "Netherlands"))]
        s.defaultRoute = "nl"
        s.sites = ["printer.lan": "nl", "blocked.example": BLOCK, "routed.example": "nl"]
        // Normal compilation ignores the rule for a name on the own network, judged from the saved setup (L6).
        XCTAssertNil(Sites.applied(s)["printer.lan"])
        let walk = try EngineWalk(try ConfigVet.check(Compiler.staleFallback(s, selfPattern: me, apps: [:])))
        XCTAssertTrue(walk.connect(nil, name: "printer.lan", ip: EngineWalk.publicAddress).hasPrefix("exit:direct"), "a name no rule claims")
        // The websites the rules do apply are held, a Block the user set included.
        XCTAssertEqual(walk.connect(nil, name: "blocked.example", ip: EngineWalk.publicAddress), "reject")
        XCTAssertEqual(walk.connect(nil, name: "routed.example", ip: EngineWalk.publicAddress), "reject")
    }

    /// The note an unattended start's fallback travels in is bigger now: every installed app's patterns, not only the
    /// routed ones. On a Mac with 300 apps it must stay well inside what the same XPC call and the extension's vault
    /// already carry — the deny-all a pause seals from the same 300 apps — and still be the fallback the extension takes.
    func testTheNoteWithEveryAppsPatternsStaysInsideWhatTheExtensionAlreadyCarries() throws {
        var s = Setup()
        s.prefs.lan = true
        s.prefs.killLevel = .home
        var apps: [String: [String]] = [:]
        for i in 0..<300 { apps["com.example.app\(i)"] = [Compiler.pattern(forPath: "/Applications/App\(i).app/Contents/MacOS/App\(i)", ignoringCase: true)] + AppPaths.blockedTranslocations(["/Applications/App\(i).app"]) }
        let fallback = try ConfigVet.check(Compiler.staleFallback(s, selfPattern: me, apps: apps))
        // Every one of them is held: naming each is what makes the note bigger.
        XCTAssertEqual(try EngineWalk(fallback).connect("/Applications/App299.app/Contents/MacOS/App299", name: nil, ip: EngineWalk.publicAddress), "reject")
        XCTAssertTrue(ConfigVet.isFallback(fallback, blocks: true))
        XCTAssertEqual(try EngineWalk(fallback).connect("/private/var/folders/a/T/AppTranslocation/new/d/App299.app/Contents/MacOS/App299", name: nil, ip: EngineWalk.publicAddress), "reject")
        let note = try XCTUnwrap(SetupStamp.encode(stamp: "12345678-1234-1234-1234-123456789012", fallback: fallback))
        // A pause seals a deny-all made from the same 300 apps through the same call, into the same vault.
        var blocked = s
        for key in apps.keys { blocked.apps[key] = BLOCK }
        let denyAll = try ConfigVet.check(Compiler.denyAll(Compiler.Input(setup: blocked, links: [:], apps: apps, selfPattern: me, tsSuffix: nil, probe: nil)))
        XCTAssertGreaterThan(denyAll.utf8.count, 10_000)
        XCTAssertLessThanOrEqual(note.count, denyAll.utf8.count * 4, "the note weighs \(note.count) bytes against a deny-all's \(denyAll.utf8.count)")
        // And under a megabyte in any case: the vault file and the XPC message carry far more than that.
        XCTAssertLessThan(note.count, 1_000_000)
        XCTAssertEqual(SetupStamp.decode(note)?.fallback, fallback)
    }

    /// The keys an unattended start's fallback is given: every app installed here, and the setup's own, so an app that
    /// merely follows a VPN default is held too. unbraid itself is never one of them, routed or not: it goes Direct.
    func testAnUnattendedStartsKeysAreEveryInstalledAppAndNeverUnbraidItself() {
        var s = Setup()
        s.apps = ["com.example.routed": "nl", "com.example.remembered": "nl"]
        s.routes.append(Route(id: "p1", socks5: Socks5Profile(name: "Office proxy", host: "203.0.113.20", port: 1080, username: nil, item: "0F6C7A44-5B1E-4B7C-9D0A-3E2B1C4D5E6F", proxyApp: "/opt/homebrew/bin/ssh")))
        let keys = Compiler.fallbackKeys(s, installed: ["com.example.installed", "app.unbraid", "com.example.routed"], own: "app.unbraid")
        XCTAssertEqual(Set(keys), ["com.example.installed", "com.example.routed", "com.example.remembered", "/opt/homebrew/bin/ssh"])
        // Routed by the user, unbraid is still left out: refusing it would cut the app off from what fixes the fallback.
        var routed = s
        routed.apps["app.unbraid"] = "nl"
        XCTAssertFalse(Compiler.fallbackKeys(routed, installed: ["app.unbraid"], own: "app.unbraid").contains("app.unbraid"))
    }

    func testOnlyADirectConfigurationWithoutAccountsOrServersIsAFallback() throws {
        var free = 0
        for name in try FileManager.default.contentsOfDirectory(atPath: XCTUnwrap(Bundle(for: Fixture.self).resourceURL).appending(path: "Fixtures/golden").path)
            where name.hasSuffix(".json") {
            let checked = try ConfigVet.check(Fixture.text("golden/\(name)"))
            let c = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(checked.utf8)) as? [String: Any])
            let exits = (c["endpoints"] as? [Any] ?? []) + (c["outbounds"] as? [[String: Any]] ?? []).filter { $0["type"] as? String != "direct" }
            let probe = (c["inbounds"] as? [[String: Any]] ?? []).contains { $0["type"] as? String == "mixed" }
            let resolvers = ((c["dns"] as? [String: Any])?["servers"] as? [[String: Any]] ?? []).contains { !["local", "fakeip"].contains($0["type"] as? String ?? "") }
            let rules = ((c["route"] as? [String: Any])?["rules"] as? [[String: Any]] ?? []) + ((c["dns"] as? [String: Any])?["rules"] as? [[String: Any]] ?? [])
            let refuses = rules.contains { ["reject", "predefined"].contains($0["action"] as? String ?? "") && $0["ip_version"] as? Int != 6 && $0["no_drop"] as? Bool != true }
            XCTAssertEqual(ConfigVet.isFallback(checked), exits.isEmpty && !probe && !resolvers && !refuses, name)
            if ConfigVet.isFallback(checked) { free += 1 }
        }
        // Direct alone (as the fallback is built), and nothing else among the shapes the compiler writes.
        XCTAssertGreaterThan(free, 0)
        // Anything that could hold a secret or reach a server, at any depth, is refused, whatever the case of its name.
        let base = try Compiler.fallback(prefs: Prefs(), selfPattern: me)
        func with(_ change: (inout [String: Any]) -> Void) throws -> String {
            var c = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(base.utf8)) as? [String: Any])
            change(&c)
            return String(decoding: try JSONSerialization.data(withJSONObject: c), as: UTF8.self)
        }
        XCTAssertTrue(ConfigVet.isFallback(base))
        let changes: [(inout [String: Any]) -> Void] = [
            { $0["endpoints"] = [["type": "wireguard", "tag": "w"]] },
            { $0["outbounds"] = ($0["outbounds"] as? [Any] ?? []) + [["type": "shadowsocks", "tag": "s"]] },
            { $0["inbounds"] = ($0["inbounds"] as? [Any] ?? []) + [["type": "mixed", "tag": "probe"]] },
            { var d = $0["dns"] as? [String: Any] ?? [:]; d["servers"] = (d["servers"] as? [Any] ?? []) + [["type": "udp", "tag": "u", "server": "1.1.1.1"]]; $0["dns"] = d },
            { var d = $0["dns"] as? [String: Any] ?? [:]; d["servers"] = (d["servers"] as? [Any] ?? []) + [["type": "tailscale", "tag": "t"]]; $0["dns"] = d },
            { var r = $0["route"] as? [String: Any] ?? [:]; r["Auth_Key"] = "tskey"; $0["route"] = r },
            { $0["outbounds"] = [["type": "direct", "tag": "direct", "password": "x"]] },
            { $0["endpoints"] = "none" },
            // DNS alone goes to the engine's resolver.
            { var r = $0["route"] as? [String: Any] ?? [:]; r["rules"] = [["action": "hijack-dns"]] + (r["rules"] as? [Any] ?? []); $0["route"] = r },
            { var r = $0["route"] as? [String: Any] ?? [:]; r["rules"] = [["port": 443, "network": "tcp", "action": "hijack-dns"]]; $0["route"] = r },
            // Nothing refused but IPv6, every lookup answered, everything else out through direct.
            { var r = $0["route"] as? [String: Any] ?? [:]; r["rules"] = [["action": "reject"]] + (r["rules"] as? [Any] ?? []); $0["route"] = r },
            { var r = $0["route"] as? [String: Any] ?? [:]; r["rules"] = [["ip_version": 4, "action": "reject"]]; $0["route"] = r },
            { var r = $0["route"] as? [String: Any] ?? [:]; r["rules"] = [["network": "icmp", "action": "reject"]]; $0["route"] = r },
            { var d = $0["dns"] as? [String: Any] ?? [:]; d["rules"] = [["action": "predefined", "rcode": "REFUSED"]]; $0["dns"] = d },
            { var r = $0["route"] as? [String: Any] ?? [:]; r["final"] = "nowhere"; $0["route"] = r },
            { var r = $0["route"] as? [String: Any] ?? [:]
              r["rules"] = [["type": "logical", "mode": "and", "action": "reject", "rules": [["network": ["tcp"]]]]]; $0["route"] = r },
            // Every lookup answered: resolved with the local resolver, and only address lookups sent to the fake one.
            { var r = $0["route"] as? [String: Any] ?? [:]; r["rules"] = [["action": "resolve", "server": "fake"]] + (r["rules"] as? [Any] ?? []); $0["route"] = r },
            { var r = $0["route"] as? [String: Any] ?? [:]; r["rules"] = [["action": "resolve", "server": "nowhere"]]; $0["route"] = r },
            { var d = $0["dns"] as? [String: Any] ?? [:]; d["rules"] = [["query_type": ["TXT"], "server": "fake"]]; $0["dns"] = d },
            { var d = $0["dns"] as? [String: Any] ?? [:]; d["rules"] = [["query_type": ["A", "TXT"], "server": "fake"]]; $0["dns"] = d },
            { var d = $0["dns"] as? [String: Any] ?? [:]; d["rules"] = [["domain_suffix": ["example.com"], "server": "fake"]]; $0["dns"] = d },
            { var d = $0["dns"] as? [String: Any] ?? [:]; d["rules"] = [["query_type": [] as [String], "server": "fake"]]; $0["dns"] = d },
            { var d = $0["dns"] as? [String: Any] ?? [:]; d["rules"] = [["query_type": [1], "server": "fake"]]; $0["dns"] = d },
            { var d = $0["dns"] as? [String: Any] ?? [:]; d["rules"] = [["server": "nowhere"]]; $0["dns"] = d },
            { var d = $0["dns"] as? [String: Any] ?? [:]; d["final"] = "fake"; $0["dns"] = d },
            { var d = $0["dns"] as? [String: Any] ?? [:]; d["final"] = nil; $0["dns"] = d },
            { var d = $0["dns"] as? [String: Any] ?? [:]
              d["servers"] = (d["servers"] as? [Any] ?? []) + [["type": "fakeip", "tag": "local", "inet4_range": "198.18.0.0/15"]]; $0["dns"] = d },
            { var d = $0["dns"] as? [String: Any] ?? [:]; d["rules"] = [["query_type": ["aaaa"], "server": "fake"]]; $0["dns"] = d },
            { var r = $0["route"] as? [String: Any] ?? [:]; r["default_domain_resolver"] = "fake"; $0["route"] = r },
            { var r = $0["route"] as? [String: Any] ?? [:]; r["default_domain_resolver"] = nil; $0["route"] = r },
            // Tags and types swapped: a fake resolver tagged "local", the local one under another tag as the final.
            { var d = $0["dns"] as? [String: Any] ?? [:]
              d["servers"] = [["type": "fakeip", "tag": "local", "inet4_range": "198.18.0.0/15"], ["type": "local", "tag": "real"]]
              d["final"] = "real"; d["rules"] = [] as [Any]; $0["dns"] = d
              var r = $0["route"] as? [String: Any] ?? [:]
              r["rules"] = (r["rules"] as? [[String: Any]] ?? []).filter { $0["action"] as? String != "resolve" }; $0["route"] = r },
        ]
        for (i, change) in changes.enumerated() { XCTAssertFalse(ConfigVet.isFallback(try with(change)), "change \(i)") }
        XCTAssertFalse(ConfigVet.isFallback("not json"))
        // Address lookups for the fake resolver, listed or alone, and anything for the local one, are fine.
        let fine: [(inout [String: Any]) -> Void] = [
            { var d = $0["dns"] as? [String: Any] ?? [:]; d["rules"] = [["query_type": ["AAAA", "A"], "server": "fake"]]; $0["dns"] = d },
            { var d = $0["dns"] as? [String: Any] ?? [:]; d["rules"] = [["query_type": "A", "server": "fake"]]; $0["dns"] = d },
            { var d = $0["dns"] as? [String: Any] ?? [:]; d["rules"] = [["query_type": ["TXT"], "server": "local"]]; $0["dns"] = d },
        ]
        for (i, change) in fine.enumerated() { XCTAssertTrue(ConfigVet.isFallback(try with(change)), "fine \(i)") }
    }

    func testPauseWithLocalNamesPassesExtensionVet() throws {
        let input = timedPauseSource()
        let paused = Compiler.Input(setup: Compiler.pausedSetup(input.setup), links: [:], apps: input.apps,
                                    selfPattern: input.selfPattern, tsSuffix: input.tsSuffix,
                                    siteDomain: .given(input.websiteDomain), protectsTailnetDNS: true)
        XCTAssertTrue(paused.needsPauseTunnel)
        let checked = try ConfigVet.check(Compiler.compile(paused))
        // PacketTunnelProvider rebuilds the guard even when the reload can keep the current fake address block.
        XCTAssertEqual(try ConfigVet.fakeBlock(checked, 0), checked)
        XCTAssertNoThrow(try ConfigVet.fakeBlock(checked, 1))
        let walk = try EngineWalk(checked)
        for type in ["A", "AAAA", "TXT", "HTTPS", "SVCB"] {
            XCTAssertEqual(walk.lookup("printer.lan", type), "rcode:REFUSED", type)
        }
        XCTAssertEqual(walk.dial(RestoreTraffic.otherProgram, name: "printer.lan", answer: ["192.168.1.1"]), "reject")
        XCTAssertEqual(walk.lookup("uncovered.example", "TXT"), "server:local")
    }

    func testLocalNamesProtectionPassesFallbackExtensionVet() throws {
        let input = timedPauseSource()
        let denied = try ConfigVet.check(Compiler.denyAll(input))
        let stale = try ConfigVet.check(Compiler.staleFallback(input.setup, selfPattern: input.selfPattern, apps: input.apps))
        let emergency = try ConfigVet.check(Compiler.fallback(prefs: input.setup.prefs, selfPattern: input.selfPattern))
        XCTAssertTrue(ConfigVet.isFallback(stale, blocks: true), "stale fallback XPC vet")
        XCTAssertTrue(ConfigVet.isFallback(emergency), "emergency fallback XPC vet")
        for (label, checked) in [("deny-all", denied), ("stale fallback", stale), ("emergency fallback", emergency)] {
            XCTAssertNoThrow(try ConfigVet.fakeBlock(checked, 1), label)
        }
    }

    private func timedPauseSource() -> Compiler.Input {
        var prefs = Prefs()
        prefs.tailnetDns = true
        prefs.dnsRules = [DnsRule(names: "lan", server: "192.168.1.1", via: .tailscale)]
        let setup = Setup(routes: [], defaultRoute: DIRECT, apps: [:], favorites: [], home: Home(tailscale: true), prefs: prefs)
        return Compiler.Input(setup: setup, links: [:], apps: [:], selfPattern: "^/unbraid$", tsSuffix: nil)
    }

    func testEmergencyFallbackRequiresMatchingEarlyDNSAndTunnelRefusals() throws {
        var prefs = Prefs()
        prefs.dnsRules = [DnsRule(names: "home.arpa", server: "192.0.2.53", via: .wireGuard),
                          DnsRule(names: "lab.lan", server: "192.0.2.54", via: .tailscale)]
        let json = try Compiler.fallback(prefs: prefs, selfPattern: "^/unbraid$")
        XCTAssertTrue(ConfigVet.isFallback(try ConfigVet.check(json)))
        XCTAssertFalse(json.contains("192.0.2.53"))
        XCTAssertFalse(json.contains("192.0.2.54"))

        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
        let changes: [(String, ([[String: Any]]) -> [[String: Any]])] = [
            ("dns", { Array($0.dropFirst()) }),
            ("dns", { Array($0.dropFirst()) + $0.prefix(1) }),
            ("dns", { [["domain_suffix": ["elsewhere.lan"], "action": "predefined", "rcode": "REFUSED"]] + $0 }),
            ("route", { rules in rules.filter { $0["domain_suffix"] == nil } }),
            ("route", { rules in rules.filter { $0["network"] as? String != "tcp" } }),
            ("route", { rules in rules.filter { $0["domain_suffix"] == nil } + rules.filter { $0["domain_suffix"] != nil } }),
            ("route", { $0 + [["process_name": ["fixture"], "action": "reject"]] }),
        ]
        for (index, (section, mutate)) in changes.enumerated() {
            var altered = root
            var part = try XCTUnwrap(root[section] as? [String: Any])
            part["rules"] = mutate(try XCTUnwrap(part["rules"] as? [[String: Any]]))
            altered[section] = part
            let candidate = String(decoding: try JSONSerialization.data(withJSONObject: altered), as: UTF8.self)
            if let checked = try? ConfigVet.check(candidate) {
                XCTAssertFalse(ConfigVet.isFallback(checked), "change \(index)")
            }
        }
    }

    func testTheSealedFallbackIsMarkedAndAnOlderCopyIsNot() throws {
        let fallback = try XCTUnwrap(SealedPolicy.decode(XCTUnwrap(SealedPolicy.encode("{}", owner: 501, search: "", fallback: true))))
        XCTAssertTrue(fallback.fallback)
        XCTAssertEqual(fallback.search, "")
        XCTAssertFalse(try XCTUnwrap(SealedPolicy.decode(XCTUnwrap(SealedPolicy.encode("{}", owner: 501)))).fallback)
        // Only JSON's true marks it.
        for text in [#"{"config":"{}","owner":501,"fallback":1}"#, #"{"config":"{}","owner":501,"fallback":"true"}"#, #"{"config":"{}","owner":501}"#] {
            XCTAssertFalse(try XCTUnwrap(SealedPolicy.decode(Data(text.utf8))).fallback, text)
        }
    }

    func testTheFallbackNeverTakesTheirPlaceFromACopyThatStartsOrIsAnotherUsers() {
        // Nothing there, or nothing of theirs that starts: the fallback goes in.
        XCTAssertTrue(Ownership.mayFallback(501, seal: .none, startable: false, dropPending: false))
        XCTAssertTrue(Ownership.mayFallback(501, seal: .owner(501), startable: false, dropPending: false), "a failed sealing, or an interrupted fallback")
        XCTAssertTrue(Ownership.mayFallback(501, seal: .legacy, startable: false, dropPending: false), "nobody's, never started")
        XCTAssertTrue(Ownership.mayFallback(501, seal: .unreadable, startable: false, dropPending: true), "its drop failed: it goes anyway")
        // A copy that starts, anyone's, and another user's or one that can't be told, stays.
        XCTAssertFalse(Ownership.mayFallback(501, seal: .owner(501), startable: true, dropPending: false))
        XCTAssertFalse(Ownership.mayFallback(501, seal: .owner(502), startable: true, dropPending: false))
        XCTAssertFalse(Ownership.mayFallback(501, seal: .owner(502), startable: false, dropPending: false), "another user's, refused or not")
        XCTAssertFalse(Ownership.mayFallback(501, seal: .unreadable, startable: false, dropPending: false))
        XCTAssertFalse(Ownership.mayFallback(501, seal: .owner(501), startable: true, dropPending: true), "a copy that starts never goes")
    }

    func testOnlyThatVeryFallbackIsDroppedOnceConnectOnDemandIsOff() {
        let id = UUID().uuidString, other = UUID().uuidString
        XCTAssertTrue(Ownership.dropsFallback(501, expected: id, current: id, seal: .owner(501), fallback: true))
        XCTAssertFalse(Ownership.dropsFallback(501, expected: id, current: other, seal: .owner(501), fallback: true), "sealed again since")
        XCTAssertFalse(Ownership.dropsFallback(501, expected: id, current: id, seal: .owner(501), fallback: false), "a real copy")
        XCTAssertFalse(Ownership.dropsFallback(501, expected: id, current: id, seal: .owner(502), fallback: true), "another user's")
        XCTAssertFalse(Ownership.dropsFallback(501, expected: id, current: nil, seal: .owner(501), fallback: true), "no id: can't be told")
        XCTAssertFalse(Ownership.dropsFallback(501, expected: "unknown", current: "unknown", seal: .owner(501), fallback: true))
        XCTAssertFalse(Ownership.dropsFallback(501, expected: id, current: id, seal: .unreadable, fallback: true))
    }

    func testEveryUserIsToldThatTheFallbackIsSealedOrRunsButOnlyItsOwnerItsRevisions() {
        let a = Staging.revision("A")
        XCTAssertEqual(Ownership.revisions(501, running: (a, 501), sealed: (a, 501), fallback: (true, true)),
                       ["running": a, "durable": a, "startable": "1", "fallback-running": "1", "fallback-durable": "1"])
        XCTAssertEqual(Ownership.revisions(502, running: (a, 501), sealed: (a, 501), fallback: (true, true)),
                       ["foreign": "1", "startable": "1", "fallback-running": "1", "fallback-durable": "1"])
        XCTAssertEqual(Ownership.revisions(502, running: nil, sealed: (a, 501), fallback: (false, true)), ["startable": "1", "fallback-durable": "1"])
        XCTAssertEqual(Ownership.revisions(502, running: (a, 501), sealed: nil, fallback: (true, false)), ["foreign": "1", "fallback-running": "1"])
        XCTAssertEqual(Ownership.revisions(501, running: (nil, 501), sealed: nil, fallback: (true, false)), [:], "mid-reload: not told")
        XCTAssertEqual(Ownership.revisions(502, running: (a, 501), sealed: (a, 501)), ["foreign": "1", "startable": "1"], "a real copy")
    }
}

extension ConfigVetTests {
    func testProviderWireGuardMtu1420IsAccepted() throws {
        var config = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(Fixture.text("golden/example.json").utf8)) as? [String: Any])
        var endpoints = try XCTUnwrap(config["endpoints"] as? [[String: Any]])
        let index = try XCTUnwrap(endpoints.firstIndex { $0["type"] as? String == "wireguard" })
        endpoints[index]["mtu"] = 1420
        config["endpoints"] = endpoints
        let data = try JSONSerialization.data(withJSONObject: config)
        XCTAssertNoThrow(try ConfigVet.check(String(decoding: data, as: UTF8.self)))
    }
}

extension ConfigVetTests {
    func testMullvadBlockingResolverIsAccepted() throws {
        var config = try example()
        var dns = try XCTUnwrap(config["dns"] as? [String: Any])
        var servers = try XCTUnwrap(dns["servers"] as? [[String: Any]])
        let index = try XCTUnwrap(servers.firstIndex { $0["tag"] as? String == "dns-r-nl" })
        servers[index]["server"] = "100.64.0.63"
        dns["servers"] = servers
        config["dns"] = dns
        let data = try JSONSerialization.data(withJSONObject: config)
        XCTAssertNoThrow(try ConfigVet.check(String(decoding: data, as: UTF8.self)))
    }
}

extension ConfigVetTests {
    func testNetbirdRecordDNSAndRouteMustMatchTheSameNames() throws {
        var setup = Setup(routes: [], defaultRoute: DIRECT)
        setup.home.netbird = true
        setup.home.nbManagementUrl = "https://management.example.org"
        setup.home.nbPrivateKey = Data(repeating: 1, count: 32).base64EncodedString()
        setup.prefs.netbirdDns = true
        setup.home.nbDns = [.init(names: "app.example.org", servers: [], applies: true)]
        let config = try Compiler.compile(.init(setup: setup, links: [:], apps: [:], selfPattern: "unbraid"))
        XCTAssertNoThrow(try ConfigVet.check(config))
        var root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(config.utf8)) as? [String: Any])
        var route = try XCTUnwrap(root["route"] as? [String: Any])
        var rules = try XCTUnwrap(route["rules"] as? [[String: Any]])
        let index = try XCTUnwrap(rules.firstIndex { $0["domain"] as? [String] == ["app.example.org"] && $0["action"] as? String == "resolve" })
        let exact = rules[index].removeValue(forKey: "domain")
        rules[index]["domain_suffix"] = exact
        route["rules"] = rules
        root["route"] = route
        XCTAssertThrowsError(try ConfigVet.check(configText(root)))
    }

    func testNetbirdEndpointAndResolverValidation() throws {
        var setup = Setup(routes: [], defaultRoute: DIRECT)
        setup.home.netbird = true
        setup.home.nbManagementUrl = "https://management.example.org"
        setup.home.nbPrivateKey = Data(repeating: 1, count: 32).base64EncodedString()
        let input = Compiler.Input(setup: setup, links: [:], apps: [:], selfPattern: "unbraid")
        let base = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(Compiler.compile(input).utf8)) as? [String: Any])
        func check(_ endpoint: [String: Any], _ resolver: [String: Any], twice: String? = nil) throws -> String {
            var root = base
            var endpoints = try XCTUnwrap(root["endpoints"] as? [[String: Any]]).filter { $0["type"] as? String != "netbird" }
            var dns = try XCTUnwrap(root["dns"] as? [String: Any])
            var servers = try XCTUnwrap(dns["servers"] as? [[String: Any]]).filter { $0["type"] as? String != "netbird" }
            endpoints.append(endpoint); servers.append(resolver)
            if twice == "endpoint" { endpoints.append(endpoint.merging(["tag": "home-nb2"]) { $1 }) }
            if twice == "resolver" { servers.append(resolver.merging(["tag": "dns-netbird2"]) { $1 }) }
            root["endpoints"] = endpoints; dns["servers"] = servers; root["dns"] = dns
            return try ConfigVet.check(String(decoding: JSONSerialization.data(withJSONObject: root), as: UTF8.self))
        }
        let endpoint: [String: Any] = ["type": "netbird", "tag": "home-nb", "management_url": "https://management.example.org",
                                       "private_key": Data(repeating: 1, count: 32).base64EncodedString(), "hostname": "example"]
        let resolver = ["type": "netbird", "tag": "dns-netbird", "endpoint": "home-nb"]
        XCTAssertNoThrow(try check(endpoint, resolver))
        XCTAssertThrowsError(try check(endpoint, resolver, twice: "endpoint"))
        XCTAssertThrowsError(try check(endpoint, resolver, twice: "resolver"))
        for change in [["management_url": "http://management.example.org"], ["unknown": "value"],
                       ["path": "/example/file"], ["private_key": "YQ=="], ["private_key": "invalid"]] {
            XCTAssertThrowsError(try check(endpoint.merging(change) { $1 }, resolver))
        }
        XCTAssertThrowsError(try check(endpoint, resolver.merging(["endpoint": "missing"]) { $1 }))
        XCTAssertThrowsError(try check(endpoint, resolver.merging(["unknown": "value"]) { $1 }))
    }

    /// While the list is open, a network whose router answers late becomes available; the rest stays as it was.
    func testANetworkRecognisedLaterBecomesAvailable() {
        func row(_ range: String, _ known: Bool, here: Bool = true) -> LocalNetworks.Row {
            .init(range: range, interface: "en7", kind: .ethernet, here: here, recognisable: known, chosen: false)
        }
        let shown = [row("192.0.2.0/24", true), row("198.51.100.0/24", false), row("203.0.113.0/24", false)]
        let newer = [row("192.0.2.0/24", false, here: false), row("198.51.100.0/24", true), row("10.0.0.0/24", true)]
        XCTAssertEqual(LocalNetworks.recognised(shown, in: newer), [shown[0], row("198.51.100.0/24", true), shown[2]])
        XCTAssertEqual(LocalNetworks.recognised(shown, in: []), shown)
        var saved = row("198.51.100.0/24", true, here: false)
        saved.interface = nil
        XCTAssertEqual(LocalNetworks.recognised(shown, in: [saved]), shown, "a saved network with the same addresses is another one")
    }
}
