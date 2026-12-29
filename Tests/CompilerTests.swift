import CryptoKit
import Network
import XCTest

private typealias O = [String: Any]

final class CompilerTests: XCTestCase {
    func testSealedConfigurationSelectsTheSameAccountAtStart() throws {
        var s = Setup(routes: [], defaultRoute: DIRECT)
        s.home.tailscale = true
        for id in [nil, "abcd1234"] {
            s.home.tsAccount = id
            let input = Compiler.Input(setup: s, links: [:], apps: [:], selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil)
            let checked = try ConfigVet.check(Compiler.compile(input))
            let data = try XCTUnwrap(SealedPolicy.encode(checked, owner: 501))
            XCTAssertTrue(SealedPolicy.accepts(data, appStarted: false))
            let sealed = try XCTUnwrap(SealedPolicy.decode(data))
            XCTAssertEqual(try ConfigVet.tailscaleAccount(sealed.config), id ?? "")
            XCTAssertTrue(try ConfigVet.owned(checked, by: 501).contains(ConfigVet.tailscaleDirectory(501, account: id ?? "")))
        }
    }

    func testProtonListsAreOnInThisBuild() {
        XCTAssertTrue(ProtonSetup.production)
    }

    /// With the switch off (`Compiler.Input.protonSourceSelectionEnabled`), a Proton route compiles as before Proton's lists.
    func testProtonSwitchOffKeepsCompiledBytes() throws {
        let server = Server(name: "Example", host: "peer.example", ip: "1.2.3.4", publicKey: ProviderFixtures.key, load: -1)
        let peer = WgPeer(name: server.name, privateKey: ProviderFixtures.priv, address: ["10.2.0.2/32"],
                          publicKey: server.publicKey, endpoint: "1.2.3.4:51820", allowedIps: ["0.0.0.0/0"], dns: ["10.2.0.1"])
        let baseline = Route(id: "exit", loc: Location(provider: "example"))
        var input = Compiler.Input(setup: Setup(routes: [baseline], defaultRoute: baseline.id),
                                   links: [baseline.id: .wg(server, peer)], apps: [:], selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil)
        input.protonSourceSelectionEnabled = false
        let expected = Array(try Compiler.compile(input).utf8)
        for provider in ["proton", "proton-free"] {
            let legacy = Location(provider: provider)
            let scoped = ProtonSetup.location(legacy, source: .firstParty, account: UUID())
            for location in [legacy, scoped] {
                input.setup.routes[0].loc = location
                let compiled = try Compiler.compileWithInstalledManifest(input)
                XCTAssertTrue(Array(compiled.config.utf8) == expected, "\(provider) changed config bytes while Proton is off")
                XCTAssertTrue(Array(try Compiler.compile(input).utf8) == expected)
            }
        }
    }

    func testProtonCompilerRequiresTheLocationAndLinkToAgreeOnSource() async throws {
        let plan = Proton()
        let accountID = UUID()
        let row = try XCTUnwrap(try plan.filtered(plan.catalogue.pinned().entries).first { $0.ipv4 != nil && $0.serverName != nil })
        let scope = ProtonSourceIdentity.Scope(account: accountID, plan: .paid, source: .firstParty, sourceIncarnation: UUID())
        let catalogue = ProtonCatalogue(authenticated: .init(scope: scope, entries: [row], maxTier: 2), provider: plan.id)
        plan.directory.publish(catalogue)
        defer { plan.directory.clear(for: accountID) }
        let old = Location(provider: plan.id, country: row.place, pinned: try Catalog.server(row))
        let direct = ProtonSetup.location(Location(provider: plan.id, country: row.place), source: .firstParty, account: accountID)
        var credentials = try await ProviderFixtures.signed(plan)
        credentials.protonSessionID = accountID
        credentials.protonCatalogue = true
        let blob = String(decoding: try JSONEncoder().encode(credentials), as: UTF8.self)
        let outside = ProtonSetup.location(Location(provider: plan.id, country: row.place), source: .thirdParty, account: accountID)
        let oldLink = try await plan.connect(old, blob, sourceSelectionEnabled: true)
        let directLink = try await plan.connect(direct, blob, sourceSelectionEnabled: true)
        let route = Route(id: "exit", loc: direct)
        var input = Compiler.Input(setup: Setup(routes: [route], defaultRoute: route.id),
                                   links: [route.id: directLink], apps: [:], selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil)
        input.protonSourceSelectionEnabled = true
        XCTAssertNoThrow(try Compiler.compileWithInstalledManifest(input))

        input.links[route.id] = oldLink
        XCTAssertThrowsError(try Compiler.compile(input))
        input.setup.routes[0].loc = old
        XCTAssertNoThrow(try Compiler.compile(input))
        input.links[route.id] = directLink
        XCTAssertThrowsError(try Compiler.compile(input))
        input.setup.routes[0].loc = outside
        XCTAssertThrowsError(try Compiler.compile(input))

        input.setup.routes[0].loc = direct
        input.setup.routes[0].loc.country = "Different country"
        XCTAssertThrowsError(try Compiler.compile(input))
        input.setup.routes[0].loc = direct
        var (server, peer) = try ProviderFixtures.wg(directLink)
        peer.endpoint = "1.2.3.4:51820"
        input.links[route.id] = .wg(server, peer)
        XCTAssertThrowsError(try Compiler.compile(input))
        input.links[route.id] = directLink
        plan.directory.publish(ProtonCatalogue(authenticated: catalogue.authenticated, provider: plan.id))
        XCTAssertThrowsError(try Compiler.compile(input))

        input.setup.routes[0].loc = old
        (server, peer) = try ProviderFixtures.wg(oldLink)
        server.ip = "1.2.3.4"
        peer.endpoint = "1.2.3.4:51820"
        input.links[route.id] = .wg(server, peer)
        XCTAssertThrowsError(try Compiler.compile(input))
    }

    func testProtonCompilerChecksTheViaSourceBeforeSharingTunnels() async throws {
        var plan = ProtonFree()
        let entryRow = try XCTUnwrap(try plan.catalogue.pinned().entries.first { $0.free && $0.ipv4 != nil && $0.serverName != nil })
        plan.catalogue.live = { [entryRow] }
        plan.catalogue.saved = nil
        var credentials = try await ProviderFixtures.signed(plan)
        credentials.protonCatalogue = true
        let accountID = UUID()
        credentials.protonSessionID = accountID
        let blob = String(decoding: try JSONEncoder().encode(credentials), as: UTF8.self)
        let outside = ProtonSetup.location(Location(provider: plan.id, country: entryRow.place), source: .thirdParty, account: accountID)
        let entry = Route(id: "entry", loc: outside)
        let link = try await plan.connect(outside, blob, sourceSelectionEnabled: true)
        var (exitServer, exitPeer) = try ProviderFixtures.wg(link)
        exitServer.ip = "1.2.3.4"
        exitPeer.endpoint = "1.2.3.4:51820"
        exitPeer.privateKey = ProviderFixtures.key2
        let exit = Route(id: "exit", loc: Location(provider: "example"), via: entry.id)
        let setup = Setup(routes: [exit, entry], defaultRoute: exit.id)
        var input = Compiler.Input(setup: setup, links: [entry.id: link, exit.id: .wg(exitServer, exitPeer)],
                                   apps: [:], selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil)
        input.protonSourceSelectionEnabled = true
        XCTAssertNoThrow(try Compiler.compile(input))
        input.setup.routes[1].loc = ProtonSetup.location(Location(provider: plan.id, country: entryRow.place),
                                                         source: .firstParty, account: accountID)
        XCTAssertThrowsError(try Compiler.compile(input))
        input.setup.routes[1].loc = outside
        plan.directory.refreshedOutside()
        XCTAssertThrowsError(try Compiler.compile(input))
    }

    func testPendingTailscalePermissionFollowsEffectiveEndpoint() throws {
        let node = Route(id: "exit", tsExit: "100.64.0.5")
        var setup = Setup(routes: [node], defaultRoute: DIRECT)
        setup.home.tsAuthKey = "synthetic-pending-key"
        setup.home.tsControlUrl = "https://control.invalid"
        setup.sites = ["wiki.corp.example": node.id]
        let proof = try XCTUnwrap(TsLogin.PendingKeyProof(setup.home))
        var input = Compiler.Input(setup: setup, links: [:], apps: [:], selfPattern: Compiler.pattern(forPath: selfApp),
                                   tsSuffix: nil, siteDomain: .given(nil), pendingTailscaleKey: proof)

        func check(_ input: Compiler.Input, required: Bool) throws {
            let contents = try parse(Compiler.compile(input))
            let key = exitNodeEndpoint(contents)?["auth_key"] as? String
            let permission = Compiler.PendingTailscalePermission(input)
            XCTAssertEqual(key, required ? setup.home.tsAuthKey : nil)
            XCTAssertEqual(permission.required, required)
            XCTAssertEqual(permission.allows(nil), !required)
            XCTAssertTrue(permission.allows(proof))
        }

        try check(input, required: true)
        input.blocked = [node.id]
        try check(input, required: false)
        input.blocked = []
        input.siteDomain = .given("corp.example")
        try check(input, required: false)
        input.setup.home.tailscale = true
        try check(input, required: true)
        input.setup.home.tsEnrolled = "synthetic-enrollment"
        try check(input, required: false)
        XCTAssertEqual(input.setup.home.tsAuthKey, setup.home.tsAuthKey)
    }

    func testPendingTailscaleSnapshotCannotReacquireIssuance() throws {
        var setup = Setup()
        setup.home.tailscale = true
        setup.home.tsAuthKey = "synthetic-pending-key"
        let old = try XCTUnwrap(TsLogin.PendingKeyProof(setup.home))
        let replacement = try XCTUnwrap(TsLogin.PendingKeyProof(setup.home))
        XCTAssertNotEqual(old, replacement)
        let input = Compiler.Input(setup: setup, links: [:], apps: [:], selfPattern: Compiler.pattern(forPath: selfApp),
                                   tsSuffix: nil, tsLoginPending: true, pendingTailscaleKey: old)
        let live = Compiler.PendingTailscalePermission(input)
        XCTAssertTrue(live.allows(old))
        XCTAssertFalse(live.allows(replacement))

        let record = Running.State(setup: input.setup, links: [:], accounts: [:])
        let persisted = try Setup.trustedEncoder().encode(record)
        let read = try Setup.trustedDecoder().decode(Running.State.self, from: persisted)
        var replay = Compiler.Input(setup: read.setup, links: read.links, apps: [:], selfPattern: input.selfPattern, tsSuffix: nil)
        XCTAssertEqual(replay.setup, input.setup)
        let historical = Compiler.PendingTailscalePermission(replay)
        XCTAssertTrue(historical.required)
        XCTAssertFalse(historical.allows(old))
        XCTAssertFalse(historical.allows(replacement))

        replay.pendingTailscaleKey = old
        replay.setup.home.tsControlUrl = "https://other.invalid"
        XCTAssertFalse(Compiler.PendingTailscalePermission(replay).allows(old))
        let unattended = try XCTUnwrap(Compiler.unattended(input))
        XCTAssertTrue(Compiler.PendingTailscalePermission(unattended).allows(old))
        XCTAssertFalse(Compiler.PendingTailscalePermission(unattended).allows(replacement))

        let denied = Compiler.denyAllInput(input)
        let protective = Compiler.PendingTailscalePermission(denied)
        XCTAssertFalse(protective.required)
        XCTAssertTrue(protective.allows(nil))
        XCTAssertNil(exitNodeEndpoint(try parse(Compiler.denyAll(denied))))
        let fallback = try Compiler.staleFallback(input.setup, selfPattern: input.selfPattern, apps: [:])
        XCTAssertNil(exitNodeEndpoint(try parse(fallback)))
        XCTAssertFalse(fallback.contains("synthetic-pending-key"))
    }

    func testUnattendedProxyGatingCanExposeAPendingTailscaleKey() throws {
        var setup = proxied()
        setup.defaultRoute = DIRECT
        let exit = Route(id: "ts-exit", tsExit: "100.64.0.5")
        setup.routes.append(exit)
        setup.home.tailscale = false
        setup.sites = [:]
        setup.home.tsAuthKey = "synthetic-pending-key"
        setup.apps = ["com.p": exit.id, "com.c": "p1"]
        setup.routes[3].socks5?.proxyApp = "com.p"
        let proof = try XCTUnwrap(TsLogin.PendingKeyProof(setup.home))
        var live = Compiler.Input(setup: setup, links: links(setup), apps: patterns(setup),
                                  selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil, pendingTailscaleKey: proof)
        live.links["p1"] = LinkPicker.imported(setup.routes[3])
        live.socks5 = [Self.proxyItem: Self.proxyPassword]
        XCTAssertEqual(Compiler.gated(live).setup.apps["com.p"], DIRECT)
        XCTAssertNil(exitNodeEndpoint(try parse(Compiler.compile(live))))
        XCTAssertFalse(Compiler.PendingTailscalePermission(live).required)

        let unattended = try XCTUnwrap(Compiler.unattended(live))
        let compiled = try Compiler.compile(unattended)
        var withoutProof = unattended
        withoutProof.pendingTailscaleKey = nil
        XCTAssertEqual(try Compiler.compile(withoutProof), compiled)
        let config = try parse(compiled)
        XCTAssertEqual(exitNodeEndpoint(config)?["auth_key"] as? String, setup.home.tsAuthKey)
        let admission = Compiler.PendingTailscalePermission(unattended)
        XCTAssertTrue(admission.required)
        XCTAssertFalse(admission.allows(nil))
        XCTAssertTrue(admission.allows(proof))
    }

    func testPendingTailscaleRecoveryDistinguishesOwnershipAndDisruption() {
        typealias Permission = Compiler.PendingTailscalePermission
        XCTAssertEqual(Permission.decision(ownsChange: true, allows: true, disrupted: false), .proceed)
        XCTAssertEqual(Permission.decision(ownsChange: true, allows: false, disrupted: false), .untouched)
        XCTAssertEqual(Permission.decision(ownsChange: true, allows: false, disrupted: true), .recover)
        XCTAssertEqual(Permission.decision(ownsChange: false, allows: false, disrupted: true), .superseded)
        XCTAssertEqual(Permission.decision(ownsChange: false, allows: true, disrupted: false), .superseded)
    }

    func testPendingTailscaleSealCannotBeArmedOnAmbiguousReplacement() throws {
        var setup = Setup()
        setup.home.tailscale = true
        setup.home.tsAuthKey = "synthetic-pending-key"
        let first = try XCTUnwrap(TsLogin.PendingKeyProof(setup.home))
        let second = try XCTUnwrap(TsLogin.PendingKeyProof(setup.home))
        var input = Compiler.Input(setup: setup, links: [:], apps: [:], selfPattern: Compiler.pattern(forPath: selfApp),
                                   tsSuffix: nil, pendingTailscaleKey: first)
        let previous = Compiler.PendingTailscalePermission(input)
        input.pendingTailscaleKey = second
        let attempted = Compiler.PendingTailscalePermission(input)
        let protective = Compiler.PendingTailscalePermission(Compiler.denyAllInput(input))
        var seal = Compiler.PendingTailscaleSeal.noKnownPending

        seal.submitted(previous)
        XCTAssertTrue(seal.allows(first))
        XCTAssertFalse(seal.allows(second))
        seal.submitted(protective)
        XCTAssertFalse(seal.allows(nil), "A credential-free apply does not prove a new seal")
        seal.submitted(attempted)
        XCTAssertFalse(seal.allows(first))
        XCTAssertFalse(seal.allows(second))
        seal.confirmed(attempted)
        XCTAssertTrue(seal.allows(second))
        XCTAssertFalse(seal.allows(first))
        seal.confirmed(protective)
        XCTAssertTrue(seal.allows(nil))
    }

    func testLocalTailscaleNameOnlyChangesItsEndpoint() throws {
        var setup = example
        setup.home.tailscale = true
        let baseline = try raw(setup)
        let endpoint = try XCTUnwrap((try parse(baseline)["endpoints"] as? [O])?.first { $0["type"] as? String == "tailscale" })
        XCTAssertEqual(endpoint["hostname"] as? String, "unbraid")
        let name = "synthetic-node"
        setup.localTailscaleName = name
        let renamed = try raw(setup)
        let renamedEndpoint = try XCTUnwrap((try parse(renamed)["endpoints"] as? [O])?.first { $0["type"] as? String == "tailscale" })
        XCTAssertEqual(renamedEndpoint["hostname"] as? String, name)
        XCTAssertEqual(renamed.replacingOccurrences(of: name, with: "unbraid"), baseline)
        let blocked = try Compiler.denyAll(Compiler.Input(setup: setup, links: links(setup), apps: patterns(setup),
                                                        selfPattern: Compiler.pattern(forPath: selfApp)))
        XCTAssertFalse(blocked.contains(name))

        setup.home.tailscale = false
        let unused = try raw(setup)
        setup.localTailscaleName = nil
        XCTAssertEqual(try raw(setup), unused)
    }

    func testCustomDeviceNamePersistsThroughExtensionReplacementAndReconnect() throws {
        var named = Setup()
        named.home.tailscale = true
        named.prefs.alwaysOn = true
        named.localTailscaleName = "synthetic-node"
        let saved = try Setup.trustedEncoder().encode(named)
        let replaced = try Setup.trustedDecoder().decode(Setup.self, from: saved)
        XCTAssertEqual(replaced.localTailscaleName, named.localTailscaleName)

        XCTAssertEqual(Lifecycle.ready(replaced: true, read: .record, held: false, provenance: .same), .connect)
        XCTAssertEqual(Lifecycle.ready(replaced: true, read: .record, held: false, provenance: .same, stopped: true), .reseal)

        let config = try ConfigVet.check(raw(replaced))
        let seal = try XCTUnwrap(SealedPolicy.encode(config, owner: 501, setup: "current"))
        XCTAssertTrue(SealedPolicy.accepts(seal, appStarted: false))
        let sealed = try XCTUnwrap(SealedPolicy.decode(seal))
        XCTAssertEqual(SetupStamp.unattended(sealed: SetupStamp.of(sealed: seal), fallbackCopy: sealed.fallback,
                                            noted: .stamp("current"), hasFallback: false), .sealed)
        XCTAssertEqual(SetupStamp.unattended(sealed: SetupStamp.of(sealed: seal), fallbackCopy: sealed.fallback,
                                            noted: .stamp("newer"), hasFallback: false), .refused)
        let endpoints = try XCTUnwrap(try parse(sealed.config)["endpoints"] as? [O])
        XCTAssertEqual(endpoints.first { $0["type"] as? String == "tailscale" }?["hostname"] as? String, named.localTailscaleName)

        // The 1.4.8 extension’s SealedPolicy accepts numeric formats >= 2. Its ConfigVet allows hostname.
        // This is the sealed start payload, separate from the desktop app’s Setup codec.
        let legacySeal = try XCTUnwrap(JSONSerialization.jsonObject(with: seal) as? O)
        XCTAssertGreaterThanOrEqual(try XCTUnwrap(legacySeal["format"] as? Int), 2)
        XCTAssertEqual(legacySeal["config"] as? String, sealed.config)
    }

    func testTemporaryRouteCompilesAndPassesVet() throws {
        var s = example
        s.apps = [:]
        s.testing = ["us"]
        XCTAssertEqual(Set(s.activeRoutes.map(\.id)), ["nl", "us"])
        let config = try raw(s)
        XCTAssertNoThrow(try ConfigVet.check(config))
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(config.utf8)) as? [String: Any])
        XCTAssertTrue(((object["endpoints"] as? [[String: Any]]) ?? []).contains { ($0["tag"] as? String) == "r-us" })
    }

    func testProtectionModelAndMigration() throws {
        XCTAssertNil(Filter(id: "nextdns", value: "a-b").server)
        XCTAssertEqual(Filter(id: "nextdns", value: "abc123").server?.path, "/abc123")
        for value in ["http://x.org", "https://x.org:99999/q", "tls://x.org/path", "dns.example.org", "1.2.3", "https://a b", "https://x.org/q%", "https://x.org/q%GG", "https://.example.org/query"] {
            XCTAssertNil(FilterServer.own(value), value)
        }
        XCTAssertEqual(FilterServer.own("https://x.org/a%2Fb")?.path, "/a%2Fb")
        XCTAssertEqual(FilterServer.own("tls://dns.example.org")?.port, 853)
        XCTAssertEqual(FilterServer.own("HTTPS://x.org/q")?.path, "/q")
        let old = Data(#"{"prefs":{"customDns":["1.1.1.1"]}}"#.utf8)
        let setup = try JSONDecoder().decode(Setup.self, from: old)
        XCTAssertEqual(setup.prefs.filter, Filter(id: "own", value: "1.1.1.1", routes: true))
        XCTAssertTrue(setup.prefs.customDns.isEmpty)
        let restored = try JSONDecoder().decode(Setup.self, from: JSONEncoder().encode(setup))
        XCTAssertEqual(restored.prefs.filter, setup.prefs.filter)
        let peer = #"{"name":"old","privateKey":"k","address":["10.0.0.2/32"],"publicKey":"p","endpoint":"host:1","allowedIps":["0.0.0.0/0"]}"#
        let fixture = "{\"routes\":[{\"id\":\"x\",\"wg\":\(peer)}],\"home\":{\"wg\":\(peer)},\"servers\":[{\"id\":\"x\",\"wg\":\(peer)}]}"
        let oldSetup = try JSONDecoder().decode(Setup.self, from: Data(fixture.utf8))
        XCTAssertEqual(oldSetup.routes.first?.wg?.mtu, 1420)
        XCTAssertEqual(oldSetup.home.wg?.dns, [])
        XCTAssertEqual(oldSetup.servers.first?.wg?.mtu, 1420)
        XCTAssertEqual(try JSONDecoder().decode(WgPeer.self, from: Data(peer.utf8)).dns, [])
        let oldLink = "{\"wg\":{\"_0\":{\"name\":\"old\",\"host\":\"host\",\"ip\":\"1.2.3.4\",\"publicKey\":\"p\",\"load\":0,\"city\":\"\",\"country\":\"\"},\"_1\":\(peer)}}"
        guard case .wg(_, let cached, _, _) = try JSONDecoder().decode(Link.self, from: Data(oldLink.utf8)) else { return XCTFail("Expected WireGuard link") }
        XCTAssertEqual(cached.mtu, 1420)
    }

    func testProtectionPresetsAndScopes() throws {
        for preset in FilterServer.presets {
            var s = example
            s.prefs.filter = Filter(id: preset.id, value: preset.id == "nextdns" ? "abc123" : "", routes: true)
            let c = try compile(s)
            let server = try XCTUnwrap(dnsServer(c, "dns-r-nl"))
            XCTAssertEqual(server["type"] as? String, "https")
            XCTAssertEqual(server["server"] as? String, preset.address)
            XCTAssertEqual(server["detour"] as? String, "r-nl")
            XCTAssertEqual((server["tls"] as? O)?["server_name"] as? String, preset.tls)
        }
        var s = example
        s.defaultRoute = DIRECT
        s.prefs.filter = Filter(id: "quad9", direct: true, directApps: false, apps: ["com.x": true])
        let c = try compile(s)
        XCTAssertEqual((c["dns"] as? O)?["final"] as? String, "dns-filter")
        XCTAssertEqual(dnsServer(c, "dns-filter")?["type"] as? String, "https")
        XCTAssertTrue(rules(c).contains { action($0) == "resolve" && $0["server"] as? String == "dns-filter" && (($0["process_path_regex"] as? [String])?.contains(pat("com.x")) == true) })
        XCTAssertTrue(rules(c).contains { action($0) == "resolve" && $0["server"] as? String == "local" && (($0["process_path_regex"] as? [String])?.contains(pat("com.y")) == true) })
    }

    func testProtectionNamedServerBootAndVetReferences() throws {
        var s = example
        s.prefs.filter = Filter(id: "own", value: "tls://dns.example.org", routes: true)
        let c = try compile(s)
        let server = try XCTUnwrap(dnsServer(c, "dns-r-nl"))
        XCTAssertEqual(server["domain_resolver"] as? String, "boot-r-nl")
        XCTAssertEqual(dnsServer(c, "boot-r-nl")?["detour"] as? String, "r-nl")
        var bad = c
        var dns = try XCTUnwrap(bad["dns"] as? O)
        var servers = try XCTUnwrap(dns["servers"] as? [O])
        let index = try XCTUnwrap(servers.firstIndex { $0["tag"] as? String == "dns-r-nl" })
        servers[index]["domain_resolver"] = "local"
        dns["servers"] = servers; bad["dns"] = dns
        let bytes = try JSONSerialization.data(withJSONObject: bad)
        XCTAssertThrowsError(try ConfigVet.check(String(decoding: bytes, as: UTF8.self)))
    }

    func testNamedFilterUsesMostSpecificLocalRuleOrRefuses() throws {
        var input = manualPreviewInput()
        input.setup.prefs.filter = Filter(id: "own", value: "tls://dns.lab.example.org", routes: true, direct: true)
        input.setup.defaultRoute = DIRECT
        input.setup.apps["com.x"] = "nl"
        input.apps = patterns(input.setup)
        input.setup.home.tailscale = false
        input.setup.prefs.dnsRules = [
            DnsRule(names: "example.org", server: "192.168.178.53", via: .wireGuard),
            DnsRule(names: "lab.example.org", server: "100.64.0.53", via: .tailscale),
        ]
        let tags = ["dns-filter", "dns-r-nl"]
        let unavailable = try parse(checkedRaw(input))
        for tag in tags {
            XCTAssertEqual(dnsServer(unavailable, tag)?["domain_resolver"] as? String, "dns-filter-refused")
        }
        let refusal = try XCTUnwrap(dnsServer(unavailable, "dns-filter-refused"))
        XCTAssertEqual(refusal["type"] as? String, "hosts")
        XCTAssertEqual(refusal["predefined"] as? [String: [String]], ["dns.lab.example.org": []])
        XCTAssertFalse(dnsServers(unavailable).contains { ($0["tag"] as? String)?.hasPrefix("boot-") == true })

        input.setup.home.tailscale = true
        let placed = try parse(checkedRaw(input))
        for tag in tags {
            let resolver = try XCTUnwrap(dnsServer(placed, tag)?["domain_resolver"] as? String)
            XCTAssertEqual(dnsServer(placed, resolver)?["detour"] as? String, "home-ts")
            XCTAssertEqual(dnsServer(placed, resolver)?["server"] as? String, "100.64.0.53")
        }

        input.setup.prefs.dnsRules.removeLast()
        let parent = try parse(checkedRaw(input))
        for tag in tags {
            let resolver = try XCTUnwrap(dnsServer(parent, tag)?["domain_resolver"] as? String)
            XCTAssertEqual(dnsServer(parent, resolver)?["detour"] as? String, "home-wg")
            XCTAssertEqual(dnsServer(parent, resolver)?["server"] as? String, "192.168.178.53")
        }
        input.setup.home.pauseOnWifi = true
        let trusted = try parse(checkedRaw(input))
        for tag in tags {
            let twin = try XCTUnwrap(dnsServer(trusted, tag + "-lan"))
            let resolver = try XCTUnwrap(twin["domain_resolver"] as? String)
            XCTAssertEqual(twin["detour"] as? String, "home-wg")
            XCTAssertNil(dnsServer(trusted, resolver)?["detour"])
            XCTAssertEqual(dnsServer(trusted, resolver)?["server"] as? String, "192.168.178.53")
        }
    }

    /// A filter on this network has a name only this network knows: it is asked here, never of a VPN's resolver, where a
    /// stranger could answer it.
    func testFilterWithALocalNameIsNeverLookedUpThroughAVpn() throws {
        var input = manualPreviewInput()
        input.setup.defaultRoute = DIRECT
        input.setup.apps["com.x"] = "nl"
        input.apps = patterns(input.setup)
        for host in ["dns.fritz.box", "nas.lan", "pihole.local", "dns.home.arpa", "dns.internal"] {
            input.setup.prefs.filter = Filter(id: "own", value: "tls://" + host, routes: true, direct: true)
            let config = try parse(checkedRaw(input))
            XCTAssertEqual(dnsServer(config, "dns-r-nl")?["domain_resolver"] as? String, "dns-filter-refused", host)
            XCTAssertEqual(dnsServer(config, "dns-filter")?["domain_resolver"] as? String, "local", host)
            XCTAssertEqual(dnsServer(config, "dns-filter-refused")?["predefined"] as? [String: [String]], [host: []])
            XCTAssertFalse(dnsServers(config).contains { ($0["tag"] as? String)?.hasPrefix("boot-") == true }, host)
        }
    }

    /// An own server can lead into the network that knows a `.internal` name: its route still asks there, a provider's doesn't.
    func testFilterWithACompanysNameIsLookedUpThroughAnOwnServerOnly() throws {
        var s = example
        s.routes.append(Route(id: "own", wg: WgPeer(name: "Own", privateKey: key, address: ["10.9.0.2/32"], publicKey: key, endpoint: "203.0.113.50:51820", allowedIps: ["0.0.0.0/0"]), hue: 4))
        s.apps["com.x"] = "own"; s.apps["com.n"] = "nl"
        for (host, own) in [("filter.corp.internal", true), ("filter.lan", false)] {
            s.prefs.filter = Filter(id: "own", value: "tls://" + host, routes: true)
            let config = try compile(s)
            XCTAssertEqual((dnsServer(config, "dns-r-own")?["domain_resolver"] as? String)?.hasPrefix("boot-"), own, host)
            XCTAssertEqual(dnsServer(config, "dns-r-nl")?["domain_resolver"] as? String, "dns-filter-refused", host)
        }
    }

    func testFilterWithAPublicNameIsLookedUpOnEachRoute() throws {
        var input = manualPreviewInput()
        input.setup.defaultRoute = DIRECT
        input.setup.apps["com.x"] = "nl"
        input.apps = patterns(input.setup)
        for host in ["dns.example.org", "fritz.box.example.org"] {
            input.setup.prefs.filter = Filter(id: "own", value: "tls://" + host, routes: true, direct: true)
            let config = try parse(checkedRaw(input))
            let boot = try XCTUnwrap(dnsServer(config, "dns-r-nl")?["domain_resolver"] as? String)
            XCTAssertTrue(boot.hasPrefix("boot-"), host)
            XCTAssertEqual(dnsServer(config, boot)?["detour"] as? String, "r-nl", host)
            XCTAssertEqual(dnsServer(config, "dns-filter")?["domain_resolver"] as? String, "local", host)
            XCTAssertNil(dnsServer(config, "dns-filter-refused"), host)
        }
    }

    func testManualDnsPreviewKeepsLegacyNamespaceOrderWithoutRules() throws {
        var setup = example
        setup.sites = ["blocked.example": BLOCK, "child.blocked.example": DIRECT]
        let walk = try EngineWalk(raw(setup, tsSuffix: "mesh.example.ts.net"))
        XCTAssertEqual(walk.lookup("blocked.example", "A"), "server:fake")
        XCTAssertEqual(walk.lookup("blocked.example", "TXT"), "rcode:REFUSED")
        XCTAssertEqual(walk.lookup("child.blocked.example", "TXT"), "server:local")
        XCTAssertEqual(walk.lookup("peer.mesh.example.ts.net", "TXT"), "server:dns-tailnet")
    }

    func testManualDnsPreviewUsesOnlyItsSelectedHomeTunnel() throws {
        var input = manualPreviewInput()
        let wg = DnsRule(names: "wg.example", server: "192.168.178.53", via: .wireGuard)
        let ts = DnsRule(names: "ts.example", server: wg.server, via: .tailscale)
        func detours(_ rules: [DnsRule]) throws -> [String] {
            let preview = try Compiler.manualDNSPreview(input, rules: rules)
            return try XCTUnwrap(preview.section["servers"]?.list).filter { $0["tag"]?.str?.hasPrefix("dns-rule-") == true }
                .compactMap { $0["detour"]?.str }
        }
        XCTAssertEqual(try detours([wg, ts]), ["home-ts", "home-wg"])
        XCTAssertEqual(try detours([ts, wg]), ["home-ts", "home-wg"])
        input.setup.home.tailscale = false
        XCTAssertEqual(try detours([wg, ts]), ["home-wg"])
        input.setup.home.tailscale = true
        input.setup.home.wg = nil
        XCTAssertEqual(try detours([wg, ts]), ["home-ts"])

        input.setup.home.wg = manualPreviewInput().setup.home.wg
        let publicWG = DnsRule(names: "public.example", server: "192.0.2.53", via: .wireGuard)
        let publicTS = DnsRule(names: "outside.example", server: publicWG.server, via: .tailscale)
        for ranges in [["0.0.0.0/0"], ["0.0.0.0/1", "128.0.0.0/1"]] {
            input.setup.home.wg?.allowedIps = ranges
            XCTAssertEqual(try detours([publicWG, publicTS]), ["home-wg"])
        }
        input.setup.home.wg?.allowedIps = ["128.0.0.0/1"]
        XCTAssertEqual(try detours([publicWG, publicTS]), [])
        XCTAssertEqual(try detours([wg]), ["home-wg"], "Home interface subnet fallback")
    }

    func testManualDnsPreviewRefusesUnplacedScopes() throws {
        var input = manualPreviewInput()
        let parent = DnsRule(names: "local.example", server: "192.168.178.53", via: .wireGuard)
        let child = DnsRule(names: "child.local.example", server: "192.0.2.53", via: .tailscale)
        let walk = try EngineWalk(combineManualPreview(input, [parent, child]))
        for type in ["A", "AAAA", "TXT", "HTTPS"] {
            XCTAssertEqual(walk.lookup("child.local.example", type) { _, _, _ in
                XCTFail("Unplaced child cannot be evaluated")
                return nil
            }, "rcode:REFUSED", type)
        }
        XCTAssertEqual(walk.lookup("sibling.local.example", "TXT"), "server:dns-rule-1")
        XCTAssertNotEqual(walk.lookup("notlocal.example", "TXT"), "server:dns-rule-1")

        let invalid = [
            [parent, parent],
            [DnsRule(names: "Upper.example", server: parent.server, via: .wireGuard)],
            [DnsRule(names: "other.example", server: "127.0.0.53", via: .wireGuard)],
            [DnsRule(names: "ts.net", server: parent.server, via: .wireGuard)],
            (0...DnsRules.max).map { DnsRule(names: "n\($0).example", server: parent.server, via: .wireGuard) },
        ]
        for rules in invalid { XCTAssertThrowsError(try Compiler.manualDNSPreview(input, rules: rules)) }
        input.fallback = .init(home: [])
        XCTAssertThrowsError(try Compiler.manualDNSPreview(input, rules: [parent]))
    }

    func testManualDnsPreviewOwnerAndNamespaceOrder() throws {
        var input = manualPreviewInput()
        input.setup.home.tsControlUrl = "https://control.example"
        input.setup.home.tsSuffix = "tail.example.org"
        input.setup.home.tsSuffixConfirmed = true
        input.tsSuffix = "tail.example.org"
        input.setup.prefs.lan = true
        input.setup.sites = ["example.org": BLOCK, "direct.example.org": DIRECT, "ok.example.org": "us",
                             "held.example.org": "it", "held.ok.example.org": "it",
                             "bad.ok.example.org": BLOCK, "home.arpa": BLOCK,
                             "device.home.arpa": DIRECT]
        input.blocked = ["it"]
        input.setup.apps["blocked"] = BLOCK
        input.apps["blocked"] = ["^/blocked$"]
        let proxy = Socks5Profile(name: "Fixture", host: "127.0.0.1", port: 1080, username: nil, item: "00000000-0000-4000-8000-000000000001", proxyApp: "helper")
        XCTAssertTrue(proxy.valid)
        input.setup.routes.append(Route(id: "proxy", socks5: proxy))
        input.links["proxy"] = .socks5(sv("proxy"), proxy)
        input.socks5 = [:]
        input.setup.apps["proxy-client"] = "proxy"
        input.apps["proxy-client"] = ["^/client$"]
        input.apps["helper"] = ["^/helper$"]
        let manual = DnsRule(names: "example.org", server: "192.168.178.53", via: .wireGuard)
        let lan = DnsRule(names: "home.arpa", server: manual.server, via: .wireGuard)
        let walk = try EngineWalk(combineManualPreview(input, [lan, manual]))
        XCTAssertTrue(walk.tags.contains("r-proxy"), "The helper must belong to a running proxy in this fixture")
        XCTAssertEqual(walk.connect("/client", name: nil, ip: EngineWalk.publicAddress), "exit:r-proxy via -")
        for name in ["example.org", "held.example.org", "bad.ok.example.org"] {
            XCTAssertEqual(walk.lookup(name, "A") { _, _, _ in
                XCTFail("Blocked name cannot be evaluated")
                return nil
            }, "rcode:REFUSED", name)
        }
        XCTAssertEqual(walk.lookup("direct.example.org", "TXT"), "server:dns-rule-0")
        XCTAssertEqual(walk.lookup("ok.example.org", "TXT"), "server:dns-rule-0")
        XCTAssertEqual(walk.lookup("held.ok.example.org", "TXT"), "server:dns-rule-0")
        XCTAssertEqual(walk.lookup("device.home.arpa", "TXT"), "server:dns-rule-1")

        for process in ["/helper", "/blocked"] {
            XCTAssertEqual(walk.lookup("ok.example.org", "A", process: process) { _, _, _ in
                XCTFail("\(process) cannot evaluate a manual DNS rule")
                return nil
            }, "rcode:REFUSED", process)
        }
        XCTAssertEqual(walk.lookup("elsewhere.test", "TXT", process: "/helper") { _, _, _ in
            XCTFail("An unrelated name must not evaluate a manual DNS rule")
            return nil
        }, "server:local")
        for process in ["/usr/sbin/mDNSResponder", "/other"] {
            XCTAssertEqual(walk.lookup("ok.example.org", "A", process: process) { server, _, _ in
                XCTAssertEqual(server, "dns-rule-0")
                return .init(rcode: "NOERROR", addresses: ["192.0.2.1"])
            }, "server:fake")
        }
        input.setup.sites.removeValue(forKey: "example.org")
        let tailnet = try EngineWalk(combineManualPreview(input, [manual]))
        XCTAssertEqual(tailnet.lookup("peer.tail.example.org", "TXT"), "server:dns-tailnet")
        XCTAssertEqual(tailnet.lookup("held.example.org", "TXT"), "server:dns-rule-0")
        input.setup.home.tailscale = false
        let unavailable = try EngineWalk(combineManualPreview(input, [manual]))
        XCTAssertEqual(unavailable.lookup("peer.tail.example.org", "TXT"), "rcode:NXDOMAIN")
    }

    func testEmptyManualDnsPreviewPreservesCompiledDNS() throws {
        let input = manualPreviewInput()
        let compiled = try Compiler.compile(input)
        let preview = try Compiler.manualDNSPreview(input, rules: [])
        let normalDNS = try XCTUnwrap(try parse(compiled)["dns"] as? NSDictionary)
        XCTAssertEqual(normalDNS, try parse(preview.section.string) as NSDictionary)
    }

    func testManualDnsPreviewCannotPassProductionVet() throws {
        let input = manualPreviewInput()
        let rule = DnsRule(names: "private.example", server: "192.168.178.53", via: .wireGuard)
        XCTAssertNoThrow(try ConfigVet.check(Compiler.compile(input)))
        let combined = try combineManualPreview(input, [rule])
        XCTAssertThrowsError(try ConfigVet.check(combined))

        var withoutHome = input
        withoutHome.setup.home = Home()
        XCTAssertNoThrow(try ConfigVet.check(Compiler.compile(withoutHome)))
        let unplaced = try Compiler.manualDNSPreview(withoutHome, rules: [rule])
        let servers = try XCTUnwrap(unplaced.section["servers"]?.list)
        XCTAssertFalse(servers.contains { $0["tag"]?.str?.hasPrefix("dns-rule-") == true })
        let unplacedConfig = try combineManualPreview(withoutHome, [rule])
        XCTAssertEqual(try EngineWalk(unplacedConfig).lookup("private.example", "A"), "rcode:REFUSED")
        XCTAssertThrowsError(try ConfigVet.check(unplacedConfig))
    }

    func testManualDnsPreviewPreservesEvaluatedAnswersAndRefusesSilence() throws {
        let input = manualPreviewInput()
        let rule = DnsRule(names: "lab.example", server: "192.168.178.53", via: .wireGuard)
        let resolver = "dns-rule-0"
        let name = "host.lab.example"
        let preview = try Compiler.manualDNSPreview(input, rules: [rule])
        let generated = try XCTUnwrap(preview.section["rules"]?.list)
        let evaluate = try XCTUnwrap(generated.first { $0["action"]?.str == "evaluate" && $0["server"]?.str == resolver })
        XCTAssertEqual(evaluate["disable_optimistic_cache"]?.bool, true)
        let nonAddress = try XCTUnwrap(generated.first { $0["action"] == nil && $0["server"]?.str == resolver })
        XCTAssertEqual(nonAddress["disable_cache"]?.bool, true)
        let fake = try XCTUnwrap(generated.first { $0["type"]?.str == "logical" && $0["server"]?.str == "fake" })
        XCTAssertEqual(fake["rewrite_ttl"]?.int, 1)
        XCTAssertEqual(fake["mode"]?.str, "and")
        let conditions = try XCTUnwrap(fake["rules"]?.list)
        XCTAssertTrue(conditions.contains {
            $0["match_response"]?.bool == true && $0["ip_accept_any"]?.bool == true
        })

        let walk = try EngineWalk(combineManualPreview(input, [rule]))
        // Inject replies at rule evaluation. The engine's global IPv4-only policy is checked separately.
        for (type, address) in [("A", "192.0.2.5"), ("AAAA", "2001:db8::5")] {
            let scenarios: [(String, EngineWalk.DNSAnswer?, String)] = [
                ("positive", .init(rcode: "NOERROR", addresses: [address]), "server:fake"),
                ("empty", .init(rcode: "NOERROR", addresses: []), "rcode:NOERROR"),
                ("NXDOMAIN", .init(rcode: "NXDOMAIN", addresses: []), "rcode:NXDOMAIN"),
                ("SERVFAIL", .init(rcode: "SERVFAIL", addresses: []), "rcode:SERVFAIL"),
                ("silence", nil, "rcode:REFUSED"),
            ]
            for (scenario, reply, expected) in scenarios {
                let context = "\(type) \(scenario)"
                var attempts: [String] = []
                let outcome = walk.lookup(name, type) { server, queriedName, queryType in
                    attempts.append(server)
                    XCTAssertEqual(queriedName, name, context)
                    XCTAssertEqual(queryType, type, context)
                    return reply
                }
                XCTAssertEqual(attempts, [resolver], context)
                XCTAssertEqual(outcome, expected, context)
            }
        }
        XCTAssertEqual(walk.lookup(name, "TXT") { _, _, _ in
            XCTFail("TXT must use the manual resolver without evaluation")
            return nil
        }, "server:\(resolver)")
    }

    func testManualConnectPreviewResolvesAndPinsItsSelectedTunnel() throws {
        let input = manualPreviewInput()
        let wg = DnsRule(names: "wg.example", server: "192.168.178.53", via: .wireGuard)
        let ts = DnsRule(names: "ts.example", server: wg.server, via: .tailscale)
        let preview = try Compiler.manualConnectPreview(input, rules: [wg, ts])
        let servers = try XCTUnwrap(preview.dnsSection["servers"]?.list)
        let routes = try XCTUnwrap(preview.routeSection["rules"]?.list)
        // The tags are read from the independently emitted DNS server entries, not recomputed by the test.
        let manual = servers.filter { $0["tag"]?.str?.hasPrefix("dns-rule-") == true }
        XCTAssertEqual(manual.count, 2)
        for (name, endpoint, ranges) in [
            ("wg.example", "home-wg", ["192.168.178.0/24"]),
            ("ts.example", "home-ts", ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"]),
        ] {
            let tag = try XCTUnwrap(manual.first { $0["detour"]?.str == endpoint }?["tag"]?.str)
            let index = try XCTUnwrap(routes.firstIndex {
                $0["domain_suffix"]?.strs == [name] && $0["action"]?.str == "resolve"
            })
            let body = Array(routes.dropFirst(index).prefix(3))
            guard body.count == 3 else { XCTFail("Missing terminal rules for \(name)"); continue }
            XCTAssertEqual(body[0]["inbound"]?.str, "tun")
            XCTAssertEqual(body[0]["server"]?.str, tag)
            XCTAssertEqual(body[0]["strategy"]?.str, "ipv4_only")
            XCTAssertEqual(body[0]["disable_optimistic_cache"]?.bool, true)
            XCTAssertEqual(body[1]["mode"]?.str, "and")
            XCTAssertEqual(body[1]["outbound"]?.str, endpoint)
            let leaves = try XCTUnwrap(body[1]["rules"]?.list)
            XCTAssertEqual(leaves, [["inbound": "tun", "domain_suffix": J.strings([name])], ["ip_cidr": J.strings(ranges)]])
            // Check the generated policy's eligible address leaf without modeling how the engine filters dials.
            let eligible = try XCTUnwrap(leaves.last?["ip_cidr"]?.strs)
            let inside = "192.168.178.55", outside = "203.0.113.80"
            for answers in [[inside, outside], [outside, inside]] {
                XCTAssertEqual(answers.filter { address in eligible.contains { EngineWalk.inCidr(address, $0) } },
                               [inside], name)
            }
            XCTAssertEqual(body[2]["inbound"]?.str, "tun")
            XCTAssertEqual(body[2]["domain_suffix"]?.strs, [name])
            XCTAssertEqual(body[2]["action"]?.str, "reject")
            XCTAssertEqual(body[2]["no_drop"]?.bool, true)
        }

        var headscale = input
        headscale.setup.home.tsControlUrl = "https://control.example"
        headscale.setup.home.tsSuffix = "tail.wg.example"
        headscale.setup.home.tsSuffixConfirmed = true
        headscale.tsSuffix = "tail.wg.example"
        let protected = try Compiler.manualConnectPreview(headscale, rules: [wg, ts])
        let walk = try EngineWalk(combineConnectPreview(headscale, protected))
        let server = try XCTUnwrap(protected.dnsSection["servers"]?.list?.first {
            $0["detour"]?.str == "home-wg" && $0["server"]?.str == wg.server
        }?["tag"]?.str)
        let answer = ["192.168.178.55"], owner = "/Applications/com.x.app/Contents/MacOS/run"
        let peer = "peer.tail.wg.example", sibling = "peer.wg.example"
        XCTAssertEqual(walk.lookup(peer, "A") { _, _, _ in
            XCTFail("Trusted Tailnet name must not evaluate at a manual resolver")
            return nil
        }, "server:dns-tailnet")
        XCTAssertEqual(walk.lookup(sibling, "TXT"), "server:\(server)")
        for network in ["tcp", "udp"] {
            XCTAssertEqual(walk.dial(owner, name: peer, answer: answer, network: network) { _ in
                XCTFail("Stale named Tailnet stand-in reached resolution")
            }, "reject", network)
            var resolvers: [String?] = []
            XCTAssertEqual(walk.dial(owner, name: sibling, answer: answer, network: network) {
                resolvers.append($0)
            }, "exit:home-wg 192.168.178.55", network)
            XCTAssertEqual(resolvers, [server], network)
        }
    }

    func testManualConnectPreviewResolveAndTCP53Scope() throws {
        var input = manualPreviewInput()
        input.setup.home = Home()
        let rule = DnsRule(names: "closed.example", server: "192.168.178.53", via: .wireGuard)
        let preview = try Compiler.manualConnectPreview(input, rules: [rule])
        let routes = try XCTUnwrap(preview.routeSection["rules"]?.list)
        let reject = try XCTUnwrap(routes.firstIndex { rule in
            rule["network"]?.str == "tcp" && rule["port"]?.int == 53
        })
        let hijack = try XCTUnwrap(routes.firstIndex { $0["action"]?.str == "hijack-dns" })
        XCTAssertEqual(reject + 1, hijack)
        XCTAssertEqual(routes[hijack], ["protocol": "dns", "action": "hijack-dns"])
        XCTAssertEqual(try XCTUnwrap(routes.dropFirst(hijack + 1).first),
                       ["port": 53, "network": "udp", "action": "hijack-dns"])
        XCTAssertEqual(routes[reject]["inbound"]?.str, "tun")
        XCTAssertEqual(routes[reject]["ip_cidr"]?.strs, ["172.19.0.2/32", "fdfe:dcba:9876::2/128"])
        XCTAssertEqual(routes[reject]["action"]?.str, "reject")
        XCTAssertEqual(routes[reject]["no_drop"]?.bool, true)
        let closed = routes.filter { $0["domain_suffix"]?.strs == [rule.names] }
        XCTAssertEqual(closed, [["inbound": "tun", "domain_suffix": J.strings([rule.names]),
                                 "action": "reject", "no_drop": true]])

        let ordinary = try Compiler.compile(input)
        let tun = try XCTUnwrap((try parse(ordinary)["inbounds"] as? [O])?.first { $0["type"] as? String == "tun" })
        XCTAssertEqual(tun["address"] as? [String], ["172.19.0.1/30", "fdfe:dcba:9876::1/126"])
        let before = try EngineWalk(ordinary)
        let walk = try EngineWalk(combineConnectPreview(input, preview))
        let owner = "/Applications/com.x.app/Contents/MacOS/run"
        for address in ["172.19.0.2", "fdfe:dcba:9876::2"] {
            XCTAssertEqual(walk.firstLiteralRouteAction(owner, ip: address, network: "udp", port: 53), "hijack-dns")
            XCTAssertEqual(before.firstLiteralRouteAction(owner, ip: address, network: "udp", port: 53), "hijack-dns")
            XCTAssertEqual(walk.firstLiteralRouteAction(owner, ip: address, network: "tcp", port: 53), "reject")
        }
        let external = "192.0.2.53"
        let ordinaryTCP = before.connect(owner, name: nil, ip: external, port: 53)
        XCTAssertTrue(ordinaryTCP.hasPrefix("exit:direct "), ordinaryTCP)
        XCTAssertEqual(walk.connect(owner, name: nil, ip: external, port: 53), ordinaryTCP)
    }

    func testManualConnectPreviewIsOutsideOperationalVet() throws {
        let input = manualPreviewInput()
        let rule = DnsRule(names: "lab.example", server: "192.168.178.53", via: .wireGuard)
        let compiled = try Compiler.compile(input)
        let plain = try parse(compiled)
        XCTAssertNoThrow(try ConfigVet.check(compiled))
        let empty = try Compiler.manualConnectPreview(input, rules: [])
        XCTAssertEqual(try parse(empty.routeSection.string) as NSDictionary, try XCTUnwrap(plain["route"] as? NSDictionary))
        XCTAssertEqual(try parse(empty.dnsSection.string) as NSDictionary, try XCTUnwrap(plain["dns"] as? NSDictionary))
        let unplaced = DnsRule(names: "unplaced.example", server: "192.0.2.53", via: .tailscale)
        for (label, rules) in [("placed", [rule]), ("unplaced", [unplaced])] {
            let preview = try Compiler.manualConnectPreview(input, rules: rules)
            let dns = try parse(preview.dnsSection.string)
            let route = try parse(preview.routeSection.string)
            var dnsOnly = plain, routeOnly = plain, paired = plain, reassembled = plain
            dnsOnly["dns"] = dns
            routeOnly["route"] = route
            paired["dns"] = dns
            paired["route"] = route
            reassembled["dns"] = try parse(empty.dnsSection.string)
            reassembled["route"] = try parse(empty.routeSection.string)
            let dnsText = try parseString(dnsOnly)
            let routeText = try parseString(routeOnly)
            let pairText = try parseString(paired)
            let plainText = try parseString(reassembled)
            XCTAssertThrowsError(try ConfigVet.check(dnsText), "\(label) DNS only")
            XCTAssertThrowsError(try ConfigVet.check(routeText), "\(label) route only")
            XCTAssertThrowsError(try ConfigVet.check(pairText), "\(label) pair")
            XCTAssertNoThrow(try ConfigVet.check(plainText), "\(label) plain control")
        }
    }

    func testManualConnectPreviewUsesThePinnedEngine() throws {
        guard let engine = try ProviderFixtures.engine() else { throw XCTSkip("sing-box-cli-mac not found: run tools/build-cli.sh") }
        let input = manualPreviewInput()
        let wg = DnsRule(names: "wg.example", server: "192.168.178.53", via: .wireGuard)
        let ts = DnsRule(names: "ts.example", server: "192.168.178.53", via: .tailscale)
        let unplaced = DnsRule(names: "dead.example", server: "192.0.2.53", via: .tailscale)
        let ordinary = try Compiler.compile(input)
        let placedPreview = try Compiler.manualConnectPreview(input, rules: [wg, ts, unplaced])
        let unplacedPreview = try Compiler.manualConnectPreview(input, rules: [unplaced])
        let placedConfig = try combineConnectPreview(input, placedPreview)
        let unplacedConfig = try combineConnectPreview(input, unplacedPreview)
        XCTAssertNoThrow(try ConfigVet.check(ordinary))
        XCTAssertThrowsError(try ConfigVet.check(placedConfig))
        XCTAssertThrowsError(try ConfigVet.check(unplacedConfig))
        for (label, config) in [("ordinary", ordinary), ("placed", placedConfig), ("unplaced", unplacedConfig)] {
            if let message = ProviderFixtures.engineRefusal(config, engine) { XCTFail("\(label): \(message)") }
        }
    }

    func testManualConnectPreviewTailscaleAnswersFollowOnlyTheEffectiveExit() throws {
        let rule = DnsRule(names: "tail.example", server: "192.168.178.53", via: .tailscale)
        func ranges(_ input: Compiler.Input) throws -> [String] {
            let preview = try Compiler.manualConnectPreview(input, rules: [rule])
            let routes = try XCTUnwrap(preview.routeSection["rules"]?.list)
            let route = try XCTUnwrap(routes.first { $0["mode"]?.str == "and" && $0["outbound"]?.str == "home-ts" })
            let addresses = try XCTUnwrap(route["rules"]?.list?.last)
            return try XCTUnwrap(addresses["ip_cidr"]?.strs)
        }
        let privateIPv4 = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"]
        for lan in [false, true] {
            var input = manualPreviewInput()
            input.setup.prefs.lan = lan
            input.probe = (40123, "fixture")
            XCTAssertEqual(try ranges(input), privateIPv4, "A probe has no effective exit")
            let exit = Route(id: "fixture-ts", tsExit: "100.64.0.21")
            input.setup.routes.append(exit)
            input.links[exit.id] = .ts(sv(exit.id))
            input.setup.apps["com.x"] = exit.id
            XCTAssertEqual(try ranges(input), ["0.0.0.0/0"])
            input.blocked.insert(exit.id)
            XCTAssertEqual(try ranges(input), privateIPv4)
            input.setup.apps["com.x"] = DIRECT
            let successor = Route(id: "other-ts", tsExit: "100.64.0.22")
            input.setup.routes.append(successor)
            input.links[successor.id] = .ts(sv(successor.id))
            input.setup.apps["com.x"] = successor.id
            XCTAssertEqual(try ranges(input), ["0.0.0.0/0"])
            input.setup.apps["com.x"] = DIRECT
            XCTAssertEqual(try ranges(input), privateIPv4)
        }
    }

    func testManualConnectPreviewTemporaryTailscaleExitKeepsPrivatePermission() throws {
        let rule = DnsRule(names: "tail.example", server: "100.64.0.53", via: .tailscale)
        let node = Route(id: "test-exit", tsExit: "100.64.0.21")
        let peer = "100.127.255.254", publicAddress = "203.0.113.80"
        for lan in [false, true] {
            var input = manualPreviewInput()
            input.setup.prefs.lan = lan
            input.setup.routes.append(node)
            input.links[node.id] = .ts(sv(node.id))
            input.probe = (40123, "fixture")
            XCTAssertNil(try Compiler.routing(input).tsExit, "The test exit is not assigned to traffic")

            let preview = try Compiler.manualConnectPreview(input, rules: [rule])
            let compiled = try combineConnectPreview(input, preview)
            let before = try parse(compiled)
            let probeRoute = try XCTUnwrap(rules(before).first {
                $0["inbound"] as? String == Compiler.probeTag &&
                    $0["auth_user"] as? [String] == [Compiler.tsTag] && $0["outbound"] != nil
            })
            let probeOutbound = try XCTUnwrap(probeRoute["outbound"] as? String)
            XCTAssertEqual(probeOutbound, Compiler.tsTag)
            var during = before
            var probeEndpoints = endpoints(during)
            let index = try XCTUnwrap(probeEndpoints.firstIndex { $0["tag"] as? String == probeOutbound })
            let testExit = try XCTUnwrap(node.tsExit)
            // Model the speed-test command at the endpoint without recompiling the app's routing rules.
            probeEndpoints[index]["exit_node"] = testExit
            during["endpoints"] = probeEndpoints

            for (phase, config, expectedExit) in [("before", compiled, nil), ("during", try parseString(during), testExit)] {
                let routedEndpoint = try XCTUnwrap(endpoints(try parse(config)).first { $0["tag"] as? String == probeOutbound })
                XCTAssertEqual(routedEndpoint["exit_node"] as? String, expectedExit, "\(phase), LAN \(lan), probe exit")
                let walk = try EngineWalk(config)
                for network in ["tcp", "udp"] {
                    let context = "\(phase), LAN \(lan), \(network)"
                    XCTAssertEqual(walk.dial(path("com.x"), name: "host.tail.example", answer: [peer], network: network),
                                   "exit:home-ts \(peer)", context)
                    XCTAssertEqual(walk.dial(path("com.x"), name: "host.tail.example", answer: [publicAddress], network: network),
                                   "reject", context)
                }
            }
        }
    }

    func testManualConnectPreviewPinsBothTunnelsAsTheExitIsLost() throws {
        let wg = DnsRule(names: "wg.example", server: "192.168.178.53", via: .wireGuard)
        let ts = DnsRule(names: "tail.example", server: "100.64.0.53", via: .tailscale)
        let node = Route(id: "saved-exit", tsExit: "100.64.0.21")
        let privateAddresses = ["10.0.0.1", "172.31.255.254", "192.168.178.55", "100.64.0.1", "100.127.255.254"]
        let outsideAddresses = ["100.63.255.254", "100.128.0.1", "172.32.0.1", "203.0.113.80"]
        let publicAddress = "203.0.113.80"

        for lan in [false, true] {
            var active = manualPreviewInput()
            active.setup.prefs.lan = lan
            active.setup.routes.append(node)
            active.links[node.id] = .ts(sv(node.id))
            active.setup.apps["com.y"] = node.id
            var held = active
            held.blocked.insert(node.id)
            var removed = active
            removed.setup.apps["com.y"] = DIRECT
            removed.setup.routes.removeAll { $0.id == node.id }
            removed.links.removeValue(forKey: node.id)
            var noTailscale = removed
            noTailscale.setup.home.tailscale = false
            var noWireGuard = removed
            noWireGuard.setup.home.wg = nil

            for (phase, input, exit, expectedTS, expectedWG) in [
                ("active", active, node.tsExit, true, true),
                ("held", held, nil, true, true),
                ("removed", removed, nil, true, true),
                ("no Tailscale", noTailscale, nil, false, true),
                ("no WireGuard", noWireGuard, nil, true, false),
            ] {
                let preview = try Compiler.manualConnectPreview(input, rules: [wg, ts])
                let config = try combineConnectPreview(input, preview)
                let parsed = try parse(config)
                let context = "\(phase), LAN \(lan)"
                XCTAssertEqual(exitNodeEndpoint(parsed)?["exit_node"] as? String, exit, context)
                let walk = try EngineWalk(config)
                for (rule, endpoint, present, inside, outside) in [
                    (wg, "home-wg", expectedWG, ["192.168.178.55"], ["192.168.179.55", "100.64.0.1", publicAddress]),
                    (ts, "home-ts", expectedTS, privateAddresses + (exit == nil ? [] : outsideAddresses),
                     exit == nil ? outsideAddresses : []),
                ] {
                    XCTAssertEqual(endpointTags(parsed).contains(endpoint), present, context)
                    let server = dnsServers(parsed).first { $0["server"] as? String == rule.server &&
                        $0["detour"] as? String == endpoint }
                    let tag = server?["tag"] as? String
                    if present { XCTAssertNotNil(tag, "\(context), \(endpoint)") }
                    else { XCTAssertNil(tag, "\(context), \(endpoint)") }

                    let name = "host.\(rule.names)"
                    for network in ["tcp", "udp"] {
                        for address in inside + outside {
                            let expected = present && inside.contains(address) ? "exit:\(endpoint) \(address)" : "reject"
                            var resolvers: [String?] = []
                            let outcome = walk.dial(path("com.x"), name: name, answer: [address], network: network) {
                                resolvers.append($0)
                            }
                            let row = "\(context), \(name), \(network), \(address)"
                            XCTAssertEqual(outcome, expected, row)
                            XCTAssertEqual(resolvers, present ? [tag] : [], row)
                        }
                        XCTAssertEqual(walk.dial(path("com.x"), name: name, answer: [], network: network), "reject",
                                       "\(context), \(name), \(network), no address")
                    }
                }
            }
        }
    }

    func testManualConnectPreviewTCP53RefusesOnlyTheTunnelResolver() throws {
        let rule = DnsRule(names: "wg.example", server: "192.168.178.53", via: .wireGuard)
        let tunnelResolvers = ["172.19.0.2", "fdfe:dcba:9876::2"]
        let otherAddresses = ["172.19.0.1", "fdfe:dcba:9876::1", rule.server, "192.0.2.53", "2001:db8::53"]
        for lan in [false, true] {
            var input = manualPreviewInput()
            input.setup.prefs.lan = lan
            let empty = try Compiler.manualConnectPreview(input, rules: [])
            let withRule = try Compiler.manualConnectPreview(input, rules: [rule])
            let before = try EngineWalk(combineConnectPreview(input, empty))
            let after = try EngineWalk(combineConnectPreview(input, withRule))
            for owner in [path("com.x"), path("com.a")] {
                for ip in tunnelResolvers + otherAddresses {
                    for (network, port) in [("tcp", 53), ("udp", 53), ("tcp", 54)] {
                        let context = "LAN \(lan), \(owner), \(ip), \(network)/\(port)"
                        let original = before.firstLiteralRouteAction(owner, ip: ip, network: network, port: port)
                        let actual = after.firstLiteralRouteAction(owner, ip: ip, network: network, port: port)
                        if tunnelResolvers.contains(ip) && network == "tcp" && port == 53 {
                            XCTAssertNotEqual(original, "reject", context)
                            XCTAssertEqual(actual, "reject", context)
                            XCTAssertEqual(after.connect(owner, name: nil, ip: ip, network: network, port: port), "reject", context)
                        } else {
                            XCTAssertEqual(actual, original, context)
                            if network == "udp" && port == 53 {
                                // Hijack is terminal. EngineWalk.connect models forwarding beyond DNS interception.
                                XCTAssertEqual(actual, "hijack-dns", context)
                            } else {
                                XCTAssertEqual(after.connect(owner, name: nil, ip: ip, network: network, port: port),
                                               before.connect(owner, name: nil, ip: ip, network: network, port: port), context)
                            }
                        }
                    }
                }
            }
        }
    }

    func testManualConnectPreviewDoesNotRouteUnansweredOrOutOfRangeNames() throws {
        let input = manualPreviewInput()
        let owner = "/Applications/com.x.app/Contents/MacOS/run"
        let rule = DnsRule(names: "lab.example", server: "192.168.178.53", via: .wireGuard)
        let pair = try Compiler.manualConnectPreview(input, rules: [rule])
        let walk = try EngineWalk(combineConnectPreview(input, pair))
        XCTAssertEqual(walk.dial(owner, name: "host.lab.example", answer: ["192.168.178.55"]), "exit:home-wg 192.168.178.55")
        XCTAssertEqual(walk.dial(owner, name: "host.lab.example", answer: []), "reject")
        XCTAssertEqual(walk.dial(owner, name: "host.lab.example", answer: ["203.0.113.80"]), "reject")
        var full = input
        full.setup.home.wg?.allowedIps = ["0.0.0.0/0"]
        let fullPreview = try Compiler.manualConnectPreview(full, rules: [rule])
        let fullWalk = try EngineWalk(combineConnectPreview(full, fullPreview))
        XCTAssertEqual(fullWalk.dial(owner, name: "host.lab.example", answer: []), "reject")
        XCTAssertEqual(fullWalk.dial(owner, name: "host.lab.example", answer: ["203.0.113.80"]),
                       "exit:home-wg 203.0.113.80")
    }

    func testManualConnectPreviewRefusesOwnerlessNamesWithoutChangingLiteralHome() throws {
        let rule = DnsRule(names: "lab.example", server: "192.168.178.53", via: .wireGuard)
        let address = "192.168.178.55"
        for lan in [false, true] {
            var input = manualPreviewInput()
            input.setup.prefs.lan = lan
            input.setup.apps["com.a"] = BLOCK
            input.ownerless = .followsDefault
            let old = try EngineWalk(Compiler.compile(input))
            let preview = try Compiler.manualConnectPreview(input, rules: [rule])
            let walk = try EngineWalk(combineConnectPreview(input, preview))
            XCTAssertEqual(walk.dial(nil, name: "host.lab.example", answer: [address]), "reject")
            XCTAssertEqual(walk.dial("/other", name: "host.lab.example", answer: [address]), "exit:home-wg \(address)")
            XCTAssertEqual(walk.connect(nil, name: nil, ip: address), old.connect(nil, name: nil, ip: address))
            XCTAssertEqual(walk.connect(nil, name: nil, ip: "192.168.2.55"), old.connect(nil, name: nil, ip: "192.168.2.55"))
            for ip in ["172.19.0.2", "fdfe:dcba:9876::2"] {
                XCTAssertEqual(walk.connect(nil, name: nil, ip: ip, port: 53), "reject")
            }
            let external = "192.0.2.53"
            let owner = "/Applications/com.x.app/Contents/MacOS/run"
            let oldExternal = old.connect(owner, name: nil, ip: external, port: 53)
            XCTAssertTrue(oldExternal.hasPrefix("exit:direct "), oldExternal)
            XCTAssertEqual(walk.connect(owner, name: nil, ip: external, port: 53), oldExternal)
        }
    }

    func testManualConnectPreviewSharesWebsiteAndOwnerGuards() throws {
        var input = manualPreviewInput()
        input.setup.sites = ["lab.example": BLOCK, "open.lab.example": DIRECT, "vpn.lab.example": "us",
                             "held.lab.example": "it", "closed.vpn.lab.example": BLOCK]
        input.blocked = ["it"]
        let proxy = Socks5Profile(name: "Fixture", host: "127.0.0.1", port: 1080, username: nil,
                                  item: "00000000-0000-4000-8000-000000000001", proxyApp: "helper")
        input.setup.routes.append(Route(id: "proxy", socks5: proxy))
        input.links["proxy"] = .socks5(sv("proxy"), proxy)
        input.socks5 = [:]
        input.setup.apps["client"] = "proxy"
        input.apps["client"] = ["^/client$"]
        input.apps["helper"] = ["^/helper$"]
        let rule = DnsRule(names: "lab.example", server: "192.168.178.53", via: .wireGuard)
        let pair = try Compiler.manualConnectPreview(input, rules: [rule])
        let walk = try EngineWalk(combineConnectPreview(input, pair))
        XCTAssertTrue(walk.tags.contains("r-proxy"))
        let answer = ["192.168.178.55"]
        for name in ["lab.example", "held.lab.example", "closed.vpn.lab.example"] {
            XCTAssertEqual(walk.lookup(name, "A"), "rcode:REFUSED", name)
            XCTAssertEqual(walk.dial("/other", name: name, answer: answer), "reject", name)
        }
        for name in ["open.lab.example", "vpn.lab.example"] {
            XCTAssertEqual(walk.lookup(name, "TXT"), "server:dns-rule-0", name)
            XCTAssertEqual(walk.dial("/other", name: name, answer: answer), "exit:home-wg 192.168.178.55", name)
            XCTAssertEqual(walk.dial("/helper", name: name, answer: answer), "reject", name)
        }
    }

    func testManualConnectPreviewRefusesHeldProxyClientBeforeDNSAndRouting() throws {
        let rule = DnsRule(names: "lab.example", server: "192.168.178.53", via: .wireGuard)
        let name = "host.lab.example"
        let directWebsite = "explicit.example"
        let address = "192.168.178.55"
        let client = "/client"
        let provider = "/held-provider"
        var input = manualPreviewInput()
        // Full WG keeps the UDP connect walk positive even when it uses its synthetic public answer.
        input.setup.home.wg?.allowedIps = ["0.0.0.0/0"]
        input.setup.sites[directWebsite] = DIRECT

        let proxy = Socks5Profile(name: "Fixture", host: "127.0.0.1", port: 1080, username: nil,
                                  item: "00000000-0000-4000-8000-000000000001", proxyApp: "helper")
        XCTAssertTrue(proxy.valid)
        input.setup.routes.append(Route(id: "proxy", socks5: proxy))
        input.links["proxy"] = .socks5(sv("proxy"), proxy)
        input.socks5 = [:]
        input.setup.apps["client"] = "proxy"
        input.apps["client"] = ["^/client$"]
        input.apps["helper"] = ["^/helper$"]
        input.setup.apps["held-provider"] = "it"
        input.apps["held-provider"] = ["^/held-provider$"]

        let active = try Compiler.manualConnectPreview(input, rules: [rule])
        let activeWalk = try EngineWalk(combineConnectPreview(input, active))
        XCTAssertTrue(activeWalk.tags.contains("r-proxy"))
        XCTAssertEqual(activeWalk.connect(client, name: nil, ip: EngineWalk.publicAddress), "exit:r-proxy via -")
        XCTAssertEqual(activeWalk.dial(client, name: name, answer: [address]), "exit:home-wg \(address)")

        input.blocked = ["proxy", "it"]
        let previous = try EngineWalk(Compiler.compile(input))
        let held = try Compiler.manualConnectPreview(input, rules: [rule])
        let walk = try EngineWalk(combineConnectPreview(input, held))
        XCTAssertFalse(walk.tags.contains("r-proxy"))
        XCTAssertFalse(walk.tags.contains("r-it"))

        var evaluations = 0
        for type in ["A", "TXT"] {
            XCTAssertEqual(walk.lookup(name, type, process: client) { _, _, _ in
                evaluations += 1
                return .init(rcode: "NOERROR", addresses: [address])
            }, "rcode:REFUSED", type)
        }
        XCTAssertEqual(evaluations, 0)
        var sharedResolvers: [String] = []
        XCTAssertEqual(walk.lookup(name, "A", process: "/usr/sbin/mDNSResponder") { server, _, _ in
            sharedResolvers.append(server)
            return .init(rcode: "NOERROR", addresses: [address])
        }, "server:fake")
        XCTAssertEqual(sharedResolvers, ["dns-rule-0"])
        XCTAssertEqual(walk.lookup(name, "TXT", process: "/usr/sbin/mDNSResponder") { _, _, _ in
            XCTFail("TXT must use the manual resolver without evaluation")
            return nil
        }, "server:dns-rule-0")

        XCTAssertEqual(walk.dial(client, name: name, answer: [address]), "reject")
        XCTAssertEqual(walk.dial(provider, name: name, answer: [address]), "exit:home-wg \(address)")
        for network in ["tcp", "udp"] {
            var clientResolvers: [String?] = []
            let clientDial = walk.dial(client, name: name, answer: [address], network: network) {
                clientResolvers.append($0)
            }
            XCTAssertEqual(clientDial, "reject", network)
            XCTAssertTrue(clientResolvers.isEmpty, network)
            var providerResolvers: [String?] = []
            let providerDial = walk.dial(provider, name: name, answer: [address], network: network) {
                providerResolvers.append($0)
            }
            XCTAssertEqual(providerDial, "exit:home-wg \(address)", network)
            XCTAssertEqual(providerResolvers, ["dns-rule-0"], network)
            XCTAssertEqual(walk.connect(client, name: name, ip: EngineWalk.fake, network: network), "reject", network)
            XCTAssertEqual(walk.connect(provider, name: name, ip: EngineWalk.fake, network: network),
                           "exit:home-wg via dns-rule-0", network)
            let oldLiteral = previous.connect(client, name: nil, ip: address, network: network)
            XCTAssertEqual(oldLiteral, "reject", network)
            XCTAssertEqual(walk.connect(client, name: nil, ip: address, network: network), oldLiteral, network)
            let oldProvider = previous.connect(provider, name: nil, ip: address, network: network)
            XCTAssertTrue(oldProvider.hasPrefix("exit:home-wg "), oldProvider)
            XCTAssertEqual(walk.connect(provider, name: nil, ip: address, network: network), oldProvider, network)
            let oldWebsite = previous.connect(client, name: directWebsite, ip: EngineWalk.fake, network: network)
            XCTAssertTrue(oldWebsite.hasPrefix("exit:direct "), oldWebsite)
            XCTAssertEqual(walk.connect(client, name: directWebsite, ip: EngineWalk.fake, network: network),
                           oldWebsite, network)
        }
    }

    func testProtectedManualPreviewRefusesNamedTrafficWithoutResolver() throws {
        var input = manualPreviewInput()
        input.setup.defaultRoute = DIRECT
        input.setup.prefs.lan = true
        input.setup.prefs.killLevel = .internet
        input.setup.apps["blocked"] = BLOCK
        input.apps["blocked"] = ["^/blocked$"]
        input.setup.sites["allow.lab.example"] = DIRECT
        input.setup.home.tsControlUrl = "https://control.example"
        input.setup.home.tsSuffix = "tail.lab.example"
        input.setup.home.tsSuffixConfirmed = true
        input.tsSuffix = "tail.lab.example"
        let proxy = Socks5Profile(name: "Fixture", host: "127.0.0.1", port: 1080, username: nil,
                                  item: "00000000-0000-4000-8000-000000000001", proxyApp: "helper")
        XCTAssertTrue(proxy.valid)
        input.setup.routes.append(Route(id: "proxy", socks5: proxy))
        input.links["proxy"] = .socks5(sv("proxy"), proxy)
        input.setup.apps["held-proxy"] = "proxy"
        input.apps["held-proxy"] = ["^/held-proxy$"]
        input.blocked.insert("proxy")
        let manual = [
            DnsRule(names: "lab.example", server: "192.168.178.53", via: .wireGuard),
            DnsRule(names: "lan", server: "192.168.178.54", via: .tailscale),
            DnsRule(names: "nested.lab.example", server: "192.0.2.53", via: .tailscale),
        ]
        for mode in [Compiler.ManualProtectionMode.paused, .denyAll, .staleFallback] {
            let legacy = try legacyProtectionConfig(input, mode)
            let preview = try Compiler.manualProtectionPreview(input, rules: manual, mode: mode)
            let walk = try EngineWalk(combineProtectionPreview(legacy, preview))
            let old = try EngineWalk(legacy)
            XCTAssertFalse(walk.tags.contains("home-wg"))
            XCTAssertFalse(walk.tags.contains("home-ts"))
            XCTAssertFalse(walk.tags.contains("r-proxy"))
            XCTAssertFalse(walk.servers.contains { $0.hasPrefix("dns-rule-") })
            let dns = try XCTUnwrap(preview.dnsSection["rules"]?.list)
            let refusal = try XCTUnwrap(dns.first { $0["domain_suffix"]?.strs?.contains("lab.example") == true })
            XCTAssertEqual(refusal["domain_suffix"]?.strs, ["nested.lab.example", "lab.example", "lan"])
            XCTAssertEqual(refusal["action"]?.str, "predefined")
            XCTAssertEqual(refusal["rcode"]?.str, "REFUSED")
            for name in ["allow.lab.example", "peer.tail.lab.example", "host.nested.lab.example", "printer.lan"] {
                for process in ["/usr/sbin/mDNSResponder", "/blocked", "/held-proxy"] {
                    for type in ["A", "AAAA", "TXT", "SRV"] {
                        XCTAssertEqual(walk.lookup(name, type, process: process) { _, _, _ in
                            XCTFail("Protected manual name must not evaluate")
                            return nil
                        }, "rcode:REFUSED", "\(mode) \(name) \(type) \(process)")
                    }
                    for network in ["tcp", "udp"] {
                        XCTAssertEqual(walk.dial(process, name: name, answer: ["192.168.178.65"], network: network) { _ in
                            XCTFail("Protected manual name must not reach route resolution")
                        }, "reject", "\(mode) \(name) \(network) \(process)")
                    }
                }
            }

            // Existing unrelated DNS and literal policies do not change under the restrictive projection.
            XCTAssertEqual(walk.lookup("office.fritz.box", "TXT"), old.lookup("office.fritz.box", "TXT"))
            XCTAssertEqual(walk.lookup("outside.example", "A"), old.lookup("outside.example", "A"))
            for process in ["/blocked", "/held-proxy", "/other"] {
                XCTAssertEqual(walk.connect(process, name: nil, ip: "192.168.178.65"),
                               old.connect(process, name: nil, ip: "192.168.178.65"))
            }
            for ip in ["172.19.0.2", "fdfe:dcba:9876::2"] {
                XCTAssertEqual(walk.connect("/other", name: nil, ip: ip, port: 53), "reject")
            }
            let external = "192.0.2.53"
            XCTAssertEqual(walk.connect("/other", name: nil, ip: external, port: 53),
                           old.connect("/other", name: nil, ip: external, port: 53))
            let routes = try XCTUnwrap(preview.routeSection["rules"]?.list)
            let hijack = try XCTUnwrap(routes.firstIndex { $0["action"]?.str == "hijack-dns" })
            guard hijack > 0 else { XCTFail("Missing TCP refusal before hijack"); continue }
            XCTAssertEqual(routes[hijack - 1]["network"]?.str, "tcp")
            XCTAssertEqual(routes[hijack - 1]["port"]?.int, 53)
            XCTAssertEqual(try XCTUnwrap(routes.dropFirst(hijack + 1).first),
                           ["port": 53, "network": "udp", "action": "hijack-dns"])
        }
    }

    func testEmptyProtectedManualPreviewKeepsLegacySectionBytes() throws {
        var source = manualPreviewInput()
        source.setup.defaultRoute = DIRECT
        source.setup.apps = ["vpn": "us", "blocked": BLOCK, "direct": DIRECT]
        source.apps = ["vpn": ["^/vpn$"], "blocked": ["^/blocked$"], "direct": ["^/direct$"]]
        source.setup.sites = ["held.example": "us", "child.held.example": DIRECT, "blocked.example": BLOCK]
        source.setup.prefs.lan = true
        source.setup.prefs.killLevel = .internet
        source.setup.prefs.directPing = true
        source.setup.prefs.filter = Filter(id: "quad9", directApps: true)
        source.setup.prefs.customDns = ["192.0.2.53"]
        source.tsSuffix = "tail.example"

        // Hand-authored expected policy inputs for this fixture. Do not invoke the mode transforms.
        var pausedPrefs = source.setup.prefs
        pausedPrefs.killSwitchHome = true
        pausedPrefs.directPing = false
        let pausedSetup = Setup(routes: [], defaultRoute: DIRECT, apps: ["blocked": BLOCK],
                                sites: ["blocked.example": BLOCK], favorites: [], prefs: pausedPrefs)
        let paused = Compiler.Input(setup: pausedSetup, links: [:], apps: source.apps,
                                    selfPattern: source.selfPattern, tsSuffix: "tail.example")
        let heldSites = ["held.example": BLOCK, "child.held.example": DIRECT, "blocked.example": BLOCK]
        let denialSetup = Setup(routes: [], defaultRoute: DIRECT, apps: ["vpn": BLOCK, "blocked": BLOCK, "direct": DIRECT],
                                 sites: heldSites, favorites: [], prefs: pausedPrefs)
        let denial = Compiler.Input(setup: denialSetup, links: [:], apps: source.apps, selfPattern: source.selfPattern,
                                     tsSuffix: "tail.example", explicitBlocks: ["blocked"])

        var directPrefs = source.setup.prefs
        directPrefs.directPing = false
        directPrefs.filter = Filter()
        directPrefs.customDns = []
        let staleSetup = Setup(routes: [], defaultRoute: DIRECT, apps: ["vpn": BLOCK, "blocked": BLOCK],
                                sites: heldSites, favorites: [], prefs: directPrefs)
        let stale = Compiler.Input(setup: staleSetup, links: [:], apps: ["vpn": ["^/vpn$"], "blocked": ["^/blocked$"]],
                                   selfPattern: source.selfPattern,
                                   fallback: .init(vpn: ["^/vpn$"], blocks: ["^/blocked$"],
                                                   home: ["192.168.178.0/24", "192.168.178.0/24"]),
                                   explicitBlocks: ["blocked"])
        let plainSetup = Setup(routes: [], defaultRoute: DIRECT, apps: [:], favorites: [], prefs: directPrefs)
        let plain = Compiler.Input(setup: plainSetup, links: [:], apps: [:], selfPattern: source.selfPattern)

        let cases: [(Compiler.ManualProtectionMode, Compiler.Input)] = [
            (.paused, paused), (.denyAll, denial), (.staleFallback, stale), (.plainFallback, plain),
        ]
        for (mode, expected) in cases {
            let expectedSections = try parse(Compiler.compile(expected))
            let preview = try Compiler.manualProtectionPreview(source, rules: [], mode: mode)
            let expectedDNS = try XCTUnwrap(expectedSections["dns"] as? O)
            let expectedRoute = try XCTUnwrap(expectedSections["route"] as? O)
            XCTAssertEqual(try EngineSim.jsonText(parse(preview.dnsSection.string)), try EngineSim.jsonText(expectedDNS), "\(mode) DNS")
            XCTAssertEqual(try EngineSim.jsonText(parse(preview.routeSection.string)), try EngineSim.jsonText(expectedRoute), "\(mode) route")
        }
    }

    func testPausedDenyAllAndStaleInputsKeepDNSRules() {
        var source = manualPreviewInput()
        XCTAssertNotEqual(source.setup.home, Home())
        let saved = DnsRule(names: "lab.example", server: "192.0.2.53", via: .wireGuard)
        let supplied = DnsRule(names: "other.example", server: "192.0.2.54", via: .tailscale)
        source.setup.prefs.dnsRules = [saved]

        for scope: [DnsRule]? in [nil, [supplied], []] {
            source.protectedDNSRules = scope
            let inputs = [Compiler.pausedInput(source), Compiler.denyAllInput(source),
                          Compiler.staleFallbackInput(source.setup, selfPattern: source.selfPattern, apps: source.apps,
                                                      protectedDNSRules: source.protectedDNSRules)]
            for input in inputs {
                XCTAssertEqual(input.setup.home, Home())
                XCTAssertEqual(input.setup.prefs.dnsRules, [saved])
                XCTAssertEqual(input.protectedScope, scope ?? [saved])
            }
        }
    }

    func testProtectiveManualPreviewContractsForStaleAndEmergencyFallback() throws {
        let input = manualPreviewInput()
        let manual = DnsRule(names: "lab.example", server: "192.168.178.53", via: .wireGuard)
        let stale = try legacyProtectionConfig(input, .staleFallback)
        let plain = try legacyProtectionConfig(input, .plainFallback)
        XCTAssertTrue(try ConfigVet.isFallback(ConfigVet.check(stale), blocks: true))
        XCTAssertTrue(try ConfigVet.isFallback(ConfigVet.check(plain)))
        let preview = try Compiler.manualProtectionPreview(input, rules: [manual], mode: .staleFallback)
        let fixture = try combineProtectionPreview(stale, preview)
        XCTAssertThrowsError(try ConfigVet.check(fixture))
        XCTAssertFalse(ConfigVet.isFallback(fixture, blocks: true))
        XCTAssertFalse(ConfigVet.isFallback(fixture))
        XCTAssertThrowsError(try Compiler.manualProtectionPreview(input, rules: [manual], mode: .plainFallback))
        XCTAssertThrowsError(try Compiler.manualProtectionPreview(input, rules: [manual, manual], mode: .paused))
    }

    func testProtectedManualPreviewKeepsDenyAllForAVPNDefault() throws {
        var input = manualPreviewInput()
        XCTAssertEqual(input.setup.defaultRoute, "nl")
        input.setup.prefs.killLevel = .internet
        input.setup.apps = ["direct": DIRECT, "blocked": BLOCK]
        input.apps = ["direct": ["^/direct$"], "blocked": ["^/blocked$"]]
        let normalDeny = try Compiler.denyAll(input)
        let legacy = try parse(normalDeny)
        let empty = try Compiler.manualProtectionPreview(input, rules: [], mode: .denyAll)
        let legacyDNS = try XCTUnwrap(legacy["dns"] as? O)
        let legacyRoute = try XCTUnwrap(legacy["route"] as? O)
        XCTAssertEqual(try EngineSim.jsonText(parse(empty.dnsSection.string)), try EngineSim.jsonText(legacyDNS))
        XCTAssertEqual(try EngineSim.jsonText(parse(empty.routeSection.string)), try EngineSim.jsonText(legacyRoute))

        let rule = DnsRule(names: "lab.example", server: "192.168.178.53", via: .wireGuard)
        let protected = try Compiler.manualProtectionPreview(input, rules: [rule], mode: .denyAll)
        let oldWalk = try EngineWalk(combineProtectionPreview(normalDeny, empty))
        let walk = try EngineWalk(combineProtectionPreview(normalDeny, protected))
        let outside = "outside.example", manual = "peer.lab.example", ip = "192.0.2.55"
        for policy in [oldWalk, walk] {
            XCTAssertTrue(policy.connect("/direct", name: nil, ip: ip).hasPrefix("exit:direct "))
            XCTAssertEqual(policy.lookup(outside, "TXT", process: "/direct", answering: unexpectedProtectiveEvaluation), "server:local")
            for process in ["/blocked", "/unassigned"] {
                XCTAssertEqual(policy.connect(process, name: nil, ip: ip), "reject", process)
                XCTAssertEqual(policy.lookup(outside, "TXT", process: process, answering: unexpectedProtectiveEvaluation), "rcode:REFUSED", process)
            }
        }
        XCTAssertEqual(oldWalk.lookup(manual, "A", process: "/usr/sbin/mDNSResponder", answering: unexpectedProtectiveEvaluation), "server:fake")
        for process in ["/direct", "/blocked", "/unassigned"] {
            XCTAssertEqual(walk.lookup(manual, "TXT", process: process, answering: unexpectedProtectiveEvaluation), "rcode:REFUSED", process)
            for network in ["tcp", "udp"] {
                XCTAssertEqual(walk.dial(process, name: manual, answer: ["192.168.178.55"], network: network) { _ in
                    XCTFail("Deny-all must reject the protected name before resolution")
                }, "reject", "\(process) \(network)")
            }
        }
        XCTAssertEqual(walk.lookup(manual, "A", process: "/usr/sbin/mDNSResponder", answering: unexpectedProtectiveEvaluation), "rcode:REFUSED")
    }

    func testProtectedManualPauseKeepsARememberedBlocksLiveNestedApp() throws {
        var input = manualPreviewInput()
        let parent = "/Applications/Parent.app"
        let child = parent + "/Contents/Applications/Child.app"
        let executable = child + "/Contents/MacOS/run"
        input.setup.apps = ["parent": BLOCK, "child": DIRECT]
        input.setup.prefs.killLevel = .internet
        input.apps = ["parent": [Compiler.pattern(forPath: parent)], "child": [Compiler.pattern(forPath: child)]]
        input.remembered = ["parent"]
        // A paused setup drops the child's Direct assignment but still knows its installed path.
        var prefs = input.setup.prefs
        prefs.killLevel = .home
        prefs.directPing = false
        let expected = Setup(routes: [], defaultRoute: DIRECT, apps: ["parent": BLOCK], favorites: [], prefs: prefs)
        let baseline = try Compiler.compile(Compiler.Input(setup: expected, links: [:], apps: input.apps,
                                                            remembered: ["parent"], selfPattern: input.selfPattern))
        let rule = DnsRule(names: "lab.example", server: "192.168.178.53", via: .wireGuard)
        let pair = try Compiler.manualProtectionPreview(input, rules: [rule], mode: .paused)
        let walk = try EngineWalk(combineProtectionPreview(baseline, pair))
        XCTAssertEqual(walk.connect(executable, name: nil, ip: "192.0.2.55"), "reject")
        XCTAssertEqual(walk.lookup("outside.example", "TXT", process: executable, answering: unexpectedProtectiveEvaluation), "rcode:REFUSED")
        XCTAssertTrue(walk.connect("/other", name: nil, ip: "192.0.2.55").hasPrefix("exit:direct "))
        XCTAssertEqual(walk.connect(nil, name: nil, ip: "192.0.2.55", network: "icmp"), "reject")
        input.apps.removeValue(forKey: "child")
        let withoutChild = try Compiler.manualProtectionPreview(input, rules: [rule], mode: .paused)
        let withoutChildWalk = try EngineWalk(combineProtectionPreview(baseline, withoutChild))
        XCTAssertTrue(withoutChildWalk.connect(nil, name: nil, ip: "192.0.2.55", network: "icmp").hasPrefix("exit:direct "))
        XCTAssertEqual(walk.lookup("host.lab.example", "A", process: "/usr/sbin/mDNSResponder", answering: unexpectedProtectiveEvaluation), "rcode:REFUSED")
    }

    private func unexpectedProtectiveEvaluation(_ server: String, _ name: String, _ type: String) -> EngineWalk.DNSAnswer? {
        XCTFail("Unexpected evaluation of \(name) \(type) at \(server)")
        return nil
    }

    private func legacyProtectionConfig(_ input: Compiler.Input, _ mode: Compiler.ManualProtectionMode) throws -> String {
        switch mode {
        case .paused:
            var prefs = input.setup.prefs
            prefs.killSwitchHome = true
            prefs.directPing = false
            let paused = Setup(routes: [], defaultRoute: DIRECT, apps: ["blocked": BLOCK], favorites: [], prefs: prefs)
            return try Compiler.compile(Compiler.Input(setup: paused, links: [:], apps: input.apps,
                selfPattern: input.selfPattern, tsSuffix: input.tsSuffix, siteDomain: .given(input.websiteDomain)))
        case .denyAll:
            return try Compiler.denyAll(input)
        case .staleFallback:
            return try Compiler.staleFallback(input.setup, selfPattern: input.selfPattern, apps: input.apps)
        case .plainFallback:
            return try Compiler.fallback(prefs: input.setup.prefs, selfPattern: input.selfPattern)
        }
    }

    private func combineProtectionPreview(_ baseline: String, _ preview: Compiler.ManualConnectPreview) throws -> String {
        var config = try parse(baseline)
        config["dns"] = try parse(preview.dnsSection.string)
        config["route"] = try parse(preview.routeSection.string)
        return try parseString(config)
    }

    private func combineConnectPreview(_ input: Compiler.Input, _ preview: Compiler.ManualConnectPreview) throws -> String {
        var config = try parse(Compiler.compile(input))
        config["dns"] = try parse(preview.dnsSection.string)
        config["route"] = try parse(preview.routeSection.string)
        return try parseString(config)
    }

    func testManualDnsPreviewUsesThePinnedEngine() throws {
        guard let engine = try ProviderFixtures.engine() else { throw XCTSkip("sing-box-cli-mac not found: run tools/build-cli.sh") }
        var input = manualPreviewInput()
        input.setup.sites = ["blocked.wg.example": BLOCK, "allow.blocked.wg.example": DIRECT]
        let wg = DnsRule(names: "wg.example", server: "192.168.178.53", via: .wireGuard)
        let ts = DnsRule(names: "ts.example", server: "192.168.178.53", via: .tailscale)
        let refused = DnsRule(names: "dead.example", server: "192.0.2.53", via: .tailscale)
        let combined = try combineManualPreview(input, [wg, ts, refused])
        if let message = ProviderFixtures.engineRefusal(combined, engine) { XCTFail(message) }
    }

    func testManualDnsPreviewHonorsIPv4OnlyInThePinnedEngine() throws {
        guard let engine = try ProviderFixtures.engine() else { throw XCTSkip("sing-box-cli-mac not found: run tools/build-cli.sh") }
        var input = manualPreviewInput()
        input.setup.sites = ["blocked.wg.example": BLOCK]
        let placed = DnsRule(names: "wg.example", server: "192.168.178.53", via: .wireGuard)
        let unplaced = DnsRule(names: "dead.example", server: "192.0.2.53", via: .tailscale)
        let preview = try Compiler.manualDNSPreview(input, rules: [placed, unplaced])
        var dns = try parse(preview.section.string)
        XCTAssertEqual(dns["strategy"] as? String, "ipv4_only")

        let manual = try EngineSim.Responder(tag: "manual")
        let other = try EngineSim.Responder(tag: "other")
        let manualPort = try manual.listening(), otherPort = try other.listening()
        let servers = try XCTUnwrap(dns["servers"] as? [O])
        let placedServer = try XCTUnwrap(servers.first {
            $0["server"] as? String == placed.server && $0["detour"] as? String == "home-wg"
        })
        let manualTag = try XCTUnwrap(placedServer["tag"] as? String)
        // Preserve the emitted rules and all global DNS fields. Every network resolver is loopback-only here.
        dns["servers"] = try servers.map { (server: O) -> O in
            if server["type"] as? String == "fakeip" { return server }
            let tag = try XCTUnwrap(server["tag"] as? String)
            return ["type": "udp", "tag": tag, "server": "127.0.0.1",
                    "server_port": tag == manualTag ? manualPort : otherPort]
        }
        let port = try XCTUnwrap(EngineSim.freePorts(1).first)
        let config: O = [
            "dns": dns,
            "inbounds": [["type": "direct", "tag": "tun-probe", "listen": "127.0.0.1", "listen_port": port,
                          "network": "udp", "override_address": "127.0.0.53", "override_port": 53]],
            "route": ["rules": [["inbound": "tun-probe", "action": "hijack-dns"]], "final": "direct",
                      "default_domain_resolver": try XCTUnwrap(dns["final"] as? String)],
            "outbounds": [["type": "direct", "tag": "direct"]],
        ]
        let sim = try EngineSim.startUnmodified(config, engine: engine, target: EngineSim.Target())
        defer { sim.stop() }

        func lookup(_ name: String, _ type: String, status: String, answers: Int, resolverCalls: Int) -> String {
            let previous = manual.received
            let (exit, output) = EngineSim.command("/usr/bin/dig", ["+noall", "+comments", "+answer", "+time=2", "+tries=1",
                                                                  "@127.0.0.1", "-p", "\(port)", name, type])
            XCTAssertEqual(exit, 0, output)
            XCTAssertTrue(output.contains("status: \(status),"), output)
            XCTAssertTrue(output.contains("ANSWER: \(answers),"), output)
            XCTAssertEqual(manual.received - previous, resolverCalls, "\(name) \(type)")
            XCTAssertEqual(other.received, 0, "\(name) \(type)")
            return output
        }
        let a = lookup("ipv4.wg.example", "A", status: "NOERROR", answers: 1, resolverCalls: 1)
        XCTAssertTrue(a.split(separator: "\n").contains { $0.split(whereSeparator: \.isWhitespace).last?.hasPrefix("198.18.") == true }, a)
        _ = lookup("ipv6.wg.example", "AAAA", status: "NOERROR", answers: 0, resolverCalls: 0)
        _ = lookup("blocked.wg.example", "AAAA", status: "REFUSED", answers: 0, resolverCalls: 0)
        _ = lookup("unplaced.dead.example", "AAAA", status: "REFUSED", answers: 0, resolverCalls: 0)
        let txt = lookup("text.wg.example", "TXT", status: "NOERROR", answers: 1, resolverCalls: 1)
        XCTAssertTrue(txt.contains("\"resolver-manual\""), txt)
    }

    static func previewTailnet(confirmed: Bool = true, controlURL: String = "https://control.example") throws -> TsDns {
        let report = """
        {"available":true,"controlURL":"\(controlURL)","tailnet":"corp.example","selfUser":"userid:42",
         "magicDNS":true,"magicDNSSuffix":"magic.corp.example","routes":[
           {"domain":"corp.example","resolvers":[]},
           {"domain":"child.manual.example","resolvers":[]},
           {"domain":"inside.example","resolvers":[{"addr":"100.64.0.53:53","tailnet":true}]},
           {"domain":"outside.example","resolvers":[{"addr":"192.0.2.53"}]},
           {"domain":"64.100.in-addr.arpa","resolvers":[{"addr":"100.64.0.53","tailnet":true}]}]}
        """
        let copy = try XCTUnwrap(TsDns.parse(report))
        return try XCTUnwrap(TsDns.publish(copy, confirmed ? copy : nil, configured: controlURL,
                                           backendState: confirmed ? "Running" : "NeedsLogin", live: true))
    }

    private func effectivePreviewInput() -> Compiler.Input {
        var input = manualPreviewInput()
        input.setup.home.tsControlUrl = "https://control.example"
        return input
    }

    func testEffectivePreviewUsesOnlyTheSelectedTunnels() throws {
        let input = effectivePreviewInput()
        let tailnet = try Self.previewTailnet()
        let preview = try Compiler.manualConnectPreview(input, rules: [], tailnet: tailnet)
        let walk = try EngineWalk(combineConnectPreview(input, preview))
        let dns = try parse(preview.dnsSection.string)
        let servers = try XCTUnwrap(dns["servers"] as? [O])
        XCTAssertEqual(walk.routeFinal, "r-nl")
        for (tag, address, detour) in [("dns-rule-3", "100.64.0.53", "home-ts"),
                                       ("dns-rule-2", "192.0.2.53", "r-nl")] {
            let server = try XCTUnwrap(servers.first { $0["tag"] as? String == tag })
            XCTAssertEqual(server["server"] as? String, address, tag)
            XCTAssertEqual(server["detour"] as? String, detour, tag)
        }
        XCTAssertEqual(try Compiler.manualDNSPreview(input, rules: [], tailnet: tailnet).section.string,
                       preview.dnsSection.string)
        for (name, server, endpoint, address) in [
            ("corp.example", "dns-tailnet", "home-ts", "100.64.0.8"),
            ("inside.example", "dns-rule-3", "home-ts", "100.64.0.8"),
            ("outside.example", "dns-rule-2", "r-nl", "203.0.113.8"),
        ] {
            XCTAssertEqual(walk.lookup(name, "TXT"), "server:\(server)", name)
            XCTAssertEqual(walk.lookup(name, "A") { tag, _, _ in
                XCTAssertEqual(tag, server)
                return .init(rcode: "NOERROR", addresses: [address])
            }, "server:fake", name)
            XCTAssertEqual(walk.dial(RestoreTraffic.otherProgram, name: name, answer: [address]) {
                XCTAssertEqual($0, server)
            }, "exit:\(endpoint) \(address)", name)
            XCTAssertEqual(walk.dial(RestoreTraffic.otherProgram, name: name, answer: []), "reject", name)
        }
        XCTAssertEqual(walk.lookup("corp.example", "A", inbound: "home-ts") { _, _, _ in
            XCTFail("a query from a tunnel must never reach the resolver")
            return nil
        }, "rcode:REFUSED")
        var direct = input
        direct.setup.defaultRoute = DIRECT
        let noExit = try Compiler.manualConnectPreview(direct, rules: [], tailnet: tailnet)
        let directWalk = try EngineWalk(combineConnectPreview(direct, noExit))
        XCTAssertEqual(directWalk.lookup("outside.example", "TXT"), "rcode:REFUSED")
    }

    func testEffectivePreviewsIgnoreReportsFromAnotherControlServerOrWithTailnetAccessOff() throws {
        var otherServer = effectivePreviewInput()
        otherServer.setup.home.tsControlUrl = "https://other.example"
        var turnedOff = effectivePreviewInput()
        turnedOff.setup.home.tailscale = false
        let manual = [DnsRule(names: "manual.example", server: "192.168.178.53", via: .wireGuard)]
        for (label, input) in [("other control server", otherServer), ("tailnet access off", turnedOff)] {
            let ordinary = try Compiler.manualConnectPreview(input, rules: manual)
            let ordinaryWalk = try EngineWalk(combineConnectPreview(input, ordinary))
            for confirmed in [true, false] {
                let report = try Self.previewTailnet(confirmed: confirmed)
                let preview = try Compiler.manualConnectPreview(input, rules: manual, tailnet: report)
                let walk = try EngineWalk(combineConnectPreview(input, preview))
                XCTAssertEqual(walk.lookup("outside.example", "TXT"), ordinaryWalk.lookup("outside.example", "TXT"), label)
                XCTAssertEqual(preview.dnsSection == ordinary.dnsSection, true, label)
                XCTAssertEqual(preview.routeSection == ordinary.routeSection, true, label)
                for mode: Compiler.ManualProtectionMode in [.paused, .denyAll, .staleFallback, .plainFallback] {
                    let baseline = try Compiler.manualProtectionPreview(input, rules: [], mode: mode)
                    XCTAssertNoThrow(try {
                        let protection = try Compiler.manualProtectionPreview(input, rules: [], mode: mode, tailnet: report)
                        XCTAssertTrue(protection.dnsSection == baseline.dnsSection, "\(label), \(mode)")
                        XCTAssertTrue(protection.routeSection == baseline.routeSection, "\(label), \(mode)")
                    }())
                }
            }
        }
    }

    func testEffectivePreviewRefusesUnconfirmedAndReverseNames() throws {
        let input = effectivePreviewInput()
        let confirmed = try Self.previewTailnet()
        let stale = try Self.previewTailnet(confirmed: false)
        for copy in [confirmed, stale] {
            var input = input
            input.tsSuffix = "64.100.in-addr.arpa"
            let preview = try Compiler.manualConnectPreview(input, rules: [], tailnet: copy)
            let config = try combineConnectPreview(input, preview)
            let walk = try EngineWalk(config)
            XCTAssertNoThrow(try ConfigVet.check(config, allowManualPreview: true))
            let reverse = ["64.100.in-addr.arpa", "1.64.100.in-addr.arpa"]
            let names = copy.confirmed ? reverse : reverse + ["corp.example", "child.manual.example", "inside.example", "outside.example"]
            for name in names {
                for type in ["A", "AAAA", "TXT", "PTR"] {
                    XCTAssertEqual(walk.lookup(name, type), "rcode:REFUSED", name)
                }
                XCTAssertEqual(walk.dial(RestoreTraffic.otherProgram, name: name, answer: [EngineWalk.publicAddress]), "reject", name)
            }
        }
    }

    func testEffectivePreviewLeavesTheCarvedSuffixAndKeepsManualParents() throws {
        let input = effectivePreviewInput()
        let manual = DnsRule(names: "manual.example", server: "192.168.178.53", via: .wireGuard)
        let tailnet = try Self.previewTailnet()
        let preview = try Compiler.manualConnectPreview(input, rules: [manual], tailnet: tailnet)
        let config = try combineConnectPreview(input, preview)
        let walk = try EngineWalk(config)
        let old = try EngineWalk(Compiler.compile(input))
        for name in ["magic.corp.example", "child.magic.corp.example"] {
            XCTAssertEqual(walk.lookup(name, "TXT"), old.lookup(name, "TXT"))
            XCTAssertEqual(walk.dial(RestoreTraffic.otherProgram, name: name, answer: [EngineWalk.publicAddress]),
                           old.dial(RestoreTraffic.otherProgram, name: name, answer: [EngineWalk.publicAddress]))
        }
        XCTAssertEqual(walk.lookup("magic-corp.example", "TXT"), old.lookup("magic-corp.example", "TXT"))
        XCTAssertEqual(walk.lookup("child.manual.example", "TXT"), "server:dns-rule-3")
        XCTAssertEqual(walk.dial(RestoreTraffic.otherProgram, name: "child.manual.example", answer: ["192.168.178.8"]),
                       "exit:home-wg 192.168.178.8")

        var blocked = input
        blocked.setup.sites["corp.example"] = BLOCK
        let blockedPreview = try Compiler.manualConnectPreview(blocked, rules: [], tailnet: tailnet)
        let blockedConfig = try combineConnectPreview(blocked, blockedPreview)
        let blockedWalk = try EngineWalk(blockedConfig)
        XCTAssertNoThrow(try ConfigVet.check(blockedConfig, allowManualPreview: true))
        XCTAssertEqual(blockedWalk.lookup("corp.example", "A"), "rcode:REFUSED")
        XCTAssertEqual(blockedWalk.lookup("magic.corp.example", "A"), "server:fake")

        var accepted = input
        accepted.tsSuffix = "magic.corp.example"
        let acceptedPreview = try Compiler.manualConnectPreview(accepted, rules: [], tailnet: tailnet)
        let acceptedWalk = try EngineWalk(combineConnectPreview(accepted, acceptedPreview))
        XCTAssertEqual(acceptedWalk.lookup("child.magic.corp.example", "A"), "server:dns-tailnet")

        let root = try parse(config)
        let dns = try XCTUnwrap(root["dns"] as? O)
        let servers = try XCTUnwrap(dns["servers"] as? [O])
        let restore = RestoreTraffic.Config(rules: walk.route, final: walk.routeFinal,
                                            servers: Dictionary(uniqueKeysWithValues: servers.map { ($0["tag"] as? String ?? "", $0) }),
                                            defaultResolver: walk.dnsFinal, blocking: [])
        restore.dns = walk.dns
        restore.dnsFinal = walk.dnsFinal
        XCTAssertNil(RestoreTraffic.connect(restore, process: RestoreTraffic.otherProgram, name: "corp.example"))
        XCTAssertEqual(RestoreTraffic.connect(restore, process: RestoreTraffic.otherProgram, name: "magic.corp.example",
                                              address: "203.0.113.8")?.exit, .tunnel("r-nl"))
    }

    func testEffectiveProtectionPreviewRefusesNamesWithoutResolving() throws {
        let input = effectivePreviewInput()
        let tailnet = try Self.previewTailnet()
        for mode: Compiler.ManualProtectionMode in [.paused, .denyAll, .staleFallback] {
            let preview = try Compiler.manualProtectionPreview(input, rules: [], mode: mode, tailnet: tailnet)
            let walk = try EngineWalk(combineConnectPreview(input, preview))
            XCTAssertEqual(walk.lookup("corp.example", "A"), "rcode:REFUSED")
            XCTAssertEqual(walk.lookup("1.64.100.in-addr.arpa", "PTR"), "rcode:REFUSED")
            XCTAssertEqual(walk.lookup("magic.corp.example", "A"), "server:fake")
            XCTAssertEqual(walk.dial(RestoreTraffic.otherProgram, name: "corp.example", answer: ["100.64.0.8"]), "reject")
        }
        XCTAssertThrowsError(try Compiler.manualProtectionPreview(input, rules: [], mode: .plainFallback, tailnet: tailnet))
    }

    func testTheCheckerTakesAsManyTailnetNamesAsTheReportKeeps() throws {
        var input = effectivePreviewInput()
        let list = (0..<300).map { #"{"domain":"n\#($0).example","resolvers":[]}"# }
            + (0..<300).map { #"{"domain":"\#($0 % 250).\#(16 + $0 / 250).172.in-addr.arpa","resolvers":[{"addr":"100.64.0.53","tailnet":true}]}"# }
        let report = #"{"available":true,"controlURL":"https://control.example","tailnet":"corp.example","selfUser":"userid:42","magicDNS":true,"#
            + #""magicDNSSuffix":"magic.corp.example","routes":[\#(list.joined(separator: ","))]}"#
        let copy = try XCTUnwrap(TsDns.parse(report))
        XCTAssertEqual(copy.routes.count, 512)
        input.setup.home.tsDns = try XCTUnwrap(TsDns.publish(copy, copy, configured: "https://control.example", backendState: "Running", live: true))
        for json in [try Compiler.compile(input), try Compiler.compile(Compiler.pausedInput(input)), try Compiler.denyAll(input)] {
            XCTAssertEqual((0..<300).filter { json.contains("\"n\($0).example\"") }.count, 256)
            XCTAssertNoThrow(try ConfigVet.check(json, tailnetDNSEnabled: true, hasTailnetDNSCopy: true))
        }
    }

    func testProductionTailnetDNSUsesEffectivePolicy() throws {
        var input = effectivePreviewInput()
        let legacy = try EngineWalk(Compiler.compile(input))
        input.setup.home.tsDns = try Self.previewTailnet()
        input.setup.prefs.dnsRules = [.init(names: "manual.example", server: "192.168.178.53", via: .wireGuard)]
        var noCopy = input
        noCopy.setup.home.tsDns = nil
        XCTAssertNotEqual(try Compiler.compile(input), try Compiler.compile(noCopy))
        let walk = try EngineWalk(ConfigVet.check(Compiler.compile(input), tailnetDNSEnabled: true, hasTailnetDNSCopy: true))
        for (name, server, endpoint, address) in [
            ("corp.example", "dns-tailnet", "home-ts", "100.64.0.8"),
            ("outside.example", "dns-rule-1", "r-nl", "203.0.113.8"),
            ("child.manual.example", "dns-rule-3", "home-wg", "192.168.178.8"),
        ] {
            XCTAssertEqual(walk.lookup(name, "TXT"), "server:\(server)", name)
            XCTAssertEqual(walk.dial(RestoreTraffic.otherProgram, name: name, answer: [address]), "exit:\(endpoint) \(address)", name)
        }
        XCTAssertEqual(walk.lookup("1.64.100.in-addr.arpa", "PTR"), "rcode:REFUSED")
        XCTAssertEqual(walk.lookup("magic.corp.example", "TXT"), legacy.lookup("magic.corp.example", "TXT"))
        input.setup.home.tsControlUrl = "https://different.example"
        let mismatched = try Compiler.compile(input)
        input.setup.home.tsDns = nil
        XCTAssertEqual(mismatched, try Compiler.compile(input))
    }

    func testTailnetDNSDisabledKeepsProtectionBytes() throws {
        var source = effectivePreviewInput()
        source.setup.defaultRoute = DIRECT
        source.setup.home.tsSuffixConfirmed = true
        for confirmed in [true, false] {
            source.setup.home.tsDns = try Self.previewTailnet(confirmed: confirmed)
            for gate in [false, true] {
                source.tailnetDNSEnabled = gate
                source.setup.prefs.tailnetDns = !gate
                var baseline = source
                baseline.setup.home.tsDns = nil
                let paused = Compiler.pausedInput(source)
                XCTAssertEqual(paused.setup.home, Home())
                XCTAssertEqual(Compiler.denyAllInput(source).setup.home, Home())
                XCTAssertEqual(Compiler.staleFallbackInput(source.setup, selfPattern: source.selfPattern,
                                                          apps: source.apps, tailnetDNSEnabled: gate).setup.home, Home())
                XCTAssertEqual(try Compiler.compile(source), try Compiler.compile(baseline))
                XCTAssertEqual(try Compiler.compile(paused), try Compiler.compile(Compiler.pausedInput(baseline)))
                XCTAssertEqual(try Compiler.denyAll(source), try Compiler.denyAll(baseline))
                XCTAssertEqual(try Compiler.staleFallback(source.setup, selfPattern: source.selfPattern,
                                                          apps: source.apps, tailnetDNSEnabled: gate),
                               try Compiler.staleFallback(baseline.setup, selfPattern: baseline.selfPattern,
                                                          apps: baseline.apps, tailnetDNSEnabled: gate))
            }
        }
    }

    func testTailnetDNSHomeOffKeepsLegacyBytesEvenWithATailnetExit() throws {
        var source = effectivePreviewInput()
        source.tailnetDNSEnabled = true
        source.setup.home.tailscale = false
        source.setup.routes.append(Route(id: "ts", tsExit: "nas", hue: 4))
        source.setup.defaultRoute = "ts"
        source.links = links(source.setup)
        XCTAssertTrue(try Compiler.routing(source).tailscale)
        let legacy = try Compiler.compile(source)
        for confirmed in [true, false] {
            source.setup.home.tsDns = try Self.previewTailnet(confirmed: confirmed)
            XCTAssertEqual(try Compiler.compile(source), legacy)
            XCTAssertNil(Compiler.pausedInput(source).tsDns)
            XCTAssertNil(Compiler.denyAllInput(source).tsDns)
            XCTAssertNil(Compiler.staleFallbackInput(source.setup, selfPattern: source.selfPattern, apps: source.apps).tsDns)
        }
    }

    /// The owner's tailnet: official control server, MagicDNS on, no split-DNS routes and no custom resolvers.
    /// The app compiles this whenever it runs with the copy saved; the extension must accept every resulting config.
    func testTailnetWithoutSplitDNSRoutesCompilesAndPassesTheExtensionCheck() throws {
        let report = """
        {"available":true,"controlURL":"https://controlplane.tailscale.com","tailnet":"example.github","selfUser":"userid:42",
         "magicDNS":true,"magicDNSSuffix":"tail1234.ts.net","routes":[]}
        """
        let parsed = try XCTUnwrap(TsDns.parse(report))
        let copy = try XCTUnwrap(TsDns.publish(nil, parsed, configured: nil, backendState: "Running", live: true))
        for withRoutes in [false, true] {
            var input = effectivePreviewInput()
            input.setup.home.tsControlUrl = nil
            input.setup.home.wg = nil
            input.setup.home.tailscale = true
            input.setup.home.tsSuffix = "tail1234.ts.net"
            input.setup.home.tsSuffixConfirmed = true
            input.setup.home.tsDns = copy
            if !withRoutes { input.setup.defaultRoute = DIRECT; input.setup.apps = [:]; input.setup.sites = [:] }
            let config = try Compiler.compile(input)
            XCTAssertNoThrow(try ConfigVet.check(config), "extension check, routes: \(withRoutes)")
            if let engine = try ProviderFixtures.engine() { XCTAssertNil(ProviderFixtures.engineRefusal(config, engine)) }
            let walk = try EngineWalk(try ConfigVet.check(config))
            XCTAssertNotEqual(walk.lookup("example.com", "A"), "rcode:REFUSED")
        }
    }

    func testProductionTailnetDNSProtectionAndRecovery() throws {
        var source = effectivePreviewInput()
        source.setup.defaultRoute = DIRECT
        source.setup.apps = [:]
        source.setup.sites = [:]
        source.setup.home.tsDns = try Self.previewTailnet()
        let pause = Compiler.pausedInput(source)
        XCTAssertTrue(pause.setup.assignsNothing)
        XCTAssertTrue(pause.needsPauseTunnel, "Names to refuse keep the pause's tunnel up by themselves")
        func check(_ config: String) throws -> String {
            try ConfigVet.check(config)
        }
        let stale = try Compiler.staleFallback(source.setup, selfPattern: source.selfPattern, apps: source.apps)
        XCTAssertTrue(ConfigVet.isFallback(try check(stale), blocks: true))
        XCTAssertFalse(ConfigVet.isFallback(try check(stale), blocks: true, allowsTailnetDNS: false))
        XCTAssertFalse(ConfigVet.isFallback(try check(stale), allowsTailnetDNS: true))
        for config in [try Compiler.compile(pause), try Compiler.denyAll(source), stale] {
            XCTAssertThrowsError(try ConfigVet.check(config, tailnetDNSEnabled: false, hasTailnetDNSCopy: true))
            XCTAssertThrowsError(try ConfigVet.check(config, tailnetDNSEnabled: true, hasTailnetDNSCopy: false))
            let walk = try EngineWalk(check(config))
            for name in ["corp.example", "inside.example", "1.64.100.in-addr.arpa"] {
                XCTAssertEqual(walk.lookup(name, "TXT"), "rcode:REFUSED", name)
                XCTAssertEqual(walk.dial(RestoreTraffic.otherProgram, name: name, answer: [EngineWalk.publicAddress]), "reject", name)
            }
            XCTAssertEqual(walk.lookup("magic.corp.example", "TXT"), "server:local")
            XCTAssertEqual(walk.lookup("unrelated.example", "TXT"), "server:local")
        }
        let denied = Compiler.denyAllInput(source)
        XCTAssertEqual(try Compiler.denyAll(denied), try Compiler.denyAll(source))
        // Recovery recompiles the input retained from the running configuration.
        var recovered = source
        recovered.holdDirectPing = true
        let walk = try EngineWalk(check(Compiler.compile(recovered)))
        XCTAssertEqual(walk.lookup("corp.example", "TXT"), "server:dns-tailnet")
        XCTAssertEqual(walk.lookup("outside.example", "TXT"), "rcode:REFUSED")
    }

    func testRestoreTrafficUsesProductionTailnetDNS() throws {
        var setup = effectivePreviewInput().setup
        setup.home.tsDns = try Self.previewTailnet(confirmed: false)
        setup.defaultRoute = DIRECT
        let config = try XCTUnwrap(RestoreTraffic.compile(setup, apps: [:], tailnetDNSEnabled: true))
        XCTAssertEqual(RestoreTraffic.connect(config, process: RestoreTraffic.otherProgram, name: "corp.example")?.exit, .rejected)
        XCTAssertEqual(RestoreTraffic.connect(config, process: RestoreTraffic.otherProgram, name: "magic.corp.example")?.exit, .direct)
    }

    /// An unavailable read keeps the confirmed copy, as Android (UnbraidVpn.kt:1872, vpn/TsDns.kt:79-84); signing out
    /// marks it unconfirmed, and then only the tailnet's own names are refused.
    func testSignedOutTailnetDNSRefusesOnlyItsOwnNames() throws {
        var input = effectivePreviewInput()
        input.setup.defaultRoute = DIRECT
        let baseline = try EngineWalk(Compiler.compile(input))
        let report = try Self.previewTailnet()
        input.setup.home.tsDns = report
        XCTAssertEqual(try EngineWalk(Compiler.compile(input)).lookup("corp.example", "TXT"), "server:dns-tailnet")
        let run = TsDns.Publication.Run(start: 1, watch: 1, credentials: 1, controlURL: report.controlURL)
        var publication = TsDns.Publication()
        XCTAssertNil(publication.receive("Running", from: run, current: {
            (run, input.setup.home)
        }, read: { EngineWire.TailscaleDNS(report: nil).dnsConfig }), "an unavailable read leaves the copy alone")
        input.setup.home.tsDns = try XCTUnwrap(publication.receive("NeedsLogin", from: run, current: {
            (run, input.setup.home)
        }, read: { nil }))

        let walk = try EngineWalk(Compiler.compile(input))
        XCTAssertEqual(walk.lookup("corp.example", "TXT"), "rcode:REFUSED")
        for name in ["unrelated.example", "magic.corp.example"] {
            XCTAssertEqual(walk.lookup(name, "TXT"), baseline.lookup(name, "TXT"), name)
        }
    }

    private func manualPreviewInput() -> Compiler.Input {
        var setup = example
        setup.home.wg = WgPeer(name: "Home", privateKey: key, address: ["192.168.178.1/24"], publicKey: otherKey,
                               endpoint: "home.example.org:51820", allowedIps: ["192.168.178.0/24"])
        return Compiler.Input(setup: setup, links: links(setup), apps: patterns(setup), selfPattern: Compiler.pattern(forPath: selfApp))
    }

    private func combineManualPreview(_ input: Compiler.Input, _ rules: [DnsRule]) throws -> String {
        var config = try parse(Compiler.compile(input))
        config["dns"] = try parse(Compiler.manualDNSPreview(input, rules: rules).section.string)
        return try parseString(config)
    }

    private let key = "aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMTI="
    private let otherKey = "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30="
    private let selfApp = "/Applications/unbraid.app"

    private func sv(_ n: String) -> Server {
        let h = stableId(n)
        return Server(name: "\(n) #1", host: "\(n).nordvpn.com", ip: "10.9.\(h & 0xff).\(h >> 8 & 0xff)", publicKey: otherKey, load: 10)
    }

    private func nl() -> Route { Route(id: "nl", loc: Location(countryId: 153, countryCode: "NL", country: "Netherlands")) }

    /// Example setup: NL default, US for A, IT for B, X+Y direct, home over Tailscale.
    private var example: Setup {
        Setup(
            routes: [nl(),
                     Route(id: "us", loc: Location(countryId: 228, countryCode: "US", country: "United States"), hue: 1),
                     Route(id: "it", loc: Location(countryId: 106, countryCode: "IT", country: "Italy"), hue: 2)],
            defaultRoute: "nl",
            apps: ["com.a": "us", "com.b": "it", "com.x": DIRECT, "com.y": DIRECT],
            home: Home(tailscale: true, subnets: ["192.168.178.0/24"]))
    }

    /// A tunnel for every route: the compiler takes those of the routes it runs.
    private func links(_ s: Setup) -> [String: Link] {
        Dictionary(uniqueKeysWithValues: s.routes.map { r in
            if let w = r.wg { return (r.id, .wg(sv(r.id), w)) }
            if let p = r.ss { return (r.id, .ss(sv(r.id), p)) }
            if r.tsExit != nil { return (r.id, .ts(sv(r.id))) }
            return (r.id, .wg(sv(r.id), Nord.peer(sv(r.id), key)))
        })
    }

    /// What the app finds installed: every key in `setup.apps` is a bundle under /Applications.
    private func patterns(_ s: Setup) -> [String: [String]] {
        Dictionary(uniqueKeysWithValues: s.apps.keys.map { ($0, [Compiler.pattern(forPath: "/Applications/\($0).app")]) })
    }

    private func pat(_ app: String) -> String { Compiler.pattern(forPath: "/Applications/\(app).app") }

    func testBlockedTranslocationIsRejectedByCompiledConfig() throws {
        var s = example
        s.apps["com.blocked"] = BLOCK
        let path = "/Applications/Foo [1].app"
        let patterns = AppPaths.bundle([path]) + AppPaths.blockedTranslocations([path])
        var apps = self.patterns(s)
        apps["com.blocked"] = patterns
        let c = try compile(s, apps: apps)
        let image = "/private/var/folders/a/T/AppTranslocation/uuid/d/Foo [1].app/Contents/MacOS/Foo"
        XCTAssertTrue(rules(c).contains { action($0) == "reject" && AppPaths.matches(strings($0["process_path_regex"]), image) })
    }

    /// An app put on a route keeps it when that route becomes the default and stays on it when the default goes back
    /// to Direct, while an app that follows the default moves with it. ("Make Default" in the app model only sets the
    /// default route of the setup, so this drives that same change on the setup and compiles the result.)
    func testAnAppsOwnRouteSurvivesTheDefaultComingAndGoing() throws {
        var s = Setup(routes: [Route(id: "us", loc: Location(countryId: 228, countryCode: "US", country: "United States"))],
                      defaultRoute: DIRECT, apps: [:])
        AppMove.apply(["com.a": "us"], to: &s)
        XCTAssertEqual(s.routeOf("com.a"), "us")
        XCTAssertEqual(s.routeOf("com.b"), DIRECT)

        s.defaultRoute = "us"
        XCTAssertEqual(s.routeOf("com.a"), "us")
        XCTAssertEqual(s.routeOf("com.b"), "us")

        s.defaultRoute = DIRECT
        XCTAssertEqual(s.routeOf("com.a"), "us", "the app's own choice stays")
        XCTAssertEqual(s.routeOf("com.b"), DIRECT, "a follower moves with the default")
        XCTAssertEqual(s.apps["com.a"], "us")
        XCTAssertNil(s.apps["com.b"])

        let c = try compile(s)
        XCTAssertTrue(rules(c).contains { on($0, "com.a") && outbound($0) == "r-us" })
        XCTAssertEqual(final(c), "direct")
    }

    /// An own DNS server that lives at home is asked through the home tunnel, on VPN routes and on Direct; any other as before.
    func testAFilterAtHomeGoesThroughTheHomeTunnel() throws {
        func own(_ v: String, _ base: Setup? = nil, suffix: String? = nil) throws -> [String: O] {
            var s = base ?? example
            s.prefs.filter = Filter(id: "own", value: v, routes: true, directApps: true)
            let c = try compile(s, tsSuffix: suffix)
            return Dictionary(uniqueKeysWithValues: dnsServers(c).compactMap { d in (d["tag"] as? String).map { ($0, d) } })
        }
        let routes = ["dns-r-nl", "dns-r-us", "dns-r-it"]
        // A tailnet address, or one in a home subnet behind Tailscale: every route and Direct ask through Tailscale, over UDP.
        for ip in ["100.101.1.2", "192.168.178.5"] {
            let d = try own(ip)
            for t in routes + ["dns-filter"] {
                XCTAssertEqual(d[t]?["detour"] as? String, "home-ts", "\(ip) \(t)")
                XCTAssertEqual(d[t]?["server"] as? String, ip)
                XCTAssertEqual(d[t]?["type"] as? String, "udp")
            }
            XCTAssertFalse(d.keys.contains { $0.hasPrefix("boot-") })
        }
        // Not at home: each route's own tunnel and straight out, as before. So is a tailnet address while the tailnet is off.
        var noHome = example
        noHome.home = Home()
        for (ip, s) in [("192.168.1.5", example), ("1.1.1.1", example), ("100.101.1.2", noHome)] {
            let d = try own(ip, s)
            XCTAssertEqual(routes.map { d[$0]?["detour"] as? String }, ["r-nl", "r-us", "r-it"], ip)
            XCTAssertNil(d["dns-filter"]?["detour"], ip)
        }
        // The home WireGuard tunnel for an address in its networks, before the tailnet.
        var wg = example
        wg.home.wg = WgPeer(name: "Home", privateKey: key, address: ["192.168.1.201/24"], publicKey: otherKey, endpoint: "home.example.org:51820",
                            allowedIps: ["192.168.1.0/24", "100.64.0.0/10"])
        for ip in ["192.168.1.5", "100.101.1.2"] {
            let d = try own(ip, wg)
            for t in routes + ["dns-filter"] { XCTAssertEqual(d[t]?["detour"] as? String, "home-wg", "\(ip) \(t)") }
        }
        // A name the tailnet's DNS answers is looked up there and reached through Tailscale; any other name through the route.
        let named = try own("tls://box.tail1234.ts.net", suffix: "tail1234.ts.net")
        for t in routes + ["dns-filter"] {
            XCTAssertEqual(named[t]?["detour"] as? String, "home-ts")
            XCTAssertEqual(named[t]?["domain_resolver"] as? String, "dns-tailnet")
        }
        XCTAssertFalse(named.keys.contains { $0.hasPrefix("boot-") })
        XCTAssertNotNil(named["dns-tailnet"])
        let elsewhere = try own("tls://dns.example.org")
        XCTAssertEqual(elsewhere["dns-r-nl"]?["detour"] as? String, "r-nl")
        XCTAssertEqual(elsewhere["dns-r-nl"]?["domain_resolver"] as? String, "boot-r-nl")
        // On another control server only the tailnet's own domain counts, never ts.net.
        var hs = example
        hs.home.tsControlUrl = "https://hs.example.org"
        XCTAssertEqual(try own("tls://box.tail1234.ts.net", hs, suffix: "hs.example.org")["dns-r-nl"]?["detour"] as? String, "r-nl")
        XCTAssertEqual(try own("tls://box.hs.example.org", hs, suffix: "hs.example.org")["dns-r-nl"]?["detour"] as? String, "home-ts")
        XCTAssertEqual(try own("100.101.1.2", hs)["dns-r-nl"]?["detour"] as? String, "home-ts")
        // A tailnet domain made of digits never makes a public address look like a tailnet name: only a server reached
        // by name is matched by name.
        XCTAssertEqual(try own("1.1.1.1", hs, suffix: "1.1")["dns-r-nl"]?["detour"] as? String, "r-nl")
        XCTAssertNil(try own("1.1.1.1", hs, suffix: "1.1")["dns-filter"]?["detour"])
        // The home WireGuard tunnel alone, with the tailnet off.
        var wgOnly = wg
        wgOnly.home.tailscale = false
        XCTAssertEqual(try own("192.168.1.5", wgOnly)["dns-r-nl"]?["detour"] as? String, "home-wg")
        XCTAssertEqual(try own("100.101.1.2", wgOnly)["dns-r-nl"]?["detour"] as? String, "home-wg", "inside the tunnel's own networks")
        wgOnly.home.wg?.allowedIps = ["192.168.1.0/24"]
        XCTAssertEqual(try own("100.101.1.2", wgOnly)["dns-r-nl"]?["detour"] as? String, "r-nl")
    }

    func testTheOwnDnsLineSaysHowAServerAtHomeIsReached() {
        func line(_ v: String, _ edit: (inout Setup) -> Void = { _ in }) -> String? {
            var s = example
            s.prefs.filter = Filter(id: "own", value: v, routes: true)
            edit(&s)
            return Compiler.ownDnsReach(s)
        }
        XCTAssertEqual(line("100.101.1.2"), "Reached through Tailscale")
        XCTAssertEqual(line("192.168.178.5"), "Reached through Tailscale")
        XCTAssertEqual(line("100.101.1.2") { $0.home.tailscale = false }, "Needs Home through Tailscale on, under Tailscale")
        XCTAssertNil(line("1.1.1.1"))
        XCTAssertNil(line("192.168.1.5"))
        XCTAssertNil(line("tls://dns.example.org"))
        XCTAssertEqual(line("tls://box.tail1234.ts.net"), "Reached through Tailscale")
        XCTAssertEqual(line("192.168.1.5") { $0.home.wg = WgPeer(name: "Home", privateKey: "k", address: ["192.168.1.201/24"], publicKey: "p", endpoint: "home.example.org:51820", allowedIps: ["192.168.1.0/24"]) }, "Reached through your home tunnel")
        var preset = example
        preset.prefs.filter = Filter(id: "quad9", routes: true)
        XCTAssertNil(Compiler.ownDnsReach(preset))
    }

    /// No route may carry a name the compiler reads as Direct, Block or a refusal.
    func testARouteNamedLikeAnInternalWayOutIsRefused() {
        for id in Compiler.reservedIds.sorted() {
            var s = example
            s.routes.append(Route(id: id, tsExit: "100.64.0.9", tsName: "exit"))
            s.apps["com.a"] = id
            XCTAssertThrowsError(try Compiler.compile(Compiler.Input(setup: s, links: links(example), apps: patterns(s), selfPattern: Compiler.pattern(forPath: selfApp))), id)
        }
        XCTAssertTrue(Compiler.reservedIds.isSuperset(of: [DIRECT, BLOCK, "denied", "__filtered_direct"]))
    }

    // MARK: Websites

    /// NL default, A on US, X Direct, example.com on IT (no app uses IT), a name under it on US, bank.example Direct.
    private var withSites: Setup {
        var s = example
        s.apps = ["com.a": "us", "com.x": DIRECT]
        s.sites = ["example.com": "it", "api.example.com": "us", "bank.example": DIRECT]
        return s
    }

    private func names(_ r: O) -> [String]? { r["domain"] as? [String] }
    private func cidrs(_ r: O) -> [String] { strings(r["ip_cidr"]) }

    /// A route only a website uses gets its tunnel, and the websites' rules come before every app's, after the home and
    /// LAN rules; each website is looked up at its own exit first.
    func testAWebsitesRouteBeatsItsApps() throws {
        let c = try compile(withSites)
        XCTAssertTrue(Set(endpointTags(c)).isSuperset(of: ["r-nl", "r-us", "r-it"]))
        let all = rules(c)
        let out = all.indices.filter { names(all[$0]) != nil && outbound(all[$0]) != nil }
        XCTAssertEqual(out.map { outbound(all[$0]) }, ["r-us", "direct", "r-it"])
        XCTAssertEqual(out.map { names(all[$0]) }, [["api.example.com"], ["bank.example"], ["example.com"]])
        // The name itself and every name under it, never a name that only ends the same ("notexample.com").
        XCTAssertEqual(strings(all[out[2]]["domain_suffix"]), [".example.com"])
        XCTAssertNil(all[out[2]]["process_path_regex"])
        let firstApp = try XCTUnwrap(all.firstIndex { on($0, "com.a") || on($0, "com.x") })
        XCTAssertLessThan(out[2], firstApp)
        let blockedOrLan = try XCTUnwrap(all.firstIndex { cidrs($0).contains("192.168.0.0/16") })
        XCTAssertLessThan(blockedOrLan, out[0])
        let look = all.indices.filter { names(all[$0]) != nil && action(all[$0]) == "resolve" }
        XCTAssertEqual(look.map { all[$0]["server"] as? String }, ["dns-r-us", "local", "dns-r-it"])
        // After each lookup the destination rules run again: the unspecified address, the home ranges, the LAN.
        for i in look {
            let next = all[(i + 1)...].prefix { names($0) == nil && $0["process_path_regex"] == nil }
            XCTAssertTrue(next.contains { cidrs($0).contains("192.168.0.0/16") && outbound($0) == "direct" })
            XCTAssertTrue(next.contains { cidrs($0).contains("192.168.178.0/24") })
        }
        // Lookups: addresses stay stand-ins; HTTPS and SVCB records of a website are answered empty; other types go
        // to its exit, before any app's rule.
        let dns = dnsRules(c)
        let site = dns.indices.filter { names(dns[$0]) != nil }
        // After the names the tailnet and the local network answer themselves (so a website above one of them never takes
        // its lookups), and before any app's rule.
        let exception = try XCTUnwrap(dns.firstIndex { names($0) == nil && strings($0["domain_suffix"]).contains("lan") })
        XCTAssertTrue(site.allSatisfy { $0 > exception })
        let firstAppDns = try XCTUnwrap(dns.firstIndex { on($0, "com.a") })
        XCTAssertTrue(site.allSatisfy { $0 < firstAppDns })
        // Per website, in this order: addresses, the records with hints, everything else.
        XCTAssertEqual(site.count, 9)
        for start in stride(from: 0, to: site.count, by: 3) {
            let (a, h, o) = (dns[site[start]], dns[site[start + 1]], dns[site[start + 2]])
            XCTAssertEqual(strings(a["query_type"]), ["A", "AAAA"])
            XCTAssertEqual(a["server"] as? String, "fake")
            XCTAssertEqual(strings(h["query_type"]), ["HTTPS", "SVCB"])
            XCTAssertEqual(action(h), "predefined")
            XCTAssertEqual(h["rcode"] as? String, "NOERROR")
            XCTAssertNil(o["query_type"])
            XCTAssertEqual(names(a), names(o))
        }
        XCTAssertEqual(site.filter { dns[$0]["query_type"] == nil }.map { dns[$0]["server"] as? String }, ["dns-r-us", "local", "dns-r-it"])
    }

    /// Lookups go blocked websites first, then the names the tailnet and the local network answer themselves, then
    /// websites on a route or Direct. So a private name under a public website with a route of its own (a Headscale
    /// tailnet's tail.example.org under example.org) reaches its own resolver whenever one is there to answer it, and a
    /// block holds before all of them. A route or Direct for a name in a Tailscale network or on the own network gets
    /// no rule, whatever is on.
    func testAPrivateNameUnderARoutedParentReachesItsOwnResolver() throws {
        var s = withSites
        s.home.tsControlUrl = "https://hs.example"
        s.home.tsSuffix = "tail.example.org"
        s.home.tsSuffixConfirmed = true
        s.sites = ["example.org": "us", "nas.tail.example.org": "it", "nas.lan": "it", "tracker.lan": BLOCK, "co.uk": "us", "bank.example": DIRECT]
        func walk(tailscale: Bool, lan: Bool) throws -> EngineWalk {
            var t = s
            t.home.tailscale = tailscale
            t.prefs.lan = lan
            return try EngineWalk(try raw(t, tsSuffix: tailscale ? "tail.example.org" : nil))
        }
        let other = "/Applications/Other.app/Contents/MacOS/other"
        let on = try walk(tailscale: true, lan: true)
        for name in ["nas.tail.example.org", "x.tail.example.org", "tail.example.org"] {
            XCTAssertEqual(on.lookup(name, "A"), "server:dns-tailnet", name)
            XCTAssertEqual(on.lookup(name, "TXT"), "server:dns-tailnet", name)
        }
        XCTAssertEqual(on.lookup("www.example.org", "TXT"), "server:dns-r-us")
        XCTAssertEqual(on.outcome(other, "www.example.org"), "A=server:fake TXT=server:dns-r-us exit:r-us via dns-r-us")
        XCTAssertEqual(on.lookup("nas.lan", "A"), "server:local")
        XCTAssertEqual(on.outcome(other, "tracker.lan"), "A=server:fake TXT=rcode:REFUSED reject")
        XCTAssertEqual(on.lookup("x.co.uk", "TXT"), "server:dns-r-us")
        // Nothing here answers them: the saved rules still don't apply; the names go as any other would (here by the
        // public parent for the tailnet's names, by the default for the printer).
        let off = try walk(tailscale: false, lan: false)
        XCTAssertEqual(off.outcome(other, "nas.lan"), "A=server:fake TXT=server:dns-r-nl exit:r-nl via dns-r-nl")
        XCTAssertEqual(off.outcome(other, "tracker.lan"), "A=server:fake TXT=rcode:REFUSED reject")
        for config in [on, off] { XCTAssertFalse(config.dns.contains { names($0)?.contains("nas.lan") == true || names($0)?.contains("nas.tail.example.org") == true }) }
        XCTAssertNotNil(Sites.notApplied("nas.tail.example.org", in: s))
        XCTAssertNotNil(Sites.notApplied("nas.lan", in: s))
        XCTAssertNil(Sites.notApplied("example.org", in: s))
    }

    /// A name whose answer holds a local address and a public one: the local route gets the local one, never the public
    /// one outside the app's VPN route; the same for the tailnet. A wholly public answer keeps the app's route.
    func testAMixedAnswerTakesNoPublicAddressOutOfTheVpn() throws {
        var s = withSites
        s.prefs.lan = true
        let other = "/Applications/Other.app/Contents/MacOS/other"
        let lan = try EngineWalk(try raw(s))
        XCTAssertEqual(lan.dial(other, name: "nas.example.net", answer: ["192.168.1.10", "203.0.113.5"]), "exit:direct 192.168.1.10")
        XCTAssertEqual(lan.dial(other, name: "nas.example.net", answer: ["203.0.113.5"]), "exit:r-nl 203.0.113.5")
        // The same for a local IPv6 answer (fc00::/7); a public IPv6 one is refused with the rest of IPv6.
        XCTAssertEqual(lan.dial(other, name: "nas.example.net", answer: ["fd12:3456::7", "2001:db8::5"]), "exit:direct fd12:3456::7")
        XCTAssertEqual(lan.dial(other, name: "nas.example.net", answer: ["2001:db8::5"]), "reject")
        s.home.tailscale = true
        s.home.tsControlUrl = "https://hs.example"
        let ts = try EngineWalk(try raw(s))
        XCTAssertEqual(ts.dial(other, name: "nas.example.net", answer: ["100.64.0.7", "203.0.113.5"]), "exit:\(Compiler.tsTag) 100.64.0.7")
    }

    func testEngineWalkMatchesCidrsOfBothFamilies() {
        XCTAssertTrue(EngineWalk.inCidr("fd12::1", "fc00::/7"))
        XCTAssertFalse(EngineWalk.inCidr("2001:db8::1", "fc00::/7"))
        XCTAssertTrue(EngineWalk.inCidr("fe80::1", "fe80::/10"))
        XCTAssertFalse(EngineWalk.inCidr("fec0::1", "fe80::/10"))
        XCTAssertTrue(EngineWalk.inCidr("192.168.1.10", "192.168.0.0/16"))
        XCTAssertFalse(EngineWalk.inCidr("192.169.1.10", "192.168.0.0/16"))
        XCTAssertFalse(EngineWalk.inCidr("192.168.1.10", "fc00::/7"), "families never mix")
        XCTAssertFalse(EngineWalk.inCidr("fd12::1", "192.168.0.0/16"))
        XCTAssertTrue(EngineWalk.inCidr("::1", "::1/128"))
    }

    /// A name is only ever the one a lookup gave: nothing is read off a connection, where an app could write any name
    /// to take a website's route.
    func testNoNameIsReadOffAConnection() throws {
        XCTAssertFalse(try rules(compile(withSites)).contains { action($0) == "sniff" })
        var none = withSites
        none.sites = [:]
        XCTAssertFalse(try rules(compile(none)).contains { names($0) != nil })
        XCTAssertFalse(try dnsRules(compile(none)).contains { names($0) != nil })
    }

    /// A blocked website is refused for every app but unbraid itself (which goes direct before any website's rule, so
    /// a block never cuts it off from its update check or a provider's sign-in); a blocked app is refused before any
    /// website's rule. The most specific website wins, Block or not: a name under a blocked website with a route of its
    /// own takes it, in routing and in lookups alike, and a blocked name under a routed one is blocked.
    func testABlockedWebsiteGoesNowhere() throws {
        var s = withSites
        s.sites["tracker.example"] = BLOCK
        s.sites["ok.tracker.example"] = "us"
        s.sites["ads.example.com"] = BLOCK
        s.apps["com.b"] = BLOCK
        let c = try compile(s)
        let all = rules(c)
        func first(_ name: String) throws -> Int { try XCTUnwrap(all.firstIndex { names($0)?.contains(name) == true }) }
        let selfDirect = try XCTUnwrap(all.firstIndex { strings($0["process_path_regex"]) == [Compiler.pattern(forPath: selfApp)] && outbound($0) == "direct" })
        XCTAssertLessThan(selfDirect, try first("tracker.example"))
        XCTAssertLessThan(try first("ok.tracker.example"), try first("tracker.example"))
        XCTAssertLessThan(try first("ads.example.com"), try first("example.com"))
        XCTAssertEqual(action(all[try first("tracker.example")]), "reject")
        XCTAssertEqual(action(all[try first("ads.example.com")]), "reject")
        XCTAssertEqual(all.first { names($0)?.contains("ok.tracker.example") == true && outbound($0) != nil }.flatMap(outbound), "r-us")
        let blockedApp = try XCTUnwrap(all.firstIndex { on($0, "com.b") && action($0) == "reject" })
        XCTAssertLessThan(blockedApp, try first("api.example.com"))
        // Lookups, as the engine walks them: stand-in addresses for all (the connection is what is refused), empty
        // records with hints, other types refused for a blocked website and asked at the exit of a routed one, the most
        // specific website first whichever comes first in the config.
        let walk = try EngineWalk(try raw(s))
        XCTAssertEqual(walk.lookup("tracker.example", "A"), "server:fake")
        XCTAssertEqual(walk.lookup("tracker.example", "HTTPS"), "rcode:NOERROR")
        XCTAssertEqual(walk.lookup("x.tracker.example", "TXT"), "rcode:REFUSED")
        XCTAssertEqual(walk.lookup("ok.tracker.example", "TXT"), "server:dns-r-us")
        XCTAssertEqual(walk.lookup("x.ok.tracker.example", "TXT"), "server:dns-r-us")
        XCTAssertEqual(walk.lookup("ads.example.com", "TXT"), "rcode:REFUSED")
        XCTAssertEqual(walk.lookup("example.com", "TXT"), "server:dns-r-it")
        XCTAssertEqual(walk.lookup("x.ok.tracker.example", "HTTPS"), "rcode:NOERROR")
        let other = "/Applications/Other.app/Contents/MacOS/other"
        XCTAssertEqual(walk.outcome(other, "x.ok.tracker.example"), "A=server:fake TXT=server:dns-r-us exit:r-us via dns-r-us")
        XCTAssertEqual(walk.outcome(other, "tracker.example"), "A=server:fake TXT=rcode:REFUSED reject")
        XCTAssertFalse(dnsRules(c).contains { $0["rcode"] as? String == "NXDOMAIN" && names($0) != nil })
        // A blocked website alone does not need the kill switch, and counts as no blocked app.
        var only = withSites
        only.sites = ["tracker.example": BLOCK]
        only.requireKillSwitchForBlocks()
        XCTAssertEqual(only.prefs.killLevel, .off)
    }

    /// A website on a route without a tunnel, or on one that is gone, is refused: never sent on with its app or the default.
    func testAWebsiteWithoutATunnelIsRefused() throws {
        var links = self.links(withSites)
        links["it"] = nil
        let config = try Compiler.compile(Compiler.Input(setup: withSites, links: links, blocked: ["it"], apps: patterns(withSites), selfPattern: Compiler.pattern(forPath: selfApp)))
        XCTAssertNoThrow(try ConfigVet.check(config))
        let c = try parse(config)
        let r = try XCTUnwrap(rules(c).first { names($0) == ["example.com"] })
        XCTAssertEqual(action(r), "reject")
        XCTAssertEqual(r["no_drop"] as? Bool, true)
        XCTAssertEqual(rules(c).filter { names($0) == ["example.com"] }.count, 1)
        XCTAssertFalse(endpointTags(c).contains("r-it"))
        let other = try XCTUnwrap(dnsRules(c).first { names($0) == ["example.com"] && $0["query_type"] == nil })
        XCTAssertEqual(other["rcode"] as? String, "REFUSED")
        XCTAssertEqual(try tagProblems(c), [])

        // Removing a route takes its websites' rules with it; one that still names it (a setup put together by hand) is
        // refused all the same.
        var gone = withSites
        gone.routes.removeAll { $0.id == "it" }
        XCTAssertNil(gone.sites["example.com"])
        gone.sites = withSites.sites
        let g = try compile(gone)
        XCTAssertEqual(action(try XCTUnwrap(rules(g).first { names($0) == ["example.com"] })), "reject")
        XCTAssertNil(rules(g).first { names($0) == ["example.com"] && outbound($0) != nil })
    }

    /// A Direct website is looked up with the filter where the filter covers Direct traffic, also when nothing else uses it.
    func testADirectWebsiteUsesTheFilterForDirectTraffic() throws {
        var s = withSites
        s.apps = ["com.a": "us"]
        s.prefs.filter = Filter(id: "quad9", direct: true)
        let c = try compile(s)
        XCTAssertEqual(dnsServer(c, "dns-filter")?["type"] as? String, "https")
        XCTAssertEqual(rules(c).first { names($0) == ["bank.example"] && action($0) == "resolve" }?["server"] as? String, "dns-filter")
        s.prefs.filter = Filter(id: "quad9", routes: true)
        let routesOnly = try compile(s)
        XCTAssertNil(dnsServer(routesOnly, "dns-filter"))
        XCTAssertEqual(rules(routesOnly).first { names($0) == ["bank.example"] && action($0) == "resolve" }?["server"] as? String, "local")
    }

    /// While Tailscale waits for a sign-in, a website on its exit that is itself a sign-in page goes Direct first.
    func testAWebsiteOnATailscaleExitLeavesTheSignInPagesDirect() throws {
        var s = example
        s.routes.append(Route(id: "ts", tsExit: "100.64.0.9", tsName: "exit"))
        s.apps = [:]
        s.sites = ["login.tailscale.com": "ts"]
        let c = try compile(s, login: true)
        let all = rules(c)
        let direct = try XCTUnwrap(all.firstIndex { $0["type"] as? String == "logical" && outbound($0) == "direct" && (($0["rules"] as? [O])?.contains { names($0) == ["login.tailscale.com"] } ?? false) })
        let lookup = try XCTUnwrap(all.firstIndex { names($0) == ["login.tailscale.com"] && action($0) == "resolve" })
        XCTAssertLessThan(direct, lookup)
        XCTAssertEqual(all.first { names($0) == ["login.tailscale.com"] && outbound($0) != nil }.flatMap(outbound), Compiler.tsTag)
    }

    /// What a pause runs: nothing but what is blocked. A blocked website is refused and has no address there too,
    /// everything else goes direct, and the extension and the engine take the config.
    func testAPauseKeepsABlockedWebsiteBlocked() throws {
        let paused = Setup(routes: [], defaultRoute: DIRECT, apps: ["com.b": BLOCK], sites: ["tracker.example": BLOCK], favorites: [])
        let c = try compile(paused, links: [:])
        XCTAssertEqual(final(c), "direct")
        XCTAssertEqual(action(try XCTUnwrap(rules(c).first { names($0) == ["tracker.example"] })), "reject")
        XCTAssertEqual(dnsRules(c).first { names($0) == ["tracker.example"] }?["server"] as? String, "fake")
        let only = Setup(routes: [], defaultRoute: DIRECT, apps: [:], sites: ["tracker.example": BLOCK], favorites: [])
        XCTAssertEqual(action(try XCTUnwrap(rules(try compile(only, links: [:])).first { names($0) == ["tracker.example"] })), "reject")
    }

    /// A change that failed twice leaves a deny-all: a website on a VPN route is refused there like an app on one, a
    /// Direct website stays Direct.
    func testDenyAllRefusesWebsitesOnVpnRoutes() throws {
        var s = withSites
        s.defaultRoute = DIRECT
        let c = try denyAll(s)
        let site = rules(c).filter { names($0) != nil }
        XCTAssertTrue(site.contains { Set(names($0) ?? []) == ["api.example.com", "example.com"] || names($0) == ["api.example.com"] })
        for r in site where names(r)?.contains("bank.example") != true { XCTAssertEqual(action(r), "reject") }
        XCTAssertEqual(site.first { names($0) == ["bank.example"] && outbound($0) != nil }.flatMap(outbound), "direct")
        XCTAssertFalse(site.contains { outbound($0)?.hasPrefix("r-") == true })
    }

    private func raw(_ s: Setup, links: [String: Link]? = nil, apps: [String: [String]]? = nil, remembered: Set<String> = [], tsSuffix: String? = nil,
                     probe: (port: Int, password: String)? = nil, ownerless: Compiler.Ownerless = .refusedWhileSplit, login: Bool = false) throws -> String {
        try checkedRaw(Compiler.Input(setup: s, links: links ?? self.links(s), apps: apps ?? patterns(s), remembered: remembered,
                                      selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: tsSuffix, probe: probe, ownerless: ownerless, tsLoginPending: login))
    }

    private func checkedRaw(_ input: Compiler.Input) throws -> String {
        let config = try Compiler.compile(input)
        // Every config any test compiles must also be one the tunnel extension accepts, and the engine it ships.
        XCTAssertNoThrow(try ConfigVet.check(config), "the extension would refuse this config")
        if let engine = try ProviderFixtures.engine() {
            let refusal = ProviderFixtures.engineRefusal(config, engine)
            XCTAssertNil(refusal, "sing-box 1.14.7 refuses this config: \(refusal ?? "")")
        }
        XCTAssertEqual(try tagProblems(parse(config)), [])
        return config
    }

    /// The engine's `check` never starts the config, so a rule naming a tunnel or resolver that doesn't exist (which the
    /// engine skips, or refuses at connect) would pass it: every tag a config names must be one it defines, and a resolver
    /// inside a tunnel must name an endpoint of that tunnel's kind.
    private func tagProblems(_ c: O) -> [String] {
        let endpointTypes = Dictionary(endpoints(c).compactMap { e in (e["tag"] as? String).map { ($0, e["type"] as? String ?? "") } }) { a, _ in a }
        let ways = Set(endpointTypes.keys).union(((c["outbounds"] as? [O]) ?? []).compactMap { $0["tag"] as? String })
        let resolvers = Set(dnsServers(c).compactMap { $0["tag"] as? String })
        var problems: [String] = []
        for r in rules(c) {
            if let o = outbound(r), !ways.contains(o) { problems.append("route rule to \(o)") }
            if action(r) == "resolve", let d = r["server"] as? String, !resolvers.contains(d) { problems.append("resolve on \(d)") }
        }
        if let f = final(c), !ways.contains(f) { problems.append("route final \(f)") }
        for r in dnsRules(c) { if let d = r["server"] as? String, !resolvers.contains(d) { problems.append("dns rule to \(d)") } }
        if let f = (c["dns"] as? O)?["final"] as? String, !resolvers.contains(f) { problems.append("dns final \(f)") }
        for d in dnsServers(c) {
            if let t = d["detour"] as? String, !ways.contains(t) { problems.append("resolver detour \(t)") }
            if let t = d["endpoint"] as? String {
                let wanted = ["openvpn": "openvpn-client", "tailscale": "tailscale"][d["type"] as? String ?? ""]
                if endpointTypes[t] == nil || endpointTypes[t] != wanted { problems.append("resolver endpoint \(t)") }
            }
        }
        return problems
    }

    private func compile(_ s: Setup, links: [String: Link]? = nil, apps: [String: [String]]? = nil, tsSuffix: String? = nil, probe: (port: Int, password: String)? = nil, login: Bool = false) throws -> O {
        try parse(raw(s, links: links, apps: apps, tsSuffix: tsSuffix, probe: probe, login: login))
    }

    private func parse(_ text: String) throws -> O { try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? O) }

    private func rules(_ c: O) -> [O] { ((c["route"] as? O)?["rules"] as? [O]) ?? [] }
    private func dnsRules(_ c: O) -> [O] { ((c["dns"] as? O)?["rules"] as? [O]) ?? [] }
    private func dnsServers(_ c: O) -> [O] { ((c["dns"] as? O)?["servers"] as? [O]) ?? [] }
    private func dnsServer(_ c: O, _ tag: String) -> O? { dnsServers(c).first { $0["tag"] as? String == tag } }
    private func endpoints(_ c: O) -> [O] { (c["endpoints"] as? [O]) ?? [] }
    private func endpointTags(_ c: O) -> [String] { endpoints(c).compactMap { $0["tag"] as? String } }
    private func tun(_ c: O) -> O { ((c["inbounds"] as? [O]) ?? [])[0] }
    private func final(_ c: O) -> String? { (c["route"] as? O)?["final"] as? String }
    private func outbound(_ r: O) -> String? { r["outbound"] as? String }
    private func action(_ r: O) -> String? { r["action"] as? String }

    /// A deny-all config: checked like any other (the extension and the engine take it), with no tunnel and no
    /// credentials, apps on a VPN refused, Direct apps and unbraid direct.
    private func denyAll(_ s: Setup, apps: [String: [String]]? = nil) throws -> O {
        let config = try Compiler.denyAll(Compiler.Input(setup: s, links: links(s), apps: apps ?? patterns(s), selfPattern: Compiler.pattern(forPath: selfApp),
                                                         tsSuffix: "tail123.ts.net", probe: (4000, "pw")))
        XCTAssertNoThrow(try ConfigVet.check(config), "the extension would refuse this config")
        if let engine = try ProviderFixtures.engine() {
            let refusal = ProviderFixtures.engineRefusal(config, engine)
            XCTAssertNil(refusal, "sing-box 1.14.7 refuses this config: \(refusal ?? "")")
        }
        XCTAssertEqual(try tagProblems(parse(config)), [])
        XCTAssertFalse(config.contains(key) || config.contains("private_key") || config.contains("pw"), "no credentials")
        return try parse(config)
    }

    /// The auth key goes into the configuration only until the node is enrolled; a record keeps it no longer either.
    func testTheAuthKeyStaysOutOnceEnrolled() throws {
        var s = example
        s.home.tsAuthKey = "tskey-auth-secret"
        XCTAssertEqual(try endpoints(compile(s)).first { $0["type"] as? String == "tailscale" }?["auth_key"] as? String, "tskey-auth-secret")
        s.home.tsEnrolled = "id1"
        let ts = try XCTUnwrap(endpoints(compile(s)).first { $0["type"] as? String == "tailscale" })
        XCTAssertNil(ts["auth_key"])
        XCTAssertFalse(try raw(s).contains("tskey-auth-secret"))
        XCTAssertNil(Running.recorded(s).home.tsAuthKey)
        s.home.tsEnrolled = nil
        XCTAssertEqual(Running.recorded(s).home.tsAuthKey, "tskey-auth-secret")
        // Older setups have no enrolment: none.
        XCTAssertNil(try JSONDecoder().decode(Home.self, from: Data(#"{"tailscale":true,"tsAuthKey":"k"}"#.utf8)).tsEnrolled)
    }

    // MARK: "Let devices reach this Mac"

    private func inbound(_ s: Setup, _ address: String?, apps: [String: [String]]? = nil) -> Compiler.Input {
        var input = Compiler.Input(setup: s, links: links(s), apps: apps ?? patterns(s), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: "tail123.ts.net")
        input.inbound = address
        return input
    }

    private func canonical(_ c: O) throws -> Data { try JSONSerialization.data(withJSONObject: c, options: .sortedKeys) }

    private var inboundSetups: [Setup] {
        var out = [example]
        for change in 0..<6 {
            var s = example
            switch change {
            case 0: s.defaultRoute = DIRECT
            case 1: s.apps["com.a"] = DIRECT
            case 2: s.apps = [:]
            case 3: s.home.subnets = []
            case 4: s.apps["com.x"] = BLOCK; s.sites["example.org"] = "us"
            default: s.home.tailscale = false
            }
            out.append(s)
        }
        return out
    }

    /// Off leaves the option out and the tunnel as it was; on differs in three places only. The extension takes a saved
    /// copy made while on back to the very off config when the switch is off.
    func testIncomingConnectionsChangeTheTunnelAndTheEndpointOnly() throws {
        for s in inboundSetups {
            let off = try checkedRaw(inbound(s, nil)), on = try checkedRaw(inbound(s, "100.64.0.7"))
            XCTAssertFalse(try endpoints(parse(off)).contains { $0["inbound"] != nil })
            XCTAssertEqual(tun(try parse(off))["address"] as? [String], ["172.19.0.1/30", "fdfe:dcba:9876::1/126"])
            XCTAssertEqual(tun(try parse(off))["mtu"] as? Int, 9000)
            guard s.home.tailscale else {
                XCTAssertEqual(on, off, "Reach your tailnet off: no way in, whatever is saved")
                continue
            }
            XCTAssertEqual(tun(try parse(on))["address"] as? [String], ["172.19.0.1/30", "fdfe:dcba:9876::1/126", "100.64.0.7/32"])
            XCTAssertEqual(tun(try parse(on))["mtu"] as? Int, 1280)
            XCTAssertEqual(try endpoints(parse(on)).filter { $0["inbound"] as? Bool == true }.map { $0["type"] as? String }, ["tailscale"])
            XCTAssertEqual(try canonical(parse(ConfigVet.inbound(on, node: nil))), try canonical(parse(off)))
            XCTAssertEqual(try canonical(parse(ConfigVet.inbound(on, node: "100.64.0.8"))), try canonical(parse(off)), "Another address than the node's")
            XCTAssertEqual(try ConfigVet.inbound(on, node: "100.64.0.7"), on)
            XCTAssertEqual(try ConfigVet.inbound(off, node: nil), off)
        }
    }

    func testOnlyTheNodesOwnKindOfAddressIsCompiled() throws {
        for other in ["192.0.2.1", "fd7a::1", "100.64.0.1/32", "example.org"] {
            XCTAssertEqual(try checkedRaw(inbound(example, other)), try checkedRaw(inbound(example, nil)), other)
        }
    }

    func testTheExtensionRefusesEveryOtherShape() throws {
        let on = try parse(checkedRaw(inbound(example, "100.64.0.7")))
        func refused(_ why: String, tun change: ((inout O) -> Void)? = nil, endpoint: ((inout O) -> Void)? = nil) throws {
            var c = on
            var inbounds = try XCTUnwrap(c["inbounds"] as? [O]), ends = try XCTUnwrap(c["endpoints"] as? [O])
            change?(&inbounds[0])
            let at = try XCTUnwrap(ends.firstIndex { $0["type"] as? String == "tailscale" })
            endpoint?(&ends[at])
            c["inbounds"] = inbounds; c["endpoints"] = ends
            XCTAssertThrowsError(try ConfigVet.check(String(decoding: canonical(c), as: UTF8.self)), why)
        }
        let own = ["172.19.0.1/30", "fdfe:dcba:9876::1/126"]
        try refused("an address without the option", endpoint: { $0["inbound"] = nil })
        try refused("the option without the address", tun: { $0["address"] = own })
        try refused("the option false", endpoint: { $0["inbound"] = false })
        try refused("the option as a number", endpoint: { $0["inbound"] = 1 })
        try refused("outside the tailnet's range", tun: { $0["address"] = own + ["192.0.2.1/32"] })
        try refused("a whole range", tun: { $0["address"] = own + ["100.64.0.0/10"] })
        try refused("two addresses", tun: { $0["address"] = own + ["100.64.0.7/32", "100.64.0.8/32"] })
        try refused("another first address", tun: { $0["address"] = ["100.64.0.7/32"] + own })
        try refused("the large packet size", tun: { $0["mtu"] = 9000 })
    }

    private func on(_ r: O, _ app: String) -> Bool { (r["process_path_regex"] as? [String])?.contains(pat(app)) == true }

    func testOfflinePolicyRejectsAppsLeavingDirectAndNewBlocksBeforeLookup() async throws {
        var old = example
        old.defaultRoute = DIRECT
        old.apps = ["com.x": DIRECT, "com.y": DIRECT]
        for change in 0..<3 {
            var s = old
            if change == 0 { s.apps["com.x"] = "nl" }
            if change == 1 { s.defaultRoute = "nl"; s.apps["com.x"] = nil }
            if change == 2 { s.apps["com.x"] = BLOCK; s.apps["com.a"] = "nl" }
            XCTAssertTrue(LinkPicker.needsInterim(from: old, to: s))
            let picked = try await LinkPicker.pick(s, keep: [:], applied: old, appliedAccounts: [:],
                accounts: ["nord": "acc"], last: [:], offline: true, providers: Providers.get)
            XCTAssertEqual(picked.blocked["nl"], .waiting)
            XCTAssertTrue(picked.links.isEmpty)
            let input = Compiler.Input(setup: s, links: picked.links, blocked: Set(picked.blocked.keys),
                apps: patterns(s), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil)
            let json = try Compiler.compile(input)
            XCTAssertNoThrow(try ConfigVet.check(json))
            if let engine = try ProviderFixtures.engine() { XCTAssertNil(ProviderFixtures.engineRefusal(json, engine)) }
            let c = try parse(json)
            if change == 1 {
                XCTAssertTrue(rules(c).contains { on($0, "com.y") && outbound($0) == "direct" })
                XCTAssertTrue(rules(c).contains { $0 as NSDictionary == ["action": "reject", "no_drop": true] as NSDictionary })
                XCTAssertEqual(dnsRules(c).last?["rcode"] as? String, "REFUSED")
            } else {
                XCTAssertEqual((c["route"] as? O)?["final"] as? String, "direct")
                XCTAssertFalse(rules(c).contains { on($0, "com.y") && action($0) == "reject" })
                XCTAssertTrue(rules(c).contains { on($0, "com.x") && action($0) == "reject" })
                XCTAssertTrue(dnsRules(c).contains { on($0, "com.x") && $0["rcode"] as? String == "REFUSED" })
            }
            XCTAssertFalse(rules(c).contains { on($0, "com.x") && outbound($0) == "direct" })
        }
    }

    func testBlockedRoutesRefuseTheirAppsAndBlockedDefault() throws {
        for blocked: Set<String> in [["us"], ["nl"]] {
            let s = example
            let input = Compiler.Input(setup: s, links: links(s).filter { !blocked.contains($0.key) }, blocked: blocked,
                                       apps: patterns(s), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil)
            let json = try Compiler.compile(input)
            XCTAssertNoThrow(try ConfigVet.check(json))
            if let engine = try ProviderFixtures.engine() { XCTAssertNil(ProviderFixtures.engineRefusal(json, engine)) }
            let c = try parse(json)
            XCTAssertEqual(tagProblems(c), [])
            XCTAssertFalse(endpointTags(c).contains("r-\(blocked.first!)"))
            if blocked.contains("us") {
                XCTAssertTrue(rules(c).contains { on($0, "com.a") && action($0) == "reject" && $0["no_drop"] as? Bool == true })
                XCTAssertTrue(dnsRules(c).contains { on($0, "com.a") && $0["rcode"] as? String == "REFUSED" })
            } else {
                let direct = try XCTUnwrap(rules(c).firstIndex { on($0, "com.x") && outbound($0) == "direct" })
                let refusal = try XCTUnwrap(rules(c).firstIndex { $0 as NSDictionary == ["action": "reject", "no_drop": true] as NSDictionary })
                XCTAssertLessThan(direct, refusal)
                XCTAssertTrue(rules(c)[..<refusal].contains { outbound($0) == "home-ts" })
                XCTAssertEqual(dnsRules(c).last?["rcode"] as? String, "REFUSED")
            }
        }
    }

    /// Block is not a default route: a setup that has it as one is refused, never compiled to Direct (nothing routed) or
    /// to tunnels and resolvers that don't exist (an app on a VPN). A failed change still refuses everything.
    func testBlockAsTheDefaultRouteIsRefused() throws {
        for apps: [String: String] in [[:], ["com.a": "us"]] {
            var s = example
            s.defaultRoute = BLOCK; s.apps = apps
            let input = Compiler.Input(setup: s, links: links(s), apps: patterns(s), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil)
            XCTAssertThrowsError(try Compiler.compile(input)) { XCTAssertEqual($0.localizedDescription, "Block can't be the default route. Make Direct or a VPN route the default.") }
            XCTAssertThrowsError(try Compiler.probeDNS(input))
            XCTAssertTrue(rules(try denyAll(s)).contains { $0 as NSDictionary == ["action": "reject", "no_drop": true] as NSDictionary })
        }
    }

    func testDenyAllBlocksVpnAppsAndEverythingElseWithAVpnDefault() throws {
        var s = example
        s.apps["com.blocked"] = BLOCK
        let c = try denyAll(s)
        XCTAssertEqual(endpoints(c).count, 0)
        XCTAssertEqual((c["outbounds"] as? [O])?.compactMap { $0["type"] as? String }, ["direct"])
        XCTAssertEqual(final(c), "direct")
        // Every app on a VPN is refused like a blocked one, its lookups too.
        for app in ["com.a", "com.b", "com.blocked"] {
            XCTAssertTrue(rules(c).contains { action($0) == "reject" && $0["port"] == nil && on($0, app) }, app)
            XCTAssertTrue(dnsRules(c).contains { $0["rcode"] as? String == "REFUSED" && on($0, app) }, app)
        }
        // Direct apps and unbraid itself leave direct, before the catch-all that refuses the rest.
        let direct = try XCTUnwrap(rules(c).firstIndex { outbound($0) == "direct" && on($0, "com.x") })
        let me = try XCTUnwrap(rules(c).firstIndex { outbound($0) == "direct" && on($0, "unbraid") })
        let refuse = try XCTUnwrap(rules(c).firstIndex { $0 as NSDictionary == ["action": "reject", "no_drop": true] as NSDictionary })
        XCTAssertLessThan(max(direct, me), refuse)
        XCTAssertEqual(try XCTUnwrap(dnsRules(c).last) as NSDictionary, ["action": "predefined", "rcode": "REFUSED"] as NSDictionary)
        // Neither the tailnet nor its domain: no tunnel to reach them, and its names aren't asked of the local resolver.
        XCTAssertNil(dnsServer(c, "dns-tailnet"))
        XCTAssertTrue(dnsRules(c).contains { $0["rcode"] as? String == "NXDOMAIN" && ($0["domain_suffix"] as? [String]) == ["tail123.ts.net"] })
        // Nothing is resolved for what no app rule claims: the refusal comes first.
        let catchAll = rules(c).count - 1 - (rules(c).reversed().firstIndex { $0 as NSDictionary == ["action": "reject", "no_drop": true] as NSDictionary } ?? 0)
        XCTAssertFalse(rules(c)[..<catchAll].contains { action($0) == "resolve" && $0["process_path_regex"] == nil && $0["inbound"] == nil })
        // Built again from its own input, it is the same.
        let full = Compiler.Input(setup: s, links: links(s), apps: patterns(s), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: "tail123.ts.net",
                                  probe: (4000, "pw"))
        let blocking = Compiler.denyAllInput(full)
        XCTAssertEqual(blocking.setup.routes, [])
        XCTAssertTrue(blocking.links.isEmpty)
        XCTAssertNil(blocking.probe)
        XCTAssertEqual(try Compiler.denyAll(blocking), try Compiler.denyAll(full))
    }

    /// A deny-all put back after another failure is the one of the setup as it is now, not the first one again: an app
    /// moved from Direct to a VPN route meanwhile is blocked with the others.
    func testADenyAllPutBackFollowsTheSetupAsItIsNow() throws {
        func input(_ s: Setup) -> Compiler.Input {
            Compiler.Input(setup: s, links: links(s), apps: patterns(s), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: "tail123.ts.net")
        }
        let s = example
        let running = try Compiler.denyAll(input(s))
        var moved = s
        moved.apps["com.x"] = "us"
        // What a put-back used to run: the first deny-all, built again from its own input.
        let again = try Compiler.denyAll(Compiler.denyAllInput(input(s)))
        XCTAssertEqual(again, running)
        let fresh = try denyAll(moved)
        XCTAssertTrue(rules(fresh).contains { action($0) == "reject" && on($0, "com.x") })
        XCTAssertFalse(rules(try parse(again)).contains { action($0) == "reject" && on($0, "com.x") })
        let text = try Compiler.denyAll(input(moved)), old = (json: running, search: "tail123.ts.net")
        XCTAssertTrue(Lifecycle.reblock(blocking: true, held: false, running: old, fresh: (text, "tail123.ts.net")))
        // Not without a deny-all running, never from stand-ins, and not when nothing changed.
        XCTAssertFalse(Lifecycle.reblock(blocking: false, held: false, running: old, fresh: (text, "tail123.ts.net")))
        XCTAssertFalse(Lifecycle.reblock(blocking: true, held: true, running: old, fresh: (text, "tail123.ts.net")))
        XCTAssertFalse(Lifecycle.reblock(blocking: true, held: false, running: old, fresh: old))
        XCTAssertFalse(Lifecycle.reblock(blocking: true, held: false, running: old, fresh: nil))
        // The search domain alone (the tailnet left the setup meanwhile): put in place too.
        XCTAssertTrue(Lifecycle.reblock(blocking: true, held: false, running: old, fresh: (running, "")))
        // Back from VPN to Direct: the app goes direct again.
        XCTAssertFalse(rules(try parse(Compiler.denyAll(input(s)))).contains { action($0) == "reject" && on($0, "com.x") })
    }

    /// A change that restricts someone compared with what runs (an app or the default leaving Direct, for a VPN or a
    /// route that can't run; a new Block; a website rule that sent it Direct removed, or a route where it had none or a
    /// Direct one) and can't be applied: the deny-all of the setup as it is now first, since the rules that ran would let
    /// those apps out; those rules only if it can't run, then the tunnel stops.
    func testAFailedChangeThatRestrictsSomeoneBlocksFirst() throws {
        func input(_ s: Setup) -> Compiler.Input {
            Compiler.Input(setup: s, links: links(s), apps: patterns(s), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: "tail123.ts.net")
        }
        let s = example
        var moved = s, missing = s, blocked = s, site = s, direct = s, directSite = s, child = s, vpnSite = s
        moved.apps["com.x"] = "us"
        missing.apps["com.x"] = "missing"
        blocked.apps["com.x"] = BLOCK
        site.sites["example.com"] = BLOCK
        direct.defaultRoute = DIRECT
        directSite.sites["example.com"] = DIRECT
        child.sites = ["example.com": DIRECT, "sub.example.com": "us"]
        vpnSite.defaultRoute = DIRECT
        vpnSite.sites["example.com"] = "us"
        for (old, wanted) in [(s, moved), (s, missing), (s, blocked), (s, site), (direct, s), (directSite, s), (directSite, child), (direct, vpnSite)] {
            XCTAssertTrue(LinkPicker.restricts(from: old, to: wanted))
        }
        // Local-network access turned off (the rules that ran send every app's local traffic direct), or the kill switch
        // raised (off to Internet, Internet to Home: blocked apps lose the home network there).
        var lanOff = s, internet = s, home = s
        lanOff.prefs.lan = false
        internet.prefs.killLevel = .internet
        home.prefs.killLevel = .home
        var off = s
        off.prefs.killLevel = .off
        for (old, wanted) in [(s, lanOff), (off, internet), (internet, home), (off, home)] {
            XCTAssertTrue(LinkPicker.restricts(from: old, to: wanted), "\(old.prefs) -> \(wanted.prefs)")
        }
        // Any change to the home networks (a home tunnel or tailnet subnet added takes its addresses from blocked apps).
        var subnet = s, tailnet = s
        subnet.home.subnets = ["192.168.77.0/24"]
        tailnet.home.tailscale.toggle()
        for (old, wanted) in [(s, subnet), (subnet, s), (s, tailnet)] { XCTAssertTrue(LinkPicker.restricts(from: old, to: wanted)) }
        // What a running record leaves out (the auth key once enrolled) restricts nothing: a takeover must not put a
        // deny-all in for it on every launch (the 16 Dec offline loop). A tailnet DNS copy dropped or added still does.
        var enrolled = s
        enrolled.home.tailscale = true
        enrolled.home.tsEnrolled = "node"
        enrolled.home.tsAuthKey = "tskey-example"
        enrolled.home.tsMethod = .key
        var copied = enrolled
        copied.home.tsDns = try Self.previewTailnet()
        XCTAssertFalse(LinkPicker.restricts(from: Running.recorded(enrolled), to: enrolled), "record without the key")
        XCTAssertFalse(LinkPicker.restricts(from: Running.recorded(copied), to: copied))
        // As running.bin stores it: encoded and read back.
        let stored = try Setup.trustedDecoder().decode(Setup.self, from: Setup.trustedEncoder(includeProfileSalt: true).encode(Running.recorded(copied)))
        XCTAssertEqual(stored.home.tsDns, copied.home.tsDns)
        XCTAssertFalse(LinkPicker.restricts(from: stored, to: copied), "read back from the running record")
        XCTAssertTrue(LinkPicker.restricts(from: Running.recorded(copied), to: enrolled), "a dropped copy still counts")
        XCTAssertTrue(LinkPicker.restricts(from: Running.recorded(enrolled), to: copied), "a new copy refuses names")
        var unenrolled = enrolled, otherKey = enrolled
        unenrolled.home.tsEnrolled = nil
        otherKey.home.tsEnrolled = nil
        otherKey.home.tsAuthKey = "tskey-other"
        XCTAssertTrue(LinkPicker.restricts(from: unenrolled, to: otherKey), "a key that still reaches the engine counts")
        XCTAssertEqual(Lifecycle.recovery(blocking: false, restricts: true, testChange: false), [.denyAll, .previous])
        // What ran lets the app out direct; the deny-all put in its place refuses it, and the other Direct app still goes direct.
        let running = try Compiler.compile(input(s))
        XCTAssertFalse(rules(try parse(running)).contains { action($0) == "reject" && on($0, "com.x") })
        for wanted in [moved, blocked] {
            let fresh = try Compiler.denyAll(input(wanted))
            XCTAssertTrue(Lifecycle.reblock(blocking: true, held: false, running: (running, "tail123.ts.net"), fresh: (fresh, "tail123.ts.net")))
            XCTAssertTrue(rules(try parse(fresh)).contains { action($0) == "reject" && on($0, "com.x") })
            XCTAssertTrue(rules(try parse(fresh)).contains { outbound($0) == "direct" && on($0, "com.y") })
        }
    }

    /// A restricting change's deny-all that failed after it may have changed the engine is not tried again: the previous
    /// rules once, then the tunnel stops. A deny-all that was already running is put back once more, as before.
    func testABlockerForARestrictingChangeIsTriedOnce() {
        XCTAssertEqual(Lifecycle.recovery(blocking: false, restricts: true, testChange: false, blockerFailed: true), [.previous])
        for restricts in [false, true] {
            XCTAssertEqual(Lifecycle.recovery(blocking: true, restricts: restricts, testChange: false, blockerFailed: true), [.denyAll])
        }
    }

    /// A failed change that restricts nobody (a Block or website Block removed, a favourite, a move between VPN routes,
    /// a VPN website rule removed under a Direct default, the default back to Direct) keeps the previous rules first, as
    /// does a speed test's own change; a deny-all that runs is put back as one.
    func testAFailedChangeThatRestrictsNobodyKeepsThePreviousRules() {
        let s = example
        var blocked = s, site = s, favourite = s, vpnMove = s, vpnDefault = s, siteUs = s, siteIt = s, direct = s
        blocked.apps["com.x"] = BLOCK
        site.sites["example.com"] = BLOCK
        favourite.favorites = []
        vpnMove.apps["com.a"] = "it"
        vpnDefault.defaultRoute = "us"
        siteUs.sites["example.com"] = "us"
        siteIt.sites["example.com"] = "it"
        direct.defaultRoute = DIRECT
        direct.apps["com.x"] = BLOCK
        var directVpnSite = direct
        directVpnSite.sites["example.com"] = "us"
        // Removing a website's Block still takes the interim path, but restricts nobody.
        XCTAssertTrue(LinkPicker.needsInterim(from: site, to: s))
        for (old, wanted) in [(blocked, s), (site, s), (s, favourite), (s, vpnMove), (s, vpnDefault), (siteUs, siteIt), (directVpnSite, direct), (blocked, direct)] {
            XCTAssertFalse(LinkPicker.restricts(from: old, to: wanted))
        }
        // Local-network access turned on, or the kill switch lowered, restricts nobody.
        var lanOff = s, off = s, internet = s, home = s
        lanOff.prefs.lan = false
        off.prefs.killLevel = .off
        internet.prefs.killLevel = .internet
        home.prefs.killLevel = .home
        for (old, wanted) in [(lanOff, s), (home, internet), (internet, off), (home, off), (home, home)] {
            XCTAssertFalse(LinkPicker.restricts(from: old, to: wanted), "\(old.prefs) -> \(wanted.prefs)")
        }
        XCTAssertEqual(Lifecycle.recovery(blocking: false, restricts: false, testChange: false), [.previous, .denyAll])
        XCTAssertEqual(Lifecycle.recovery(blocking: false, restricts: true, testChange: true), [.previous, .denyAll])
        for restricts in [false, true] {
            for testChange in [false, true] {
                XCTAssertEqual(Lifecycle.recovery(blocking: true, restricts: restricts, testChange: testChange), [.denyAll])
            }
        }
    }

    /// A pause and a deny-all run without the home, but keep the tailnet's search domain while the user's setup has a
    /// Tailscale home: short tailnet names expand to it and are refused, not asked of the local network.
    func testAPauseKeepsTheTailnetsSearchDomain() throws {
        let paused = Setup(routes: [], defaultRoute: DIRECT, apps: ["com.a": BLOCK], favorites: [])
        let input = Compiler.Input(setup: paused, links: [:], apps: patterns(paused), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: "tail123.ts.net")
        XCTAssertEqual(Compiler.searchDomain(input), "")
        XCTAssertEqual(Compiler.searchDomain(input, tailnet: true), "tail123.ts.net")
        XCTAssertEqual(Compiler.searchDomain(input, tailnet: false), "")
        let c = try parse(raw(paused, links: [:], tsSuffix: "tail123.ts.net"))
        XCTAssertTrue(dnsRules(c).contains { $0["rcode"] as? String == "NXDOMAIN" && ($0["domain_suffix"] as? [String]) == ["tail123.ts.net"] })
        XCTAssertNil(dnsServer(c, "dns-tailnet"))
        let blocking = Compiler.denyAllInput(Compiler.Input(setup: example, links: links(example), apps: patterns(example),
                                                            selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: "tail123.ts.net"))
        XCTAssertEqual(Compiler.searchDomain(blocking), "")
        XCTAssertEqual(Compiler.searchDomain(blocking, tailnet: true), "tail123.ts.net")
    }

    /// No app has a route of its own: everything is refused, apart from unbraid and the local network as far as Settings
    /// allow blocked apps it.
    func testDenyAllWithoutAppsRefusesEverythingElse() throws {
        var s = example
        s.apps = [:]
        let c = try denyAll(s)
        XCTAssertTrue(rules(c).contains { $0 as NSDictionary == ["action": "reject", "no_drop": true] as NSDictionary })
        XCTAssertTrue(rules(c).contains { outbound($0) == "direct" && on($0, "unbraid") })
    }

    /// The "failed twice" deny-all with a VPN default, at the kill switch's home level with LAN access on: an app with no
    /// rule of its own follows the VPN default and is kept off the home network, its own lookups included, as a blocked
    /// app is. Direct apps, unbraid, the system resolver and traffic without a program keep them. At the Internet level,
    /// where blocked apps keep the home network, and outside a deny-all, nothing changes.
    func testDenyAllKeepsAppsFollowingAVpnDefaultOffTheHomeNetworkAtTheHomeLevel() throws {
        func matches(_ r: O, _ process: String?, _ ip: String, _ port: Int, _ udp: Bool) -> Bool {
            if r["type"] as? String == "logical" { return ((r["rules"] as? [O]) ?? []).allSatisfy { matches($0, process, ip, port, udp) } != (r["invert"] as? Bool == true) }
            var hit = r["inbound"] == nil && r["auth_user"] == nil && r["ip_version"] == nil && r["domain_suffix"] == nil
            if let proto = r["protocol"] as? String { hit = hit && proto == "dns" && port == 53 }
            let network = udp ? "udp" : "tcp"
            if let n = r["network"] as? [String] { hit = hit && n.contains(network) } else if let n = r["network"] as? String { hit = hit && n == network }
            if let ports = r["port"] as? [Int] { hit = hit && ports.contains(port) } else if let p = r["port"] as? Int { hit = hit && p == port }
            if let cidrs = r["ip_cidr"] as? [String] {
                hit = hit && cidrs.contains { c in !c.contains(":") && Compiler.canonical(c).map { Compiler.canonical("\(ip)/\($0.split(separator: "/")[1])") == $0 } == true }
            }
            if let patterns = r["process_path_regex"] as? [String] {
                hit = hit && process.map { p in patterns.contains { (try? NSRegularExpression(pattern: $0))?.firstMatch(in: p, range: NSRange(p.startIndex..., in: p)) != nil } } == true
            }
            return hit != (r["invert"] as? Bool == true)
        }
        // What decides a connection: its outbound, "reject", or "hijack-dns" (handed to the DNS rules).
        func connect(_ c: O, from process: String?, to ip: String, port: Int = 443, udp: Bool = false) -> String? {
            for r in rules(c) where matches(r, process, ip, port, udp) {
                if let o = outbound(r) { return o }
                if action(r) == "reject" || action(r) == "hijack-dns" { return action(r) }
            }
            return final(c)
        }
        func refusesOthers(_ c: O) -> Bool {
            rules(c).contains { r in let f = (r["rules"] as? [O])?.first; return f?["process_path_regex"] as? [String] == ["."] && f?["invert"] == nil }
        }
        let other = path("com.other"), router = "192.168.178.1", resolver = "/usr/sbin/mDNSResponder"
        let unbraid = selfApp + "/Contents/MacOS/unbraid"
        var s = example
        s.prefs.lan = true
        s.prefs.killLevel = .home
        let home = try denyAll(s)
        XCTAssertTrue(refusesOthers(home))
        XCTAssertEqual(connect(home, from: other, to: router), "reject")
        XCTAssertEqual(connect(home, from: other, to: router, port: 53, udp: true), "reject")
        XCTAssertEqual(connect(home, from: other, to: "203.0.113.1"), "reject")
        XCTAssertEqual(connect(home, from: path("com.a"), to: router), "reject")
        XCTAssertEqual(connect(home, from: path("com.x"), to: router), "direct")
        XCTAssertEqual(connect(home, from: path("com.x"), to: router, port: 53, udp: true), "hijack-dns")
        XCTAssertEqual(connect(home, from: path("com.x"), to: "203.0.113.1"), "direct")
        XCTAssertEqual(connect(home, from: unbraid, to: router), "direct")
        XCTAssertEqual(connect(home, from: unbraid, to: "203.0.113.1"), "direct")
        XCTAssertEqual(connect(home, from: resolver, to: router, port: 53, udp: true), "hijack-dns")
        XCTAssertEqual(connect(home, from: resolver, to: "224.0.0.251", port: 5353, udp: true), "direct")
        XCTAssertEqual(connect(home, from: nil, to: router), "direct")
        XCTAssertEqual(connect(home, from: nil, to: router, port: 53, udp: true), "hijack-dns")
        // At the Internet level blocked apps keep the home network: so do apps following the default, as before.
        s.home = Home()
        s.prefs.killLevel = .internet
        let internet = try denyAll(s)
        XCTAssertFalse(refusesOthers(internet))
        XCTAssertEqual(connect(internet, from: other, to: router), "direct")
        XCTAssertEqual(connect(internet, from: other, to: router, port: 53, udp: true), "hijack-dns")
        XCTAssertEqual(connect(internet, from: other, to: "203.0.113.1"), "reject")
        // Outside a deny-all, nothing changes either.
        s.prefs.killLevel = .home
        XCTAssertFalse(refusesOthers(try compile(s)))
    }

    func testDenyAllWithDirectAsTheDefaultBlocksOnlyVpnApps() throws {
        var s = example
        s.defaultRoute = DIRECT
        let c = try denyAll(s)
        XCTAssertEqual(final(c), "direct")
        XCTAssertFalse(rules(c).contains { $0 as NSDictionary == ["action": "reject", "no_drop": true] as NSDictionary })
        XCTAssertTrue(rules(c).contains { action($0) == "reject" && on($0, "com.a") })
        XCTAssertFalse(rules(c).contains { on($0, "com.x") && action($0) == "reject" })
        XCTAssertFalse(dnsRules(c).contains { $0["process_path_regex"] == nil && $0["rcode"] as? String == "REFUSED" })
    }

    /// The tailnet's domain goes with the configuration only while the tailnet is reached, and only in a form the extension
    /// takes; otherwise none, never left to the VPN profile.
    func testTheSearchDomainIsExplicit() {
        func search(_ s: Setup, _ suffix: String?) -> String {
            Compiler.searchDomain(Compiler.Input(setup: s, links: [:], apps: [:], selfPattern: "", tsSuffix: suffix))
        }
        var s = example
        XCTAssertEqual(search(s, "Tail123.TS.net."), "tail123.ts.net")
        XCTAssertEqual(search(s, nil), "")
        XCTAssertEqual(search(s, "co.uk"), "")
        XCTAssertEqual(search(s, "a-.example.com"), "")
        s.home.tailscale = false
        XCTAssertEqual(search(s, "tail123.ts.net"), "")
    }
    private func cidrs(_ r: O) -> [String]? { r["ip_cidr"] as? [String] }
    private func paths(_ r: O) -> [String]? { r["process_path_regex"] as? [String] }
    private func strings(_ v: Any?) -> [String] { (v as? [String]) ?? [] }
    private func exitNodeEndpoint(_ c: O) -> O? { endpoints(c).first { $0["type"] as? String == "tailscale" } }

    /// Rules that send an app's connections somewhere, as the patterns they match; the rule for unbraid itself excluded.
    private func appRules(_ c: O) -> [O] { rules(c).filter { paths($0) != nil && paths($0) != [Compiler.pattern(forPath: selfApp)] } }
    private func firstAppRule(_ rs: [O]) -> Int? { rs.firstIndex { paths($0) != nil && paths($0) != [Compiler.pattern(forPath: selfApp)] } }
    private func routes(_ c: O, to tag: String, for app: String) -> Bool {
        rules(c).contains { outbound($0) == tag && paths($0)?.contains(pat(app)) == true }
    }

    // MARK: - Ported from CompilerTest.kt

    /// A new probe pair always changes the config (so every engine start gets one), the same pair never.
    func testTheProbePairIsPartOfTheConfig() throws {
        let a = try raw(example, probe: (41001, "pw-one"))
        XCTAssertEqual(a, try raw(example, probe: (41001, "pw-one")))
        XCTAssertNotEqual(a, try raw(example, probe: (41001, "pw-two")))
        XCTAssertNotEqual(a, try raw(example, probe: (41002, "pw-one")))
        let inbounds = try XCTUnwrap(parse(a)["inbounds"] as? [O])
        let probe = try XCTUnwrap(inbounds.first { $0["tag"] as? String == Compiler.probeTag })
        XCTAssertEqual(probe["listen"] as? String, "127.0.0.1")
        let users = try XCTUnwrap(probe["users"] as? [O])
        XCTAssertFalse(users.isEmpty)
        XCTAssertTrue(users.allSatisfy { $0["password"] as? String == "pw-one" })
        // When STUN fails everywhere, the HTTPS health fallback must authenticate and resolve directly.
        XCTAssertTrue(users.contains { $0["username"] as? String == "direct" })
        let direct = rules(try parse(a)).filter { strings($0["auth_user"]) == ["direct"] }
        XCTAssertEqual(direct.count, 2)
        XCTAssertTrue(direct.allSatisfy { $0["inbound"] as? String == Compiler.probeTag })
        XCTAssertEqual(action(direct[0]), "resolve")
        XCTAssertEqual(direct[0]["server"] as? String, "local")
        XCTAssertEqual(outbound(direct[1]), "direct")
        let none = try XCTUnwrap(compile(example)["inbounds"] as? [O])
        XCTAssertTrue(none.allSatisfy { $0["tag"] as? String != Compiler.probeTag })
        let directOnly = try XCTUnwrap(compile(Setup(routes: [], defaultRoute: DIRECT), probe: (41001, "pw-one"))["inbounds"] as? [O])
        XCTAssertTrue(directOnly.allSatisfy { $0["tag"] as? String != Compiler.probeTag })
    }

    func testUnspecifiedAddressesAreRefusedAfterEveryResolve() throws {
        var s = example
        s.prefs.filter = Filter(id: "quad9", routes: true)
        let json = try raw(s, probe: (41001, "password"))
        let rs = rules(try parse(json))
        let resolves = rs.indices.filter { action(rs[$0]) == "resolve" }
        XCTAssertGreaterThan(resolves.count, 1)
        for i in resolves {
            let next = try XCTUnwrap(rs.dropFirst(i + 1).first)
            XCTAssertEqual(strings(next["ip_cidr"]), ["0.0.0.0/32", "::/128"])
            XCTAssertEqual(action(next), "reject")
            XCTAssertEqual(next["no_drop"] as? Bool, true)
        }
        XCTAssertNoThrow(try ConfigVet.check(json))
        let engine = try XCTUnwrap(ProviderFixtures.engine())
        XCTAssertNil(ProviderFixtures.engineRefusal(json, engine))
    }

    func testExampleRoutesEachAppToItsExit() throws {
        let c = try compile(example)
        XCTAssertEqual(endpointTags(c), ["r-nl", "r-us", "r-it", "home-ts"])
        XCTAssertEqual(final(c), "r-nl")
        var routed: [String: [String]] = [:]
        for r in rules(c) where outbound(r) != nil && outbound(r) != "direct" && paths(r) != nil { routed[outbound(r)!] = paths(r) }
        XCTAssertEqual(routed, ["r-it": [pat("com.b")], "r-us": [pat("com.a")]])
    }

    func testHomeBeatsLanAndAppRules() throws {
        let c = try compile(example)
        let rs = rules(c)
        let home = try XCTUnwrap(rs.firstIndex { outbound($0) == "home-ts" })
        let lan = try XCTUnwrap(rs.firstIndex { outbound($0) == "direct" && $0["ip_cidr"] != nil })
        let app = try XCTUnwrap(firstAppRule(rs))
        XCTAssertTrue(home < lan && lan < app)
        XCTAssertTrue(strings(rs[home]["ip_cidr"]).contains("192.168.178.0/24"))
    }

    func testUnusedRoutesDoNotConnect() throws {
        var s = example
        s.apps = ["com.a": "us"]
        XCTAssertEqual(endpointTags(try compile(s)), ["r-nl", "r-us", "home-ts"])
    }

    func testDirectDefaultTunnelsOnlyAssignedApps() throws {
        var s = example
        s.defaultRoute = DIRECT
        s.home = Home()
        let c = try compile(s)
        XCTAssertEqual(final(c), "direct")
        XCTAssertEqual(endpointTags(c), ["r-us", "r-it"])
    }

    func testHttpsLookupsThroughTheSystemResolverNeverReachTheIsp() throws {
        // With apps on their own exits and Direct as the default, HTTPS and SVCB lookups that match no app (one per site a
        // browser opens) are answered empty rather than asked of the ISP's resolver; an app on a VPN keeps its own.
        var s = example
        s.defaultRoute = DIRECT
        s.home = Home()
        let c = try compile(s)
        XCTAssertEqual(dnsRules(c).filter { strings($0["query_type"]) == ["HTTPS", "SVCB"] }.count, 1)
        for type in ["HTTPS", "SVCB"] {
            XCTAssertEqual(lookup(c, type, "example.com", from: mDNSResponder), "NOERROR")
            XCTAssertEqual(lookup(c, type, "example.com", from: nil), "NOERROR")
            XCTAssertEqual(lookup(c, type, "example.com", from: path("com.x")), "NOERROR")
            XCTAssertEqual(lookup(c, type, "example.com", from: path("com.a")), "dns-r-us")
        }
        // Nothing on its own exit: nothing to keep apart, so no rule.
        let none = try compile(Setup(routes: [], defaultRoute: DIRECT), links: [:])
        XCTAssertFalse(dnsRules(none).contains { strings($0["query_type"]) == ["HTTPS", "SVCB"] })
        // Apps on an exit that aren't installed here match nothing: no rule either.
        XCTAssertFalse(dnsRules(try compile(s, apps: ["com.x": [pat("com.x")]])).contains { strings($0["query_type"]) == ["HTTPS", "SVCB"] })
        // With a VPN as the default they reach its resolver: never the ISP's.
        XCTAssertFalse(dnsRules(try compile(example)).contains { strings($0["query_type"]) == ["HTTPS", "SVCB"] })
        XCTAssertEqual(lookup(try compile(example), "HTTPS", "example.com", from: mDNSResponder), "dns-r-nl")
    }

    func testTailnetSuffixMustNotBeATopLevelOrPublicSuffix() {
        XCTAssertEqual(Compiler.tsSuffix("tail1234.ts.net."), "tail1234.ts.net")
        XCTAssertEqual(Compiler.tsSuffix("corp.example"), "corp.example")
        XCTAssertEqual(Compiler.tsSuffix("my-net.corp.example"), "my-net.corp.example")
        for bad in ["com", "COM.", "co.uk", "com.au", "ts.net", "", nil, "a..example", "-a.example", "a-.example", "a.-b.example",
                    "a_b.example", "x.example\"", "\(String(repeating: "a", count: 64)).example"] {
            XCTAssertNil(Compiler.tsSuffix(bad), "\(bad ?? "nil")")
        }
    }

    func testOfficialControlServerWithATrailingDot() {
        var home = Setup().home
        home.tsSuffix = "example.ts.net"
        home.tsControlUrl = "https://controlplane.tailscale.com"
        XCTAssertTrue(Compiler.officialTs(home))
        XCTAssertEqual(Compiler.trustedStoredSuffix(home), "example.ts.net")
        home.tsControlUrl = "https://CONTROLPLANE.Tailscale.com."
        XCTAssertTrue(Compiler.officialTs(home))
        XCTAssertEqual(Compiler.trustedStoredSuffix(home), "example.ts.net")
        home.tsControlUrl = "https://nottailscale.com."
        XCTAssertFalse(Compiler.officialTs(home))
        XCTAssertNil(Compiler.trustedStoredSuffix(home))
    }

    /// Tailscale's own tailnet domain is used as reported; any other only once the user accepts it, and a different one
    /// reported later stops the accepted one (and is offered in turn).
    func testOnlyTailscalesOwnTailnetDomainIsUsedWithoutAsking() throws {
        XCTAssertTrue(Compiler.tsSuffixIsTailscales("tail1234.ts.net"))
        XCTAssertTrue(Compiler.tsSuffixIsTailscales("a.b.ts.net"))
        XCTAssertFalse(Compiler.tsSuffixIsTailscales("evil-ts.net.example"))
        XCTAssertFalse(Compiler.tsSuffixIsTailscales("xts.net"))
        func change(_ reported: String?, _ accepted: String?) -> [String?] {
            let r = Store.tsSuffix(reported: reported, accepted: accepted)
            return [r.accepted, r.offered]
        }
        XCTAssertEqual(change("Tail1234.ts.net.", nil), ["tail1234.ts.net", nil])
        XCTAssertEqual(change("apple.com", nil), [nil, "apple.com"])
        XCTAssertEqual(change("corp.example", "corp.example"), ["corp.example", nil])
        XCTAssertEqual(change("other.example", "corp.example"), [nil, "other.example"])
        XCTAssertEqual(change("tail1.ts.net", "corp.example"), ["tail1.ts.net", nil])
        XCTAssertEqual(change(nil, "corp.example"), [nil, nil])
        XCTAssertEqual(change("co.uk", "corp.example"), [nil, nil])
        // Saved setups from before the field decode with none.
        let old = try JSONDecoder().decode(Setup.self, from: Data(#"{"home":{"tailscale":true}}"#.utf8))
        XCTAssertNil(old.home.tsSuffix)
        XCTAssertFalse(old.home.tsSuffixConfirmed)
        var s = Setup()
        s.home.tsSuffix = "corp.example"
        XCTAssertEqual(try JSONDecoder().decode(Setup.self, from: JSONEncoder().encode(s)).home.tsSuffix, "corp.example")
    }

    /// An accepted domain can be removed: it goes back on offer, so the next report of it asks again instead of taking it.
    /// Only the domain the user saw, and never Tailscale's own.
    func testAnAcceptedTailnetDomainCanBeRemoved() throws {
        let removed = try XCTUnwrap(Store.tsSuffix(removing: "corp.example", accepted: "corp.example"))
        XCTAssertNil(removed.accepted)
        XCTAssertEqual(removed.offered, "corp.example")
        // The server reports it again: still only offered.
        let again = Store.tsSuffix(reported: "corp.example", accepted: removed.accepted)
        XCTAssertNil(again.accepted)
        XCTAssertEqual(again.offered, "corp.example")
        // A confirmation for a domain that has changed since, or isn't accepted, changes nothing.
        XCTAssertNil(Store.tsSuffix(removing: "corp.example", accepted: "other.example"))
        XCTAssertNil(Store.tsSuffix(removing: "corp.example", accepted: nil))
        // Tailscale's own is always used while Tailscale runs.
        XCTAssertNil(Store.tsSuffix(removing: "tail1.ts.net", accepted: "tail1.ts.net"))
    }

    func testTheTunnelAcceptsEveryConfigTheCompilerWrites() throws {
        // The extension refuses configs outside the compiler's shape: everything it writes must pass, probe included.
        var direct = example
        direct.defaultRoute = DIRECT
        for config in [try raw(example), try raw(direct), try raw(example, probe: (port: 40123, password: "p")),
                       try raw(Setup(routes: [], defaultRoute: DIRECT), links: [:])] {
            XCTAssertNoThrow(try ConfigVet.check(config))
        }
    }

    func testTheTunnelRunsTheCheckedCopyWhichMeansTheSame() throws {
        // The extension runs ConfigVet's re-serialised copy: identical in meaning to what the compiler wrote.
        for config in [try raw(example), try raw(example, probe: (port: 40123, password: "p"))] {
            let checked = try ConfigVet.check(config)
            let a = try JSONSerialization.jsonObject(with: Data(config.utf8)) as! NSDictionary
            let b = try JSONSerialization.jsonObject(with: Data(checked.utf8)) as! NSDictionary
            XCTAssertEqual(a, b)
        }
        // A name given twice can't carry anything past the check: whichever copy the check saw is all that runs.
        let twice = #"{"log":{"output":"x.log"},"log":{"level":"warn"},"inbounds":[{"type":"tun"}]}"#
        if let checked = try? ConfigVet.check(twice) { XCTAssertFalse(checked.contains("output")) }
    }

    func testTheTunnelRefusesListenersApisAndFilesTheCompilerNeverWrites() throws {
        func refused(_ change: (inout [String: Any]) -> Void) throws -> Bool {
            let base = try JSONSerialization.jsonObject(with: Data(try raw(example).utf8)) as! [String: Any]
            var c = base
            change(&c)
            // Listed items join the compiled ones, so each is refused for itself, not for a missing tun or a dangling name.
            func join(_ new: Any?, _ old: Any?) -> Any? {
                guard let added = new as? [Any], let had = old as? [Any], (new as? NSArray) != (old as? NSArray) else { return new }
                return had + added
            }
            for key in ["inbounds", "endpoints", "outbounds"] { c[key] = join(c[key], base[key]) }
            if var d = c["dns"] as? [String: Any] { d["servers"] = join(d["servers"], (base["dns"] as? [String: Any])?["servers"]); c["dns"] = d }
            let text = String(data: try JSONSerialization.data(withJSONObject: c), encoding: .utf8)!
            return (try? ConfigVet.check(text)) == nil
        }
        XCTAssertFalse(try refused { _ in })
        XCTAssertTrue(try refused { $0["inbounds"] = [["type": "mixed", "listen": "0.0.0.0", "users": [["username": "a", "password": "b"]]]] })
        XCTAssertTrue(try refused { $0["inbounds"] = [["type": "mixed", "listen": "127.0.0.1"]] })
        XCTAssertTrue(try refused { $0["inbounds"] = [["type": "socks", "listen": "127.0.0.1"]] })
        XCTAssertTrue(try refused { $0["experimental"] = ["clash_api": ["external_controller": "0.0.0.0:9090"]] })
        XCTAssertTrue(try refused { $0["experimental"] = ["cache_file": ["enabled": true, "path": "/etc/x.db"]] })
        XCTAssertTrue(try refused { $0["log"] = ["output": "/tmp/engine.log"] })
        XCTAssertTrue(try refused { $0["services"] = [["type": "derp", "listen": "0.0.0.0", "listen_port": 3478]] })
        XCTAssertTrue(try refused { var r = $0["route"] as! [String: Any]; r["rule_set"] = [["type": "local", "path": "/etc/x"]]; $0["route"] = r })
        XCTAssertTrue(try refused { $0["endpoints"] = [["type": "tailscale", "tag": "ts", "state_directory": "/Library/x"]] })
        XCTAssertTrue(try refused { $0["endpoints"] = [["type": "wireguard", "tag": "wg", "listen_port": 51820]] })
        // The engine ignores case in field names: so does the check.
        XCTAssertTrue(try refused { $0["Services"] = [["type": "derp"]] })
        XCTAssertTrue(try refused { var r = $0["route"] as! [String: Any]; r["Rule_Set"] = [["type": "local"]]; $0["route"] = r })
        XCTAssertTrue(try refused { $0["endpoints"] = [["type": "tailscale", "tag": "ts", "STATE_DIRECTORY": "/Library/x"]] })
        XCTAssertTrue(try refused { $0["log"] = ["level": "warn", "Level": "debug"] })
        XCTAssertTrue(try refused { $0["outbounds"] = [["type": "direct", "tag": "d", "listen_port": 8080]] })
        // Only the protocols the compiler uses: some engine types run programs or write files as root.
        XCTAssertTrue(try refused { $0["outbounds"] = [["type": "tor", "tag": "t", "executable_path": "/tmp/x"]] })
        XCTAssertTrue(try refused { $0["outbounds"] = [["type": "direct", "tag": "d", "tls": ["certificate_path": "/etc/x"]]] })
        XCTAssertTrue(try refused { var d = $0["dns"] as! [String: Any]; d["servers"] = [["type": "dhcp", "tag": "x"]]; $0["dns"] = d })
        XCTAssertTrue(try refused { $0["inbounds"] = ["type": "tun"] })
        // Go folds Unicode in names ("rule_ſet" is rule_set): only ASCII names pass.
        XCTAssertTrue(try refused { var r = $0["route"] as! [String: Any]; r["rule_\u{17F}et"] = [["type": "local"]]; $0["route"] = r })
        // A Shadowsocks plugin may not name a file for the engine to read, however it's spelled.
        for opts in ["tls;cert=/etc/x", "tls;c\\ert=/etc/x", "tls; CERT =/etc/x"] {
            XCTAssertTrue(try refused { $0["outbounds"] = [["type": "shadowsocks", "tag": "s", "plugin": "v2ray-plugin", "plugin_opts": opts]] })
        }
        XCTAssertTrue(try refused { $0["outbounds"] = [["type": "shadowsocks", "tag": "s", "plugin": "some-binary"]] })
        XCTAssertThrowsError(try ConfigVet.check(String(repeating: " ", count: 5 << 20)))
    }

    /// Direct and Shadowsocks UDP share no session across destinations: each is judged by its own first packet.
    func testUdpSessionsArePerDestination() throws {
        for s in [example, Setup(routes: [], defaultRoute: DIRECT)] {
            let t = tun(try compile(s, links: s.routes.isEmpty ? [:] : nil))
            XCTAssertEqual(t["udp_mapping"] as? String, "address_and_port_dependent")
            XCTAssertEqual(t["udp_timeout"] as? String, "5m")
            XCTAssertNil(t["udp_filtering"])
        }
    }

    func testTheTunnelsOwnResolverIsRoutedThroughItWithLanAccessOn() throws {
        // LAN access excludes 172.16.0.0/12, which holds the tunnel's own address: its resolver (listed in
        // /etc/resolv.conf) would otherwise be sent to the physical network.
        let t = tun(try compile(example))
        XCTAssertTrue(strings(t["route_exclude_address"]).contains("172.16.0.0/12"))
        XCTAssertTrue(strings(t["route_address"]).contains("172.19.0.0/30"))
    }

    func testKillSwitchLevelsDecideWhoReachesTheHomeNetwork() throws {
        func rules(_ c: O) -> [O] { ((c["route"] as? O)?["rules"] as? [O]) ?? [] }
        func lanForBlocked(_ c: O) -> Bool {
            rules(c).contains { strings($0["ip_cidr"]).contains("192.168.0.0/16") && $0["process_path_regex"] != nil && $0["outbound"] as? String == "direct" }
        }
        var s = example
        s.home = Home()
        s.apps["com.blocked"] = BLOCK
        // Off: nothing changes; with an app blocked the home network enters the tunnel and the block covers it.
        XCTAssertNil(tun(try compile(s))["route_exclude_address"])
        XCTAssertFalse(lanForBlocked(try compile(s)))
        // Internet: the home network enters the tunnel (macOS drops it outside), and blocked apps keep it, before their reject.
        s.prefs.killLevel = .internet
        var c = try compile(s)
        XCTAssertNil(tun(c)["route_exclude_address"])
        XCTAssertTrue(lanForBlocked(c))
        let allow = rules(c).firstIndex { strings($0["ip_cidr"]).contains("192.168.0.0/16") && $0["process_path_regex"] != nil }
        let reject = rules(c).firstIndex { $0["action"] as? String == "reject" && $0["process_path_regex"] != nil && $0["port"] == nil }
        XCTAssertLessThan(try XCTUnwrap(allow), try XCTUnwrap(reject))
        // ...but never DNS: the router's resolver would be a channel to the internet.
        let dns = rules(c).firstIndex { ($0["port"] as? [Int]) == [53, 853] && $0["action"] as? String == "reject" && $0["process_path_regex"] != nil }
        XCTAssertLessThan(try XCTUnwrap(dns), try XCTUnwrap(allow))
        // Home: it enters the tunnel, blocked apps are refused there, every other app's local traffic still goes direct.
        s.prefs.killLevel = .home
        c = try compile(s)
        XCTAssertNil(tun(c)["route_exclude_address"])
        XCTAssertFalse(lanForBlocked(c))
        XCTAssertTrue(rules(c).contains { strings($0["ip_cidr"]).contains("192.168.0.0/16") && $0["process_path_regex"] == nil && $0["outbound"] as? String == "direct" })
        // Off with nothing blocked: the home network bypasses the tunnel, as before.
        s.prefs.killLevel = .off
        s.apps["com.blocked"] = nil
        XCTAssertTrue(strings(tun(try compile(s))["route_exclude_address"]).contains("192.168.0.0/16"))
    }

    func testKillLevelReadsAndWritesBothSwitches() throws {
        var p = Prefs()
        XCTAssertEqual(p.killLevel, .off)
        p.killLevel = .home
        XCTAssertTrue(p.killSwitch && p.killSwitchHome)
        p.killLevel = .internet
        XCTAssertTrue(p.killSwitch && !p.killSwitchHome)
        p.killLevel = .off
        XCTAssertFalse(p.killSwitch || p.killSwitchHome)
        // A file saved before the home level existed decodes with it off.
        let old = try JSONDecoder().decode(Prefs.self, from: Data(#"{"killSwitch":true,"lan":true}"#.utf8))
        XCTAssertEqual(old.killLevel, .internet)
        // A setup saved with the kill switch on and apps blocked had the home network taken in automatically: kept.
        func level(_ json: String) throws -> KillLevel { try JSONDecoder().decode(Setup.self, from: Data(json.utf8)).prefs.killLevel }
        XCTAssertEqual(try level(#"{"apps":{"a":"block"},"prefs":{"killSwitch":true}}"#), .home)
        XCTAssertEqual(try level(#"{"apps":{"a":"nl"},"prefs":{"killSwitch":true}}"#), .internet)
        XCTAssertEqual(try level(#"{"apps":{"a":"block"},"prefs":{"killSwitch":true,"killSwitchHome":false}}"#), .internet)
        // Saved before Block needed the kill switch: blocked apps were kept off the home network, so they get the home level.
        XCTAssertEqual(try level(#"{"apps":{"a":"block"},"prefs":{"killSwitch":false}}"#), .home)
        XCTAssertEqual(try level(#"{"apps":{"a":"nl"},"prefs":{"killSwitch":false}}"#), .off)
        var s = Setup()
        s.apps["a"] = BLOCK
        s.requireKillSwitchForBlocks()
        XCTAssertEqual(s.prefs.killLevel, .internet)
    }

    /// Every change to the stored setup keeps the kill switch on while an app is blocked, however it was made.
    func testNoChangeLeavesABlockWithoutTheKillSwitch() throws {
        var blocked = Setup()
        blocked.apps["a"] = BLOCK
        blocked.prefs.killLevel = .home
        // Settings: Off while blocked keeps the level the user had, never a weaker one (Internet would let blocked apps
        // reach the home network).
        XCTAssertEqual(Store.edited(blocked) { $0.prefs.killLevel = .off }.prefs.killLevel, .home)
        XCTAssertEqual(Store.edited(blocked) { $0.prefs.killSwitch = false }.prefs.killLevel, .home)
        var internet = blocked
        internet.prefs.killLevel = .internet
        XCTAssertEqual(Store.edited(internet) { $0.prefs.killLevel = .off }.prefs.killLevel, .internet)
        // Another level that keeps the kill switch on is the user's to choose.
        XCTAssertEqual(Store.edited(blocked) { $0.prefs.killLevel = .internet }.prefs.killLevel, .internet)
        XCTAssertEqual(Store.edited(internet) { $0.prefs.killLevel = .home }.prefs.killLevel, .home)
        // A whole setup replaced (an import, an undo) with blocks and Off keeps the level too.
        var replacement = Setup()
        replacement.apps["b"] = BLOCK
        XCTAssertEqual(Store.edited(blocked) { $0 = replacement }.prefs.killLevel, .home)
        // One that was decoded (an import) already had Off turned into Internet: that stays.
        let decoded = try JSONDecoder().decode(Setup.self, from: JSONEncoder().encode(replacement))
        XCTAssertEqual(decoded.prefs.killLevel, .internet)
        XCTAssertEqual(Store.edited(blocked) { $0 = decoded }.prefs.killLevel, .internet)
        // A first block with the kill switch off turns it on at the Internet level.
        XCTAssertEqual(Store.edited(Setup()) { $0.apps["a"] = BLOCK }.prefs.killLevel, .internet)
        XCTAssertEqual(Store.edited(Setup()) { $0.apps["a"] = BLOCK; $0.prefs.killLevel = .off }.prefs.killLevel, .internet)
        // Unblocking the last app keeps the level the user had.
        XCTAssertEqual(Store.edited(blocked) { $0.apps["a"] = nil }.prefs.killLevel, .home)
        // Without blocks, Off is Off.
        XCTAssertEqual(Store.edited(Setup()) { $0.prefs.killLevel = .off }.prefs.killLevel, .off)
        XCTAssertEqual(Store.edited(blocked) { $0.apps["a"] = nil; $0.prefs.killLevel = .off }.prefs.killLevel, .off)
    }

    /// The tunnel's profile never lets the home network bypass it while an app is blocked, even from a setup that (against
    /// Store.update's rule) has the kill switch off.
    func testTheHomeNetworkNeverBypassesTheTunnelWhileAnAppIsBlocked() {
        var s = Setup()
        s.prefs.lan = true
        s.prefs.killLevel = .off
        XCTAssertTrue(s.lanBypassesTunnel)
        s.apps["a"] = BLOCK
        XCTAssertFalse(s.lanBypassesTunnel)
        s.apps["a"] = DIRECT
        XCTAssertTrue(s.lanBypassesTunnel)
        s.prefs.lan = false
        XCTAssertFalse(s.lanBypassesTunnel)
        s.prefs.lan = true
        for level in [KillLevel.internet, .home] { s.prefs.killLevel = level; XCTAssertFalse(s.lanBypassesTunnel) }
    }

    func testNothingActiveIsAllDirect() throws {
        let c = try compile(Setup(routes: [], defaultRoute: DIRECT), links: [:])
        XCTAssertTrue(endpoints(c).isEmpty)
        XCTAssertEqual(final(c), "direct")
    }

    func testThreatProtectionAndCustomDns() throws {
        func dns(_ s: Setup) throws -> String? { dnsServer(try compile(s), "dns-r-nl")?["server"] as? String }
        XCTAssertEqual(try dns(example), Compiler.nordTP)
        var off = example; off.opts["nord"] = ["protect": "off"]
        XCTAssertEqual(try dns(off), Compiler.nordDns)
        var custom = example; custom.prefs.customDns = ["9.9.9.9"]
        XCTAssertEqual(try dns(custom), "9.9.9.9")
    }

    func testLanBypassesTheTunnelButHomeSubnetsStayRouted() throws {
        let t = tun(try compile(example))
        XCTAssertTrue(strings(t["route_exclude_address"]).contains("192.168.0.0/16"))
        XCTAssertTrue(strings(t["route_address"]).contains("192.168.178.0/24"))
        var off = example; off.prefs.lan = false
        XCTAssertNil(tun(try compile(off))["route_exclude_address"])
    }

    /// With a Tailscale exit carrying traffic, its login must not ride that exit; otherwise those sites follow each app.
    func testTailscaleLoginGoesDirectOnlyWithAnExitNode() throws {
        func login(_ s: Setup) throws -> O? { rules(try compile(s, login: true)).first { strings($0["domain_suffix"]).contains("tailscale.com") } }
        XCTAssertNil(try login(example))
        var withExit = example
        withExit.routes.append(Route(id: "ts", tsExit: "100.101.102.103", hue: 4))
        withExit.apps["com.n"] = "ts"
        XCTAssertFalse(try rules(compile(withExit)).contains { strings($0["domain_suffix"]).contains("tailscale.com") })
        let rule = try XCTUnwrap(try login(withExit))
        XCTAssertEqual(outbound(rule), "direct")
        // Only for the apps on that exit: a browser on another VPN keeps its own exit for tailscale.com.
        XCTAssertEqual(paths(rule), [pat("com.n")])
        let rs = rules(try compile(withExit, login: true))
        XCTAssertEqual(rs.filter { strings($0["domain_suffix"]).contains("tailscale.com") }.count, 1)
        // Ahead of that app's resolve through the exit, which can't answer before the exit node is signed in.
        let at = try XCTUnwrap(rs.firstIndex { $0["domain_suffix"] != nil && paths($0) == [pat("com.n")] })
        let resolve = try XCTUnwrap(rs.firstIndex { paths($0) == [pat("com.n")] && action($0) == "resolve" })
        XCTAssertLessThan(at, resolve)
    }

    private func waiting(_ s: Setup, browser: String? = "com.browser", login: Bool = true) -> Compiler.Input {
        var i = Compiler.Input(setup: s, links: links(s), apps: patterns(s), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil, tsLoginPending: login)
        i.signInBrowser = browser.map { .init(app: $0, patterns: [pat($0)]) }
        return i
    }
    private func program(_ app: String) -> String { "/Applications/\(app).app/Contents/MacOS/main" }

    /// The browser that signs in goes Direct as if it had been set to Direct; every other app keeps its route.
    func testTheSignInBrowserGoesDirectWhileTheSignInWaits() throws {
        var s = example
        s.routes.append(Route(id: "ts", tsExit: "100.101.102.103", hue: 4))
        s.apps["com.browser"] = "ts"; s.apps["com.n"] = "ts"
        var direct = s; direct.apps["com.browser"] = DIRECT
        let out = try EngineWalk(checkedRaw(waiting(s))), asDirect = try EngineWalk(checkedRaw(waiting(direct, browser: nil)))
        let before = try EngineWalk(checkedRaw(waiting(s, browser: nil)))
        for name in ["accounts.google.com", "github.com", "login.tailscale.com"] {
            XCTAssertEqual(out.connect(program("com.browser"), name: name, ip: EngineWalk.fake), "exit:direct via local")
            XCTAssertEqual(out.connect(program("com.browser"), name: name, ip: EngineWalk.fake), asDirect.connect(program("com.browser"), name: name, ip: EngineWalk.fake))
            for app in ["com.n", "com.x", "com.other"] {
                XCTAssertEqual(out.connect(program(app), name: name, ip: EngineWalk.fake), before.connect(program(app), name: name, ip: EngineWalk.fake), app)
            }
        }
        XCTAssertNotEqual(before.connect(program("com.browser"), name: "accounts.google.com", ip: EngineWalk.fake), "exit:direct via local")
    }

    /// On the default route it has no rule of its own, and nobody else leaves with it.
    func testTheSignInBrowserOnADefaultExitGoesDirectAlone() throws {
        var s = example
        s.routes.append(Route(id: "ts", tsExit: "100.101.102.103", hue: 4))
        s.defaultRoute = "ts"; s.apps = [:]
        let out = try EngineWalk(checkedRaw(waiting(s))), before = try EngineWalk(checkedRaw(waiting(s, browser: nil)))
        XCTAssertEqual(out.connect(program("com.browser"), name: "accounts.google.com", ip: EngineWalk.fake), "exit:direct via local")
        XCTAssertEqual(out.connect(program("com.other"), name: "accounts.google.com", ip: EngineWalk.fake),
                       before.connect(program("com.other"), name: "accounts.google.com", ip: EngineWalk.fake))
        XCTAssertNotEqual(out.connect(program("com.other"), name: "accounts.google.com", ip: EngineWalk.fake), "exit:direct via local")
    }

    /// Alone on the exit, the browser must not take the exit away: it is the exit that waits for the sign-in.
    func testTheExitKeepsRunningWithoutItsOnlyBrowser() throws {
        var s = example
        s.home = Home()
        s.routes.append(Route(id: "ts", tsExit: "100.101.102.103", hue: 4))
        s.apps = ["com.browser": "ts"]; s.defaultRoute = DIRECT
        let c = try parse(checkedRaw(waiting(s)))
        XCTAssertEqual((c["endpoints"] as? [O])?.first { $0["type"] as? String == "tailscale" }?["exit_node"] as? String, "100.101.102.103")
        // With nobody left on an exit, a connection whose program isn't known goes as when the browser is set to Direct:
        // only it or a Direct app can own it. A blocked app is still refused, and with it what isn't known.
        var direct = s; direct.apps["com.browser"] = DIRECT
        func unknown(_ s: Setup, _ browser: String?) throws -> String { try EngineWalk(checkedRaw(waiting(s, browser: browser))).connect(nil, name: "news.example", ip: EngineWalk.fake) }
        XCTAssertEqual(try unknown(s, "com.browser"), try unknown(direct, nil))
        s.apps["com.blocked"] = BLOCK; direct.apps["com.blocked"] = BLOCK
        XCTAssertEqual(try unknown(s, "com.browser"), try unknown(direct, nil))
        XCTAssertFalse(try unknown(s, "com.browser").hasPrefix("exit:"))
        let blocked = try EngineWalk(checkedRaw(waiting(s)))
        XCTAssertFalse(blocked.connect(program("com.blocked"), name: "news.example", ip: EngineWalk.fake).hasPrefix("exit:"))
        XCTAssertEqual(blocked.connect(program("com.browser"), name: "news.example", ip: EngineWalk.fake), "exit:direct via local")
        XCTAssertEqual(try Compiler.routing(waiting(s)).tsExit, "100.101.102.103")
    }

    /// Never without a sign-in that waits, for a browser on another way out, or in what runs with no app open, in a pause
    /// or while everything is blocked.
    func testTheSignInBrowserIsLetOutOfNothingElse() throws {
        var s = example
        s.routes.append(Route(id: "ts", tsExit: "100.101.102.103", hue: 4))
        s.apps["com.n"] = "ts"; s.apps["com.browser"] = "ts"
        XCTAssertEqual(try checkedRaw(waiting(s, login: false)), try checkedRaw(waiting(s, browser: nil, login: false)))
        XCTAssertEqual(try Compiler.compile(XCTUnwrap(Compiler.unattended(waiting(s)))), try checkedRaw(waiting(s, browser: nil, login: false)))
        XCTAssertEqual(try Compiler.denyAll(waiting(s)), try Compiler.denyAll(waiting(s, browser: nil)))
        XCTAssertEqual(try Compiler.compile(Compiler.pausedInput(waiting(s))), try Compiler.compile(Compiler.pausedInput(waiting(s, browser: nil))))
        for route in ["nl", BLOCK, DIRECT] {
            s.apps["com.browser"] = route
            XCTAssertEqual(try checkedRaw(waiting(s)), try checkedRaw(waiting(s, browser: nil)), route)
        }
    }

    /// Ping has no owner to route by: with Direct as the default it would leave a VPN app from the Mac's address.
    func testPingIsRefusedWhenItWouldBypassAnAppsVpn() throws {
        func icmp(_ s: Setup) throws -> [O] { rules(try compile(s)).filter { $0["network"] as? String == "icmp" } }
        XCTAssertTrue(try icmp(example).isEmpty)
        var directDefault = example
        directDefault.defaultRoute = DIRECT
        XCTAssertEqual(action(try XCTUnwrap(try icmp(directDefault).first)), "reject")
        XCTAssertEqual(try icmp(directDefault).count, 1)
        // LAN and home rules come first, so pinging the router or a home box still works.
        let rs = rules(try compile(directDefault))
        XCTAssertGreaterThan(try XCTUnwrap(rs.firstIndex { $0["network"] as? String == "icmp" }), try XCTUnwrap(rs.firstIndex { $0["ip_cidr"] != nil }))
        directDefault.apps = ["com.x": DIRECT]
        XCTAssertTrue(try icmp(directDefault).isEmpty)
    }

    /// Over plain HTTP the Headscale key exchange could be faked, so such a control URL is refused, not used.
    func testHeadscaleNeedsHttps() throws {
        func with(_ url: String) -> Setup { var s = example; s.home.tailscale = true; s.home.tsControlUrl = url; return s }
        XCTAssertTrue(try raw(with("https://hs.example.com")).contains("https://hs.example.com"))
        XCTAssertThrowsError(try raw(with("http://hs.example.com"))) { XCTAssertTrue($0 is Fail) }
        // Saved by an earlier version as typed: accepted, and the engine gets the normalised address.
        let upper = try raw(with("HTTPS://HS.Example.com/Path"))
        XCTAssertTrue(upper.contains("\"https://hs.example.com/Path\""))
        XCTAssertFalse(upper.contains("HTTPS://"))
    }

    /// The control server stays reachable outside a Tailscale exit: an address by address, any other host by name, even
    /// one starting with a digit (which once became an invalid CIDR the engine refused).
    func testControlServerHostIsMatchedByNameOrAddress() throws {
        func login(_ url: String) throws -> [String: Any]? {
            var s = example; s.home = Home(); s.home.tsControlUrl = url
            s.routes.append(Route(id: "ts", tsExit: "nas", hue: 4)); s.defaultRoute = "ts"
            return rules(try compile(s, login: true)).first { outbound($0) == "direct" && ($0["domain"] != nil || strings($0["ip_cidr"]).count == 1) && $0["process_path_regex"] == nil }
        }
        var s = example; s.home.tsControlUrl = "https://1-control.example.com"
        s.routes.append(Route(id: "ts", tsExit: "nas", hue: 4)); s.defaultRoute = "ts"
        let normal = rules(try compile(s))
        XCTAssertFalse(normal.contains { strings($0["domain"]).contains("1-control.example.com") })
        let pending = rules(try compile(s, login: true))
        XCTAssertFalse(pending.contains { strings($0["domain_suffix"]).contains("tailscale.com") })
        XCTAssertEqual(strings(try login("https://1-control.example.com")?["domain"]), ["1-control.example.com"])
        XCTAssertEqual(strings(try login("https://203.0.113.7")?["ip_cidr"]), ["203.0.113.7/32"])
        XCTAssertEqual(strings(try login("https://[2001:db8::7]:443")?["ip_cidr"]), ["2001:db8::7/128"])
        XCTAssertNil(try login("https://[fe80::1%25en0]:8443"))
    }

    func testWalkManualDnsWithoutAnEvaluatedResponseRefusesLookup() throws {
        let walk = try manualDnsWalk(includeEvaluateCacheOption: false)

        XCTAssertEqual(walk.lookup("local.example", "A"), "rcode:REFUSED")
        XCTAssertEqual(walk.lookup("host.local.example", "AAAA"), "rcode:REFUSED")
        XCTAssertEqual(walk.lookup("host.local.example", "HTTPS"), "rcode:NOERROR")
        XCTAssertEqual(walk.lookup("host.local.example", "SVCB"), "rcode:NOERROR")
    }

    private func manualDnsWalk(includeEvaluateCacheOption: Bool = true) throws -> EngineWalk {
        // Authored from the tagged policy's separate query and response predicates.
        // The helper refusal models the Mac requirement separately from the system resolver.
        try EngineWalk("""
            {
              "dns": {
                "servers": [{"tag":"default"},{"tag":"manual"},{"tag":"fake"}],
                "rules": [
                  {"domain_suffix":["local.example"],"process_path_regex":["^/helper$"],"action":"predefined","rcode":"REFUSED"},
                  {"domain_suffix":["local.example"],"query_type":["HTTPS","SVCB"],"action":"predefined","rcode":"NOERROR"},
                  {"domain_suffix":["local.example"],"query_type":["A","AAAA"],"action":"evaluate","server":"manual"\(includeEvaluateCacheOption ? ",\"disable_optimistic_cache\":true" : "")},
                  {"type":"logical","mode":"and","rules":[
                    {"domain_suffix":["local.example"],"query_type":["A","AAAA"]},
                    {"match_response":true,"ip_accept_any":true}
                  ],"server":"fake","rewrite_ttl":1},
                  {"domain_suffix":["local.example"],"query_type":["A","AAAA"],"match_response":true,"action":"respond"},
                  {"domain_suffix":["local.example"],"query_type":["A","AAAA"],"action":"reject"},
                  {"domain_suffix":["local.example"],"server":"manual","disable_cache":true}
                ],
                "final":"default"
              },
              "route":{"final":"direct","rules":[]}
            }
            """)
    }

    func testWalkManualDnsUsesOnlyExplicitEvidenceForTheCurrentQuery() throws {
        let walk = try manualDnsWalk()
        let positive: [(String, String)] = [("A", "192.0.2.5"), ("AAAA", "2001:db8::5")]
        for (type, address) in positive {
            var evaluated: [String] = []
            let result = walk.lookup("host.local.example", type, process: "/usr/sbin/mDNSResponder") { server, name, queryType in
                evaluated.append("\(server) \(name) \(queryType)")
                return .init(rcode: "NOERROR", addresses: [address])
            }
            XCTAssertEqual(result, "server:fake", type)
            XCTAssertEqual(evaluated, ["manual host.local.example \(type)"])
            XCTAssertEqual(walk.lookup("host.local.example", type), "rcode:REFUSED")
        }

        for code in ["NXDOMAIN", "NOERROR", "SERVFAIL"] {
            var count = 0
            let result = walk.lookup("host.local.example", "A") { server, _, _ in
                XCTAssertEqual(server, "manual")
                count += 1
                return .init(rcode: code, addresses: [])
            }
            XCTAssertEqual(result, "rcode:\(code)")
            XCTAssertEqual(count, 1)
        }

        // A successful DNS answer can contain a valid address of the other family.
        for (type, address) in [("A", "2001:db8::5"), ("AAAA", "192.0.2.5")] {
            XCTAssertEqual(walk.lookup("host.local.example", type) { _, _, _ in
                .init(rcode: "NOERROR", addresses: [address])
            }, "server:fake", type)
        }
        XCTAssertEqual(walk.lookup("host.local.example", "A") { _, _, _ in
            .init(rcode: "SERVFAIL", addresses: ["192.0.2.5"])
        }, "rcode:SERVFAIL")
        XCTAssertEqual(walk.lookup("host.local.example", "A") { _, _, _ in
            .init(rcode: "NOERROR", addresses: ["not-an-address"])
        }, "rcode:NOERROR")

        var attempts = 0
        let absent = walk.lookup("host.local.example", "A") { server, _, _ in
            XCTAssertEqual(server, "manual")
            attempts += 1
            return nil
        }
        XCTAssertEqual(absent, "rcode:REFUSED")
        XCTAssertEqual(attempts, 1)
        XCTAssertEqual(walk.lookup("other.local.example", "AAAA"), "rcode:REFUSED")
    }

    func testWalkManualDnsKeepsHelperAndNonAddressQueriesOutOfEvaluation() throws {
        let walk = try manualDnsWalk()
        let mustNotEvaluate: (String, String, String) -> EngineWalk.DNSAnswer? = { _, _, _ in
            XCTFail("This query must not reach evaluate")
            return nil
        }
        for type in ["A", "AAAA", "TXT", "HTTPS"] {
            XCTAssertEqual(walk.lookup("host.local.example", type, process: "/helper", answering: mustNotEvaluate),
                           "rcode:REFUSED", type)
        }
        for type in ["TXT", "SRV", "PTR"] {
            XCTAssertEqual(walk.lookup("host.local.example", type, process: "/usr/sbin/mDNSResponder",
                                       answering: mustNotEvaluate), "server:manual", type)
        }
        for type in ["HTTPS", "SVCB"] {
            XCTAssertEqual(walk.lookup("host.local.example", type, answering: mustNotEvaluate), "rcode:NOERROR", type)
        }
        XCTAssertEqual(walk.lookup("notlocal.example", "A", answering: mustNotEvaluate), "server:default")
    }

    /// Apps test "online?" with a TCP connect to 8.8.8.8:53; a hijacked TCP flow never completes, so only UDP is hijacked.
    func testOnlyUdpDnsIsHijackedSoTcpPort53Connects() throws {
        let byPort = rules(try compile(example)).filter { $0["port"] as? Int == 53 }
        XCTAssertEqual(byPort.count, 1)
        XCTAssertEqual(byPort[0]["network"] as? String, "udp")
        XCTAssertEqual(action(byPort[0]), "hijack-dns")
    }

    /// A route asking for its provider's blocking resolver uses it; a custom DNS still wins.
    func testProviderBlockingDnsPerRoute() throws {
        var mullvad = example
        mullvad.routes = mullvad.routes.map { var r = $0; if r.id == "us" { r.loc.provider = "mullvad"; r.filter = true }; return r }
        XCTAssertEqual(dnsServer(try compile(mullvad), "dns-r-us")?["server"] as? String, "100.64.0.7")
        mullvad.opts["mullvad"] = ["adult": "on", "social": "on"]
        XCTAssertEqual(dnsServer(try compile(mullvad), "dns-r-us")?["server"] as? String, "100.64.0.47")
        mullvad.routes = mullvad.routes.map { var r = $0; if r.id == "us" { r.filter = false }; return r }
        XCTAssertNotEqual(dnsServer(try compile(mullvad), "dns-r-us")?["server"] as? String, "100.64.0.47")
        mullvad.routes = mullvad.routes.map { var r = $0; if r.id == "us" { r.filter = true }; return r }
        mullvad.prefs.customDns = ["9.9.9.9"]
        XCTAssertEqual(dnsServer(try compile(mullvad), "dns-r-us")?["server"] as? String, "9.9.9.9")
    }

    func testLanOffRemovesDirectLanRule() throws {
        var s = example; s.prefs.lan = false
        XCTAssertFalse(rules(try compile(s)).contains { outbound($0) == "direct" && $0["ip_cidr"] != nil })
        XCTAssertFalse(dnsRules(try compile(s)).contains { strings($0["domain_suffix"]).contains("fritz.box") })
    }

    func testShadowsocksRouteWithPluginPassesTheExtensionCheck() throws {
        // An imported Shadowsocks route, plugin included: compiled (and so vetted, see raw) like any other route.
        let userinfo = Data("chacha20-ietf-poly1305:secret".utf8).base64EncodedString()
        let ss = try Manual.parseSs("ss://\(userinfo)@ss.example.net:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.com#Mine")
        var s = example
        s.routes.append(Route(id: "s1", ss: ss, hue: 4))
        s.apps["com.c"] = "s1"
        XCTAssertTrue(((try compile(s)["outbounds"] as? [O]) ?? []).contains { $0["type"] as? String == "shadowsocks" })
    }

    func testAWebsiteOnAShadowsocksPluginRouteRefusesUdp() throws {
        let plugin = try Manual.parseSs("ss://\(Data("chacha20-ietf-poly1305:secret".utf8).base64EncodedString())@ss.example.net:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.com#Mine")
        let plain = SsProfile(name: "s", server: "ss.example.net", port: 8388, method: "chacha20-ietf-poly1305", password: "secret")
        func siteRules(_ profile: SsProfile) throws -> [O] {
            let s = Setup(routes: [Route(id: "s", ss: profile)], defaultRoute: DIRECT, sites: ["example.com": "s"])
            let input = Compiler.Input(setup: s, links: ["s": .ss(sv("s"), profile)], apps: patterns(s), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil)
            let json = try Compiler.compile(input)
            XCTAssertNoThrow(try ConfigVet.check(json))
            return rules(try parse(json)).filter { names($0) == ["example.com"] }
        }
        let pluginRules = try siteRules(plugin)
        let reject = try XCTUnwrap(pluginRules.first { $0["network"] as? String == "udp" })
        XCTAssertEqual(action(reject), "reject")
        XCTAssertEqual(reject["no_drop"] as? Bool, true)
        XCTAssertEqual(names(reject), ["example.com"])
        XCTAssertEqual(strings(reject["domain_suffix"]), [".example.com"])
        let rejectIndex = try XCTUnwrap(pluginRules.firstIndex { $0["network"] as? String == "udp" })
        let resolveIndex = try XCTUnwrap(pluginRules.firstIndex { action($0) == "resolve" && $0["server"] as? String == "dns-r-s" })
        let outboundIndex = try XCTUnwrap(pluginRules.firstIndex { outbound($0) == "r-s" })
        XCTAssertLessThan(resolveIndex, rejectIndex)
        XCTAssertLessThan(rejectIndex, outboundIndex)
        XCTAssertTrue(try siteRules(plain).allSatisfy { $0["network"] as? String != "udp" })
    }

    func testTwoImportsDifferingOnlyInRequestedMtuShareOneTunnel() throws {
        // Both emit MTU 1280, so they are one tunnel: two endpoints with one key would fight over it.
        var a = try WgConf.parse(Self.fritz, name: "A"), b = a
        a.mtu = 1380; b.mtu = 1420
        let server = sv("w")
        XCTAssertEqual(Compiler.linkKey(Route(id: "w1", wg: a, hue: 3), .wg(server, a)), Compiler.linkKey(Route(id: "w2", wg: b, hue: 4), .wg(server, b)))
        // A real difference (another preshared key) is another tunnel.
        var c = a
        c.presharedKey = "other"
        XCTAssertNotEqual(Compiler.linkKey(Route(id: "w1", wg: a, hue: 3), .wg(server, a)), Compiler.linkKey(Route(id: "w3", wg: c, hue: 5), .wg(server, c)))
    }

    func testTheTailnetDomainIsRefusedWhileTailscaleIsntRunning() throws {
        // A pause keeps the search domain, so "nas" still expands to nas.tail123.ts.net: refused, never looked up locally.
        var s = example
        s.home = Home()
        let rule = dnsRules(try compile(s, tsSuffix: "tail123.ts.net")).first { strings($0["domain_suffix"]) == ["tail123.ts.net"] }
        XCTAssertEqual(rule?["rcode"] as? String, "NXDOMAIN")
        // With Tailscale on, the tailnet resolver answers it instead.
        XCTAssertFalse(dnsRules(try compile(example, tsSuffix: "tail123.ts.net")).contains { $0["rcode"] as? String == "NXDOMAIN" })
    }

    func testCustomWireGuardRoute() throws {
        let peer = try WgConf.parse(Self.fritz, name: "Home box")
        var s = example
        s.routes.append(Route(id: "w1", wg: peer, hue: 3))
        s.apps["com.c"] = "w1"
        let ep = try XCTUnwrap(endpoints(try compile(s)).first { $0["tag"] as? String == "r-w1" })
        let p = try XCTUnwrap((ep["peers"] as? [O])?.first)
        XCTAssertEqual(p["address"] as? String, "abc.myfritz.net")
        XCTAssertEqual(p["port"] as? Int, 51820)
        XCTAssertEqual(ep["domain_resolver"] as? [String: String], ["server": "local", "strategy": "prefer_ipv4"])
        for literal in ["192.0.2.1:51820", "[2001:db8::1]:51820"] {
            var literalPeer = peer
            literalPeer.endpoint = literal
            s.routes[s.routes.count - 1].wg = literalPeer
            let ep = try XCTUnwrap(endpoints(try compile(s)).first { $0["tag"] as? String == "r-w1" })
            XCTAssertNil(ep["domain_resolver"], literal)
        }
    }

    func testNamedHomeServerKeepsWebsiteAndLocalNameRules() throws {
        var input = manualPreviewInput()
        input.setup.sites = ["blocked.example.org": BLOCK, "ok.blocked.example.org": DIRECT]
        input.setup.prefs.dnsRules = [DnsRule(names: "lab.example.org", server: "192.168.178.53", via: .wireGuard)]
        input.setup.defaultRoute = DIRECT
        for server in ["home.example.org", "192.0.2.1"] {
            input.setup.home.wg?.endpoint = "\(server):51820"
            let config = try checkedRaw(input)
            let c = try parse(config)
            let endpoint = try XCTUnwrap(endpoints(c).first { $0["tag"] as? String == "home-wg" })
            let resolver = endpoint["domain_resolver"] as? [String: String]
            XCTAssertEqual(resolver, server == "home.example.org" ? ["server": "local", "strategy": "prefer_ipv4"] : nil)
            XCTAssertEqual((c["dns"] as? O)?["strategy"] as? String, "ipv4_only")
            XCTAssertEqual((c["route"] as? O)?["default_domain_resolver"] as? String, "local")
            let walk = try EngineWalk(config)
            XCTAssertEqual(walk.lookup("blocked.example.org", "TXT"), "rcode:REFUSED")
            XCTAssertEqual(walk.lookup("ok.blocked.example.org", "TXT"), "server:local")
            XCTAssertEqual(walk.lookup("host.lab.example.org", "TXT"), "server:dns-rule-0")
            XCTAssertEqual(walk.dial("/other", name: "blocked.example.org", answer: ["192.0.2.10"]), "reject")
            XCTAssertTrue(walk.dial("/other", name: "ok.blocked.example.org", answer: ["192.0.2.10"]).hasPrefix("exit:direct "))
            XCTAssertEqual(walk.dial("/other", name: "host.lab.example.org", answer: ["192.168.178.10"]), "exit:home-wg 192.168.178.10")
        }
    }

    func testTunnelVetRequiresTheExactLocalServerResolver() throws {
        let resolver = #""domain_resolver":{"server":"local","strategy":"prefer_ipv4"}"#
        let config = try checkedRaw(manualPreviewInput())
        XCTAssertTrue(config.contains(resolver))
        for replacement in [#""domain_resolver":"local""#,
                            #""domain_resolver":{"server":"fake","strategy":"prefer_ipv4"}"#,
                            #""domain_resolver":{"server":"local","strategy":"prefer_ipv6"}"#,
                            #""domain_resolver":{"server":"local","strategy":"prefer_ipv4","disable_cache":true}"#] {
            XCTAssertThrowsError(try ConfigVet.check(config.replacingOccurrences(of: resolver, with: replacement)), replacement)
        }
    }

    func testShadowsocksServerResolverDependsOnAddress() throws {
        for host in ["ss.example.org", "192.0.2.1", "2001:db8::1"] {
            let profile = SsProfile(name: "Fixture", server: host, port: 8388, method: "chacha20-ietf-poly1305", password: "fixture")
            let s = Setup(routes: [Route(id: "s", ss: profile)], defaultRoute: "s")
            let c = try compile(s, links: ["s": .ss(sv("s"), profile)])
            let out = try XCTUnwrap((c["outbounds"] as? [O])?.first { $0["tag"] as? String == "r-s" })
            let resolver = out["domain_resolver"] as? [String: String]
            XCTAssertEqual(resolver, host == "ss.example.org" ? ["server": "local", "strategy": "prefer_ipv4"] : nil, host)
        }
    }

    /// A plugin carries TCP only: the engine must not send UDP past it, whichever way traffic gets to the route, and the
    /// route's own lookups go over TCP.
    func testAShadowsocksPluginCarriesNoUdpAndLooksNamesUpOverTcp() throws {
        let user = Data("chacha20-ietf-poly1305:secret".utf8).base64EncodedString()
        for (plugin, link) in [(true, "ss://\(user)@ss.example.net:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.com#Mine"), (false, "ss://\(user)@ss.example.net:8388#Mine")] {
            let profile = try Manual.parseSs(link)
            for filtered in [false, true] {
                for isDefault in [false, true] {
                    var s = Setup(routes: [Route(id: "s", ss: profile)], defaultRoute: isDefault ? "s" : DIRECT)
                    s.apps["com.a"] = "s"
                    if filtered { s.prefs.filter = Filter(id: "own", value: "tls://dns.example.org", routes: true) }
                    let input = Compiler.Input(setup: s, links: ["s": .ss(sv("s"), profile)], apps: patterns(s), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil)
                    let json = try Compiler.compile(input)
                    XCTAssertNoThrow(try ConfigVet.check(json))
                    let c = try parse(json)
                    let out = try XCTUnwrap((c["outbounds"] as? [O])?.first { $0["tag"] as? String == "r-s" })
                    XCTAssertEqual(out["network"] as? String, plugin ? "tcp" : nil)
                    XCTAssertEqual(out["domain_resolver"] as? [String: String], ["server": "local", "strategy": "prefer_ipv4"])
                    let lookups = ((c["dns"] as? O)?["servers"] as? [O] ?? []).filter { $0["detour"] as? String == "r-s" }
                    XCTAssertFalse(lookups.isEmpty)
                    XCTAssertTrue(lookups.allSatisfy { ["https", "tls", plugin ? "tcp" : "udp"].contains($0["type"] as? String) }, "\(lookups.map { $0["type"] as? String ?? "" })")
                }
            }
        }
    }
    func testASecondTailscaleExitRouteIsBlockedNotTheWholeVPN() throws {
        let a = Route(id: "ts-a", tsExit: "100.64.0.8", tsName: "a")
        let b = Route(id: "ts-b", tsExit: "100.64.0.9", tsName: "b")
        let s = Setup(routes: [b, a], defaultRoute: a.id, apps: ["com.a": a.id, "com.b": b.id])
        var input = Compiler.Input(setup: s, links: links(s), apps: patterns(s), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil)
        let json = try Compiler.compile(input)
        XCTAssertNoThrow(try ConfigVet.check(json))
        let c = try parse(json)
        XCTAssertEqual(exitNodeEndpoint(c)?["exit_node"] as? String, a.tsExit)
        XCTAssertEqual(try Compiler.routing(input).tags, [a.id: Compiler.tsTag])
        XCTAssertEqual(final(c), Compiler.tsTag)
        XCTAssertTrue(rules(c).contains { on($0, "com.b") && action($0) == "reject" })
        XCTAssertTrue(dnsRules(c).contains { on($0, "com.b") && $0["rcode"] as? String == "REFUSED" })
        XCTAssertFalse(json.contains(b.tsExit!))
        input.blocked = []
        XCTAssertEqual(try Compiler.routing(input).tsExit, a.tsExit)
    }

    /// The exit in use is chosen among the routes the compiler runs: a website the saved domain would claim, but the
    /// engine's doesn't, still counts for its route.
    func testTheTailscaleExitIsChosenAmongTheRoutesThatRun() throws {
        let a = Route(id: "ts-a", tsExit: "100.64.0.8", tsName: "a"), b = Route(id: "ts-b", tsExit: "100.64.0.9", tsName: "b")
        var s = Setup(routes: [a, b], defaultRoute: DIRECT, apps: ["com.b": b.id])
        s.sites = ["www.corp.example": a.id]
        s.home.tailscale = true; s.home.tsSuffix = "corp.example"; s.home.tsSuffixConfirmed = true
        XCTAssertEqual(Sites.tailnet(of: s), "corp.example")
        var input = Compiler.Input(setup: s, links: [:], apps: patterns(s), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil)
        for (domain, used, other) in [(nil, a, b), ("corp.example", b, a)] as [(String?, Route, Route)] {
            input.siteDomain = .given(domain)
            XCTAssertEqual(try Compiler.routing(input).tags, [used.id: Compiler.tsTag])
            let json = try Compiler.compile(input)
            XCTAssertNoThrow(try ConfigVet.check(json))
            XCTAssertEqual(exitNodeEndpoint(try parse(json))?["exit_node"] as? String, used.tsExit)
            XCTAssertFalse(json.contains(other.tsExit!))
        }
    }

    func testTailscaleKeepsItsPortFromOneEngineToTheNext() throws {
        func port(_ lan: Bool) throws -> Int {
            var s = Setup(routes: [], defaultRoute: DIRECT, home: Home(tailscale: true))
            s.prefs.lan = lan
            let input = Compiler.Input(setup: s, links: [:], apps: [:], selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil)
            let json = try Compiler.compile(input)
            XCTAssertNoThrow(try ConfigVet.check(json))
            let ep = try XCTUnwrap(endpoints(try parse(json)).first { $0["type"] as? String == "tailscale" })
            return try XCTUnwrap(ep["listen_port"] as? Int)
        }
        let ports = try [port(true), port(false)]
        XCTAssertEqual(ports[0], ports[1])
        XCTAssertTrue((49_152...65_535).contains(ports[0]))
        // An engine started by the app before a restart: its port, not this process's.
        var taken = Compiler.Input(setup: Setup(routes: [], defaultRoute: DIRECT, home: Home(tailscale: true)), links: [:], apps: [:],
                                   selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil)
        let other = ports[0] == 50_000 ? 50_001 : 50_000
        taken.tsPort = other
        let ep = try XCTUnwrap(endpoints(try parse(ConfigVet.check(Compiler.compile(taken)))).first { $0["type"] as? String == "tailscale" })
        XCTAssertEqual(ep["listen_port"] as? Int, other)
    }

    func testBlockedExitCannotChooseAnotherRoutesNode() throws {
        let blocked = Route(id: "first", tsExit: "100.64.0.8")
        let live = Route(id: "second", tsExit: "100.64.0.9")
        for routes in [[blocked, live], [live, blocked]] {
            let s = Setup(routes: routes, defaultRoute: DIRECT, apps: ["com.a": blocked.id, "com.b": live.id])
            var input = Compiler.Input(setup: s, links: links(s), blocked: [blocked.id],
                                       apps: patterns(s), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil)
            let json = try Compiler.compile(input)
            XCTAssertNoThrow(try ConfigVet.check(json))
            if let engine = try ProviderFixtures.engine() { XCTAssertNil(ProviderFixtures.engineRefusal(json, engine)) }
            let c = try parse(json)
            XCTAssertEqual(exitNodeEndpoint(c)?["exit_node"] as? String, live.tsExit)
            let routing = try Compiler.routing(input)
            XCTAssertEqual(routing.tsExit, live.tsExit, "Speed-test switch-back must use the running exit")
            XCTAssertEqual(routing.tags, [live.id: Compiler.tsTag])
            XCTAssertTrue(self.routes(c, to: Compiler.tsTag, for: "com.b"))
            XCTAssertTrue(rules(c).contains { on($0, "com.a") && action($0) == "reject" })
            XCTAssertTrue(dnsRules(c).contains { on($0, "com.a") && $0["rcode"] as? String == "REFUSED" })
            XCTAssertNotNil(try Compiler.probeDNS(input)[Compiler.tsTag])
            input.blocked = []
            let unblocked = try parse(try Compiler.compile(input))
            let used = routes[0]
            XCTAssertEqual(exitNodeEndpoint(unblocked)?["exit_node"] as? String, used.tsExit)
            XCTAssertEqual(try Compiler.routing(input).tags, [used.id: Compiler.tsTag])
            let blockedApp = used.id == blocked.id ? "com.b" : "com.a"
            XCTAssertTrue(rules(unblocked).contains { on($0, blockedApp) && action($0) == "reject" })
            input.setup.routes[0].tsExit = input.setup.routes[1].tsExit
            XCTAssertNoThrow(try Compiler.compile(input))
        }
    }

    func testBlockedWebsiteExitCannotStartTailscale() throws {
        let node = Route(id: "exit", tsExit: "100.64.0.9")
        var s = Setup(routes: [node], defaultRoute: DIRECT)
        s.sites = ["wiki.corp.example": node.id]
        var input = Compiler.Input(setup: s, links: links(s), blocked: [node.id], apps: [:],
                                   selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil, siteDomain: .given(nil))
        for home in [false, true] {
            input.setup.home.tailscale = home
            let json = try Compiler.compile(input)
            XCTAssertNoThrow(try ConfigVet.check(json))
            if let engine = try ProviderFixtures.engine() { XCTAssertNil(ProviderFixtures.engineRefusal(json, engine)) }
            let c = try parse(json)
            XCTAssertEqual(exitNodeEndpoint(c) != nil, home)
            XCTAssertNil(exitNodeEndpoint(c)?["exit_node"])
            XCTAssertEqual(try Compiler.probeDNS(input)[Compiler.tsTag] != nil, home)
            XCTAssertEqual(try EngineWalk(json).connect(nil, name: "wiki.corp.example", ip: EngineWalk.publicAddress), "reject")
        }
        input.setup.home.tailscale = false
        input.blocked = []
        XCTAssertEqual(exitNodeEndpoint(try parse(Compiler.compile(input)))?["exit_node"] as? String, node.tsExit)
        input.siteDomain = .given("corp.example")
        XCTAssertNil(exitNodeEndpoint(try parse(Compiler.compile(input))))
        XCTAssertNil(try Compiler.probeDNS(input)[Compiler.tsTag])
    }

    func testAProxyProgramForcedDirectCannotKeepAnExitActive() throws {
        var s = proxied(host: "127.0.0.1")
        s.home = Home()
        s.routes[3].socks5?.proxyApp = "com.p"
        s.routes.append(Route(id: "exit", tsExit: "100.64.0.9"))
        s.apps["com.p"] = "exit"
        var selected = links(s)
        selected["p1"] = LinkPicker.imported(s.routes[3])
        var input = Compiler.Input(setup: s, links: selected, apps: patterns(s),
                                   selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil)
        input.socks5 = [Self.proxyItem: Self.proxyPassword]
        XCTAssertNil(exitNodeEndpoint(try parse(Compiler.compile(input))))
        XCTAssertNil(try Compiler.probeDNS(input)[Compiler.tsTag])
        input.blocked = ["p1"]
        XCTAssertEqual(exitNodeEndpoint(try parse(Compiler.compile(input)))?["exit_node"] as? String, "100.64.0.9")
        XCTAssertNotNil(try Compiler.probeDNS(input)[Compiler.tsTag])
    }

    func testTailscaleExitRouteRidesTheTailscaleEndpoint() throws {
        var s = example
        s.home = Home()
        s.routes.append(Route(id: "ts", tsExit: "nas", hue: 4))
        s.apps["com.n"] = "ts"
        let c = try compile(s)
        XCTAssertEqual(exitNodeEndpoint(c)?["exit_node"] as? String, "nas")
        XCTAssertTrue(routes(c, to: "home-ts", for: "com.n"))
        XCTAssertFalse(endpointTags(c).contains("r-ts"))
    }

    func testHomeOnlyTailscaleKeepsLANForATemporaryExit() throws {
        for lan in [true, false] {
            var s = Setup(routes: [], defaultRoute: DIRECT)
            s.home.tailscale = true
            s.prefs.lan = lan
            let config = try compile(s, probe: (40123, "fixture"))
            let probeRoute = try XCTUnwrap(rules(config).first {
                $0["inbound"] as? String == Compiler.probeTag &&
                    $0["auth_user"] as? [String] == [Compiler.tsTag] && outbound($0) != nil
            })
            let probeTag = try XCTUnwrap(outbound(probeRoute))
            XCTAssertEqual(probeTag, Compiler.tsTag)
            var endpoint = try XCTUnwrap(endpoints(config).first { $0["tag"] as? String == probeTag })
            XCTAssertNil(endpoint["exit_node"], "Home has no configured exit")
            // The speed-test command changes the node on this endpoint in place.
            endpoint["exit_node"] = "100.64.0.21"
            XCTAssertEqual(endpoint["exit_node_allow_lan_access"] as? Bool, lan, "Temporary exit with LAN \(lan)")
        }
    }

    func testAcceptedRoutingKeepsSharedWireGuardAndExcludesTheBlockedExit() throws {
        let s = Setup(routes: [nl(), Route(id: "same", loc: nl().loc),
                               Route(id: "blocked", tsExit: "100.64.0.8"), Route(id: "live", tsExit: "100.64.0.9")],
                      defaultRoute: "nl", apps: ["com.a": "same", "com.b": "blocked", "com.c": "live"])
        let link = Link.wg(sv("nl"), Nord.peer(sv("nl"), key))
        var input = Compiler.Input(setup: s, links: ["nl": link, "same": link], blocked: ["blocked"],
                                   apps: patterns(s), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil)
        let active = try Compiler.routing(input)
        XCTAssertEqual(active.tags, ["nl": "r-nl", "same": "r-nl", "live": "home-ts"])
        XCTAssertTrue(active.tailscale)
        XCTAssertEqual(active.tsExit, "100.64.0.9")
        XCTAssertEqual(active.probeDNS, ["r-nl": "dns-r-nl", "home-ts": "dns-r-live", "direct": "local"])
        input.blocked.insert("live")
        let remaining = try Compiler.routing(input)
        XCTAssertEqual(remaining.tags, ["nl": "r-nl", "same": "r-nl"])
        XCTAssertFalse(remaining.tailscale)
        XCTAssertNil(remaining.tsExit)
        XCTAssertEqual(remaining.probeDNS, ["r-nl": "dns-r-nl", "direct": "local"])
    }

    func testBlockedExitKeepsHomeLANWithAWireGuardDefault() throws {
        for lan in [true, false] {
            let denied = Route(id: "blocked", tsExit: "100.64.0.8")
            var s = Setup(routes: [nl(), denied], defaultRoute: "nl", apps: ["com.a": denied.id])
            s.home.tailscale = true
            s.prefs.lan = lan
            let input = Compiler.Input(setup: s, links: ["nl": .wg(sv("nl"), Nord.peer(sv("nl"), key))],
                                       blocked: [denied.id], apps: patterns(s),
                                       selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil)
            let json = try Compiler.compile(input)
            XCTAssertNoThrow(try ConfigVet.check(json))
            if let engine = try ProviderFixtures.engine() { XCTAssertNil(ProviderFixtures.engineRefusal(json, engine)) }
            let c = try parse(json)
            let endpoint = try XCTUnwrap(exitNodeEndpoint(c))
            XCTAssertNil(endpoint["exit_node"])
            XCTAssertEqual(endpoint["exit_node_allow_lan_access"] as? Bool, lan)
            XCTAssertEqual(final(c), "r-nl")
            XCTAssertTrue(rules(c).contains { on($0, "com.a") && action($0) == "reject" })
            XCTAssertTrue(dnsRules(c).contains { on($0, "com.a") && $0["rcode"] as? String == "REFUSED" })
        }
    }

    /// Keeping an exit alive must not grant every app the separately controlled home access.
    func testTailnetAccessToggleIsIndependentOfAnActiveExit() throws {
        let subnets = ["192.168.0.0/16", "10.42.0.0/16"]
        for homeAccess in [false, true] {
            for dflt in [DIRECT, "nl", "ts"] {
                for lan in [false, true] {
                    var s = example
                    s.home = Home(tailscale: homeAccess, subnets: subnets)
                    s.routes.append(Route(id: "ts", tsExit: "100.101.102.103", hue: 4))
                    s.defaultRoute = dflt
                    s.apps["com.n"] = "ts"
                    s.prefs.lan = lan
                    let c = try compile(s, tsSuffix: "corp.example")
                    let context = "home=\(homeAccess) default=\(dflt) lan=\(lan)"
                    let homeRules = rules(c).filter { outbound($0) == "home-ts" && $0["ip_cidr"] != nil }
                    XCTAssertEqual(!homeRules.isEmpty, homeAccess, context)
                    for r in homeRules { XCTAssertEqual(cidrs(r), [Compiler.tailnet] + subnets, context) }
                    let tailnetDns = dnsRules(c).filter { $0["server"] as? String == "dns-tailnet" }
                    XCTAssertEqual(!tailnetDns.isEmpty, homeAccess, context)
                    // The Mac lists the suffixes sorted; the engine takes them as a set.
                    // The tailnet's own domain first; the rest of ts.net after the websites (another tailnet's Funnel names).
                    // The Mac lists the suffixes sorted; the engine takes them as a set.
                    if homeAccess { XCTAssertEqual(Set(strings(tailnetDns.first?["domain_suffix"])), ["ts.net", "corp.example"], context) }
                    XCTAssertEqual(dnsServer(c, "dns-tailnet") != nil, homeAccess, context)
                    let t = tun(c)
                    XCTAssertEqual(strings(t["route_address"]), ["0.0.0.0/0", "::/0", "172.19.0.0/30"] + (homeAccess ? subnets : []), context)
                    if lan { XCTAssertEqual(strings(t["route_exclude_address"]).contains("192.168.0.0/16"), !homeAccess, context) }
                    else { XCTAssertNil(t["route_exclude_address"], context) }
                    XCTAssertEqual(exitNodeEndpoint(c)?["exit_node"] as? String, "100.101.102.103", context)
                    XCTAssertEqual(exitNodeEndpoint(c)?["exit_node_allow_lan_access"] as? Bool, lan, context)
                    XCTAssertEqual(dnsServer(c, "dns-r-ts")?["detour"] as? String, "home-ts", context)
                    XCTAssertEqual(final(c), dflt == DIRECT ? "direct" : dflt == "ts" ? "home-ts" : "r-nl", context)
                    if dflt != "ts" { XCTAssertTrue(routes(c, to: "home-ts", for: "com.n"), context) }
                    XCTAssertTrue(routes(c, to: "r-us", for: "com.a"), context)
                }
            }
        }
    }

    /// A bracketed IPv6 endpoint reaches the engine whole, split at its last colon.
    func testWireGuardEndpointsSplitAtTheLastColon() throws {
        func peer(_ endpoint: String) throws -> O? {
            var s = example
            s.routes.append(Route(id: "own", wg: WgPeer(name: "Own", privateKey: key, address: ["10.9.0.2/32"], publicKey: key, endpoint: endpoint, allowedIps: ["0.0.0.0/0"]), hue: 4))
            s.apps["com.n"] = "own"
            let e = endpoints(try compile(s)).first { ($0["tag"] as? String)?.hasSuffix("own") == true }
            return (e?["peers"] as? [O])?.first
        }
        let v6 = try XCTUnwrap(try peer("[2001:db8::1]:51820"))
        XCTAssertEqual(v6["address"] as? String, "2001:db8::1")
        XCTAssertEqual(v6["port"] as? Int, 51820)
        let v4 = try XCTUnwrap(try peer("vpn.example.net:443"))
        XCTAssertEqual(v4["address"] as? String, "vpn.example.net")
        XCTAssertEqual(v4["port"] as? Int, 443)
    }

    func testDisablingTailnetAccessPreservesTheSeparateHomeWireGuardTunnel() throws {
        var s = example
        s.home = Home(subnets: ["10.42.0.0/16"], wg: try WgConf.parse(Self.fritz, name: "Home"))
        s.routes.append(Route(id: "ts", tsExit: "100.101.102.103", hue: 4))
        s.apps["com.n"] = "ts"
        let c = try compile(s)
        XCTAssertTrue(rules(c).contains { outbound($0) == "home-wg" && cidrs($0)?.contains("192.168.178.0/24") == true })
        XCTAssertEqual(strings(tun(c)["route_address"]), ["0.0.0.0/0", "::/0", "172.19.0.0/30", "192.168.178.0/24"])
    }

    func testNordOpenVpnKeepsNordDnsWhileOtherOpenVpnUsesPushedDns() throws {
        let p = try Manual.parseOvpn(Fixture.text("ovpn/nord-double.udp.ovpn"), name: "dv", username: "u", password: "p")
        var other = p; other.username = "other"
        var s = example
        s.home = Home()
        s.routes = [nl(), Route(id: "ex", loc: Location(provider: "expressvpn", countryCode: "JP", country: "Japan"))]
        s.apps = ["com.e": "ex"]
        let c = try compile(s, links: ["nl": .ovpn(sv("nl"), p), "ex": .ovpn(sv("exx"), other)])
        XCTAssertEqual(dnsServer(c, "dns-r-nl")?["type"] as? String, "udp")
        XCTAssertEqual(dnsServer(c, "dns-ovpn-r-ex")?["type"] as? String, "openvpn")
    }

    func testHomeTunnelNeverCatchesAll() throws {
        let full = try WgConf.parse(Self.fritz.replacingOccurrences(of: "192.168.178.0/24, ", with: ""), name: "Home") // AllowedIPs = 0.0.0.0/0 only
        XCTAssertEqual(Compiler.homeCidrs(full), ["192.168.178.0/24"])
        var s = example; s.home = Home(wg: full)
        let homeRules = rules(try compile(s)).filter { outbound($0) == "home-wg" }
        XCTAssertFalse(homeRules.isEmpty)
        for r in homeRules { XCTAssertFalse(cidrs(r)!.contains { $0.hasSuffix("/0") }) }
    }

    func testHomeTunnelIgnoresPublicRanges() throws {
        let evil = try WgConf.parse(Self.fritz.replacingOccurrences(of: "192.168.178.0/24, 0.0.0.0/0, ::/0", with: "0.0.0.0/1, 128.0.0.0/1, 10.9.0.0/16"), name: "Home")
        XCTAssertEqual(Compiler.homeCidrs(evil), ["10.9.0.0/16"])
        XCTAssertTrue(Compiler.isPrivate("192.168.178.0/24") && Compiler.isPrivate("100.100.1.0/24"))
        XCTAssertFalse(Compiler.isPrivate("0.0.0.0/1") || Compiler.isPrivate("8.8.8.0/24") || Compiler.isPrivate("10.0.0.0/7"))
    }

    func testPublicBoxTldIsNotLocal() throws {
        XCTAssertFalse(dnsRules(try compile(example)).contains { strings($0["domain_suffix"]).contains("box") })
    }

    func testWgConfWithTwoPeersIsRejected() {
        XCTAssertThrowsError(try WgConf.parse(Self.fritz + "\n[Peer]\nPublicKey = \(otherKey)\nEndpoint = x:1\nAllowedIPs = 10.0.0.0/8\n", name: "x")) { XCTAssertTrue($0 is Fail) }
    }

    func testWgConfWithBadKeyIsRejected() {
        XCTAssertThrowsError(try WgConf.parse(Self.fritz.replacingOccurrences(of: "PrivateKey = \(key)", with: "PrivateKey = nope"), name: "x")) { XCTAssertTrue($0 is Fail) }
    }

    func testWgConfWithoutIpv4AllowedIpsIsRejected() {
        XCTAssertThrowsError(try WgConf.parse(Self.fritz.replacingOccurrences(of: "AllowedIPs = 192.168.178.0/24, 0.0.0.0/0, ::/0", with: "AllowedIPs = ::/0"), name: "x")) { XCTAssertTrue($0 is Fail) }
    }

    /// Other query types (HTTPS, SVCB, TXT…) follow the asking app to its own exit, not the default one.
    func testNonAddressDnsFollowsTheAppsExit() throws {
        var s = example; s.defaultRoute = DIRECT
        let rs = dnsRules(try compile(s))
        let us = try XCTUnwrap(rs.first { paths($0) == [pat("com.a")] })
        XCTAssertEqual(us["server"] as? String, "dns-r-us")
        // After the A/AAAA rule, which sends address lookups to the fake-IP server first.
        XCTAssertLessThan(try XCTUnwrap(rs.firstIndex { $0["server"] as? String == "fake" }), try XCTUnwrap(rs.firstIndex { paths($0) == [pat("com.a")] }))
    }

    func testHomeAndLanRulesFollowEveryResolve() throws {
        let rs = rules(try compile(example))
        let resolves = rs.indices.filter { action(rs[$0]) == "resolve" }
        XCTAssertFalse(resolves.isEmpty)
        for i in resolves { XCTAssertEqual(outbound(rs[i + 2]), "home-ts") }
    }

    func testWgConfParsesFritzExport() throws {
        let p = try WgConf.parse(Self.fritz, name: "Home")
        XCTAssertEqual(p.address, ["192.168.178.201/24"])
        XCTAssertEqual(p.allowedIps, ["192.168.178.0/24", "0.0.0.0/0"])
        XCTAssertEqual(p.dns, ["192.168.178.1"])
        XCTAssertEqual(p.endpoint, "abc.myfritz.net:51820")
    }

    func testParsesNordRecommendations() throws {
        let s = try XCTUnwrap(NordApi.parseServers(Fixture.data("recommendations.json")).first)
        XCTAssertNotNil(s.host.wholeMatch(of: /nl\d+\.nordvpn\.com/))
        XCTAssertEqual(s.city, "Amsterdam")
        XCTAssertEqual(s.publicKey.count, 44)
    }

    // MARK: Shared tunnels

    private func two(_ second: Link, first: Link? = nil) throws -> O {
        let s = Setup(routes: [Route(id: "a", loc: Location(countryId: 1, countryCode: "NL", country: "Netherlands")),
                               Route(id: "b", loc: Location(countryId: 2, countryCode: "DE", country: "Germany"), hue: 1)],
                      defaultRoute: "a", apps: ["com.b": "b"])
        return try compile(s, links: ["a": first ?? .wg(sv("a"), Nord.peer(sv("a"), key)), "b": second])
    }

    func testSameServerAndKeyShareOneEndpoint() throws {
        let c = try two(.wg(sv("a"), Nord.peer(sv("a"), key)))
        XCTAssertEqual(endpointTags(c), ["r-a"])
        XCTAssertTrue(routes(c, to: "r-a", for: "com.b"))
        XCTAssertFalse(try parseString(c).contains("\"r-b\""))
        XCTAssertEqual(dnsServer(c, "dns-r-b")?["detour"] as? String, "r-a")
    }

    private func parseString(_ c: O) throws -> String { String(decoding: try JSONSerialization.data(withJSONObject: c), as: UTF8.self) }

    func testDifferentKeyOrServerIsNotShared() throws {
        XCTAssertEqual(endpointTags(try two(.wg(sv("a"), Nord.peer(sv("a"), otherKey)))), ["r-a", "r-b"])
        XCTAssertEqual(endpointTags(try two(.wg(sv("b"), Nord.peer(sv("b"), key)))), ["r-a", "r-b"])
    }

    private func ovpnRoute(_ id: String, _ user: String) throws -> Route {
        Route(id: id, ovpn: try Manual.parseOvpn(Fixture.text("ovpn/expressvpn.ovpn"), name: id, username: user, password: "pw"))
    }

    func testSameOpenVpnRemoteAndUserShareOneEndpoint() throws {
        let rs = [try ovpnRoute("a", "u"), try ovpnRoute("b", "u"), try ovpnRoute("c", "other")]
        let s = Setup(routes: rs, defaultRoute: "a", apps: ["com.b": "b", "com.c": "c"])
        let c = try compile(s, links: Dictionary(uniqueKeysWithValues: rs.map { ($0.id, Link.ovpn(sv($0.id), $0.ovpn!)) }))
        XCTAssertEqual(endpointTags(c), ["r-a", "r-c"])
    }

    func testSharedOpenVpnDnsAndFilters() throws {
        let profile = try Manual.parseOvpn(Fixture.text("ovpn/expressvpn.ovpn") + "\npull-filter accept \"route\"\n", name: "x", username: "u", password: "p")
        let imported = Route(id: "a", ovpn: profile)
        let nord = Route(id: "b", loc: Location(provider: "nord", countryCode: "NL", country: "Netherlands"))
        let express = Route(id: "b", loc: Location(provider: "expressvpn", countryCode: "NL", country: "Netherlands"))
        for second in [nord, express, Route(id: "b", ovpn: profile)] {
            for rs in [[imported, second], [second, imported]] {
                let setup = Setup(routes: rs, defaultRoute: "a", apps: ["com.b": "b"])
                let links: [String: Link] = ["a": .ovpn(sv("a"), profile), "b": .ovpn(sv("b"), profile)]
                let c = try compile(setup, links: links, probe: (4000, "pw"))
                let tag = "r-\(rs[0].id)"
                XCTAssertEqual(endpointTags(c), [tag])
                let pushed = dnsServers(c).filter { $0["type"] as? String == "openvpn" }
                XCTAssertEqual(pushed.count, 1)
                XCTAssertEqual(pushed.first?["tag"] as? String, "dns-ovpn-\(tag)")
                XCTAssertEqual((c["dns"] as? O)?["final"] as? String, "dns-ovpn-\(tag)")
                let ep = try XCTUnwrap(endpoints(c).first)
                XCTAssertNil(ep["route_no_pull"])
                let filters = try XCTUnwrap(ep["pull_filters"] as? [O])
                // unbraid's ignores come first: the first match wins, so the profile's accept can't let pushed routes in.
                let firstAccept = try XCTUnwrap(filters.firstIndex { $0["action"] as? String == "accept" })
                let routeIgnore = try XCTUnwrap(filters.firstIndex { $0["action"] as? String == "ignore" && $0["text"] as? String == "route " })
                XCTAssertLessThan(routeIgnore, firstAccept)
                let probeRule = try XCTUnwrap(rules(c).first { $0["inbound"] as? String == "probe" && Set($0["auth_user"] as? [String] ?? []) == [tag, "\(tag)/a", "\(tag)/b"] && $0["action"] as? String == "resolve" })
                let expected = rs[0].id == "b" && second.loc.provider == "nord" && !second.imported ? "dns-r-b" : "dns-ovpn-\(tag)"
                XCTAssertEqual(probeRule["server"] as? String, expected)
            }
        }
    }

    func testWireGuardIdentityAndClashes() throws {
        let a = try WgConf.parse(Self.fritz, name: "a")
        let ra = Route(id: "a", wg: a), rb = Route(id: "b", wg: a)
        let setup = Setup(routes: [ra, rb], defaultRoute: "a", apps: ["com.b": "b"])
        func pairs(_ b: WgPeer) -> [String: Link] { ["a": .wg(sv("a"), a), "b": .wg(sv("b"), b)] }
        XCTAssertEqual(try Compiler.shared(setup, pairs(a))["b"], "r-a")
        XCTAssertEqual(try Compiler.shared(setup, ["a": .wg(sv("a"), a)], blocked: ["b"]), ["a": "r-a"])
        XCTAssertThrowsError(try Compiler.shared(setup, ["a": .wg(sv("a"), a)]))
        var variants: [WgPeer] = []
        var p = a; p.mtu = 1200; variants.append(p)
        p = a; p.presharedKey = key; variants.append(p)
        p = a; p.address = ["10.0.0.1/32", "10.0.0.2/32"]; var reversed = p; reversed.address.reverse()
        let two = Setup(routes: [Route(id: "a", wg: p), rb], defaultRoute: "a", apps: ["com.b": "b"])
        XCTAssertEqual(Compiler.clashes(two, ["a": .wg(sv("a"), p), "b": .wg(sv("b"), reversed)]), ["b"])
        p = a; p.keepalive = 0; variants.append(p)
        p = a; p.junk = 5; variants.append(p)
        p = a; p.endpoint = a.endpoint.replacingOccurrences(of: ":51820", with: ":51821"); variants.append(p)
        for b in variants {
            XCTAssertEqual(Compiler.clashes(setup, pairs(b)), ["b"])
            XCTAssertThrowsError(try Compiler.shared(setup, pairs(b))) { XCTAssertEqual($0.localizedDescription, Compiler.clashMessage) }
            XCTAssertNotEqual(Compiler.linkKey(ra, .wg(sv("a"), a)), Compiler.linkKey(rb, .wg(sv("b"), b)))
        }
        var home = setup; home.home.wg = a
        XCTAssertFalse(Compiler.clashes(home, pairs(a)).isEmpty)
    }

    /// Junk packets: the provider page's switch reaches each of that provider's WireGuard endpoints, and only those; an
    /// imported config and the old default have none.
    func testJunkPacketsFollowTheProviderPage() throws {
        func junk(_ setup: Setup) throws -> [Int?] {
            let linked = LinkPicker.ported(setup, links(setup), step: [:])
            return endpoints(try compile(setup, links: linked)).filter { $0["type"] as? String == "wireguard" }.map { $0["junk"] as? Int }
        }
        let base = example
        XCTAssertEqual(try junk(base), [nil, nil, nil])
        var on = base; on.opts["nord"] = ["junk": "on"]
        XCTAssertEqual(try junk(on), [5, 5, 5])
        on.opts["nord"] = ["junk": "off"]
        XCTAssertEqual(try junk(on), [nil, nil, nil])
        // An imported WireGuard config has no provider page: it never gets junk, whatever its stored peer says.
        var mine = try WgConf.parse(Self.fritz, name: "Home box"); mine.junk = 5
        var withOwn = base; withOwn.routes.append(Route(id: "w1", wg: mine, hue: 3)); withOwn.apps["com.c"] = "w1"; withOwn.opts["nord"] = ["junk": "on"]
        XCTAssertEqual(try junk(withOwn), [5, 5, 5, nil])
        XCTAssertEqual(ProviderOption.junkCount, 5)
        XCTAssertNotNil(Providers.get("nord")?.option("junk"))
        XCTAssertNil(Providers.get("nord")?.option("junk").flatMap { $0.accepts("maybe") ? $0 : nil })
        // It is derived from the page's setting at connect time, so it is never written with a saved peer.
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(mine)) as? [String: Any])
        XCTAssertNil(json["junk"])
    }

    /// IVPN's Disguise: a setup with one IVPN route among the example's, its tunnel carrying the V2Ray data its server gave.
    private func disguising(_ on: Bool = true, data: Bool = true) -> (setup: Setup, links: [String: Link]) {
        var s = example
        s.routes.append(Route(id: "iv", loc: Location(provider: "ivpn", countryId: 0, countryCode: "NL", country: "Netherlands"), hue: 3))
        s.apps["com.v"] = "iv"
        if on { s.opts["ivpn"] = ["disguise": "on"] }
        var all = links(s)
        var peer = Nord.peer(sv("iv"), key)
        peer.presharedKey = key
        if data { peer.disguise = Disguise(vmess: Vmess(server: "149.22.83.102", port: 80, uuid: "27de860d-5601-412d-8b71-baa048a94b98"), wgPort: 15351) }
        all["iv"] = .wg(sv("iv"), peer)
        return (s, all)
    }

    /// A disguised tunnel goes through its own V2Ray hop as IVPN's apps send it; the engine and the extension accept it.
    func testDisguisedTunnelGoesThroughV2Ray() throws {
        let (s, all) = disguising()
        let picked = LinkPicker.ported(s, all, step: [:])
        let c = try compile(s, links: picked)
        let iv = try XCTUnwrap(endpoints(c).first { $0["tag"] as? String == "r-iv" })
        XCTAssertEqual(iv["detour"] as? String, "v2-r-iv")
        XCTAssertEqual(iv["mtu"] as? Int, 1280)
        let peer = try XCTUnwrap((iv["peers"] as? [O])?.first)
        XCTAssertEqual(peer["address"] as? String, sv("iv").ip)
        XCTAssertEqual(peer["port"] as? Int, 15351)
        XCTAssertEqual(peer["pre_shared_key"] as? String, key, "the quantum-safe key stays on the WireGuard peer inside the hop")
        // Only that one endpoint has a hop.
        XCTAssertEqual(endpoints(c).filter { $0["detour"] != nil }.count, 1)
        let hops = ((c["outbounds"] as? [O]) ?? []).filter { $0["type"] as? String == "vmess" }
        let hop = try XCTUnwrap(hops.first)
        XCTAssertEqual(hops.count, 1)
        XCTAssertEqual(hop["tag"] as? String, "v2-r-iv")
        XCTAssertEqual(hop["server"] as? String, "149.22.83.102")
        XCTAssertEqual(hop["server_port"] as? Int, 80)
        XCTAssertEqual(hop["uuid"] as? String, "27de860d-5601-412d-8b71-baa048a94b98")
        XCTAssertEqual(hop["security"] as? String, "none")
        XCTAssertEqual(hop["alter_id"] as? Int, 0)
        let transport = try XCTUnwrap(hop["transport"] as? O)
        XCTAssertEqual(transport["type"] as? String, "http")
        XCTAssertEqual(transport["method"] as? String, "GET")
        XCTAssertEqual(transport["path"] as? String, "/")
        XCTAssertEqual(transport["host"] as? [String], ["www.inet-telecom.com"])
        // The hop only ever carries the tunnel: no rule, final route or resolver names it.
        XCTAssertFalse(rules(c).contains { outbound($0) == "v2-r-iv" })
        XCTAssertNotEqual(final(c), "v2-r-iv")
        XCTAssertFalse(dnsServers(c).contains { $0["detour"] as? String == "v2-r-iv" })
        // Without Disguise the same tunnel is plain: no hop, no detour, its own port.
        let (plain, plainLinks) = disguising(false)
        let p = try compile(plain, links: LinkPicker.ported(plain, plainLinks, step: [:]))
        XCTAssertFalse(endpoints(p).contains { $0["detour"] != nil })
        XCTAssertFalse(((p["outbounds"] as? [O]) ?? []).contains { $0["type"] as? String == "vmess" })
        // A hop is part of the tunnel's identity: two routes on one server and key differing in it don't share.
        var other = try XCTUnwrap(picked["iv"])
        if case .wg(let server, var peer, let ports, let entries) = other { peer.vmess?.port = 81; other = .wg(server, peer, ports: ports, entries: entries) }
        let route = try XCTUnwrap(s.route("iv"))
        XCTAssertNotEqual(Compiler.linkKey(route, picked["iv"]!), Compiler.linkKey(route, other))
        // A bad id, port or a local address never reaches the engine (the compiler picks the hop from the server's data again).
        for bad in [Vmess(server: "149.22.83.102", port: 80, uuid: "x"), Vmess(server: "10.0.0.1", port: 80, uuid: "27de860d-5601-412d-8b71-baa048a94b98"),
                    Vmess(server: "149.22.83.102", port: 0, uuid: "27de860d-5601-412d-8b71-baa048a94b98")] {
            var links = picked
            if case .wg(let server, var peer, let ports, let entries) = links["iv"]! { peer.disguise = Disguise(vmess: bad, wgPort: 15351); links["iv"] = .wg(server, peer, ports: ports, entries: entries) }
            XCTAssertThrowsError(try Compiler.compile(Compiler.Input(setup: s, links: links, apps: patterns(s), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil)))
        }
    }

    /// With Disguise on, a provider tunnel without its hop is never compiled (the picker holds such a route back first).
    func testDisguiseOnNeverCompilesAPlainProviderTunnel() throws {
        let (s, all) = disguising(true, data: false)
        XCTAssertThrowsError(try Compiler.compile(Compiler.Input(setup: s, links: all, apps: patterns(s), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil)))
        // Held back as blocked (by the picker), the route has no tunnel and the rest compiles.
        let config = try Compiler.compile(Compiler.Input(setup: s, links: all.filter { $0.key != "iv" }, blocked: ["iv"], apps: patterns(s),
                                                          selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil))
        XCTAssertNoThrow(try ConfigVet.check(config))
        XCTAssertFalse(config.contains("vmess"))
    }

    /// A plain imported route owning a tunnel with the same WireGuard settings never hands it to a Disguise-on IVPN route, in
    /// either order; a disguised tunnel (the hop is part of the key) is its own.
    func testDisguiseOnRouteNeverSharesAPlainImportedTunnel() throws {
        let (s0, all0) = disguising(true, data: false)
        guard case .wg(_, let peer, _, _) = all0["iv"]! else { return XCTFail() }
        let imported = Route(id: "imp", wg: peer)
        for first in [true, false] {
            var s = s0
            s.routes = first ? [imported] + s0.routes : s0.routes + [imported]
            s.apps["com.imp"] = "imp"
            var all = all0
            all["imp"] = .wg(sv("imp"), peer)
            XCTAssertThrowsError(try Compiler.shared(s, all), "imported first: \(first)")
            XCTAssertNoThrow(try Compiler.shared(s, all, blocked: ["iv"]))
        }
        let (s1, all1) = disguising()
        var s = s1
        s.routes.append(imported)
        var all = all1
        if case .wg(_, var plain, _, _) = all1["iv"]! { plain.disguise = nil; plain.vmess = nil; all["imp"] = .wg(sv("imp"), plain) }
        let tags = try Compiler.shared(s, LinkPicker.ported(s, all, step: [:]))
        XCTAssertNotEqual(tags["iv"], tags["imp"])
    }

    func testWireGuardNumericHostIdentity() throws {
        let peer = try WgConf.parse(Self.fritz, name: "a")
        func pair(_ first: String, _ second: String) -> (Setup, [String: Link], WgPeer, WgPeer) {
            var a = peer; a.endpoint = first
            var b = peer; b.endpoint = second
            let setup = Setup(routes: [Route(id: "a", wg: a), Route(id: "b", wg: b)], defaultRoute: "a", apps: ["com.b": "b"])
            return (setup, ["a": .wg(sv("a"), a), "b": .wg(sv("b"), b)], a, b)
        }
        for (first, second) in [("[2001:DB8::1]:51820", "[2001:db8:0:0::1]:51820"),
                                ("192.0.2.1:51820", "192.0.2.1:51820"),
                                ("VPN.Example:51820", "vpn.example:51820")] {
            let (s, links, a, b) = pair(first, second)
            XCTAssertEqual(try Compiler.shared(s, links)["b"], "r-a")
            XCTAssertTrue(Compiler.clashes(s, links).isEmpty)
            var changed = b; changed.mtu = 1200
            XCTAssertEqual(Compiler.clashes(s, ["a": .wg(sv("a"), a), "b": .wg(sv("b"), changed)]), ["b"])
            var home = s; home.home.wg = a
            XCTAssertEqual(Compiler.clashes(home, ["b": .wg(sv("b"), b)]), ["b"])
        }
        for (first, second) in [("[2001:db8::1]:51820", "[2001:db8::2]:51820"),
                                ("192.0.2.1:51820", "192.0.2.2:51820"),
                                ("192.000.002.001:51820", "192.0.2.1:51820")] {
            let (s, links, _, _) = pair(first, second)
            XCTAssertEqual(try Compiler.shared(s, links)["b"], "r-b")
            XCTAssertTrue(Compiler.clashes(s, links).isEmpty)
        }
    }

    func testKeepaliveAndOldPeerDecoding() throws {
        for (value, expected) in [("0", 0), ("off", 0), ("25", 25), ("15", 15)] {
            let p = try WgConf.parse(Self.fritz.replacingOccurrences(of: "PersistentKeepalive = 25", with: "PersistentKeepalive = \(value)"), name: "x")
            XCTAssertEqual(p.keepalive, expected)
            let c = try compile(Setup(home: Home(wg: p)))
            let homeEndpoint = try XCTUnwrap(endpoints(c).first { $0["tag"] as? String == "home-wg" })
            let peer = try XCTUnwrap((homeEndpoint["peers"] as? [O])?.first)
            XCTAssertEqual(peer["persistent_keepalive_interval"] as? Int, expected == 0 ? nil : expected)
        }
        let old = try WgConf.parse(Self.fritz.replacingOccurrences(of: "PersistentKeepalive = 25", with: ""), name: "x")
        XCTAssertNil(old.keepalive)
        var json = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(old)) as? O)
        json.removeValue(forKey: "keepalive")
        let decoded = try JSONDecoder().decode(WgPeer.self, from: JSONSerialization.data(withJSONObject: json))
        XCTAssertNil(decoded.keepalive)
        let setup = Setup(routes: [Route(id: "a", wg: old)], defaultRoute: "a", home: Home(wg: old), servers: [OwnServer(id: "own", wg: old)])
        var oldJSON = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(setup)) as? O)
        var oldHome = try XCTUnwrap(oldJSON["home"] as? O)
        oldHome.removeValue(forKey: "tsSuffixConfirmed")
        oldJSON["home"] = oldHome
        let oldSetup = try JSONDecoder().decode(Setup.self, from: JSONSerialization.data(withJSONObject: oldJSON))
        XCTAssertFalse(oldSetup.home.tsSuffixConfirmed)
        XCTAssertNil(oldSetup.routes.first?.wg?.keepalive)
        XCTAssertNil(oldSetup.home.wg?.keepalive)
        XCTAssertNil(oldSetup.servers.first?.wg?.keepalive)
        let oldLink = Link.wg(sv("a"), old)
        let decodedLink = try JSONDecoder().decode(Link.self, from: JSONEncoder().encode(oldLink))
        if case .wg(_, let peer, _, _) = decodedLink { XCTAssertNil(peer.keepalive) } else { XCTFail("missing peer") }
        XCTAssertThrowsError(try WgConf.parse(Self.fritz.replacingOccurrences(of: "PersistentKeepalive = 25", with: "PersistentKeepalive = bad"), name: "x"))
    }

    func testStrictImportsAndCanonicalHomeRanges() throws {
        XCTAssertNoThrow(try WgConf.parse("\u{FEFF}" + Self.fritz, name: "x"))
        for bad in ["010.0.0.0/8", "300.0.0.0/8", "10.0.0.1/33", "garbage::/64", "::/129"] {
            let input = Self.fritz.replacingOccurrences(of: "192.168.178.0/24, 0.0.0.0/0, ::/0", with: "0.0.0.0/0, \(bad)")
            XCTAssertThrowsError(try WgConf.parse(input, name: "x")) { XCTAssertTrue($0.localizedDescription.contains("Invalid AllowedIPs range")) }
        }
        XCTAssertEqual(Compiler.canonical("192.168.1.0/16"), "192.168.0.0/16")
        XCTAssertEqual(Compiler.canonical("10.1.2.3/0"), "0.0.0.0/0")
        XCTAssertEqual(Compiler.canonical("10.1.2.3/32"), "10.1.2.3/32")
        for bad in ["010.0.0.0/8", "1.2.3", "1.2.3.4/", "1.2.3.4/33", "1.2.3.4/1/2"] { XCTAssertNil(Compiler.canonical(bad)) }
        var p = try WgConf.parse(Self.fritz, name: "x"); p.allowedIps = ["192.168.1.0/16"]
        XCTAssertEqual(Compiler.homeCidrs(p), ["192.168.0.0/16"])
        let c = try compile(Setup(home: Home(tailscale: true, subnets: ["192.168.1.0/16"])))
        XCTAssertTrue(strings(tun(c)["route_address"]).contains("192.168.0.0/16"))
        XCTAssertFalse(strings(tun(c)["route_exclude_address"]).contains("192.168.0.0/16"))
    }

    // MARK: WireGuard keys

    private func keyError(_ edit: (inout WgPeer) -> Void) -> String? {
        let s = Setup(routes: [Route(id: "a", loc: Location(countryId: 1, countryCode: "NL", country: "Netherlands"))], defaultRoute: "a")
        var peer = Nord.peer(sv("a"), key)
        edit(&peer)
        do { _ = try compile(s, links: ["a": .wg(sv("a"), peer)]) } catch { return error.localizedDescription }
        XCTFail("expected a rejection")
        return nil
    }

    func testMalformedWireGuardKeysAreRejectedWithoutQuotingThem() {
        let secret = "this-is-not-a-key-but-looks-like-one-0123456789"
        let msg = keyError { $0.privateKey = secret }
        XCTAssertEqual(msg, "Invalid WireGuard key for Netherlands")
        XCTAssertFalse(msg?.contains(secret) ?? true)
        _ = keyError { $0.publicKey = "AAAA" }
        _ = keyError { $0.presharedKey = "c2hvcnQ=" }
        _ = keyError { $0.privateKey = "" }
    }

    // MARK: OpenVPN DNS

    private func ovpnSetup(_ prefs: Prefs = Prefs()) throws -> Setup { Setup(routes: [try ovpnRoute("x", "u")], defaultRoute: "x", prefs: prefs) }

    func testProtectionPresetsOnOpenVpnAndNamedBoot() throws {
        for preset in FilterServer.presets {
            var s = try ovpnSetup()
            s.prefs.filter = Filter(id: preset.id, value: preset.id == "nextdns" ? "abc123" : "", routes: true)
            let c = try compile(s, links: ["x": .ovpn(sv("x"), s.routes[0].ovpn!)])
            XCTAssertEqual(dnsServer(c, "dns-r-x")?["type"] as? String, "https")
            XCTAssertEqual(dnsServer(c, "dns-r-x")?["detour"] as? String, "r-x")
        }
        var s = try ovpnSetup()
        s.prefs.filter = Filter(id: "own", value: "tls://dns.example.org", routes: true)
        let c = try compile(s, links: ["x": .ovpn(sv("x"), s.routes[0].ovpn!)])
        XCTAssertEqual(dnsServer(c, "boot-r-x")?["type"] as? String, "openvpn")
        XCTAssertEqual(dnsServer(c, "dns-r-x")?["domain_resolver"] as? String, "boot-r-x")
        XCTAssertNil(endpoints(c)[0]["route_no_pull"])
        var two = s
        var copy = s.routes[0]; copy.id = "y"; two.routes.append(copy); two.apps["com.y"] = "y"
        let shared = try compile(two, links: ["x": .ovpn(sv("x"), s.routes[0].ovpn!), "y": .ovpn(sv("x"), s.routes[0].ovpn!)])
        XCTAssertEqual(dnsServers(shared).filter { $0["type"] as? String == "openvpn" }.count, 1)
        XCTAssertEqual(dnsServers(shared).filter { $0["type"] as? String == "tls" }.count, 1)
    }

    func testOpenVpnServerResolverUsesEachRemoteAndRespectsIPv4OnlyProtocols() throws {
        func endpoint(_ remotes: String) throws -> O {
            var s = try ovpnSetup()
            var profile = try XCTUnwrap(s.routes[0].ovpn)
            profile.config = profile.config.replacingOccurrences(of: #"(?m)^remote .*"#, with: remotes, options: .regularExpression)
                .replacingOccurrences(of: #"(?m)^fragment .*"#, with: "", options: .regularExpression)
            s.routes[0].ovpn = profile
            return try XCTUnwrap(endpoints(try compile(s, links: ["x": .ovpn(sv("x"), profile)])).first)
        }
        let resolver = ["server": "local", "strategy": "prefer_ipv4"]
        let mixed = try endpoint("remote 192.0.2.1 1194 udp\nremote vpn.example.org 1194 tcp")
        XCTAssertEqual(mixed["domain_resolver"] as? [String: String], resolver)
        XCTAssertTrue(try XCTUnwrap(mixed["servers"] as? [O]).allSatisfy { $0["domain_resolver"] == nil })
        XCTAssertEqual(try endpoint("remote vpn.example.org 1194 udp")["domain_resolver"] as? [String: String], resolver)
        for remote in ["192.0.2.1 1194 udp", "2001:db8::1 1194 udp6", "vpn.example.org 1194 udp4", "vpn.example.org 1194 tcp4"] {
            XCTAssertNil(try endpoint("remote " + remote)["domain_resolver"], remote)
        }
    }

    func testOpenVpnRoutesUseThePushedDnsButIgnorePushedRoutes() throws {
        let s = try ovpnSetup()
        let c = try compile(s, links: ["x": .ovpn(sv("x"), s.routes[0].ovpn!)])
        let dns = try XCTUnwrap(dnsServer(c, "dns-ovpn-r-x"))
        XCTAssertEqual(dns["type"] as? String, "openvpn")
        XCTAssertEqual(dns["endpoint"] as? String, "r-x")
        let ep = endpoints(c)[0]
        XCTAssertNil(ep["route_no_pull"])
        let ignored = ((ep["pull_filters"] as? [O]) ?? []).filter { $0["action"] as? String == "ignore" }.compactMap { $0["text"] as? String }
        XCTAssertTrue(Set(["route ", "route-ipv6 ", "redirect-gateway"]).isSubset(of: ignored))
        XCTAssertFalse(ignored.contains { $0.hasPrefix("dhcp-option") || $0.hasPrefix("dns") })
    }

    func testCustomDnsKeepsOpenVpnOnItsOwnResolverAndNoPull() throws {
        let s = try ovpnSetup(Prefs(customDns: ["1.1.1.1"]))
        let c = try compile(s, links: ["x": .ovpn(sv("x"), s.routes[0].ovpn!)])
        XCTAssertEqual(dnsServer(c, "dns-r-x")?["type"] as? String, "udp")
        XCTAssertEqual(endpoints(c)[0]["route_no_pull"] as? Bool, true)
    }

    func testOpenVpnUsesTheProfileDnsAsItsFallback() throws {
        func config(_ lines: String, _ prefs: Prefs = Prefs()) throws -> O {
            var s = try ovpnSetup(prefs)
            let r = s.routes[0]
            var p = try XCTUnwrap(r.ovpn)
            p.config += "\n" + lines
            s.routes[0].ovpn = p
            return try compile(s, links: [r.id: .ovpn(sv(r.id), p)])
        }
        let dhcp = "dhcp-option DNS 10.8.0.1"
        let plain = try config(dhcp)
        XCTAssertEqual(dnsServer(plain, "dns-ovpn-r-x")?["fallback_server"] as? String, "10.8.0.1")
        XCTAssertNil(endpoints(plain)[0]["route_no_pull"])
        let numbered = "\(dhcp)\ndns server 2 address 10.8.0.2\ndns server 1 address fd00::1 10.8.0.3"
        func fallback(_ option: String) throws -> String? {
            let c = try config("\(numbered)\ndns server 1 \(option)")
            return dnsServer(c, "dns-ovpn-r-x")?["fallback_server"] as? String
        }
        for mode in ["no", "optional", "NO"] { XCTAssertEqual(try fallback("dnssec \(mode)"), "10.8.0.3") }
        for option in ["dnssec yes", "transport DoT", "resolve-domains corp.example"] { XCTAssertEqual(try fallback(option), "10.8.0.2") }
        let named = try config("\(numbered)\nroute-nopull", Prefs(filter: Filter(id: "own", value: "tls://dns.internal.example", routes: true)))
        XCTAssertEqual(dnsServer(named, "boot-r-x")?["fallback_server"] as? String, "10.8.0.3")
        XCTAssertEqual(endpoints(named)[0]["route_no_pull"] as? Bool, true)
        XCTAssertEqual(dnsServer(named, "dns-r-x")?["type"] as? String, "tls")
        let nopull = try config("\(numbered)\nroute-nopull")
        XCTAssertEqual(endpoints(nopull)[0]["route_no_pull"] as? Bool, true)
        XCTAssertEqual(dnsServer(nopull, "dns-ovpn-r-x")?["fallback_server"] as? String, "10.8.0.3")
        let chosen = try config(dhcp, Prefs(filter: Filter(id: "own", value: "1.1.1.1", routes: true)))
        XCTAssertEqual(dnsServer(chosen, "dns-r-x")?["server"] as? String, "1.1.1.1")
    }

    // MARK: Tailnet DNS

    func testTailnetSuffixIsRoutedToTailscaleDns() throws {
        func suffixes(_ suffix: String?) throws -> [String] {
            let c = try compile(example, tsSuffix: suffix)
            return dnsRules(c).filter { $0["server"] as? String == "dns-tailnet" }.flatMap { strings($0["domain_suffix"]) }.filter { !$0.hasSuffix("arpa") }
        }
        // All of ts.net while the tailnet's own domain isn't known; once it is, that first and the rest of ts.net last.
        XCTAssertEqual(try suffixes(nil), ["ts.net"])
        XCTAssertEqual(try suffixes("Tail1234.ts.net."), ["tail1234.ts.net", "ts.net"])
        XCTAssertEqual(try suffixes("corp.example"), ["corp.example", "ts.net"])
        XCTAssertEqual(try suffixes("bad\" domain"), ["ts.net"])
        XCTAssertNil(Compiler.tsSuffix("ts.net"))
        XCTAssertEqual(Compiler.tsSuffix(" Tail1234.ts.net. "), "tail1234.ts.net")
    }

    func testHeadscaleDoesNotRouteAllTsNetNames() throws {
        var s = example
        s.home.tsControlUrl = "https://hs.example.com"
        func suffixes(_ suffix: String?) throws -> [String] {
            let rules = dnsRules(try compile(s, tsSuffix: suffix)).filter { $0["server"] as? String == "dns-tailnet" }
            return rules.flatMap { strings($0["domain_suffix"]) }
        }
        XCTAssertFalse(try suffixes(nil).contains("ts.net"))
        XCTAssertTrue(try suffixes("corp.example").contains("corp.example"))
        XCTAssertFalse(try suffixes("corp.example").contains("ts.net"))
    }

    func testHeadscaleSuffixNeedsConsentEvenUnderTsNet() {
        var home = Home(tailscale: true, tsControlUrl: "https://hs.example.com", tsSuffix: "tail1.ts.net")
        XCTAssertNil(Compiler.trustedStoredSuffix(home))
        home.tsSuffixConfirmed = true
        XCTAssertEqual(Compiler.trustedStoredSuffix(home), "tail1.ts.net")
        home.tsSuffixConfirmed = false; home.tsControlUrl = nil
        XCTAssertEqual(Compiler.trustedStoredSuffix(home), "tail1.ts.net")
        let offered = Store.tsSuffix(reported: "tail1.ts.net", accepted: nil, official: false)
        XCTAssertNil(offered.accepted)
        XCTAssertEqual(offered.offered, "tail1.ts.net")
        XCTAssertEqual(Store.tsSuffix(reported: "tail1.ts.net", accepted: "tail1.ts.net", official: false).accepted, "tail1.ts.net")
        XCTAssertNotNil(Store.tsSuffix(removing: "tail1.ts.net", accepted: "tail1.ts.net", official: false))
    }

    func testProbeResolverMap() throws {
        let input = Compiler.Input(setup: example, links: links(example), apps: patterns(example), selfPattern: pat("unbraid"), tsSuffix: nil, probe: nil)
        let map = try Compiler.probeDNS(input)
        XCTAssertEqual(map["r-nl"], "dns-r-nl")
        XCTAssertEqual(map["direct"], "local")
    }

    func testTailscaleExitNodeTakesAnIpAndKeepsItsName() throws {
        var s = example
        s.home = Home()
        s.routes.append(Route(id: "ts", tsExit: "100.101.102.103", tsName: "nas", hue: 4))
        s.apps["com.n"] = "ts"
        XCTAssertEqual(exitNodeEndpoint(try compile(s))?["exit_node"] as? String, "100.101.102.103")
        XCTAssertEqual(s.route("ts")?.name, "nas")
    }

    // MARK: - macOS specific

    func testSameInputGivesTheSameConfig() throws {
        XCTAssertEqual(try raw(example), try raw(example))
    }

    func testAppsAreMatchedByProcessPathNotPackageName() throws {
        let text = try raw(example)
        XCTAssertFalse(text.contains("package_name"))
        XCTAssertFalse(text.contains("exclude_package"))
        XCTAssertNil(tun(try compile(example))["exclude_package"])
        XCTAssertEqual(tun(try compile(example))["address"] as? [String], ["172.19.0.1/30", "fdfe:dcba:9876::1/126"])
    }

    func testDirectAppsGetARuleToTheDirectOutbound() throws {
        let c = try compile(example)
        let rs = rules(c)
        let wanted = [pat("com.x"), pat("com.y")]
        let at = try XCTUnwrap(rs.firstIndex { paths($0) == wanted && outbound($0) == "direct" })
        // Resolved locally first, then the LAN and home rules (which beat the app's own), then the rule to `direct`;
        // no VPN tunnel or DNS server exists for Direct.
        let resolve = try XCTUnwrap(rs.firstIndex { paths($0) == wanted && action($0) == "resolve" })
        XCTAssertEqual(rs[resolve]["server"] as? String, "local")
        XCTAssertEqual(outbound(rs[resolve + 2]), "home-ts")
        XCTAssertEqual(rs[resolve + 3]["ip_cidr"] != nil, true)
        XCTAssertEqual(at, resolve + 4)
        XCTAssertNil(dnsServer(c, "dns-r-direct"))
        XCTAssertFalse(endpointTags(c).contains("r-direct"))
        XCTAssertEqual(dnsRules(c).first { paths($0) == wanted }?["server"] as? String, "local")
    }

    func testDirectAppsKeepTheirRuleWhenTheDefaultIsAVpn() throws {
        var s = example
        s.apps = ["com.x": DIRECT]
        let c = try compile(s)
        XCTAssertTrue(routes(c, to: "direct", for: "com.x"))
        XCTAssertEqual(endpointTags(c), ["r-nl", "home-ts"])
    }

    func testBlockedAppsAreRejectedBeforeTheNetworkRules() throws {
        var s = example
        s.apps["com.z"] = BLOCK
        s.apps["com.w"] = BLOCK
        let c = try compile(s)
        let rs = rules(c)
        let wanted = [pat("com.w"), pat("com.z")]
        let reject = try XCTUnwrap(rs.firstIndex { paths($0) == wanted })
        XCTAssertEqual(action(rs[reject]), "reject")
        XCTAssertNil(rs[reject]["outbound"])
        XCTAssertLessThan(reject, try XCTUnwrap(rs.firstIndex { outbound($0) == "home-ts" }))
        XCTAssertLessThan(reject, try XCTUnwrap(rs.firstIndex { outbound($0) == "direct" && $0["ip_cidr"] != nil }))
        XCTAssertLessThan(reject, try XCTUnwrap(firstAppRule(rs.filter { action($0) != "reject" })))
        // Blocked apps get no tunnel, no resolver and no second rule.
        XCTAssertEqual(rs.filter { paths($0) == wanted }.count, 1)
        XCTAssertEqual(rs.filter { $0["server"] as? String == "dns-r-block" }.count, 0)
        XCTAssertNil(dnsServer(c, "dns-r-block"))
        // Their only DNS rule is the refusal, first after what comes in through a tunnel.
        XCTAssertNotNil(dnsRules(c)[0]["inbound"])
        XCTAssertEqual(dnsRules(c).indices.filter { paths(dnsRules(c)[$0]) == wanted }, [1])
        XCTAssertEqual(endpointTags(c), ["r-nl", "r-us", "r-it", "home-ts"])
    }

    /// The far side of a tunnel (a provider's server, the home server, a tailnet peer) can open connections and send
    /// lookups into it: they are refused before anything else, from every endpoint the config has and nothing else.
    func testNothingThatComesInThroughATunnelGoesAnywhere() throws {
        func refusals(_ c: O) -> (route: [String]?, dns: [String]?) {
            let r = rules(c).first { $0["inbound"] != nil }, d = dnsRules(c).first { $0["inbound"] != nil }
            return (r?["inbound"] as? [String], d?["inbound"] as? [String])
        }
        var s = example
        s.apps["com.z"] = BLOCK
        s.prefs.killLevel = .home
        let c = try compile(s, probe: (port: 40123, password: "p"))
        let tags = ["home-ts", "r-it", "r-nl", "r-us"]
        XCTAssertEqual(Set(endpointTags(c)), Set(tags))
        // First of all, and nothing but the refusal.
        XCTAssertEqual(rules(c)[0] as NSDictionary, ["inbound": tags, "action": "reject"] as NSDictionary)
        XCTAssertEqual(dnsRules(c)[0] as NSDictionary, ["inbound": tags, "action": "predefined", "rcode": "REFUSED"] as NSDictionary)
        XCTAssertEqual(rules(c).filter { $0["inbound"] as? [String] == tags }.count, 1)
        XCTAssertEqual(lookup(c, "A", "example.com", from: nil, via: "home-ts"), "REFUSED")
        XCTAssertEqual(lookup(c, "TXT", "nas.tail123.ts.net", from: nil, via: "r-nl"), "REFUSED")
        // The tun and the app's own test proxy are untouched.
        XCTAssertEqual(lookup(c, "A", "example.com", from: mDNSResponder), "fake")
        XCTAssertTrue(rules(c).contains { $0["inbound"] as? String == Compiler.probeTag })
        // Every kind of endpoint, each tunnel once; never an outbound (Shadowsocks only connects out) or `direct`.
        let ssUser = Data("chacha20-ietf-poly1305:secret".utf8).base64EncodedString()
        let ssRoute = Route(id: "s1", ss: try Manual.parseSs("ss://\(ssUser)@ss.example.net:8388#Mine"), hue: 4)
        let ssOnly = Setup(routes: [ssRoute], defaultRoute: "s1", apps: ["com.a": DIRECT])
        XCTAssertNil(refusals(try compile(ssOnly)).route)
        XCTAssertNil(refusals(try compile(ssOnly)).dns)
        var mixed = example
        mixed.home = Home(subnets: ["10.42.0.0/16"], wg: try WgConf.parse(Self.fritz, name: "Home"))
        mixed.routes.append(ssRoute); mixed.apps["com.s"] = "s1"
        mixed.routes.append(Route(id: "ts", tsExit: "100.101.102.103", hue: 5)); mixed.apps["com.n"] = "ts"
        XCTAssertEqual(refusals(try compile(mixed)).route, ["home-ts", "home-wg", "r-it", "r-nl", "r-us"])
        XCTAssertEqual(refusals(try compile(mixed)).dns, ["home-ts", "home-wg", "r-it", "r-nl", "r-us"])
        let ovpn = try Manual.parseOvpn(Fixture.text("ovpn/nord-double.udp.ovpn"), name: "dv", username: "u", password: "p")
        let openvpn = Setup(routes: [nl()], defaultRoute: "nl")
        XCTAssertEqual(refusals(try compile(openvpn, links: ["nl": .ovpn(sv("nl"), ovpn)])).route, ["r-nl"])
        // Two routes on one tunnel name it once.
        var shared = Setup(routes: [nl(), Route(id: "nl2", loc: nl().loc)], defaultRoute: "nl", apps: ["com.a": "nl2"])
        let link = Link.wg(sv("nl"), Nord.peer(sv("nl"), key))
        XCTAssertEqual(refusals(try compile(shared, links: ["nl": link, "nl2": link])).route, ["r-nl"])
        // Nothing to come in through: no rule.
        shared.routes = []; shared.defaultRoute = DIRECT; shared.apps = [:]
        XCTAssertNil(refusals(try compile(shared, links: [:])).route)
        XCTAssertNil(refusals(try compile(shared, links: [:])).dns)
    }

    /// A connection with no program to match is refused while an app is blocked (by default), after the LAN, home and
    /// tailnet rules and unbraid's own, before each app's route is chosen; never ping, which has its own rule.
    func testConnectionsWithoutAnOwnerAreRefusedWhileAnAppIsBlocked() throws {
        func ownerless(_ c: O) -> [Int] { rules(c).indices.filter { rules(c)[$0]["type"] as? String == "logical" } }
        var s = example
        s.apps["com.z"] = BLOCK
        s.prefs.killLevel = .internet
        var c = try compile(s)
        let at = try XCTUnwrap(ownerless(c).first)
        XCTAssertEqual(ownerless(c).count, 1)
        let rule = rules(c)[at]
        XCTAssertEqual(rule["mode"] as? String, "and")
        XCTAssertEqual(action(rule), "reject")
        let parts = try XCTUnwrap(rule["rules"] as? [O])
        XCTAssertEqual(parts.count, 2)
        XCTAssertEqual(strings(parts[0]["network"]), ["tcp", "udp"])
        XCTAssertNil(parts[0]["invert"])
        XCTAssertEqual(strings(parts[1]["process_path_regex"]), ["."])
        XCTAssertEqual(parts[1]["invert"] as? Bool, true)
        XCTAssertNil(parts[0]["action"] ?? parts[1]["action"])
        let rs = rules(c)
        XCTAssertGreaterThan(at, try XCTUnwrap(rs.firstIndex { paths($0) == [Compiler.pattern(forPath: selfApp)] }))
        // Right after the home (tailnet) and LAN rules.
        XCTAssertEqual(outbound(rs[at - 2]), "home-ts")
        XCTAssertEqual(outbound(rs[at - 1]), "direct")
        XCTAssertNotNil(rs[at - 1]["ip_cidr"])
        XCTAssertLessThan(at, try XCTUnwrap(rs.firstIndex { paths($0) != nil && action($0) == "resolve" }))
        // Blocked apps are refused earlier still, by their own rule.
        XCTAssertLessThan(try XCTUnwrap(rs.firstIndex { paths($0) == [pat("com.z")] && action($0) == "reject" }), at)
        // Nothing blocked: with apps kept off the VPN default (here on Direct and other exits) it is refused before the
        // default's way out; a Direct default with apps on a VPN refuses it as above.
        s.apps["com.z"] = nil
        XCTAssertEqual(ownerless(try compile(s)).count, 1)
        var split = s
        split.defaultRoute = DIRECT
        XCTAssertEqual(ownerless(try compile(split)).count, 1)
        XCTAssertEqual(ownerless(try parse(try raw(split, ownerless: .refusedWhileSplit))).count, 1)
        // A VPN default with every app on it carries them.
        var onDefault = s
        onDefault.apps = ["com.a": "nl"]
        XCTAssertTrue(ownerless(try parse(try raw(onDefault, ownerless: .refusedWhileSplit))).isEmpty)
        // And never while following the default.
        s.apps["com.z"] = BLOCK
        XCTAssertTrue(ownerless(try parse(try raw(s, ownerless: .followsDefault))).isEmpty)
        // A pause (nothing but blocks) refuses them too.
        var paused = Setup(routes: [], defaultRoute: DIRECT, apps: ["com.z": BLOCK])
        paused.prefs.killLevel = .internet
        c = try compile(paused, links: [:])
        XCTAssertEqual(ownerless(c).count, 1)
    }

    /// With a VPN default, a connection with no program to match may belong to an app kept off it (Direct, filtered
    /// Direct, another exit): refused right before the default's way out, after everything that decides by destination
    /// or program. Ping still follows the default.
    func testOwnerlessConnectionsAreRefusedBeforeAVpnDefaultWhileAnAppIsKeptOffIt() throws {
        func refusals(_ c: O) -> [Int] { rules(c).indices.filter { rules(c)[$0]["type"] as? String == "logical" && action(rules(c)[$0]) == "reject" } }
        func defaultResolve(_ c: O) -> Int? {
            rules(c).firstIndex { action($0) == "resolve" && $0["server"] as? String == "dns-r-nl" && paths($0) == nil && names($0) == nil && $0["inbound"] == nil }
        }
        func refusedBeforeDefault(_ s: Setup, remembered: Set<String> = [], ownerless: Compiler.Ownerless = .refusedWhileSplit, links: [String: Link]? = nil) throws -> Bool {
            let c = try parse(try raw(s, links: links, remembered: remembered, ownerless: ownerless))
            guard let at = refusals(c).last, let resolve = defaultResolve(c) else { return false }
            return at == resolve - 1
        }
        var s = example
        s.home = Home()
        s.prefs.lan = true
        s.apps = ["com.x": DIRECT]
        let c = try compile(s)
        XCTAssertEqual(refusals(c).count, 1)
        let at = try XCTUnwrap(refusals(c).first), rs = rules(c)
        XCTAssertEqual(at, try XCTUnwrap(defaultResolve(c)) - 1)
        let parts = try XCTUnwrap(rs[at]["rules"] as? [O])
        XCTAssertEqual(strings(parts[0]["network"]), ["tcp", "udp"])
        XCTAssertEqual(strings(parts[1]["process_path_regex"]), ["."])
        XCTAssertEqual(parts[1]["invert"] as? Bool, true)
        // After DNS, unbraid itself, the LAN and the Direct app's own rule.
        XCTAssertLessThan(try XCTUnwrap(rs.firstIndex { $0["protocol"] as? String == "dns" }), at)
        XCTAssertLessThan(try XCTUnwrap(rs.firstIndex { paths($0) == [Compiler.pattern(forPath: selfApp)] }), at)
        XCTAssertLessThan(try XCTUnwrap(rs.firstIndex { outbound($0) == "direct" && $0["ip_cidr"] != nil }), at)
        XCTAssertLessThan(try XCTUnwrap(rs.firstIndex { paths($0) == [pat("com.x")] && outbound($0) == "direct" }), at)
        // Ping follows the default.
        XCTAssertFalse(rs.contains { $0["network"] as? String == "icmp" })
        // Filtered Direct, and an app on another exit.
        var filtered = s
        filtered.prefs.filter = Filter(id: "quad9", directApps: true)
        XCTAssertTrue(try refusedBeforeDefault(filtered))
        var exit = s
        exit.apps = ["com.a": "us"]
        XCTAssertTrue(try refusedBeforeDefault(exit))
        // Every app here on the default, one on a route sharing the default's tunnel, or the one elsewhere only remembered:
        // the default carries them, and only under the split policy.
        var same = s
        same.apps = ["com.a": "nl"]
        XCTAssertTrue(refusals(try compile(same)).isEmpty)
        var shared = s
        shared.routes.append(Route(id: "nl2", loc: nl().loc))
        shared.apps = ["com.a": "nl2"]
        let link = Link.wg(sv("nl"), Nord.peer(sv("nl"), key))
        XCTAssertTrue(refusals(try parse(try raw(shared, links: ["nl": link, "nl2": link]))).isEmpty)
        XCTAssertTrue(refusals(try parse(try raw(s, remembered: ["com.x"]))).isEmpty)
        XCTAssertTrue(refusals(try parse(try raw(s, ownerless: .refusedWhileBlocking))).isEmpty)
        XCTAssertTrue(refusals(try parse(try raw(s, ownerless: .followsDefault))).isEmpty)
        // A website's rule comes first: an ownerless connection to a Direct or routed website keeps the website's way.
        var sites = s
        sites.sites = ["bank.example": DIRECT, "work.example": "us"]
        let w = try compile(sites), wat = try XCTUnwrap(refusals(w).first)
        XCTAssertLessThan(try XCTUnwrap(rules(w).firstIndex { names($0) == ["bank.example"] && outbound($0) == "direct" }), wat)
        XCTAssertLessThan(try XCTUnwrap(rules(w).firstIndex { names($0) == ["work.example"] && outbound($0) == "r-us" }), wat)
        // A blocked app keeps the one early refusal it had.
        var blocked = s
        blocked.apps["com.z"] = BLOCK
        let b = try compile(blocked)
        XCTAssertEqual(refusals(b).count, 1)
        XCTAssertLessThan(try XCTUnwrap(refusals(b).first), try XCTUnwrap(rules(b).firstIndex { paths($0) != nil && action($0) == "resolve" }))
        // A Tailscale exit default waiting for its sign-in: the refusal comes before the default's sign-in exception.
        var ts = s
        ts.home = Home(tailscale: true)
        ts.routes.append(Route(id: "ts", tsExit: "nas", hue: 4)); ts.defaultRoute = "ts"
        let t = try compile(ts, login: true), tat = try XCTUnwrap(refusals(t).last)
        XCTAssertGreaterThan(try XCTUnwrap(rules(t).firstIndex { strings($0["domain_suffix"]).contains("tailscale.com") && paths($0) == nil }), tat)
    }

    func testBootProxyOverrideCannotGrantPingTheLiveSetupDidNotNeed() throws {
        var s = proxied()
        s.defaultRoute = DIRECT
        s.apps = ["com.p": "us", "com.c": "p1"]
        s.routes[3].socks5?.proxyApp = "com.p"
        s.prefs.directPing = true
        var live = Compiler.Input(setup: s, links: links(s), apps: patterns(s), remembered: ["com.c"],
            selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil, probe: nil)
        live.links["p1"] = LinkPicker.imported(s.routes[3])
        live.socks5 = [Self.proxyItem: Self.proxyPassword]
        XCTAssertEqual(Compiler.gated(live).setup.apps["com.p"], DIRECT)
        let boot = try XCTUnwrap(Compiler.unattended(live))
        XCTAssertEqual(Compiler.gated(boot).setup.apps["com.p"], "us")
        XCTAssertTrue(try Compiler.PingPermission(live).allows(nil))
        XCTAssertTrue(try Compiler.PingPermission(boot).allows(nil))
        let bootWalk = try EngineWalk(Compiler.compile(boot))
        XCTAssertEqual(bootWalk.connect(nil, name: nil, ip: EngineWalk.publicAddress, network: "icmp"), "reject")
    }

    func testLockedRecoveryNeverNeedsPingConsent() throws {
        var s = example
        s.defaultRoute = DIRECT
        s.prefs.directPing = true
        let live = Compiler.Input(setup: s, links: links(s), apps: patterns(s),
            selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil, probe: nil)
        let denied = Compiler.denyAllInput(live)
        XCTAssertFalse(denied.setup.prefs.directPing)
        let permission = try Compiler.PingPermission(live)
        XCTAssertTrue(permission.allows(s))
        XCTAssertFalse(permission.allows(nil))
        var off = s
        off.prefs.directPing = false
        XCTAssertFalse(permission.allows(off))
        // Same start after stopping, or acknowledgement after a swap: repair, never abandon it.
        for changed in [nil, off] {
            XCTAssertThrowsError(try permission.check(changed, ownsChange: true)) { XCTAssertTrue($0 is Fail) }
            XCTAssertThrowsError(try permission.check(changed, ownsChange: false)) { XCTAssertTrue($0 is CancellationError) }
        }
        XCTAssertNoThrow(try permission.check(s, ownsChange: true))
        XCTAssertNoThrow(try Compiler.PingPermission(denied).check(nil, ownsChange: true))
        XCTAssertTrue(try Compiler.PingPermission(denied).allows(nil))
        var held = live
        held.holdDirectPing = true
        XCTAssertTrue(try Compiler.PingPermission(held).allows(nil))
        let provisional = try EngineWalk(Compiler.compile(held))
        XCTAssertEqual(provisional.connect(nil, name: nil, ip: EngineWalk.publicAddress, network: "icmp"), "reject")
        held = live
        held.blocked = ["us"]
        XCTAssertTrue(try Compiler.PingPermission(held).allows(nil))
        held = live
        held.setup.defaultRoute = "nl"
        XCTAssertTrue(try Compiler.PingPermission(held).allows(nil))
        XCTAssertTrue(live.setup.prefs.directPing)
        let walk = try EngineWalk(Compiler.denyAll(live))
        XCTAssertEqual(walk.connect(nil, name: nil, ip: EngineWalk.publicAddress, network: "icmp"), "reject")
        let fallback = try EngineWalk(Compiler.staleFallback(s, selfPattern: live.selfPattern, apps: live.apps))
        XCTAssertEqual(fallback.connect(nil, name: nil, ip: EngineWalk.publicAddress, network: "icmp"), "reject")
    }

    func testDirectPingKeepsOldPreferenceKeysUntilEnabled() throws {
        var p = Prefs()
        p.threatProtection = false
        p.lan = false
        p.stats = true
        p.killLevel = .home
        p.alwaysOn = true
        p.testAllRoutes.toggle()
        p.customDns = ["192.0.2.1"]
        p.filter = Filter(id: "own", value: "192.0.2.1", routes: true)
        for enabled in [false, true] {
            p.directPing = enabled
            let data = try JSONEncoder().encode(p)
            let fields = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
            XCTAssertEqual(fields["directPing"] as? Bool, enabled ? true : nil)
            XCTAssertEqual(Set(fields.keys).subtracting(["directPing"]),
                ["threatProtection", "customDns", "filter", "lan", "stats", "testAllRoutes", "killSwitch", "killSwitchHome", "alwaysOn"])
            XCTAssertEqual(try JSONDecoder().decode(Prefs.self, from: data), p)
        }
        let bad = Data(#"{"directPing":"true"}"#.utf8)
        XCTAssertThrowsError(try SavedDecoding.$strict.withValue(true) { try JSONDecoder().decode(Prefs.self, from: bad) })
    }

    func testRememberedBlockedParentHoldsPingOnlyWithALiveChild() throws {
        var s = example
        s.defaultRoute = DIRECT
        s.prefs.directPing = true
        s.apps["Parent"] = BLOCK
        var apps = patterns(s)
        func ping() throws -> String {
            try EngineWalk(raw(s, apps: apps, remembered: ["Parent"])).connect(nil, name: nil, ip: "192.168.1.1", network: "icmp")
        }
        func permission() throws -> Compiler.PingPermission {
            try Compiler.PingPermission(.init(setup: s, links: links(s), apps: apps, remembered: ["Parent"],
                selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil, probe: nil))
        }
        XCTAssertFalse(try permission().allows(nil))
        XCTAssertTrue(try ping().hasPrefix("exit:direct "))
        apps["com.a"] = [Compiler.pattern(forPath: "/Applications/Parent.app/Contents/Helpers/Child.app")]
        XCTAssertEqual(try ping(), "reject")
        XCTAssertTrue(try permission().allows(nil))
    }

    func testDirectPingOnlyRelaxesTheSplitDefault() throws {
        let decoder = JSONDecoder()
        let optedIn = try decoder.decode(Prefs.self, from: Data(#"{"directPing":true}"#.utf8))
        let old = try decoder.decode(Prefs.self, from: Data("{}".utf8))
        var s = example
        s.defaultRoute = DIRECT
        s.prefs = old
        func rejects(_ s: Setup) throws -> Bool { try rules(compile(s)).contains { $0["network"] as? String == "icmp" } }
        XCTAssertTrue(try rejects(s))
        s.prefs = optedIn
        XCTAssertFalse(try rejects(s))
        s.apps["com.z"] = BLOCK
        XCTAssertTrue(try rejects(s))
        s.apps["com.z"] = nil
        s.defaultRoute = "nl"
        let vpn = try raw(s)
        s.prefs = old
        XCTAssertEqual(try raw(s), vpn)
    }

    func testAppBlockRefusesPingBeforeLanHomeAndWebsiteRules() throws {
        var s = example
        s.defaultRoute = DIRECT
        s.apps["com.z"] = BLOCK
        s.sites["example.com"] = DIRECT
        s.prefs.killLevel = .internet
        let rs = rules(try compile(s))
        let ping = try XCTUnwrap(rs.firstIndex { $0["network"] as? String == "icmp" && action($0) == "reject" })
        let firstExit = try XCTUnwrap(rs.firstIndex { $0["outbound"] != nil || $0["action"] as? String == "resolve" })
        XCTAssertLessThan(ping, firstExit)
    }

    /// An app that kept a stand-in address for a tailnet name (learned as one later) never reaches it through its route:
    /// refused, so it looks the name up again. Real addresses, other names and a Mac without Reach your tailnet go on
    /// as before.
    func testAStaleTailnetStandInIsRefusedWithoutNetbird() throws {
        var s = example
        s.home = Home(tailscale: true)
        s.home.tsControlUrl = "https://hs.example"
        s.home.tsSuffix = "tail.example.org"
        s.home.tsSuffixConfirmed = true
        var ruled = s
        ruled.home.wg = manualPreviewInput().setup.home.wg
        ruled.prefs.dnsRules = [DnsRule(names: "corp.example", server: "192.168.178.53", via: .wireGuard)]
        for setup in [s, ruled] {
            let walk = try EngineWalk(raw(setup, tsSuffix: "tail.example.org"))
            for app in ["com.a", "com.x", "com.other"] {
                for network in ["tcp", "udp"] {
                    XCTAssertEqual(walk.connect(path(app), name: "nas.tail.example.org", ip: EngineWalk.fake, network: network), "reject", "\(app) \(network)")
                }
            }
        }
    }

    func testTheStandInRefusalLeavesTheRestAlone() throws {
        var s = example
        s.home = Home(tailscale: true)
        s.home.tsControlUrl = "https://hs.example"
        s.home.tsSuffix = "tail.example.org"
        s.home.tsSuffixConfirmed = true
        let walk = try EngineWalk(raw(s, tsSuffix: "tail.example.org"))
        XCTAssertEqual(walk.connect(path("com.a"), name: nil, ip: "100.64.0.7"), "exit:home-ts via -")
        XCTAssertTrue(walk.connect(path("com.a"), name: "www.example.org", ip: EngineWalk.fake).hasPrefix("exit:r-us"))
        XCTAssertTrue(walk.connect(path("com.x"), name: "www.example.org", ip: EngineWalk.fake).hasPrefix("exit:direct"))
        s.home.tailscale = false
        let off = try EngineWalk(raw(s))
        XCTAssertTrue(off.connect(path("com.a"), name: "nas.tail.example.org", ip: EngineWalk.fake).hasPrefix("exit:r-us"))
    }

    func testWithdrawingPingProtectsReloadAndPausedCopies() throws {
        var on = example
        on.defaultRoute = DIRECT
        on.prefs = try JSONDecoder().decode(Prefs.self, from: Data(#"{"directPing":true}"#.utf8))
        var off = on
        off.prefs = Prefs()
        XCTAssertTrue(LinkPicker.needsInterim(from: on, to: off))
        XCTAssertTrue(LinkPicker.restricts(from: on, to: off))
        XCTAssertFalse(LinkPicker.restricts(from: off, to: on))
        for (record, saved) in [(on, off), (off, on)] {
            let paused = try XCTUnwrap(Lifecycle.protected(record: record, linked: Set(record.routes.map(\.id)), store: saved))
            XCTAssertEqual(paused.prefs, off.prefs)
        }
    }

    func testPingWalkKeepsHomesBlocksAndOwnerlessTrafficSeparate() throws {
        for allow in [true, false] {
            var s = example
            s.defaultRoute = DIRECT
            s.prefs.killLevel = .internet
            s.prefs.directPing = allow
            s.sites = ["open.example.com": DIRECT, "vpn.example.com": "us", "stop.example.com": BLOCK]
            let normal = try EngineWalk(raw(s))
            let ip = EngineWalk.publicAddress
            func ping(_ w: EngineWalk, _ ip: String, _ name: String? = nil) -> String {
                w.connect(nil, name: name, ip: ip, network: "icmp")
            }
            XCTAssertEqual(ping(normal, ip).hasPrefix("exit:direct "), allow)
            XCTAssertEqual(ping(normal, "2001:db8::1"), "reject")
            XCTAssertEqual(ping(normal, EngineWalk.fake, "stop.example.com"), "reject")
            XCTAssertTrue(ping(normal, EngineWalk.fake, "vpn.example.com").hasPrefix("exit:r-us "))
            XCTAssertTrue(ping(normal, "192.168.1.1").hasPrefix("exit:direct "))
            XCTAssertTrue(ping(normal, "192.168.178.8").hasPrefix("exit:\(Compiler.tsTag) "))
            for network in ["tcp", "udp"] {
                XCTAssertEqual(normal.connect(nil, name: nil, ip: ip, network: network), "reject")
            }
            s.apps["com.z"] = BLOCK
            let blocked = try EngineWalk(raw(s))
            for address in [ip, "2001:db8::1", "192.168.1.1", "192.168.178.8"] {
                XCTAssertEqual(ping(blocked, address), "reject")
            }
            XCTAssertEqual(ping(blocked, EngineWalk.fake, "open.example.com"), "reject")
            for network in ["tcp", "udp"] {
                XCTAssertTrue(blocked.connect("/Applications/com.z.app/Contents/MacOS/z", name: nil, ip: "192.168.1.1", network: network).hasPrefix("exit:direct "))
            }
            let missing = try EngineWalk(raw(s, remembered: ["com.z"]))
            XCTAssertEqual(ping(missing, ip), ping(normal, ip))
            s.apps["com.z"] = nil
            let unavailable = try Compiler.compile(Compiler.Input(setup: s, links: links(s), blocked: ["us"], apps: patterns(s),
                selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil, probe: nil, ownerless: .refusedWhileSplit))
            let held = try EngineWalk(unavailable)
            XCTAssertEqual(ping(held, ip), "reject")
            XCTAssertTrue(ping(held, "192.168.1.1").hasPrefix("exit:direct "))
            s.home = Home()
            let denied = try EngineWalk(Compiler.denyAll(.init(setup: s, links: [:], apps: patterns(s),
                selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil, probe: nil)))
            XCTAssertEqual(ping(denied, ip), "reject")
            XCTAssertTrue(ping(denied, "192.168.1.1").hasPrefix("exit:direct "))
            s.apps["com.z"] = BLOCK
            var unlocated = patterns(s)
            unlocated["com.z"] = nil
            let unknown = try EngineWalk(raw(s, apps: unlocated))
            XCTAssertEqual(ping(unknown, "192.168.1.1"), "reject")
        }
    }

    func testABlockedAppRefusesPingToo() throws {
        // Ping has no owner to match, so a blocked app could otherwise still ping out.
        var s = example
        s.defaultRoute = DIRECT
        s.apps = ["com.z": BLOCK, "com.x": DIRECT]
        XCTAssertEqual(rules(try compile(s)).filter { $0["network"] as? String == "icmp" }.count, 1)
    }

    /// An app that is gone keeps its rule where it was last seen (one installed there again is refused from its
    /// first connection), but doesn't hold the whole Mac's guards against a blocked or routed app's ways round for good.
    func testAnAppOnlyRememberedKeepsItsRuleButNotTheWholeMacsGuards() throws {
        func icmp(_ c: O) -> Bool { rules(c).contains { $0["network"] as? String == "icmp" } }
        func ownerless(_ c: O) -> Bool { rules(c).contains { $0["type"] as? String == "logical" } }
        func noHints(_ c: O) -> Bool { dnsRules(c).contains { strings($0["query_type"]) == ["HTTPS", "SVCB"] } }
        var s = example
        s.defaultRoute = DIRECT
        s.home = Home()
        s.apps = ["com.z": BLOCK, "com.x": DIRECT]
        s.prefs.killLevel = .internet
        func compiled(_ s: Setup, _ remembered: Set<String>, apps: [String: [String]]? = nil, ownerless: Compiler.Ownerless = .refusedWhileBlocking) throws -> O {
            try parse(try raw(s, apps: apps, remembered: remembered, ownerless: ownerless))
        }
        let here = try compiled(s, [])
        XCTAssertTrue(icmp(here) && ownerless(here) && noHints(here))
        let gone = try compiled(s, ["com.z"])
        XCTAssertTrue(rules(gone).contains { paths($0) == [pat("com.z")] && action($0) == "reject" })
        XCTAssertTrue(dnsRules(gone).contains { paths($0) == [pat("com.z")] && $0["rcode"] as? String == "REFUSED" })
        XCTAssertFalse(icmp(gone) || ownerless(gone) || noHints(gone))
        // At the Internet level its LAN allowance (and its resolvers' refusal) stays as for any blocked app.
        s.prefs.lan = true
        XCTAssertEqual(rules(try compiled(s, ["com.z"])).filter { paths($0) == [pat("com.z")] }.count,
                       rules(try compiled(s, [])).filter { paths($0) == [pat("com.z")] }.count)
        // The same pattern held by an app here: that one counts.
        var shared = s
        shared.apps["com.w"] = BLOCK
        XCTAssertTrue(icmp(try compiled(shared, ["com.z"], apps: ["com.z": [pat("com.z")], "com.w": [pat("com.z")], "com.x": [pat("com.x")]])))
        XCTAssertFalse(icmp(try compiled(shared, ["com.z", "com.w"], apps: ["com.z": [pat("com.z")], "com.w": [pat("com.z")], "com.x": [pat("com.x")]])))
        // A blocked bundle remembered still refuses an app here inside it: that is a block.
        let xcode = "/Applications/Xcode.app", sim = xcode + "/Contents/Developer/Applications/Simulator.app"
        var nested = s
        nested.apps = ["xcode": BLOCK, "sim": DIRECT]
        let p = ["xcode": [Compiler.pattern(forPath: xcode)], "sim": [Compiler.pattern(forPath: sim)]]
        XCTAssertTrue(icmp(try compiled(nested, ["xcode"], apps: p)))
        XCTAssertFalse(icmp(try compiled(nested, ["xcode", "sim"], apps: p)))
        // A pause routes the blocks only, but passes every app's patterns: the app inside still counts.
        var paused = Setup(routes: [], defaultRoute: DIRECT, apps: ["xcode": BLOCK], prefs: s.prefs)
        XCTAssertTrue(icmp(try parse(try raw(paused, links: [:], apps: p, remembered: ["xcode"]))))
        XCTAssertFalse(rules(try parse(try raw(paused, links: [:], apps: p, remembered: ["xcode"]))).contains { paths($0) == [p["sim"]![0]] })
        paused.apps = [:]
        XCTAssertFalse(icmp(try parse(try raw(paused, links: [:], apps: p, remembered: ["xcode"]))))
        // An app on a VPN while Direct is the default: its rule stays, the split's guards go with it.
        var split = s
        split.apps = ["com.a": "us"]
        let routed = try compiled(split, [], ownerless: .refusedWhileSplit)
        XCTAssertTrue(icmp(routed) && ownerless(routed) && noHints(routed))
        let away = try compiled(split, ["com.a"], ownerless: .refusedWhileSplit)
        XCTAssertTrue(routes(away, to: "r-us", for: "com.a"))
        XCTAssertFalse(icmp(away) || ownerless(away) || noHints(away))
    }

    /// The tunnel lets the LAN bypass it exactly when the profile does: never with an app blocked, whether it is here.
    func testTheLanBypassFollowsTheSetupWithABlockedAppHereOrNot() throws {
        var s = example
        s.home = Home()
        s.apps = ["com.x": DIRECT]
        s.prefs.lan = true
        s.prefs.killLevel = .off
        XCTAssertTrue(strings(tun(try compile(s))["route_exclude_address"]).contains("192.168.0.0/16"))
        s.apps["com.z"] = BLOCK
        s.prefs.killLevel = .off
        XCTAssertFalse(s.lanBypassesTunnel)
        for remembered: Set<String> in [[], ["com.z"]] {
            XCTAssertFalse(strings(tun(try parse(try raw(s, remembered: remembered)))["route_exclude_address"]).contains("192.168.0.0/16"))
        }
        XCTAssertFalse(strings(tun(try compile(s, apps: ["com.x": [pat("com.x")]]))["route_exclude_address"]).contains("192.168.0.0/16"))
    }

    func testUnbraidItselfGoesDirectBeforeAnyAppRule() throws {
        var s = example
        s.apps["com.z"] = BLOCK
        let c = try compile(s)
        let rs = rules(c)
        let mine = try XCTUnwrap(rs.firstIndex { paths($0) == [Compiler.pattern(forPath: selfApp)] })
        XCTAssertEqual(outbound(rs[mine]), "direct")
        XCTAssertGreaterThan(mine, try XCTUnwrap(rs.firstIndex { $0["protocol"] as? String == "dns" }))
        // Only blocked apps come earlier: a block is absolute, even for DNS.
        for i in rs.indices where paths(rs[i]) != nil && i != mine && rs[i]["action"] as? String != "reject" { XCTAssertLessThan(mine, i) }
        let block = try XCTUnwrap(rs.firstIndex { $0["action"] as? String == "reject" && paths($0) != nil })
        XCTAssertLessThan(block, try XCTUnwrap(rs.firstIndex { $0["protocol"] as? String == "dns" }))
        XCTAssertLessThan(mine, try XCTUnwrap(rs.firstIndex { outbound($0) == "home-ts" }))
        // Even a Setup with nothing else configured has it.
        let bare = try compile(Setup(routes: [], defaultRoute: DIRECT), links: [:], apps: [:])
        XCTAssertEqual(rules(bare).filter { paths($0) == [Compiler.pattern(forPath: selfApp)] }.count, 1)
    }

    func testIpv6IsCapturedAndRefused() throws {
        let c = try compile(example)
        let rs = rules(c)
        // The config's own refusal, the one for traffic no rule claims. An app carried by a tunnel has one of its own,
        // before its way out (`testAnAppsIpv6NeverEntersAV4OnlyTunnel`), so the count here is of the one that names no
        // program.
        let v6 = rs.indices.filter { rs[$0]["ip_version"] as? Int == 6 && rs[$0]["process_path_regex"] == nil }
        XCTAssertEqual(v6.count, 1)
        XCTAssertEqual(action(rs[v6[0]]), "reject")
        // After the final resolve and its LAN/home rules, so local IPv6 (lan6) and the tailnet still pass first.
        let lastResolve = try XCTUnwrap(rs.lastIndex { action($0) == "resolve" })
        XCTAssertGreaterThan(v6[0], lastResolve + 1)
        XCTAssertTrue(strings(tun(c)["route_address"]).contains("::/0"))
        let lan6 = ["fc00::/7", "fe80::/10", "ff00::/8"]
        XCTAssertEqual(Compiler.lan6, lan6)
        XCTAssertTrue(Set(lan6).isSubset(of: strings(tun(c)["route_exclude_address"])))
        let lanRule = try XCTUnwrap(rs.first { outbound($0) == "direct" && $0["ip_cidr"] != nil })
        XCTAssertTrue(Set(lan6).isSubset(of: strings(lanRule["ip_cidr"])))
        XCTAssertLessThan(try XCTUnwrap(rs.firstIndex { outbound($0) == "direct" && $0["ip_cidr"] != nil }), v6[0])
    }

    /// WireGuard exit peers are compiled with `0.0.0.0/0` as their only allowed range, so an app's IPv6 is refused
    /// before it reaches that tunnel. A Direct app's IPv6 still leaves by this
    /// Mac's own address, a proxy server carries either family, and a Tailscale exit carries the tailnet's own IPv6:
    /// those three keep it. The refusal asks for IPv6 rather than the app's rule for IPv4, because the engine hands a
    /// stand-in address to the rules as the name it answered: an IPv4-only app rule would drop the app's ordinary traffic
    /// to the default route (`EngineSimTests.testAnAppsIpv6IsRefusedRatherThanCarriedIntoItsV4OnlyTunnel` runs it).
    func testAnAppsIpv6NeverEntersAV4OnlyTunnel() throws {
        let walk = try EngineWalk(try raw(example))
        // An app on a VPN route: refused, not sent into the tunnel.
        XCTAssertEqual(walk.connect(path("com.a"), name: nil, ip: "2606:4700::1111"), "reject")
        // A Direct app keeps its IPv6: it leaves by this Mac's own address.
        XCTAssertEqual(walk.connect(path("com.x"), name: nil, ip: "2606:4700::1111"), "exit:direct via local")
        // So does an app on a Tailscale exit, whose node has the tailnet's own IPv6.
        var exit = example
        exit.home = Home()
        exit.routes.append(Route(id: "ts", tsExit: "nas", hue: 4))
        exit.apps["com.n"] = "ts"
        XCTAssertTrue(try EngineWalk(try raw(exit)).connect(path("com.n"), name: nil, ip: "2606:4700::1111").hasPrefix("exit:\(Compiler.tsTag)"),
                      "a Tailscale exit carries IPv6")
        // And a proxy server carries either family itself.
        let proxy = try EngineWalk(try proxyConfig(proxied(), passwords: [Self.proxyItem: Self.proxyPassword]))
        XCTAssertTrue(proxy.connect(proxyApp, name: nil, ip: "2606:4700::1111").hasPrefix("exit:r-p1"), "a proxy carries IPv6")
        // The apps' ordinary traffic is untouched: a name's stand-in address still takes the app's own route.
        var named = example
        named.sites = ["news.example.org": "it"]
        let sites = try EngineWalk(try raw(named))
        XCTAssertTrue(sites.connect(path("com.a"), name: "alpha.test", ip: EngineWalk.fake).hasPrefix("exit:r-us"))
        let other = "/Applications/Other.app/Contents/MacOS/other"
        XCTAssertTrue(sites.connect(other, name: "news.example.org", ip: EngineWalk.fake).hasPrefix("exit:r-it"))
        let websiteRules = sites.route.filter { names($0)?.contains("news.example.org") == true }
        let websiteExit = try XCTUnwrap(websiteRules.firstIndex { outbound($0) == "r-it" })
        let websiteRefusal = try XCTUnwrap(websiteRules.firstIndex { $0["ip_version"] as? Int == 6 && action($0) == "reject" })
        XCTAssertLessThan(websiteRefusal, websiteExit)
        // Only apps on a v4-only tunnel gained the refusal: the Direct apps, unbraid itself and the traffic with no
        // program are left to the config's own IPv6 refusal at the end.
        let refused = rules(try compile(example)).filter { $0["ip_version"] as? Int == 6 && $0["process_path_regex"] != nil }
        XCTAssertEqual(refused.count, 2, "the two apps on a VPN route: \(refused)")
        for r in refused { XCTAssertEqual(action(r), "reject") }
    }

    func testAnAppOnShadowsocksKeepsIpv6() throws {
        var s = example
        let credential = Data("chacha20-ietf-poly1305:secret".utf8).base64EncodedString()
        let profile = try Manual.parseSs("ss://\(credential)@dual-stack.example.net:8388#DualStack")
        s.routes.append(Route(id: "ss", ss: profile))
        s.apps["com.a"] = "ss"
        let walk = try EngineWalk(try raw(s))
        XCTAssertTrue(walk.connect(path("com.a"), name: nil, ip: "2606:4700::1111").hasPrefix("exit:r-ss"))
    }

    func testAnAppOnOpenVpnKeepsIpv6WhenItsServerCanPushAnAddress() throws {
        var s = example
        let route = try ovpnRoute("ovpn", "u")
        let profile = try XCTUnwrap(route.ovpn)
        s.routes.append(route)
        s.apps["com.a"] = route.id
        var connected = links(s)
        connected[route.id] = .ovpn(sv(route.id), profile)
        // The server can supply the IPv6 tunnel address at connection time, after compilation.
        let walk = try EngineWalk(try raw(s, links: connected))
        XCTAssertTrue(walk.connect(path("com.a"), name: nil, ip: "2606:4700::1111").hasPrefix("exit:r-ovpn"))
    }

    func testAppsWithoutPatternsAreSkipped() throws {
        // Nothing installed: no app rules at all, only unbraid's own.
        let none = try compile(example, apps: [:])
        XCTAssertTrue(appRules(none).isEmpty)
        XCTAssertFalse(rules(none).contains { $0["action"] as? String == "resolve" && $0["server"] as? String == "dns-r-us" })
        XCTAssertFalse(dnsRules(none).contains { $0["server"] as? String == "dns-r-us" })
        // One installed, one with an empty list, one missing.
        let some = try compile(example, apps: ["com.a": [pat("com.a")], "com.b": [], "com.x": []])
        XCTAssertEqual(appRules(some).flatMap { paths($0)! }.reduce(into: Set<String>()) { $0.insert($1) }, [pat("com.a")])
        XCTAssertTrue(routes(some, to: "r-us", for: "com.a"))
        XCTAssertFalse(rules(some).contains { outbound($0) == "r-it" })
        // The route stays active (its app is assigned), so its tunnel is still built.
        XCTAssertEqual(endpointTags(some), ["r-nl", "r-us", "r-it", "home-ts"])
    }

    func testAnAppKeyCanHoldSeveralPatterns() throws {
        var s = example
        s.apps = ["com.a": "us", "tool": "us"]
        let c = try compile(s, apps: ["com.a": [pat("com.a"), pat("com.a.helper")], "tool": [Compiler.pattern(forPath: "/usr/bin/curl")]])
        // Sorted by app key, then in the order given.
        XCTAssertEqual(paths(try XCTUnwrap(rules(c).first { outbound($0) == "r-us" })), [pat("com.a"), pat("com.a.helper"), Compiler.pattern(forPath: "/usr/bin/curl")])
    }

    /// Nested bundles: the innermost assignment decides, whichever route ids sort first; DNS follows the same order.
    func testTheInnermostOfNestedBundlesDecides() throws {
        let xcode = "/Applications/Xcode.app", sim = xcode + "/Contents/Developer/Applications/Simulator.app"
        let inner = sim + "/Contents/Helpers/Inner.app", tool = xcode + "/Contents/Developer/usr/bin/git"
        func p(_ path: String) -> String { Compiler.pattern(forPath: path) }
        func order(_ c: O, _ wanted: [String]) -> [String: Int] {
            var at: [String: Int] = [:]
            for (n, r) in rules(c).enumerated() where outbound(r) != nil { for x in paths(r) ?? [] where wanted.contains(x) && at[x] == nil { at[x] = n } }
            return at
        }
        func dnsOrder(_ c: O) -> [String: Int] {
            var at: [String: Int] = [:]
            for (n, r) in dnsRules(c).enumerated() { for x in paths(r) ?? [] where at[x] == nil { at[x] = n } }
            return at
        }
        // Xcode on Direct, Simulator inside it on a VPN: "direct" sorts first, yet Simulator's rule comes first.
        var s = example
        s.apps = ["xcode": DIRECT, "sim": "us", "git": "it"]
        let c = try compile(s, apps: ["xcode": [p(xcode)], "sim": [p(sim)], "git": [p(tool)]])
        var at = order(c, [p(xcode), p(sim), p(tool)])
        XCTAssertLessThan(try XCTUnwrap(at[p(sim)]), try XCTUnwrap(at[p(xcode)]))
        XCTAssertLessThan(try XCTUnwrap(at[p(tool)]), try XCTUnwrap(at[p(xcode)]))
        XCTAssertTrue(rules(c).contains { outbound($0) == "r-us" && paths($0) == [p(sim)] })
        // Alternating routes: outer and inner on us, the middle on it ("it" sorts before "us").
        s.apps = ["xcode": "us", "sim": "it", "inner": "us"]
        let alt = try compile(s, apps: ["xcode": [p(xcode)], "sim": [p(sim)], "inner": [p(inner)]])
        at = order(alt, [p(xcode), p(sim), p(inner)])
        XCTAssertLessThan(try XCTUnwrap(at[p(inner)]), try XCTUnwrap(at[p(sim)]))
        XCTAssertLessThan(try XCTUnwrap(at[p(sim)]), try XCTUnwrap(at[p(xcode)]))
        XCTAssertEqual(outbound(rules(alt)[at[p(inner)]!]), "r-us")
        XCTAssertEqual(outbound(rules(alt)[at[p(sim)]!]), "r-it")
        let d = dnsOrder(alt)
        XCTAssertLessThan(try XCTUnwrap(d[p(inner)]), try XCTUnwrap(d[p(sim)]))
        XCTAssertLessThan(try XCTUnwrap(d[p(sim)]), try XCTUnwrap(d[p(xcode)]))
        XCTAssertEqual(lookup(alt, "TXT", "example.com", from: inner + "/Contents/MacOS/Inner"), "dns-r-us")
        XCTAssertEqual(lookup(alt, "TXT", "example.com", from: sim + "/Contents/MacOS/Simulator"), "dns-r-it")
        XCTAssertEqual(lookup(alt, "TXT", "example.com", from: xcode + "/Contents/MacOS/Xcode"), "dns-r-us")
        // Merely alike paths aren't nested.
        XCTAssertFalse(Compiler.contains(p(xcode), p("/Applications/Xcode.app2/x")))
        XCTAssertFalse(Compiler.contains(p(xcode), p(xcode)))
        XCTAssertFalse(Compiler.contains(p(tool), p(tool + "/x")))
        XCTAssertTrue(Compiler.contains(p(xcode), p(tool)))
        // Block still comes first: a blocked outer bundle blocks what is inside it.
        s.apps = ["xcode": BLOCK, "sim": "us"]
        let blocked = try compile(s, apps: ["xcode": [p(xcode)], "sim": [p(sim)]])
        XCTAssertEqual(action(try XCTUnwrap(rules(blocked).first { paths($0) != nil })), "reject")
        // An app on the default route inside a bundle with another route keeps its own rule, connections and lookups; one
        // that isn't nested needs none.
        let other = "/Applications/Other.app"
        var ds = example
        ds.home = Home(); ds.defaultRoute = DIRECT
        ds.apps = ["xcode": "us", "sim": DIRECT, "other": DIRECT]
        let nested = try compile(ds, apps: ["xcode": [p(xcode)], "sim": [p(sim)], "other": [p(other)]])
        at = order(nested, [p(xcode), p(sim)])
        XCTAssertLessThan(try XCTUnwrap(at[p(sim)]), try XCTUnwrap(at[p(xcode)]))
        XCTAssertEqual(outbound(rules(nested)[at[p(sim)]!]), "direct")
        XCTAssertEqual(lookup(nested, "TXT", "example.com", from: sim + "/Contents/MacOS/Simulator"), "local")
        XCTAssertEqual(lookup(nested, "TXT", "example.com", from: xcode + "/Contents/MacOS/Xcode"), "dns-r-us")
        XCTAssertFalse(rules(nested).contains { paths($0)?.contains(p(other)) == true })
        XCTAssertFalse(dnsRules(nested).contains { paths($0)?.contains(p(other)) == true })
        // With a VPN as the default, the same.
        ds.defaultRoute = "nl"
        ds.apps = ["xcode": "us", "sim": "nl", "other": "nl"]
        let vpn = try compile(ds, apps: ["xcode": [p(xcode)], "sim": [p(sim)], "other": [p(other)]])
        at = order(vpn, [p(xcode), p(sim)])
        XCTAssertEqual(outbound(rules(vpn)[try XCTUnwrap(at[p(sim)])]), "r-nl")
        XCTAssertLessThan(try XCTUnwrap(at[p(sim)]), try XCTUnwrap(at[p(xcode)]))
        XCTAssertEqual(lookup(vpn, "TXT", "example.com", from: sim + "/Contents/MacOS/Simulator"), "dns-r-nl")
        XCTAssertFalse(rules(vpn).contains { paths($0)?.contains(p(other)) == true })
    }

    /// An app inside another's bundle put back on the default route the way the app does it (the setup then keeps no entry
    /// for it) stays on the default route the list shows, connections and lookups, instead of following the outer app's.
    func testAnAppPutBackOnTheDefaultInsideABundleRoutedElsewhereStaysOnTheDefault() throws {
        let xcode = "/Applications/Xcode.app", sim = xcode + "/Contents/Developer/Applications/Simulator.app"
        let other = "/Applications/Other.app"
        func p(_ path: String) -> String { Compiler.pattern(forPath: path) }
        func at(_ c: O, _ pattern: String) -> Int? { rules(c).firstIndex { (outbound($0) != nil || action($0) == "reject") && $0["ip_version"] == nil && paths($0)?.contains(pattern) == true } }
        // What the app finds here: Simulator and Other are listed but on the default route.
        let apps = ["xcode": [p(xcode)], "sim": [p(sim)], "other": [p(other)]]
        var s = example
        s.home = Home()
        AppMove.apply(["xcode": DIRECT, "sim": "us"], to: &s)
        AppMove.apply(["sim": nil], to: &s)
        XCTAssertNil(s.apps["sim"])
        XCTAssertEqual(s.routeOf("sim"), "nl")
        XCTAssertEqual(Compiler.nestedDefaults(s, apps), ["sim"])
        let direct = try compile(s, apps: apps)
        XCTAssertEqual(outbound(rules(direct)[try XCTUnwrap(at(direct, p(sim)))]), "r-nl")
        XCTAssertLessThan(try XCTUnwrap(at(direct, p(sim))), try XCTUnwrap(at(direct, p(xcode))))
        XCTAssertEqual(outbound(rules(direct)[try XCTUnwrap(at(direct, p(xcode)))]), "direct")
        XCTAssertEqual(lookup(direct, "TXT", "example.com", from: sim + "/Contents/MacOS/Simulator"), "dns-r-nl")
        XCTAssertNil(at(direct, p(other)))
        // Outer on another VPN: the same.
        AppMove.apply(["xcode": "us"], to: &s)
        let vpn = try compile(s, apps: apps)
        XCTAssertEqual(outbound(rules(vpn)[try XCTUnwrap(at(vpn, p(sim)))]), "r-nl")
        XCTAssertLessThan(try XCTUnwrap(at(vpn, p(sim))), try XCTUnwrap(at(vpn, p(xcode))))
        // Outer blocked: Block still refuses what is inside it.
        AppMove.apply(["xcode": BLOCK], to: &s)
        XCTAssertEqual(Compiler.nestedDefaults(s, apps), [])
        XCTAssertEqual(action(try XCTUnwrap(rules(try compile(s, apps: apps)).first { paths($0) != nil })), "reject")
        // Outer on the default too: no rule needed.
        AppMove.apply(["xcode": nil], to: &s)
        XCTAssertEqual(Compiler.nestedDefaults(s, apps), [])
        // A change that failed twice: with a VPN default, Simulator is refused with the VPN apps, not let out with Xcode.
        AppMove.apply(["xcode": DIRECT], to: &s)
        let deny = try denyAll(s, apps: apps)
        XCTAssertEqual(action(rules(deny)[try XCTUnwrap(at(deny, p(sim)))]), "reject")
        XCTAssertLessThan(try XCTUnwrap(at(deny, p(sim))), try XCTUnwrap(at(deny, p(xcode))))
    }

    /// A bundle with id `id` at `path`, as a scan reads it.
    private func makeApp(_ path: String, _ id: String) throws {
        try FileManager.default.createDirectory(atPath: path + "/Contents/MacOS", withIntermediateDirectories: true)
        XCTAssertTrue(NSDictionary(dictionary: ["CFBundleIdentifier": id]).write(toFile: path + "/Contents/Info.plist", atomically: true))
    }

    /// One catalogue scan of `root`, as `AppCatalog.load` runs it: every copy known of the apps listed, added, routed or
    /// kept (`ls`: what LaunchServices knows, `running`: bundles running), and those inside another bundle. Returns the
    /// copies known, from which the catalogue builds each app's patterns.
    @discardableResult
    private func rescan(_ n: inout NestedApps, _ s: Setup, _ root: String, ls: [String: [String]] = [:], running: [String: [String]] = [:],
                        added: [String: [String]] = [:]) -> [String: [String]] {
        n.scanning()
        let scan = AppScan.scan([(root, false)], skip: nil)
        let known = NestedApps.known(scan, added: added, others: Array(s.apps.keys) + n.kept, launchServices: { ls[$0] ?? [] }, running: running)
        n.scanned(NestedApps.inside(known), asked: Set(known.keys), listed: Set(scan.apps.map(\.id)).union(added.keys))
        return known
    }

    /// The patterns the catalogue hands the compiler (`AppCatalog.routingKeys`, then `patterns(for:)`): every routed app,
    /// and each app on the default route with a copy inside the bundle of one routed elsewhere.
    private func routing(_ s: Setup, _ n: NestedApps, _ known: [String: [String]]) -> [String: [String]] {
        func patterns(_ keys: [String]) -> [String: [String]] { Dictionary(uniqueKeysWithValues: keys.map { ($0, AppPaths.bundle(known[$0] ?? [])) }) }
        let routed = Array(s.apps.keys)
        return patterns(routed + Compiler.nestedDefaults(s, patterns(routed + n.candidates(s))))
    }

    /// The route a process at `path` leaves by: the first rule naming it that sends or refuses, never the IPv6 refusal of
    /// an app carried by a tunnel (`ip_version: 6`), which is about one family and not the app's way out.
    private func leaves(_ c: O, _ path: String) -> String? {
        rules(c).first { (outbound($0) != nil || action($0) == "reject") && $0["ip_version"] == nil && AppPaths.matches(strings($0["process_path_regex"]), path) }
            .map { outbound($0) ?? "reject" }
    }

    /// An app listed by a link (in /Applications) that leads into another app's bundle, on the default route with the
    /// outer app on Direct: its own rule keeps it on the default, across rescans and a restart (a new catalogue).
    func testAnAppListedByALinkIntoABundleRoutedElsewhereStaysOnTheDefault() throws {
        let fm = FileManager.default
        let made = AppPaths.real(fm.temporaryDirectory.path) + "/unbraid-nest-\(UUID())"
        defer { try? fm.removeItem(atPath: made) }
        let root = made + "/Applications", outer = root + "/Outer.app", inner = outer + "/Contents/Helpers/Inner.app"
        try makeApp(outer, "test.outer")
        try makeApp(inner, "test.inner")
        try fm.createSymbolicLink(atPath: root + "/Inner.app", withDestinationPath: inner)
        var s = example
        s.apps = [:]
        AppMove.apply(["test.outer": DIRECT], to: &s)
        var n = NestedApps()
        let known = rescan(&n, s, root)
        // Listed by the link, which is in no bundle; where it leads, it is.
        XCTAssertEqual(known["test.inner"], [root + "/Inner.app"])
        XCTAssertEqual(n.candidates(s), ["test.inner"])
        let process = inner + "/Contents/MacOS/Inner"
        XCTAssertEqual(leaves(try compile(s, apps: routing(s, n, known)), process), "r-nl")
        // Rescanned (as at every launch, activation or folder change): the same, with nothing carried over.
        rescan(&n, s, root)
        XCTAssertEqual(leaves(try compile(s, apps: routing(s, n, known)), process), "r-nl")
        // A restart: a catalogue with nothing but what is saved finds it again at its first scan.
        var fresh = NestedApps(kept: n.kept)
        let again = rescan(&fresh, s, root)
        XCTAssertEqual(leaves(try compile(s, apps: routing(s, fresh, again)), process), "r-nl")
        XCTAssertEqual(n.kept, [])
        // The outer app on another VPN: the same; blocked, it refuses what is inside it; on the default, no rule needed.
        AppMove.apply(["test.outer": "us"], to: &s)
        XCTAssertEqual(leaves(try compile(s, apps: routing(s, n, known)), process), "r-nl")
        AppMove.apply(["test.outer": BLOCK], to: &s)
        XCTAssertEqual(leaves(try compile(s, apps: routing(s, n, known)), process), "reject")
        AppMove.apply(["test.outer": nil], to: &s)
        XCTAssertEqual(routing(s, n, known), [:])
    }

    /// A listed app with a second copy inside another app's bundle that only LaunchServices knows (or that runs, or was
    /// added by hand): on the default route, that copy keeps to the default too, after the app was routed and put back,
    /// at every rescan, and after a restart.
    func testACopyOnlyLaunchServicesKnowsInsideABundleRoutedElsewhereStaysOnTheDefault() throws {
        let fm = FileManager.default
        let made = AppPaths.real(fm.temporaryDirectory.path) + "/unbraid-nest-\(UUID())"
        defer { try? fm.removeItem(atPath: made) }
        let root = made + "/Applications", outer = root + "/Outer.app", listed = root + "/Tool.app", copy = outer + "/Contents/Library/Tool.app"
        try makeApp(outer, "test.outer")
        try makeApp(listed, "test.tool")
        try makeApp(copy, "test.tool")
        let ls = ["test.tool": [listed, copy]]
        var s = example
        s.apps = [:]
        AppMove.apply(["test.outer": DIRECT, "test.tool": "us"], to: &s)
        var n = NestedApps()
        rescan(&n, s, root, ls: ls)
        XCTAssertEqual(n.candidates(s), [])
        AppMove.apply(["test.tool": nil], to: &s)
        XCTAssertNil(s.apps["test.tool"])
        n.returned(["test.tool"], s) { _ in [] }
        let process = copy + "/Contents/MacOS/Tool"
        // Rescanned once it is back on the default route: LaunchServices is asked about every app listed, routed or not.
        let known = rescan(&n, s, root, ls: ls)
        XCTAssertEqual(n.candidates(s), ["test.tool"])
        XCTAssertEqual(leaves(try compile(s, apps: routing(s, n, known)), process), "r-nl")
        XCTAssertEqual(leaves(try compile(s, apps: routing(s, n, known)), outer + "/Contents/MacOS/Outer"), "direct")
        // Listed by the scan, it needs keeping no more.
        XCTAssertEqual(n.kept, [])
        // A restart.
        var fresh = NestedApps(kept: n.kept)
        let again = rescan(&fresh, s, root, ls: ls)
        XCTAssertEqual(leaves(try compile(s, apps: routing(s, fresh, again)), process), "r-nl")
        // The same copy seen running, or added by hand, instead.
        for (running, added) in [(["test.tool": [copy]], [String: [String]]()), ([:], ["test.tool": [copy]])] {
            var other = NestedApps()
            let k = rescan(&other, s, root, running: running, added: added)
            XCTAssertEqual(leaves(try compile(s, apps: routing(s, other, k)), process), "r-nl")
        }
    }

    /// An app that exists only inside another app's bundle (Simulator inside Xcode) is listed only while it is routed. Put
    /// back on the default route, no scan lists it any more: it is kept by id, so it keeps its rule at every rescan and
    /// after a restart, and is let go once no copy inside a bundle is left.
    func testAnAppOnlyInsideABundlePutBackOnTheDefaultKeepsItsRule() throws {
        let fm = FileManager.default
        let made = AppPaths.real(fm.temporaryDirectory.path) + "/unbraid-nest-\(UUID())"
        defer { try? fm.removeItem(atPath: made) }
        let root = made + "/Applications", outer = root + "/Outer.app", sim = outer + "/Contents/Developer/Applications/Sim.app"
        try makeApp(outer, "test.outer")
        try makeApp(sim, "test.sim")
        var ls = ["test.sim": [sim]]
        var s = example
        s.apps = [:]
        AppMove.apply(["test.outer": DIRECT, "test.sim": "us"], to: &s)
        var n = NestedApps()
        rescan(&n, s, root, ls: ls)
        AppMove.apply(["test.sim": nil], to: &s)
        n.returned(["test.sim"], s) { _ in [] }
        XCTAssertEqual(n.kept, ["test.sim"])
        let process = sim + "/Contents/MacOS/Sim"
        var known = rescan(&n, s, root, ls: ls)
        XCTAssertEqual(n.candidates(s), ["test.sim"])
        XCTAssertEqual(leaves(try compile(s, apps: routing(s, n, known)), process), "r-nl")
        // A change that failed twice: refused with the VPN apps, not let out Direct with the outer app.
        XCTAssertEqual(leaves(try denyAll(s, apps: routing(s, n, known)), process), "reject")
        // A restart: only the id is saved.
        var fresh = NestedApps(kept: n.kept)
        known = rescan(&fresh, s, root, ls: ls)
        XCTAssertEqual(leaves(try compile(s, apps: routing(s, fresh, known)), process), "r-nl")
        // Put back on the default before any scan saw it: kept by the copy the catalogue knows from its route.
        var early = NestedApps()
        early.returned(["test.sim"], s) { _ in [sim] }
        XCTAssertEqual(early.kept, ["test.sim"])
        // Kept while a scan ran that didn't ask about it: not let go by that scan.
        early.scanned([:], asked: ["test.outer"], listed: [])
        XCTAssertEqual(early.candidates(s), ["test.sim"])
        // Added by hand while a scan ran, one that scan asks about (it read only another copy) or not: kept; the next scan,
        // which reads it, decides.
        for asked in [["test.sim"], ["test.outer"]] as [Set<String>] {
            var adding = NestedApps()
            adding.scanning()
            adding.found(NestedApps.inside(["test.sim": [sim]]))
            adding.scanned([:], asked: asked, listed: ["test.sim"])
            XCTAssertEqual(adding.candidates(s), ["test.sim"])
            adding.scanning()
            adding.scanned([:], asked: ["test.sim"], listed: ["test.sim"])
            XCTAssertEqual(adding.candidates(s), [])
        }
        // Put back on the default before any scan saw it, its only copy known a link from elsewhere into the outer bundle
        // (LaunchServices'): kept, by where the link leads, and found again at the next scan and after a restart.
        let link = made + "/Elsewhere/Sim.app"
        try fm.createDirectory(atPath: made + "/Elsewhere", withIntermediateDirectories: true)
        try fm.createSymbolicLink(atPath: link, withDestinationPath: sim)
        var linked = NestedApps()
        linked.returned(["test.sim"], s) { _ in [link] }
        XCTAssertEqual(linked.kept, ["test.sim"])
        known = rescan(&linked, s, root, ls: ["test.sim": [link]])
        XCTAssertEqual(leaves(try compile(s, apps: routing(s, linked, known)), process), "r-nl")
        var restarted = NestedApps(kept: linked.kept)
        known = rescan(&restarted, s, root, ls: ["test.sim": [link]])
        XCTAssertEqual(leaves(try compile(s, apps: routing(s, restarted, known)), process), "r-nl")
        // On the default route because its route became the default (or by any other change of the setup): kept too.
        var t = s
        AppMove.apply(["test.sim": "us"], to: &t)
        var promoted = NestedApps()
        rescan(&promoted, t, root, ls: ["test.sim": [sim]])
        t.defaultRoute = "us"
        t.apps = t.apps.filter { $0.value != "us" }
        promoted.returned(["test.sim"], t) { _ in [] }
        known = rescan(&promoted, t, root, ls: ["test.sim": [sim]])
        XCTAssertEqual(leaves(try compile(t, apps: routing(t, promoted, known)), process), "r-us")
        // Its copy gone: let go.
        ls = [:]
        rescan(&fresh, s, root, ls: ls)
        XCTAssertEqual(fresh.kept, [])
        XCTAssertEqual(fresh.candidates(s), [])
    }

    /// Apps not inside another bundle, and apps routed on their own (nested or not), are passed to the compiler as before.
    func testAppsNotNestedOrRoutedOnTheirOwnAreRoutedAsBefore() throws {
        let fm = FileManager.default
        let made = AppPaths.real(fm.temporaryDirectory.path) + "/unbraid-nest-\(UUID())"
        defer { try? fm.removeItem(atPath: made) }
        let root = made + "/Applications", outer = root + "/Outer.app", inner = outer + "/Contents/Helpers/Inner.app"
        try makeApp(outer, "test.outer")
        try makeApp(inner, "test.inner")
        try makeApp(root + "/Plain.app", "test.plain")
        try fm.createSymbolicLink(atPath: root + "/Inner.app", withDestinationPath: inner)
        var s = example
        s.apps = [:]
        AppMove.apply(["test.outer": DIRECT, "test.inner": "us"], to: &s)
        var n = NestedApps()
        let known = rescan(&n, s, root, ls: ["test.plain": [root + "/Plain.app"]], running: ["test.plain": [root + "/Plain.app"]])
        XCTAssertEqual(n.candidates(s), [])
        XCTAssertNil(n.copies["test.plain"])
        XCTAssertEqual(Set(routing(s, n, known).keys), ["test.outer", "test.inner"])
        XCTAssertEqual(leaves(try compile(s, apps: routing(s, n, known)), inner + "/Contents/MacOS/Inner"), "r-us")
        XCTAssertNil(leaves(try compile(s, apps: routing(s, n, known)), root + "/Plain.app/Contents/MacOS/Plain"))
        // Routed on its own and put back: no different from never routed.
        AppMove.apply(["test.inner": nil], to: &s)
        n.returned(["test.inner"], s) { _ in [] }
        rescan(&n, s, root)
        XCTAssertEqual(n.kept, [])
        XCTAssertEqual(Set(routing(s, n, known).keys), ["test.outer", "test.inner"])
    }

    /// git routes its helpers too (libexec/git-core, as a folder); a helper routed on its own is nested in that folder, so
    /// its rule comes first whatever the route ids, with the volume's case folding (`(?i)`) on both.
    func testAGitHelperRoutedOnItsOwnComesBeforeGitsHelperFolder() throws {
        let fm = FileManager.default
        let made = fm.temporaryDirectory.appending(path: "unbraid-git-\(UUID())").path
        try fm.createDirectory(atPath: made, withIntermediateDirectories: true)
        defer { try? fm.removeItem(atPath: made) }
        // As the kernel reports it (/private/var), so the patterns are those of the files themselves.
        let root = AppPaths.real(made)
        for f in ["/bin/git", "/libexec/git-core/git-remote-https"] {
            try fm.createDirectory(atPath: root + (f as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
            XCTAssertTrue(fm.createFile(atPath: root + f, contents: Data()))
        }
        let git = root + "/bin/git", helper = root + "/libexec/git-core/git-remote-https"
        let gitPatterns = AppPaths.tool(git, developerDirs: []), helperPatterns = AppPaths.tool(helper, developerDirs: [])
        let core = try XCTUnwrap(gitPatterns.first { $0.hasSuffix("/") })
        let fold = Compiler.volumeIgnoresCase(root) ? "(?i)" : ""
        // The folder keeps the compiler's form (case folding, anchor) and ends in an unescaped "/".
        XCTAssertEqual(core, String(Compiler.pattern(forPath: root + "/libexec/git-core").dropLast()) + "/")
        XCTAssertTrue(core.hasPrefix(fold + "^"))
        XCTAssertTrue(AppPaths.matches([core], helper))
        XCTAssertFalse(AppPaths.matches([core], root + "/libexec/git-core2/x"))
        let literal = Compiler.pattern(forPath: helper)
        XCTAssertEqual(helperPatterns, [literal])
        XCTAssertTrue(Compiler.contains(core, literal))
        var s = example
        s.home = Home()
        s.routes += [Route(id: "a", loc: Location(countryId: 81, countryCode: "DE", country: "Germany"), hue: 3),
                     Route(id: "z", loc: Location(countryId: 74, countryCode: "FR", country: "France"), hue: 4)]
        s.apps = [git: "a", helper: "z"]
        let c = try compile(s, apps: [git: gitPatterns, helper: helperPatterns])
        let rs = rules(c)
        let mine = try XCTUnwrap(rs.firstIndex { outbound($0) != nil && paths($0)?.contains(literal) == true })
        let theirs = try XCTUnwrap(rs.firstIndex { outbound($0) != nil && paths($0)?.contains(core) == true })
        XCTAssertLessThan(mine, theirs)
        XCTAssertEqual(outbound(rs[mine]), "r-z")
        XCTAssertEqual(outbound(rs[theirs]), "r-a")
        XCTAssertFalse(paths(rs[mine])!.contains(core))
        // Its lookups too.
        let ds = dnsRules(c)
        let myDns = try XCTUnwrap(ds.firstIndex { paths($0)?.contains(literal) == true })
        XCTAssertEqual(ds[myDns]["server"] as? String, "dns-r-z")
        XCTAssertLessThan(myDns, try XCTUnwrap(ds.firstIndex { paths($0)?.contains(core) == true }))
        // Whatever this volume does: folded patterns nest by their folded paths, and a folded folder holds a path
        // spelled in another case.
        func folder(_ path: String) -> String { String(Compiler.pattern(forPath: path, ignoringCase: true).dropLast()) + "/" }
        XCTAssertTrue(Compiler.contains(folder("/X/libexec/git-core"), Compiler.pattern(forPath: "/x/LIBEXEC/git-core/git-remote-https", ignoringCase: true)))
        XCTAssertTrue(AppPaths.matches([folder("/X/libexec/git-core")], "/x/LIBEXEC/Git-Core/git-remote-https"))
        XCTAssertFalse(Compiler.contains(folder("/X/libexec/git-core"), Compiler.pattern(forPath: "/X/libexec/git-core2/h", ignoringCase: true)))
    }

    func testPatternForPath() throws {
        func matches(_ pattern: String, _ path: String) throws -> Bool {
            try NSRegularExpression(pattern: pattern).firstMatch(in: path, range: NSRange(path.startIndex..., in: path)) != nil
        }
        let app = Compiler.pattern(forPath: "/Applications/Foo Bar.app")
        XCTAssertTrue(app.hasPrefix("(?i)^") && app.hasSuffix("/"))
        XCTAssertTrue(app.contains("\\."), "the dot of .app is escaped")
        // Everything inside the bundle, helpers and nested apps included.
        XCTAssertTrue(try matches(app, "/Applications/Foo Bar.app/Contents/MacOS/Foo Bar"))
        XCTAssertTrue(try matches(app, "/Applications/Foo Bar.app/Contents/Frameworks/Helper.app/Contents/MacOS/Helper"))
        // But no other path that merely resembles it.
        XCTAssertFalse(try matches(app, "/Applications/Foo Bar.app"))
        XCTAssertFalse(try matches(app, "/Applications/Foo BarXapp/Contents/MacOS/x"))
        XCTAssertFalse(try matches(app, "/Applications/Foo Bar.app2/Contents/MacOS/x"))
        XCTAssertFalse(try matches(app, "/Users/me/Applications/Foo Bar.app/Contents/MacOS/x"))

        let tool = Compiler.pattern(forPath: "/usr/bin/curl")
        XCTAssertTrue(tool.hasPrefix("(?i)^") && tool.hasSuffix("$"))
        XCTAssertTrue(try matches(tool, "/usr/bin/curl"))
        XCTAssertFalse(try matches(tool, "/usr/bin/curl2"))
        XCTAssertFalse(try matches(tool, "/opt/usr/bin/curl"))
        XCTAssertFalse(try matches(tool, "/usr/bin/curl/x"))
        // The Mac's volume ignores case, and so does the engine's match: the same app however its path was typed.
        XCTAssertTrue(Compiler.volumeIgnoresCase("/Applications"))
        XCTAssertTrue(try matches(app, "/applications/FOO BAR.APP/Contents/MacOS/Foo Bar"))
        XCTAssertTrue(try matches(tool, "/USR/bin/Curl"))
        XCTAssertTrue(Compiler.pattern(forPath: "/Applications/Foo.APP").hasSuffix("/"))
        // A folder that doesn't exist yet takes its volume's answer.
        XCTAssertTrue(Compiler.volumeIgnoresCase("/Applications/Not There \(UUID()).app/x"))
        // On a case-sensitive volume, case tells apps apart.
        let sensitive = Compiler.pattern(forPath: "/Volumes/CS/Foo.app", ignoringCase: false)
        XCTAssertEqual(sensitive, "^\\/Volumes\\/CS\\/Foo\\.app/")
        XCTAssertFalse(try matches(sensitive, "/Volumes/CS/foo.app/Contents/MacOS/foo"))
        XCTAssertTrue(try matches(sensitive, "/Volumes/CS/Foo.app/Contents/MacOS/foo"))
        // Nesting follows the outer pattern's rule.
        XCTAssertTrue(Compiler.contains(app, Compiler.pattern(forPath: "/applications/foo bar.app/Contents/x.app")))
        XCTAssertFalse(Compiler.contains(sensitive, Compiler.pattern(forPath: "/Volumes/CS/foo.app/x.app", ignoringCase: false)))
        // Regex characters in a path are literal.
        XCTAssertFalse(try matches(Compiler.pattern(forPath: "/opt/a+b/tool"), "/opt/aab/tool"))
        XCTAssertTrue(try matches(Compiler.pattern(forPath: "/opt/a+b/tool"), "/opt/a+b/tool"))
    }

    func testFakeIpPoolAndCachePath() throws {
        let c = try compile(example)
        XCTAssertEqual(dnsServer(c, "fake")?["inet4_range"] as? String, ConfigVet.fakeRanges[0])
        let cache = (c["experimental"] as? O)?["cache_file"] as? O
        XCTAssertEqual(cache?["path"] as? String, "cache.db")
        XCTAssertEqual(cache?["store_fakeip"] as? Bool, true)
    }

    static let fritz = """

    [Interface]
    PrivateKey = aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMTI=
    Address = 192.168.178.201/24, fd00::201/64
    DNS = 192.168.178.1, fd00::1, fritz.box

    [Peer]
    PublicKey = 5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=
    PresharedKey = 5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=
    AllowedIPs = 192.168.178.0/24, 0.0.0.0/0, ::/0
    Endpoint = abc.myfritz.net:51820
    PersistentKeepalive = 25

    """
}

// MARK: - DNS policy

/// Every lookup reaches the engine's DNS rules: an app's own sent to the tunnel's resolver carries the app's path, one
/// made through the system resolver carries mDNSResponder's, and the engine's own carry none.
extension CompilerTests {
    fileprivate var mDNSResponder: String { "/usr/sbin/mDNSResponder" }
    fileprivate func path(_ app: String) -> String { "/Applications/\(app).app/Contents/MacOS/\(app)" }

    /// The server (or refusal) the engine's rules pick for a query that reaches the tunnel's resolver: the first DNS rule
    /// whose conditions all hold (`invert` turning the whole rule around, and names compared lowercased without the final
    /// dot, as the engine does), else `final`. It models the rule walk only: not the engine's own lookups (which skip
    /// the fake-IP server), lookups with an explicit server (which skip the rules) or what a resolver then answers.
    fileprivate func lookup(_ c: O, _ type: String, _ query: String, from process: String?, via inbound: String = "tun") -> String? {
        let name = query.lowercased().hasSuffix(".") ? String(query.lowercased().dropLast()) : query.lowercased()
        for r in dnsRules(c) {
            var hit = true
            if let inbounds = r["inbound"] as? [String] { hit = hit && inbounds.contains(inbound) }
            if let types = r["query_type"] as? [String] { hit = hit && types.contains(type) }
            if let suffixes = r["domain_suffix"] as? [String] { hit = hit && suffixes.contains { name == $0 || name.hasSuffix("." + $0) } }
            if let patterns = r["process_path_regex"] as? [String] {
                hit = hit && process.map { p in patterns.contains { (try? NSRegularExpression(pattern: $0))?.firstMatch(in: p, range: NSRange(p.startIndex..., in: p)) != nil } } == true
            }
            if (r["invert"] as? Bool) == true { hit.toggle() }
            guard hit else { continue }
            return r["action"] as? String == "predefined" ? r["rcode"] as? String : r["server"] as? String
        }
        return (c["dns"] as? O)?["final"] as? String
    }

    private static let otherTypes = ["TXT", "MX", "SRV", "HTTPS", "SVCB", "NULL", "ANY", "CNAME", "NS", "SOA", "CAA"]

    func testBlockedAppsLookupsAreRefusedBeforeAnyException() throws {
        var s = example
        s.apps["com.z"] = BLOCK
        s.prefs.killLevel = .internet
        let c = try compile(s, tsSuffix: "tail123.ts.net")
        // Only lookups from a tunnel's far side come before them.
        XCTAssertNotNil(dnsRules(c).first?["inbound"])
        let first = try XCTUnwrap(dnsRules(c).dropFirst().first)
        XCTAssertEqual(paths(first), [pat("com.z")])
        XCTAssertEqual(action(first), "predefined")
        XCTAssertEqual(first["rcode"] as? String, "REFUSED")
        XCTAssertNil(first["query_type"])
        // Every type, tailnet, local and private reverse names included.
        for (type, name) in [("A", "example.com"), ("AAAA", "example.com"), ("TXT", "x.example.com"), ("NULL", "t.example.com"),
                             ("A", "nas.tail123.ts.net"), ("TXT", "fritz.box"), ("PTR", "1.1.168.192.in-addr.arpa"), ("SRV", "_x._udp.local")] {
            XCTAssertEqual(lookup(c, type, name, from: path("com.z")), "REFUSED", "\(type) \(name)")
        }
        // Everyone else is unaffected.
        XCTAssertEqual(lookup(c, "A", "example.com", from: path("com.a")), "fake")
        XCTAssertEqual(lookup(c, "TXT", "example.com", from: path("com.a")), "dns-r-us")
        // Blocking during a pause (nothing but the blocks) too.
        var paused = Setup(routes: [], defaultRoute: DIRECT, apps: ["com.z": BLOCK])
        paused.prefs.killLevel = .internet
        let p = try compile(paused, links: [:], tsSuffix: "tail123.ts.net")
        XCTAssertEqual(action(try XCTUnwrap(dnsRules(p).first)), "predefined")
        for type in ["A", "TXT", "HTTPS"] { XCTAssertEqual(lookup(p, type, "example.com", from: path("com.z")), "REFUSED") }
    }

    func testOtherLookupsFollowTheAppsRouteOrAVpnNeverTheIspWithAVpnDefault() throws {
        let c = try compile(example)
        XCTAssertEqual((c["dns"] as? O)?["final"] as? String, "dns-r-nl")
        // The default is already a VPN: nothing more is needed than `final`.
        XCTAssertFalse(dnsRules(c).contains { $0["invert"] != nil })
        for type in Self.otherTypes {
            XCTAssertEqual(lookup(c, type, "example.com", from: mDNSResponder), "dns-r-nl", type)
            XCTAssertEqual(lookup(c, type, "example.com", from: nil), "dns-r-nl", type)
            XCTAssertEqual(lookup(c, type, "example.com", from: path("com.a")), "dns-r-us", type)
            XCTAssertEqual(lookup(c, type, "example.com", from: path("com.b")), "dns-r-it", type)
            XCTAssertEqual(lookup(c, type, "example.com", from: path("com.x")), "local", type)
            XCTAssertEqual(lookup(c, type, "example.com", from: path("com.unassigned")), "dns-r-nl", type)
        }
        for p in [mDNSResponder, path("com.a"), path("com.x")] {
            XCTAssertEqual(lookup(c, "A", "example.com", from: p), "fake")
            XCTAssertEqual(lookup(c, "AAAA", "example.com", from: p), "fake")
        }
    }

    func testWithDirectAsTheDefaultOtherLookupsStayLocal() throws {
        var s = example
        s.defaultRoute = DIRECT
        s.home = Home()
        let c = try compile(s)
        XCTAssertEqual((c["dns"] as? O)?["final"] as? String, "local")
        // Nothing sends the rest to a VPN: lookups through the system resolver are the local network's, as without apps on
        // a VPN (service discovery, Kerberos, captive portals). Apps on a VPN keep their own lookups on their route.
        XCTAssertFalse(dnsRules(c).contains { $0["invert"] != nil })
        for type in Self.otherTypes.filter({ $0 != "HTTPS" && $0 != "SVCB" }) + ["PTR"] {
            let name = type == "PTR" ? "8.8.8.8.in-addr.arpa" : "example.com"
            XCTAssertEqual(lookup(c, type, name, from: mDNSResponder), "local", type)
            XCTAssertEqual(lookup(c, type, name, from: nil), "local", type)
            XCTAssertEqual(lookup(c, type, name, from: path("com.unassigned")), "local", type)
            XCTAssertEqual(lookup(c, type, name, from: path("com.x")), "local", type)
            XCTAssertEqual(lookup(c, type, name, from: path("com.a")), "dns-r-us", type)
            XCTAssertEqual(lookup(c, type, name, from: path("com.b")), "dns-r-it", type)
        }
        XCTAssertEqual(lookup(c, "A", "example.com", from: mDNSResponder), "fake")
        XCTAssertEqual(lookup(c, "A", "example.com", from: path("com.a")), "fake")
        // Apps on Direct need no rule of their own: they follow the default.
        XCTAssertFalse(dnsRules(c).contains { paths($0) == [pat("com.x"), pat("com.y")] })
        // The order of the routes doesn't matter.
        s.routes = [s.routes[2], s.routes[0], s.routes[1]]
        XCTAssertEqual(lookup(try compile(s), "TXT", "example.com", from: mDNSResponder), "local")
        XCTAssertEqual(lookup(try compile(s), "TXT", "example.com", from: path("com.b")), "dns-r-it")
        // A Tailscale exit's apps keep theirs on the tailnet.
        var ts = example
        ts.home = Home(); ts.defaultRoute = DIRECT
        ts.routes = [Route(id: "ts", tsExit: "100.101.102.103", hue: 4)] + ts.routes
        ts.apps["com.n"] = "ts"
        let t = try compile(ts)
        XCTAssertEqual(lookup(t, "SRV", "_x._tcp.example.com", from: path("com.n")), "dns-r-ts")
        XCTAssertEqual(lookup(t, "SRV", "_x._tcp.example.com", from: mDNSResponder), "local")
        XCTAssertEqual(dnsServer(t, "dns-r-ts")?["detour"] as? String, "home-ts")
    }

    func testOpenVpnPushedResolverCanTakeTheOtherLookups() throws {
        let p = try Manual.parseOvpn(Fixture.text("ovpn/expressvpn.ovpn"), name: "ex", username: "u", password: "p")
        let s = Setup(routes: [Route(id: "ex", ovpn: p)], defaultRoute: DIRECT, apps: ["com.e": "ex", "com.x": DIRECT])
        let c = try compile(s, links: ["ex": .ovpn(sv("ex"), p)])
        XCTAssertEqual(dnsServer(c, "dns-ovpn-r-ex")?["type"] as? String, "openvpn")
        XCTAssertEqual(lookup(c, "TXT", "example.com", from: path("com.e")), "dns-ovpn-r-ex")
        XCTAssertEqual(lookup(c, "TXT", "example.com", from: mDNSResponder), "local")
        XCTAssertEqual(lookup(c, "TXT", "example.com", from: path("com.x")), "local")
        // As the default, it takes the rest.
        let d = try compile(Setup(routes: [Route(id: "ex", ovpn: p)], defaultRoute: "ex", apps: ["com.x": DIRECT]), links: ["ex": .ovpn(sv("ex"), p)])
        XCTAssertEqual(lookup(d, "TXT", "example.com", from: mDNSResponder), "dns-ovpn-r-ex")
        XCTAssertEqual(lookup(d, "TXT", "example.com", from: path("com.x")), "local")
    }

    func testWithNoVpnLookupsStayLocalAndBlockedBrowsersGetNoHints() throws {
        // Only blocks (a pause, or Direct with blocked apps): nothing to forward to, so local, as accepted; HTTPS and SVCB
        // through mDNSResponder are answered empty so a blocked browser's hints don't go out.
        var s = Setup(routes: [], defaultRoute: DIRECT, apps: ["com.z": BLOCK, "com.x": DIRECT])
        s.prefs.killLevel = .internet
        let c = try compile(s, links: [:])
        XCTAssertEqual(lookup(c, "TXT", "example.com", from: mDNSResponder), "local")
        XCTAssertEqual(lookup(c, "HTTPS", "example.com", from: mDNSResponder), "NOERROR")
        XCTAssertEqual(lookup(c, "SVCB", "example.com", from: mDNSResponder), "NOERROR")
        XCTAssertEqual(lookup(c, "TXT", "example.com", from: path("com.x")), "local")
        XCTAssertEqual(lookup(c, "TXT", "example.com", from: path("com.z")), "REFUSED")
        XCTAssertFalse(dnsRules(c).contains { $0["invert"] != nil })
        // Nothing blocked, nothing on a VPN: no rules for either.
        let plain = try compile(Setup(routes: [], defaultRoute: DIRECT, apps: ["com.x": DIRECT]), links: [:])
        XCTAssertFalse(dnsRules(plain).contains { $0["invert"] != nil || $0["rcode"] != nil })
        XCTAssertEqual(lookup(plain, "HTTPS", "example.com", from: mDNSResponder), "local")
    }

    func testPrivateReverseLookupsStayLocalPublicOnesDoNot() throws {
        // With a VPN as the default (whose `final` would otherwise take them) and with Direct, for an app on a VPN.
        for vpnDefault in [true, false] {
            var s = example
            s.defaultRoute = vpnDefault ? "nl" : DIRECT
            s.home = Home()
            let c = try compile(s)
            let rest = vpnDefault ? "dns-r-nl" : "local"
            for name in ["5.0.0.10.in-addr.arpa", "1.0.16.172.in-addr.arpa", "1.0.31.172.in-addr.arpa", "1.178.168.192.in-addr.arpa",
                         "1.1.254.169.in-addr.arpa", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa",
                         "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa", "b.e.f.ip6.arpa"] {
                XCTAssertEqual(lookup(c, "PTR", name, from: mDNSResponder), "local", name)
                XCTAssertEqual(lookup(c, "PTR", name, from: path("com.a")), "local", name)
            }
            // Public addresses, and ranges that merely start alike, are not local.
            for name in ["8.8.8.8.in-addr.arpa", "1.0.15.172.in-addr.arpa", "1.0.32.172.in-addr.arpa", "1.1.168.193.in-addr.arpa",
                         "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.e.f.ip6.arpa", "1.0.0.2.ip6.arpa", "110.in-addr.arpa"] {
                XCTAssertEqual(lookup(c, "PTR", name, from: mDNSResponder), rest, name)
                XCTAssertEqual(lookup(c, "PTR", name, from: path("com.a")), "dns-r-us", name)
            }
            // Only reverse lookups: another type under those names follows the rest.
            XCTAssertEqual(lookup(c, "TXT", "5.0.0.10.in-addr.arpa", from: path("com.a")), "dns-r-us")
            XCTAssertEqual(lookup(c, "PTR", "5.0.0.10.IN-ADDR.ARPA.", from: mDNSResponder), "local")
            // With LAN access off too (unlike local names): no VPN's resolver can answer them.
            s.prefs.lan = false
            let off = try compile(s)
            XCTAssertEqual(lookup(off, "PTR", "5.0.0.10.in-addr.arpa", from: path("com.a")), "local")
            XCTAssertEqual(lookup(off, "TXT", "fritz.box", from: path("com.a")), "dns-r-us")
            // A blocked app's are refused first, like the rest of its lookups.
            s.apps["com.z"] = BLOCK
            s.prefs.killLevel = .internet
            XCTAssertEqual(lookup(try compile(s), "PTR", "5.0.0.10.in-addr.arpa", from: path("com.z")), "REFUSED")
        }
        XCTAssertEqual(lookup(try compile(example), "TXT", "FRITZ.BOX.", from: mDNSResponder), "local")
    }

    func testHomeTailscaleAloneSendsNothingToAVpn() throws {
        // Reaching the tailnet is no exit: with Direct as the default and no route in use, other lookups stay local.
        let s = Setup(routes: [], defaultRoute: DIRECT, apps: ["com.x": DIRECT], home: Home(tailscale: true))
        let c = try compile(s, links: [:], tsSuffix: "tail123.ts.net")
        XCTAssertEqual(lookup(c, "TXT", "example.com", from: mDNSResponder), "local")
        XCTAssertEqual(lookup(c, "TXT", "nas.tail123.ts.net", from: mDNSResponder), "dns-tailnet")
        XCTAssertFalse(dnsRules(c).contains { $0["invert"] != nil || $0["rcode"] != nil && $0["inbound"] == nil })
    }

    func testTailnetNamesKeepTheirResolver() throws {
        let c = try compile(example, tsSuffix: "tail123.ts.net")
        XCTAssertEqual(lookup(c, "A", "nas.tail123.ts.net", from: mDNSResponder), "dns-tailnet")
        XCTAssertEqual(lookup(c, "TXT", "nas.tail123.ts.net", from: path("com.a")), "dns-tailnet")
        var direct = example
        direct.defaultRoute = DIRECT
        XCTAssertEqual(lookup(try compile(direct, tsSuffix: "tail123.ts.net"), "SRV", "_x._tcp.nas.tail123.ts.net", from: mDNSResponder), "dns-tailnet")
    }

    /// Reverse lookups of tailnet addresses (100.64/10, fd7a:115c:a1e0::/48), any type, go to the tailnet's resolver while
    /// the tailnet is reached, not to the local network's or a VPN's (where the tailnet's DNS sends them then is its own).
    func testTailnetReverseLookupsStayOnTheTailnet() throws {
        let v6 = "4.3.2.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa"
        for vpnDefault in [true, false] {
            var s = example
            s.defaultRoute = vpnDefault ? "nl" : DIRECT
            s.apps["com.z"] = BLOCK
            s.prefs.killLevel = .internet
            let c = try compile(s, tsSuffix: "tail123.ts.net")
            for name in ["5.6.64.100.in-addr.arpa", "1.2.127.100.in-addr.arpa", "100.100.100.100.in-addr.arpa", v6] {
                for type in ["PTR", "TXT", "A"] {
                    XCTAssertEqual(lookup(c, type, name, from: mDNSResponder), "dns-tailnet", "\(type) \(name)")
                    XCTAssertEqual(lookup(c, type, name, from: path("com.a")), "dns-tailnet", "\(type) \(name)")
                }
                XCTAssertEqual(lookup(c, "PTR", name, from: path("com.z")), "REFUSED")
            }
            // Next door: the ISP's shared range around it, and other unique-local addresses (local, as any private one).
            XCTAssertEqual(lookup(c, "PTR", "1.2.63.100.in-addr.arpa", from: path("com.a")), "dns-r-us")
            XCTAssertEqual(lookup(c, "PTR", "1.2.128.100.in-addr.arpa", from: path("com.a")), "dns-r-us")
            XCTAssertEqual(lookup(c, "PTR", "1.1.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa", from: path("com.a")), "local")
        }
        // Tailscale only for an exit, the tailnet not reached: no tailnet resolver, they follow the rest.
        var exit = example
        exit.home = Home()
        exit.routes.append(Route(id: "ts", tsExit: "100.101.102.103", hue: 4)); exit.apps["com.n"] = "ts"
        let e = try compile(exit)
        XCTAssertNil(dnsServer(e, "dns-tailnet"))
        XCTAssertEqual(lookup(e, "PTR", "5.6.64.100.in-addr.arpa", from: mDNSResponder), "dns-r-nl")
        XCTAssertEqual(lookup(e, "PTR", v6, from: mDNSResponder), "local")
    }
}

// MARK: - Golden configs

/// The exact bytes the compiler writes for a spread of setups, frozen before refactoring it: every refactor step must
/// reproduce them. A missing or changed fixture fails; run with UPDATE_GOLDEN=1 to write them after an intended change.
extension CompilerTests {
    private var goldenDir: URL { URL(fileURLWithPath: #filePath).deletingLastPathComponent().appending(path: "Fixtures/golden") }

    /// Tailscale's own UDP port is drawn once per run of the app; the fixtures don't freeze it.
    private func withoutTSListenPort(_ config: String) -> String {
        config.replacingOccurrences(of: #""listen_port":\d+,"state_directory""#, with: #""state_directory""#, options: .regularExpression)
    }

    private func goldenCases() throws -> [(String, String)] {
        try goldenInputs().map { name, input in (name, withoutTSListenPort(try checkedRaw(input))) }
    }

    private func goldenInputs() throws -> [(String, Compiler.Input)] {
        var out: [(String, Compiler.Input)] = []
        func add(_ name: String, _ s: Setup, links: [String: Link]? = nil, tsSuffix: String? = nil, probe: (port: Int, password: String)? = nil) throws {
            out.append((name, Compiler.Input(setup: s, links: links ?? self.links(s), apps: patterns(s),
                                             selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: tsSuffix, probe: probe)))
        }
        try add("example", example)
        for blocked: Set<String> in [["us"], ["nl"]] {
            let input = Compiler.Input(setup: example, links: links(example).filter { !blocked.contains($0.key) }, blocked: blocked,
                                       apps: patterns(example), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil)
            out.append(("blocked-\(blocked.first!)", input))
        }
        var direct = example; direct.defaultRoute = DIRECT
        try add("direct-default", direct)
        try add("probe", example, probe: (port: 40123, password: "p"))
        var junk = example; junk.opts["nord"] = ["junk": "on"]
        try add("wireguard-junk", junk, links: LinkPicker.ported(junk, links(junk), step: [:]))
        let disguised = disguising()
        try add("ivpn-disguise", disguised.setup, links: LinkPicker.ported(disguised.setup, disguised.links, step: [:]))
        let mullvad = mullvading()
        try add("mullvad-disguise", mullvad.setup, links: LinkPicker.ported(mullvad.setup, mullvad.links, step: [:]))
        let through = viaSetup()
        try add("via", through, links: LinkPicker.ported(through, links(through), step: [:]))
        let hopped = nativeHopSetup()
        try add("native-multihop", hopped.setup, links: LinkPicker.ported(hopped.setup, hopped.links, step: [:]))
        try add("empty", Setup(routes: [], defaultRoute: DIRECT), links: [:])
        var internet = example; internet.apps["com.blocked"] = BLOCK; internet.prefs.killLevel = .internet
        try add("kill-internet-blocked", internet)
        var home = internet; home.prefs.killLevel = .home
        try add("kill-home-blocked", home)
        var lanOff = example; lanOff.prefs.lan = false
        try add("lan-off", lanOff)
        var wg = example; wg.routes.append(Route(id: "w1", wg: try WgConf.parse(Self.fritz, name: "Home box"), hue: 3)); wg.apps["com.c"] = "w1"
        try add("custom-wireguard", wg)
        let ssUser = Data("chacha20-ietf-poly1305:secret".utf8).base64EncodedString()
        var ss = example
        ss.routes.append(Route(id: "s1", ss: try Manual.parseSs("ss://\(ssUser)@ss.example.net:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.com#Mine"), hue: 4))
        ss.apps["com.c"] = "s1"
        try add("shadowsocks-plugin", ss)
        var exit = example; exit.home = Home(); exit.routes.append(Route(id: "ts", tsExit: "nas", hue: 4)); exit.apps["com.n"] = "ts"
        try add("tailscale-exit", exit)
        var homeWg = example
        homeWg.home = Home(subnets: ["10.42.0.0/16"], wg: try WgConf.parse(Self.fritz, name: "Home"))
        homeWg.routes.append(Route(id: "ts", tsExit: "100.101.102.103", hue: 4)); homeWg.apps["com.n"] = "ts"
        try add("home-wireguard-and-exit", homeWg)
        let ovpn = try Manual.parseOvpn(Fixture.text("ovpn/nord-double.udp.ovpn"), name: "dv", username: "u", password: "p")
        var other = ovpn; other.username = "other"
        var openvpn = example; openvpn.home = Home()
        openvpn.routes = [nl(), Route(id: "ex", loc: Location(provider: "expressvpn", countryCode: "JP", country: "Japan"))]
        openvpn.apps = ["com.e": "ex"]
        try add("openvpn", openvpn, links: ["nl": .ovpn(sv("nl"), ovpn), "ex": .ovpn(sv("exx"), other)])
        // AirVPN over OpenVPN TCP 443: the profile the generator makes for the device, on the provider's own route.
        let airProfile = try Manual.parseOvpn(Fixture.text("ovpn/airvpn.tcp.ovpn"), name: "Alpha", username: "", password: "")
        var airOvpn = example; airOvpn.home = Home()
        airOvpn.routes = [Route(id: "air", loc: Location(provider: "airvpn", country: "Netherlands", proto: "openvpn_tcp"))]
        airOvpn.defaultRoute = "air"; airOvpn.apps = ["com.e": "air"]
        try add("airvpn-openvpn", airOvpn, links: ["air": .ovpn(sv("air"), airProfile)])
        var headscale = example; headscale.home.tsControlUrl = "https://hs.example.com"
        try add("headscale", headscale)
        try add("tailnet-suffix", example, tsSuffix: "tail123.ts.net")
        var paused = Setup(routes: [], defaultRoute: DIRECT, apps: ["com.blocked": BLOCK], favorites: [], prefs: Prefs())
        paused.prefs.killLevel = .internet
        try add("paused", paused, links: [:], tsSuffix: "tail123.ts.net")
        var tsDefault = example; tsDefault.home = Home(); tsDefault.home.tsControlUrl = "https://1-control.example.com"
        tsDefault.routes.append(Route(id: "ts", tsExit: "nas", hue: 4)); tsDefault.defaultRoute = "ts"
        try add("tailscale-default-exit-headscale-probe", tsDefault, probe: (port: 40123, password: "p"))
        try add("direct-default-home-tailscale-probe", direct, probe: (port: 40123, password: "p"))
        try add("probe-no-exits", Setup(routes: [], defaultRoute: DIRECT), links: [:], probe: (port: 40123, password: "p"))
        var filteredRoutes = example; filteredRoutes.prefs.filter = Filter(id: "quad9", routes: true)
        try add("filter-vpn-routes", filteredRoutes)
        var filteredDefault = direct; filteredDefault.prefs.filter = Filter(id: "quad9", direct: true)
        try add("filter-direct-default", filteredDefault)
        var filteredApps = example; filteredApps.prefs.filter = Filter(id: "quad9", apps: ["com.x": true])
        try add("filter-direct-apps", filteredApps)
        out.append(("no-rules", manualPreviewInput()))
        return out
    }

    /// The goldens are compared as text; this also has the engine unbraid ships build each of them. Skipped, visibly,
    /// on a Mac without tools/build-cli.sh's build (every other compiled config is then checked by ConfigVet only).
    func testThePinnedEngineAcceptsEveryGoldenConfig() throws {
        guard let engine = try ProviderFixtures.engine() else { throw XCTSkip("sing-box-cli-mac not found: run tools/build-cli.sh") }
        for (name, config) in try goldenCases() {
            let refusal = ProviderFixtures.engineRefusal(config, engine)
            XCTAssertNil(refusal, "\(name): \(refusal ?? "")")
        }
        // And it is a check: a value it can't decode is refused, naming the field but never the value (it can be a key).
        XCTAssertEqual(ProviderFixtures.engineRefusal(#"{"dns":{"rules":[{"action":"predefined","rcode":"NOPE"}]}}"#, engine), "refused at dns.rules[0].rcode")
        let key = "dW5icmFpZC10ZXN0LXByaXZhdGUta2V5LTAwMDAwMDE="
        let refusal = ProviderFixtures.engineRefusal(#"{"endpoints":[{"type":"\#(key)","tag":"x"}]}"#, engine)
        XCTAssertNotNil(refusal)
        XCTAssertFalse(refusal?.contains(key) ?? true)
    }

    func testEngineRefusalsNeverQuoteValues() {
        let key = "dW5icmFpZC10ZXN0LXByaXZhdGUta2V5LTAwMDAwMDE="
        let decode = "FATAL[0000] decode config at /tmp/x/config.json: endpoints[0].private_key: illegal base64 \(key)"
        XCTAssertEqual(ProviderFixtures.refusalReason(decode, 1), "refused at endpoints[0].private_key")
        for out in ["FATAL[0000] create service: initialize endpoint[0]: \(key)", "FATAL[0000] decode config at /tmp/x/config.json: \(key): x", ""] {
            XCTAssertFalse(ProviderFixtures.refusalReason(out, 1).contains(key), out)
        }
    }

    /// With the kill switch on, macOS sends mDNSResponder's own DNS packets into the tunnel, and the compiled config has the
    /// engine answer every one of them itself (hijack-dns). So the engine's own lookups must never go through
    /// mDNSResponder: in sing-box 1.14.7 they did, got the engine's own stand-in answers back, and every Direct connection
    /// failed (2026-12-16). Pins both halves: the config answers mDNSResponder's packets, whatever resolver they are sent
    /// to, and the engine keeps its own lookups on its own sockets (tools/sing-box-darwin-own-dns.patch).
    func testTheEngineNeverResolvesThroughMDNSResponderWhoseLookupsItAnswers() throws {
        for defaultRoute in [DIRECT, "nl"] {
            var setup = example
            setup.defaultRoute = defaultRoute
            setup.prefs.killLevel = .internet
            let input = Compiler.Input(setup: setup, links: links(setup), apps: patterns(setup), selfPattern: Compiler.pattern(forPath: selfApp))
            let walk = try EngineWalk(Compiler.compile(input))
            for resolver in ["192.168.178.1", "9.9.9.9", "2001:db8::53"] {
                XCTAssertEqual(walk.firstLiteralRouteAction("/usr/sbin/mDNSResponder", ip: resolver, network: "udp", port: 53),
                               "hijack-dns", "\(defaultRoute) \(resolver)")
            }
            XCTAssertTrue(walk.lookup("example.com", "A", process: "/usr/sbin/mDNSResponder") { _, _, _ in nil }.hasPrefix("server:"),
                          defaultRoute)
        }
        let patch = try XCTUnwrap(ProviderFixtures.enginePatches()?.first { $0.name == "sing-box-darwin-own-dns.patch" })
        let text = try XCTUnwrap(String(data: patch.data, encoding: .utf8))
        XCTAssertTrue(text.contains("+\tif C.IsDarwin && !C.IsIos {\n+\t\treturn false\n+\t}\n"), "macOS never takes the system resolver")
        XCTAssertTrue(text.contains("+//go:build !windows && !(darwin && cgo)"), "the network's resolvers come from dnsinfo on macOS")
    }

    /// Each change to the engine is named, with its date, in the notices the app carries.
    func testEveryEnginePatchIsInTheNotices() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        let source = try String(contentsOf: root.appending(path: "tools/notices/changes-sing-box.txt"), encoding: .utf8)
        let shipped = try String(contentsOf: root.appending(path: "Resources/notices.txt"), encoding: .utf8)
        let patches = try XCTUnwrap(ProviderFixtures.enginePatches())
        XCTAssertFalse(patches.isEmpty)
        for patch in patches {
            XCTAssertTrue(source.contains(patch.name), "\(patch.name) has no line in tools/notices/changes-sing-box.txt")
            XCTAssertTrue(shipped.contains(patch.name), "\(patch.name): run tools/notices.sh")
        }
    }

    /// The CLI's stamp (tools/build-cli.sh) names the source commit and the patches it was built with: another commit, a
    /// patch added, dropped, renamed or changed since, or a stamp left beside another binary, and the CLI is refused. Same
    /// format as the script writes.
    func testTheEngineCheckRefusesACliBuiltWithOtherPatches() throws {
        let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        let a = "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"
        let pin = "36c518d82febfc36a2ce65ab5557ab14948e9afa", other = "c005f35300ce76427dc285481ec5695f5b179cd2"
        XCTAssertEqual(ProviderFixtures.enginePin(), pin, "tools/build-libbox.sh pins the reviewed engine release")
        // The engine's OpenVPN module is patched too (tools/build-libbox.sh), so its patches are part of the stamp.
        let names = ProviderFixtures.enginePatches()?.map(\.name) ?? []
        XCTAssertTrue(names.contains("sing-box-darwin-udp-owner.patch"))
        XCTAssertTrue(names.contains("sing-box-z-deps-security.patch"))
        XCTAssertTrue(names.contains { $0.hasPrefix("sing-box-") } && names.contains { $0.hasPrefix("sing-openvpn-") }, "\(names)")
        let patches = [(name: "sing-box-b.patch", data: Data("a".utf8)), (name: "sing-box-a.patch", data: Data())]
        XCTAssertEqual(ProviderFixtures.stamp(source: pin, patches: patches, binary: Data("a".utf8)),
                       "source \(pin)\npatch sing-box-a.patch \(empty)\npatch sing-box-b.patch \(a)\nbinary \(a)\n")
        let dir = FileManager.default.temporaryDirectory.appending(path: "unbraid-stamp-\(UUID())")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let bin = dir.appending(path: "cli"), stamp = dir.appending(path: "cli.patches")
        try Data("a".utf8).write(to: bin)
        try Data(ProviderFixtures.stamp(source: pin, patches: patches, binary: Data("a".utf8)).utf8).write(to: stamp)
        XCTAssertTrue(ProviderFixtures.matchesStamp(bin, source: pin, patches: patches))
        XCTAssertTrue(ProviderFixtures.matchesStamp(bin, source: pin, patches: patches.reversed()))
        XCTAssertFalse(ProviderFixtures.matchesStamp(bin, source: other, patches: patches))
        XCTAssertFalse(ProviderFixtures.matchesStamp(bin, source: pin, patches: patches + [(name: "sing-box-c.patch", data: Data("c".utf8))]))
        XCTAssertFalse(ProviderFixtures.matchesStamp(bin, source: pin, patches: [patches[0]]))
        XCTAssertFalse(ProviderFixtures.matchesStamp(bin, source: pin, patches: [(name: "sing-box-b.patch", data: Data("b".utf8)), patches[1]]))
        XCTAssertFalse(ProviderFixtures.matchesStamp(bin, source: pin, patches: [(name: "sing-box-z.patch", data: Data("a".utf8)), patches[1]]))
        let withModule = patches + [(name: "sing-openvpn-a.patch", data: Data("a".utf8))]
        XCTAssertEqual(ProviderFixtures.stamp(source: pin, patches: withModule.reversed(), binary: Data("a".utf8)),
                       "source \(pin)\npatch sing-box-a.patch \(empty)\npatch sing-box-b.patch \(a)\npatch sing-openvpn-a.patch \(a)\nbinary \(a)\n")
        XCTAssertFalse(ProviderFixtures.matchesStamp(bin, source: pin, patches: withModule))
        // A stamp from before the source line (patches and binary only) is refused too.
        try Data(ProviderFixtures.stamp(source: pin, patches: patches, binary: Data("a".utf8)).utf8.dropFirst("source \(pin)\n".utf8.count)).write(to: stamp)
        XCTAssertFalse(ProviderFixtures.matchesStamp(bin, source: pin, patches: patches))
        try Data(ProviderFixtures.stamp(source: pin, patches: patches, binary: Data("a".utf8)).utf8).write(to: stamp)
        try Data("b".utf8).write(to: bin)
        XCTAssertFalse(ProviderFixtures.matchesStamp(bin, source: pin, patches: patches))
        try Data("a".utf8).write(to: bin)
        try FileManager.default.removeItem(at: stamp)
        XCTAssertFalse(ProviderFixtures.matchesStamp(bin, source: pin, patches: patches))
    }

    /// Every patch in tools/ is part of what the engine is recorded as built from: the framework's provenance
    /// (tools/engine-manifest.sh, recorded in Frameworks/Libbox.sha256 and checked by the Xcode build) and the patch set the
    /// CLI's stamp must match. A sing-tun or gVisor patch counts like sing-box's own: left out of either, an engine built
    /// without it would pass as this checkout's.
    func testEveryEnginePatchIsInTheEngineProvenance() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        let tools = root.appending(path: "tools")
        let all = try FileManager.default.contentsOfDirectory(atPath: tools.path).filter { $0.hasSuffix(".patch") }.sorted()
        XCTAssertTrue(all.contains { $0.hasPrefix("sing-box-") }, "\(all)")
        XCTAssertEqual(ProviderFixtures.enginePatches()?.map(\.name).sorted(), all)
        // sing-tun is patched: TCP fallback source ports start from a random place after an engine restart.
        XCTAssertTrue(all.contains("sing-tun-zz-tcp-restart-ports.patch"), "\(all)")
        func provenance(_ root: URL) throws -> [String] {
            let process = Process(), out = Pipe()
            process.executableURL = URL(fileURLWithPath: "/bin/bash")
            process.arguments = [root.appending(path: "tools/engine-manifest.sh").path, "--provenance"]
            process.standardOutput = out
            try process.run()
            let data = out.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            XCTAssertEqual(process.terminationStatus, 0)
            return String(decoding: data, as: UTF8.self).split(separator: "\n").compactMap { line in
                let f = line.split(separator: " ")
                return f.count == 3 && f[0] == "patch" ? String(f[1]) : nil
            }
        }
        XCTAssertEqual(try provenance(root).sorted(), all)
        // The same script on a copy of tools/ that also holds a sing-tun and a gVisor patch lists them too.
        let copy = FileManager.default.temporaryDirectory.appending(path: "unbraid-provenance-\(UUID())")
        defer { try? FileManager.default.removeItem(at: copy) }
        try FileManager.default.createDirectory(at: copy.appending(path: "Frameworks"), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: copy.appending(path: "tools"), withIntermediateDirectories: true)
        for n in all + ["build-libbox.sh", "engine-manifest.sh", "netbird-source.sh"] {
            try FileManager.default.copyItem(at: tools.appending(path: n), to: copy.appending(path: "tools/\(n)"))
        }
        let added = ["gvisor-zz-provenance.patch", "sing-tun-zz-provenance.patch"]
        for n in added { try Data(n.utf8).write(to: copy.appending(path: "tools/\(n)")) }
        let listed = try provenance(copy)
        XCTAssertEqual(listed.sorted(), (all + added).sorted())
        XCTAssertEqual(Set(listed).count, listed.count, "each patch once")
        // Without one of NetBird's patches there is no record at all.
        try FileManager.default.removeItem(at: copy.appending(path: "tools/netbird-wireguard-go-wake.patch"))
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/bash")
        process.arguments = [copy.appending(path: "tools/engine-manifest.sh").path, "--provenance"]
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        process.waitUntilExit()
        XCTAssertNotEqual(process.terminationStatus, 0)
    }

    func testTagCheckFindsWhatTheEngineWouldMiss() throws {
        var c = try parse(try raw(example))
        XCTAssertEqual(tagProblems(c), [])
        var dns = c["dns"] as! O
        dns["rules"] = (dns["rules"] as! [O]) + [["server": "nope"]]
        dns["servers"] = (dns["servers"] as! [O]) + [["type": "openvpn", "tag": "o", "endpoint": "direct"], ["type": "tailscale", "tag": "t", "endpoint": "r-nl"],
                                                   ["type": "udp", "tag": "u", "server": "9.9.9.9", "detour": "gone"]]
        c["dns"] = dns
        var route = c["route"] as! O
        route["final"] = "missing"
        c["route"] = route
        XCTAssertEqual(Set(tagProblems(c)), ["dns rule to nope", "resolver endpoint direct", "resolver endpoint r-nl", "resolver detour gone", "route final missing"])
    }

    /// With the filter on for Direct traffic, lookups macOS makes for apps on a VPN would reach the filter from this Mac's
    /// own address: HTTPS and SVCB are answered empty, as they are with the local resolver.
    func testDirectFilterKeepsHttpsLookupsOfVpnAppsEmpty() throws {
        let config = try XCTUnwrap(try goldenCases().first { $0.0 == "filter-direct-default" }?.1)
        let json = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(config.utf8)) as? [String: Any])
        let rules = try XCTUnwrap((json["dns"] as? [String: Any])?["rules"] as? [[String: Any]])
        XCTAssertTrue(rules.contains { ($0["query_type"] as? [String]) == ["HTTPS", "SVCB"] && $0["rcode"] as? String == "NOERROR" })
    }

    func testAnAppChosenOnTheDefaultRouteCompilesLikeOneFollowingIt() throws {
        var following = example
        following.apps = [:]
        var chosen = following
        chosen.apps = ["com.x": following.defaultRoute]
        let apps = ["com.x": [Compiler.pattern(forPath: "/Applications/X.app")]]
        XCTAssertEqual(try raw(chosen, apps: apps), try raw(following, apps: apps))
    }

    func testADefaultRouteThatNamesNoRouteIsRefusedNotSentDirect() throws {
        // A saved setup whose routes list couldn't be read keeps its default and apps, but the routes fall back to the built-in one.
        let json = #"{"routes":[{"hue":1}],"defaultRoute":"r1","apps":{"com.a":"r2","com.b":"block"}}"#
        let damaged = try JSONDecoder().decode(Setup.self, from: Data(json.utf8))
        XCTAssertNil(damaged.route(damaged.defaultRoute))
        XCTAssertThrowsError(try raw(damaged))
        // With another route in use the tunnel it names doesn't exist either: refused the same way.
        var other = example
        other.defaultRoute = "gone"
        XCTAssertThrowsError(try raw(other))
        // Direct stays valid, and so does a default that is one of the routes.
        var direct = example
        direct.defaultRoute = DIRECT
        XCTAssertNoThrow(try raw(direct))
        XCTAssertNoThrow(try raw(example))
    }

    /// An AirVPN route over OpenVPN compiles to an OpenVPN endpoint to the one address on 443 over TCP (every config here
    /// is also checked by the shipped engine, `raw`), with the tunnel's pushed DNS answering for it.
    func testAnAirVpnOpenVpnRouteCompilesToAnOpenVpnEndpoint() throws {
        let profile = try Manual.parseOvpn(Fixture.text("ovpn/airvpn.tcp.ovpn"), name: "Alpha", username: "", password: "")
        var s = example; s.home = Home()
        s.routes = [Route(id: "air", loc: Location(provider: "airvpn", country: "Netherlands", proto: "openvpn_tcp"))]
        s.defaultRoute = "air"; s.apps = ["com.e": "air"]
        let c = try compile(s, links: ["air": .ovpn(sv("air"), profile)])
        let endpoint = try XCTUnwrap(((c["endpoints"] as? [O]) ?? []).first { $0["type"] as? String == "openvpn-client" })
        XCTAssertEqual(endpoint["tag"] as? String, "r-air")
        let servers = (endpoint["servers"] as? [O]) ?? [endpoint]
        XCTAssertEqual(servers.compactMap { $0["server"] as? String }, ["1.2.3.5"])
        XCTAssertEqual(servers.compactMap { $0["server_port"] as? Int }, [443])
        XCTAssertEqual(servers.compactMap { $0["network"] as? String }, ["tcp"])
        XCTAssertEqual(dnsServer(c, "dns-ovpn-r-air")?["type"] as? String, "openvpn")
    }

    func testEmptyManualPreviewsMatchAllGoldenConfigBytes() throws {
        for (name, input) in try goldenInputs() {
            let url = goldenDir.appending(path: "\(name).json")
            let compiled = try Compiler.compile(input)
            let bytes = try Data(contentsOf: url)
            XCTAssertEqual(Data(withoutTSListenPort(compiled).utf8), bytes, name)
            let golden = String(decoding: bytes, as: UTF8.self)
            let dns = try Compiler.manualDNSPreview(input, rules: [])
            let connect = try Compiler.manualConnectPreview(input, rules: [])
            // Bytes, not strings: Swift's string equality would take two spellings of the same characters as one.
            XCTAssertEqual(topLevelValue("dns", in: golden), Array(dns.section.string.utf8), name)
            XCTAssertEqual(topLevelValue("dns", in: golden), Array(connect.dnsSection.string.utf8), name)
            XCTAssertEqual(topLevelValue("route", in: golden), Array(connect.routeSection.string.utf8), name)
        }
    }

    /// The exact bytes of one top-level value of a compact JSON object, found by scanning (strings and nesting respected).
    private func topLevelValue(_ key: String, in json: String) -> [UInt8]? {
        let bytes = Array(json.utf8), want = Array("\"\(key)\":".utf8)
        var depth = 0, i = 0
        while i < bytes.count {
            let c = bytes[i]
            if c == UInt8(ascii: "\"") {
                var j = i + 1
                while bytes[j] != UInt8(ascii: "\"") { j += bytes[j] == UInt8(ascii: "\\") ? 2 : 1 }
                if depth == 1, Array(bytes[i...min(j + 1, bytes.count - 1)]) == want {
                    var k = j + 2, d = 0
                    while k < bytes.count {
                        let b = bytes[k]
                        if b == UInt8(ascii: "\"") {
                            k += 1
                            while bytes[k] != UInt8(ascii: "\"") { k += bytes[k] == UInt8(ascii: "\\") ? 2 : 1 }
                        } else if b == UInt8(ascii: "{") || b == UInt8(ascii: "[") { d += 1 }
                        else if b == UInt8(ascii: "}") || b == UInt8(ascii: "]") {
                            if d == 0 { break }
                            d -= 1
                        } else if b == UInt8(ascii: ","), d == 0 { break }
                        k += 1
                    }
                    return Array(bytes[(j + 2)..<k])
                }
                i = j + 1
                continue
            }
            if c == UInt8(ascii: "{") || c == UInt8(ascii: "[") { depth += 1 }
            if c == UInt8(ascii: "}") || c == UInt8(ascii: "]") { depth -= 1 }
            i += 1
        }
        return nil
    }

    func testCompiledConfigsMatchTheGoldenFixtures() throws {
        let update = ProcessInfo.processInfo.environment["UPDATE_GOLDEN"] == "1"
        for (name, config) in try goldenCases() {
            let url = goldenDir.appending(path: "\(name).json")
            if update {
                try FileManager.default.createDirectory(at: goldenDir, withIntermediateDirectories: true)
                try Data(config.utf8).write(to: url)
            } else {
                XCTAssertEqual(try? Data(contentsOf: url), Data(config.utf8), "\(name): the compiled config changed, or its fixture is missing")
            }
        }
    }

    func testTailnetDNSOffMatchesEveryGoldenFixture() throws {
        for (name, original) in try goldenInputs() {
            var input = original
            input.setup.prefs.tailnetDns = false
            input.setup.home.tsDns = try Self.previewTailnet(controlURL: input.setup.home.tsControlUrl ?? "https://controlplane.tailscale.com")
            let url = goldenDir.appending(path: "\(name).json")
            XCTAssertEqual(try Data(contentsOf: url), Data(withoutTSListenPort(try Compiler.compile(input)).utf8), name)
        }
    }
}

// MARK: Websites across states

extension CompilerTests {
    /// A seeded set of setups and states, with ordinary and private names among their websites.
    func siteStates(_ count: Int) -> [(setup: Setup, suffix: String?)] {
        var seed: UInt64 = 0x0c0_ffee
        func next(_ n: Int) -> Int { seed = seed &* 6364136223846793005 &+ 1442695040888963407; return Int(seed >> 33) % n }
        let names = ["example.com", "api.example.com", "netflix.com", "tracker.example", "cdn.tracker.example", "news.example.org", "example.org",
                     "printer.lan", "router.home.arpa", "box.fritz.box", "svc.internal", "app.tail9999.ts.net", "nas.tail123.ts.net", "corp.example",
                     "nas.corp.example", "tail123.ts.net", "168.192.in-addr.arpa", "go.co", "xn--bcher-kva.de"]
        let routes = ["nl", "us", "it", DIRECT, BLOCK]
        return (0..<count).map { _ in
            var s = example
            s.defaultRoute = ["nl", "us", DIRECT][next(3)]
            s.prefs.lan = next(2) == 0
            s.home.tailscale = next(2) == 0
            if next(3) == 0 { s.home.tsControlUrl = "https://hs.example" }
            if next(2) == 0 { s.apps["com.b"] = nil }
            s.sites = Dictionary((0..<next(10)).map { _ in (names[next(names.count)], routes[next(routes.count)]) }) { a, _ in a }
            // The domain the user accepted is kept in Home; the engine's tailnet rules get it while Tailscale runs.
            let suffix = [nil, "tail123.ts.net", "corp.example"][next(3)]
            s.home.tsSuffix = suffix
            s.home.tsSuffixConfirmed = true
            return (s, s.tailscale ? suffix : nil)
        }
    }

    /// The names that can't have a website rule (devices on the own network, this Mac, address lookups, Tailscale's
    /// names and the tailnet's own domain as the user accepted it), read from the saved setup alone.
    func privateZones(_ s: Setup, _ suffix: String?) -> [String] {
        ["local", "lan", "home.arpa", "fritz.box", "internal", "localhost", "arpa", "ts.net"] + [s.home.tsSuffix].compactMap { $0 }
    }

    /// The names walked for `s`: each website's name and one under it, an ordinary name and one in each private zone.
    func probes(_ s: Setup) -> [String] {
        Array(Set(s.sites.keys.flatMap { [$0, "zz-check." + $0] } + ["unbraid-check.example", "nas.lan", "nas.tail123.ts.net", "nas.corp.example"])).sorted()
    }

    static let walkPrograms = ["/Applications/com.a.app/Contents/MacOS/main", "/Applications/com.x.app/Contents/MacOS/main", "/Applications/Other.app/Contents/MacOS/other"]

    /// For 400 seeded setups and states, every name a website rule or a private zone touches, from an app on a route, a
    /// Direct app and any other program, walked through the compiled config as the engine walks it: what a name outside
    /// the names that can't have a rule gets (its A and TXT answers, then where the connection goes and whose resolver it
    /// used) is recorded in `Tests/Fixtures/sites-outcomes.txt`, one fingerprint per setup. Every name outside that set
    /// went the same way under the release candidate's compiler; the set's own names now never take a website's rule.
    func testOrdinaryNamesGoWhereTheyWentBefore() throws {
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appending(path: "Fixtures/sites-outcomes.txt")
        var lines: [String] = []
        for (i, state) in siteStates(400).enumerated() {
            let s = state.setup
            let input = Compiler.Input(setup: s, links: links(s), apps: patterns(s), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: state.suffix)
            let config = try Compiler.compile(input)
            if let engine = try ProviderFixtures.engine() { XCTAssertNil(ProviderFixtures.engineRefusal(config, engine), "setup \(i)") }
            let walk = try EngineWalk(config)
            let zones = privateZones(s, state.suffix)
            var out: [String] = []
            for name in probes(s) where !zones.contains(where: { name == $0 || name.hasSuffix("." + $0) }) {
                for p in Self.walkPrograms { out.append("\(name) \(p.split(separator: "/")[1]) \(walk.outcome(p, name))") }
            }
            if let dump = ProcessInfo.processInfo.environment["SITES_DUMP"] {
                var all: [String] = []
                for name in probes(s) { for p in Self.walkPrograms { all.append("\(i) \(name) \(p.split(separator: "/")[1]) \(walk.outcome(p, name))") } }
                let h = FileHandle(forWritingAtPath: dump) ?? { FileManager.default.createFile(atPath: dump, contents: nil); return FileHandle(forWritingAtPath: dump)! }()
                h.seekToEndOfFile(); h.write(Data((all.joined(separator: "\n") + "\n").utf8)); h.closeFile()
            }
            lines.append("\(i) \(out.count) \(SHA256.hash(data: Data(out.joined(separator: "\n").utf8)).map { String(format: "%02x", $0) }.joined())")
        }
        guard let saved = try? String(contentsOf: file, encoding: .utf8) else {
            try (lines.joined(separator: "\n") + "\n").write(to: file, atomically: true, encoding: .utf8)
            return XCTFail("recorded \(file.path): run again")
        }
        XCTAssertEqual(lines, saved.split(separator: "\n").map(String.init))
    }
}

extension CompilerTests {
    /// Names on the local network, in a tailnet, under ts.net or in reverse zones, on a route, Direct or Blocked, in every
    /// state that decides who answers them, walked as the engine walks the config: a block refuses in every state; a
    /// rule the app says applies (`Sites.applied`, given the input's tailnet domain) takes its name's lookups and
    /// connections to its route; one it says doesn't is answered by the private resolver it names. Every tag a rule
    /// names is in the config, and the routes the app says run are the ones the compiler builds tunnels for. Every
    /// config is also checked by the extension and the pinned engine.
    func testWhatTheAppSaysOfAWebsiteIsWhatTheEngineDoes() throws {
        let sample = ["printer.lan", "router.home.arpa", "box.fritz.box", "svc.internal", "nas.local", "app.tail9999.ts.net", "dev.localhost",
                      "nas.tail123.ts.net", "nas.corp.example", "168.192.in-addr.arpa", "64.100.in-addr.arpa", "netflix.com"]
        let other = "/Applications/Other.app/Contents/MacOS/other"
        var states = 0
        for tailscale in [false, true] { for headscale in [false, true] { for lan in [false, true] { for suffix in [nil, "tail123.ts.net", "corp.example"] {
            for route in ["us", DIRECT, BLOCK] {
                var s = example
                s.home.tailscale = tailscale
                if headscale { s.home.tsControlUrl = "https://hs.example" }
                s.prefs.lan = lan
                s.apps = s.apps.filter { $0.value != "us" }
                s.sites = Dictionary(uniqueKeysWithValues: sample.map { ($0, route) })
                // The domain the user accepted is kept in Home; the engine's tailnet rules get it while Tailscale runs.
                s.home.tsSuffix = suffix
                s.home.tsSuffixConfirmed = true
                let context = "tailscale \(tailscale) headscale \(headscale) lan \(lan) \(suffix ?? "-") \(route)"
                let config = try raw(s, tsSuffix: s.tailscale ? suffix : nil)
                let walk = try EngineWalk(config)
                // Every outbound and resolver a rule names is in the config.
                for r in walk.route {
                    if let o = r["outbound"] as? String { XCTAssertTrue(walk.tags.contains(o), "\(o) \(context)") }
                    if let d = r["server"] as? String { XCTAssertTrue(walk.servers.contains(d), "\(d) \(context)") }
                }
                for r in walk.dns { if let d = r["server"] as? String { XCTAssertTrue(walk.servers.contains(d), "\(d) \(context)") } }
                // The routes the app says run are the ones the compiler gives a tunnel.
                let running = Set(s.activeRoutes.map(\.id))
                XCTAssertEqual(running.contains("us"), walk.tags.contains("r-us"), context)
                let applied = Sites.applied(s)
                for name in sample {
                    let probe = "zz." + name
                    if route == BLOCK {
                        XCTAssertEqual(walk.outcome(other, probe), "A=server:fake TXT=rcode:REFUSED reject", "\(name) \(context)")
                    } else if applied[name] != nil {
                        let dns = route == DIRECT ? "local" : "dns-r-us", exit = route == DIRECT ? "direct" : "r-us"
                        XCTAssertEqual(walk.outcome(other, probe), "A=server:fake TXT=server:\(dns) exit:\(exit) via \(dns)", "\(name) \(context)")
                    } else {
                        // Not applied: no rule of its own, in any state.
                        XCTAssertFalse(walk.dns.contains { names($0)?.contains(name) == true } || walk.route.contains { names($0)?.contains(name) == true }, "\(name) \(context)")
                        XCTAssertNotNil(Sites.ownNetwork(name, tailnet: Sites.tailnet(of: s)), "\(name) \(context)")
                    }
                }
                states += 1
            }
        } } } }
        XCTAssertEqual(states, 72)
    }

    /// A route only a not-applied rule uses gets no tunnel and no rule, with devices on this network reached or not.
    func testARouteOnlyANotAppliedRuleUsesIsNotCompiled() throws {
        var s = example
        s.apps = s.apps.filter { $0.value != "it" }
        s.sites = ["printer.lan": "it"]
        for lan in [true, false] {
            s.prefs.lan = lan
            let c = try compile(s)
            XCTAssertFalse(endpointTags(c).contains("r-it"))
            XCTAssertFalse(rules(c).contains { names($0)?.contains("printer.lan") == true })
        }
    }

    // The VPN-default refusal: routes on one Tailscale exit, remembered apps and IPv6.
    /// A caller that doesn't say what happens to a connection whose program the engine can't find gets the stronger
    /// mode (`Ownerless.refusedWhileSplit`), never the looser one: the three callers that build a config from the
    /// running setup already choose it, and a fourth that forgot could otherwise let a VPN app's last packets out from
    /// this Mac's own address. Android derives the mode from the setup for the same reason (`4ca9d14`).
    func testAnInputThatDoesntChooseRefusesWhatNobodyOwns() throws {
        var s = example
        s.defaultRoute = DIRECT
        let input = Compiler.Input(setup: s, links: links(s), apps: patterns(s), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil, probe: nil)
        let config = try Compiler.compile(input)
        XCTAssertNoThrow(try ConfigVet.check(config))
        let c = try parse(config)
        XCTAssertEqual(rules(c).filter { $0["type"] as? String == "logical" && action($0) == "reject" }.count, 1,
                       "a connection with no program is refused while an app here is on a VPN")
        // The same setup with nothing on an exit keeps the default: what nothing claims follows the default route.
        var direct = s
        direct.apps = ["com.x": DIRECT, "com.y": DIRECT]
        let quiet = try parse(Compiler.compile(Compiler.Input(setup: direct, links: links(direct), apps: patterns(direct),
                                                              selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil, probe: nil)))
        XCTAssertFalse(rules(quiet).contains { $0["type"] as? String == "logical" && action($0) == "reject" })
    }

    func testTwoRoutesOnOneTailscaleExitDontRefuseOwnerlessConnections() throws {
        var s = example
        s.home = Home(tailscale: true)
        s.routes.append(Route(id: "ts1", tsExit: "100.64.0.9", hue: 4))
        s.routes.append(Route(id: "ts2", tsExit: "100.64.0.9", hue: 5))
        s.defaultRoute = "ts1"
        s.apps = ["com.a": "ts2"]
        XCTAssertFalse(rules(try compile(s)).contains { $0["type"] as? String == "logical" && action($0) == "reject" })
    }

    func testAnAppOnlyRememberedOnDirectDoesntRefuseOwnerlessConnections() throws {
        var s = example
        s.home = Home()
        s.apps = ["com.absent": DIRECT, "com.live": "nl"]
        let c = try parse(try raw(s, remembered: ["com.absent"]))
        XCTAssertFalse(rules(c).contains { $0["type"] as? String == "logical" && action($0) == "reject" })
    }

    func testTheVpnDefaultRefusalCoversTcpAndUdpOfBothIpVersionsNotPing() throws {
        var s = example
        s.home = Home()
        s.apps = ["com.direct": DIRECT]
        let rs = rules(try compile(s))
        let refusal = try XCTUnwrap(rs.first { $0["type"] as? String == "logical" && action($0) == "reject" })
        let parts = try XCTUnwrap(refusal["rules"] as? [O])
        XCTAssertNil(refusal["ip_version"])
        XCTAssertTrue(parts.allSatisfy { $0["ip_version"] == nil })
        XCTAssertEqual(strings(parts[0]["network"]), ["tcp", "udp"])
        XCTAssertEqual(strings(parts[1]["process_path_regex"]), ["."])
        XCTAssertEqual(parts[1]["invert"] as? Bool, true)
    }
}

extension CompilerTests {
    /// All of ts.net is Tailscale's and comes before any website, whether the tailnet's own domain is known or not: a
    /// saved rule for another tailnet's name gets none, and a name shared into the tailnet reaches Tailscale's resolver.
    func testTsNetIsTailscalesBeforeAnyWebsite() throws {
        var s = example
        s.sites = ["tail-b.ts.net": DIRECT, "service.tail-b.ts.net": "us", "netflix.com": "us"]
        let other = "/Applications/Other.app/Contents/MacOS/other"
        for suffix in [nil, "tail-a.ts.net"] {
            var t = s
            t.home.tsSuffix = suffix
            let walk = try EngineWalk(try raw(t, tsSuffix: suffix))
            for name in ["service.tail-b.ts.net", "nas.tail-b.ts.net", "nas.tail-a.ts.net"] { XCTAssertEqual(walk.lookup(name, "A"), "server:dns-tailnet", name) }
            XCTAssertEqual(walk.outcome(other, "netflix.com"), "A=server:fake TXT=server:dns-r-us exit:r-us via dns-r-us")
            XCTAssertFalse(walk.dns.contains { names($0)?.contains { $0.hasSuffix("ts.net") } == true })
        }
    }

    /// A blocked name in a Tailscale network with a Direct rule under it: the Direct rule never applies, so the block
    /// covers the name under it in the normal setup and in the one a failed change leaves (every app on a VPN blocked,
    /// Direct ones kept), whatever Tailscale is doing.
    func testDenyAllKeepsAChildUnderATailnetNameBlocked() throws {
        var s = example
        s.defaultRoute = DIRECT
        s.sites = ["tail-b.ts.net": BLOCK, "service.tail-b.ts.net": DIRECT]
        let other = "/Applications/Other.app/Contents/MacOS/other"
        for tailscale in [false, true] {
            var t = s
            t.home.tailscale = tailscale
            let input = Compiler.Input(setup: t, links: links(t), apps: patterns(t), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil)
            for config in [try Compiler.compile(input), try Compiler.denyAll(input)] {
                if let engine = try ProviderFixtures.engine() { XCTAssertNil(ProviderFixtures.engineRefusal(config, engine)) }
                let walk = try EngineWalk(config)
                XCTAssertEqual(walk.outcome(other, "service.tail-b.ts.net"), "A=server:fake TXT=rcode:REFUSED reject", "tailscale \(tailscale)")
            }
        }
    }

    /// The set of names that can't have a rule is the same in every kind of setup compiled from one saved setup: the
    /// normal one, one with a route under test, the one a failed change leaves, a pause's (blocks only): a route or
    /// Direct for such a name gets a rule in none of them, whatever Tailscale and the local network are set to.
    func testTheOwnNetworkSetIsTheSameInEveryKindOfCompiledSetup() throws {
        let own = ["printer.lan", "nas.local", "svc.internal", "dev.localhost", "8.8.8.in-addr.arpa", "app.tail9.ts.net", "nas.corp.example"]
        for tailscale in [false, true] { for lan in [false, true] { for exit in [false, true] {
            var s = example
            s.routes.append(Route(id: "ts", tsExit: "100.64.0.9", hue: 4))
            s.home = Home(tailscale: tailscale)
            s.home.tsControlUrl = "https://hs.example"
            s.home.tsSuffix = "corp.example"
            s.home.tsSuffixConfirmed = true
            s.prefs.lan = lan
            s.defaultRoute = DIRECT
            s.sites = Dictionary(uniqueKeysWithValues: own.map { ($0, exit ? "ts" : DIRECT) })
            s.sites["netflix.com"] = DIRECT
            let suffix = s.tailscale ? "corp.example" : nil
            var tested = s
            tested.testing = ["ts"]
            let paused = Setup(routes: [], defaultRoute: DIRECT, apps: [:], sites: s.sites.filter { $0.value == BLOCK }, favorites: [], prefs: s.prefs)
            let base = Compiler.Input(setup: s, links: links(s), apps: patterns(s), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: suffix)
            var test = base; test.setup = tested; test.links = links(tested)
            var pause = base; pause.setup = paused; pause.links = [:]; pause.siteDomain = .given(Sites.tailnet(of: s))
            for config in [try Compiler.compile(base), try Compiler.compile(test), try Compiler.denyAll(base), try Compiler.compile(pause)] {
                let walk = try EngineWalk(config)
                for name in own { XCTAssertFalse(walk.dns.contains { names($0)?.contains(name) == true }, name) }
            }
            XCTAssertEqual(Sites.applied(s).keys.sorted(), ["netflix.com"])
            XCTAssertEqual(Sites.applied(tested).keys.sorted(), ["netflix.com"])
        } } }
    }

    /// An input judges websites by the domain it is given, also an older setup's whose Home still holds another (a
    /// recovery made from it after the domain changed): a newly accepted domain takes the rule away, a removed one gives
    /// it back. Only an input given none reads the setup's own Home.
    func testAnInputJudgesWebsitesByTheDomainItIsGiven() throws {
        var old = example
        old.home.tsControlUrl = "https://hs.example"
        old.home.tsSuffix = "corp.example"
        old.home.tsSuffixConfirmed = true
        old.apps = old.apps.filter { $0.value != "us" }
        old.sites = ["nas.corp.example": "us", "nas.new.example": "us"]
        func rules(_ domain: Compiler.SiteDomain) throws -> (corp: Bool, new: Bool, tunnel: Bool) {
            var input = Compiler.Input(setup: old, links: links(old), apps: patterns(old), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil)
            input.siteDomain = domain
            let walk = try EngineWalk(try Compiler.compile(input))
            return (walk.dns.contains { names($0)?.contains("nas.corp.example") == true }, walk.dns.contains { names($0)?.contains("nas.new.example") == true }, walk.tags.contains("r-us"))
        }
        let home = try rules(.fromSetup), cleared = try rules(.given(nil)), accepted = try rules(.given("new.example"))
        XCTAssertEqual([home.corp, home.new, home.tunnel], [false, true, true])
        XCTAssertEqual([cleared.corp, cleared.new, cleared.tunnel], [true, true, true])
        XCTAssertEqual([accepted.corp, accepted.new, accepted.tunnel], [true, false, true])
    }

    /// The running setup taken again after its tailnet domain was removed (a recovery): with the domain as saved now, the
    /// picker asks for the route only a website under the old domain uses, and the compiler finds a server for it.
    func testARecoveryOfTheRunningSetupNeedsTheRoutesItsWebsitesNowNeed() throws {
        var old = example
        old.defaultRoute = DIRECT
        old.home = Home(tailscale: false)
        old.home.tsControlUrl = "https://hs.example"
        old.home.tsSuffix = "corp.example"
        old.home.tsSuffixConfirmed = true
        old.apps = ["com.b": "it"]
        old.sites = ["nas.corp.example": "us"]
        var saved = old
        saved.home.tsSuffix = nil
        saved.home.tsSuffixConfirmed = false
        XCTAssertFalse(old.activeRoutes.contains { $0.id == "us" })
        let taken = Sites.withDomain(old, of: saved)
        let ids = Set(taken.activeRoutes.map(\.id))
        XCTAssertEqual(ids, ["it", "us"])
        XCTAssertEqual(ids, Set(taken.activeRoutes(tailnet: Sites.tailnet(of: saved)).map(\.id)))
        var input = Compiler.Input(setup: taken, links: links(taken).filter { ids.contains($0.key) }, apps: patterns(taken), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil)
        input.siteDomain = .given(Sites.tailnet(of: saved))
        let walk = try EngineWalk(try Compiler.compile(input))
        XCTAssertTrue(walk.tags.contains("r-us"))
        XCTAssertTrue(walk.dns.contains { names($0)?.contains("nas.corp.example") == true })
    }

    /// A saved route for an .arpa name that isn't a reverse lookup gets no rule either.
    func testAnArpaNameThatIsntAReverseLookupGetsNoRule() throws {
        var s = example
        s.sites = ["resolver.arpa": "us", "netflix.com": "us"]
        let walk = try EngineWalk(try raw(s))
        XCTAssertFalse(walk.dns.contains { names($0)?.contains("resolver.arpa") == true })
        XCTAssertTrue(walk.dns.contains { names($0)?.contains("netflix.com") == true })
    }

    /// A private domain accepted, or Reach your tailnet or Reach devices on this network switched, under a saved public
    /// website: the saved websites are alike, but which names answer before them changes, so the interim rules go in.
    func testAPrivateZoneChangeUnderASavedWebsiteNeedsTheInterimRules() {
        var s = example
        s.home = Home(tailscale: true)
        s.home.tsControlUrl = "https://hs.example"
        s.sites = ["example.org": DIRECT]
        var accepted = s
        accepted.home.tsSuffix = "tail.example.org"
        accepted.home.tsSuffixConfirmed = true
        XCTAssertEqual(Sites.applied(s), Sites.applied(accepted))
        XCTAssertTrue(LinkPicker.needsInterim(from: s, to: accepted))
        var reach = s; reach.home.tailscale = false
        XCTAssertTrue(LinkPicker.needsInterim(from: s, to: reach))
        var lan = s; lan.prefs.lan.toggle()
        XCTAssertTrue(LinkPicker.needsInterim(from: s, to: lan))
    }

    /// An app moved from a VPN route to the first Tailscale exit node, Reach your tailnet off: the switches and the saved
    /// domain are alike, but the engine now gets the tailnet's domain (refused there), so the interim rules go in.
    func testTheFirstExitNodeUnderASavedWebsiteNeedsTheInterimRules() {
        var s = example
        s.home = Home(tailscale: false)
        s.home.tsControlUrl = "https://hs.example"
        s.home.tsSuffix = "tail.example.org"
        s.home.tsSuffixConfirmed = true
        s.sites = ["example.org": DIRECT]
        var exit = s
        exit.routes.append(Route(id: "ts", tsExit: "100.64.0.9", tsName: "exit"))
        exit.apps["com.a"] = "ts"
        func engine(_ x: Setup) -> String? { x.tailscale ? Compiler.trustedStoredSuffix(x.home) : nil }
        XCTAssertEqual([engine(s), engine(exit)], [nil, "tail.example.org"])
        XCTAssertFalse(LinkPicker.needsInterim(from: s, to: exit))
        XCTAssertTrue(LinkPicker.needsInterim(from: s, to: exit, suffixes: (engine(s), engine(exit))))
        // The same domain on both sides adds nothing.
        XCTAssertFalse(LinkPicker.needsInterim(from: exit, to: exit, suffixes: (engine(exit), engine(exit))))
    }

    /// The interim rules are installed for any change to what the engine does with websites, also one that leaves the
    /// saved websites alike: accepting the tailnet's domain, or a filter for Direct traffic.
    func testAChangeToWhatAWebsiteRuleDoesNeedsTheInterimRules() {
        var s = example
        s.home = Home(tailscale: true)
        s.home.tsControlUrl = "https://hs.example"
        s.sites = ["nas.corp.example": DIRECT, "printer.example": "us"]
        var accepted = s
        accepted.home.tsSuffix = "corp.example"
        accepted.home.tsSuffixConfirmed = true
        XCTAssertTrue(LinkPicker.needsInterim(from: s, to: accepted))
        var filtered = s
        filtered.prefs.filter = Filter(id: "quad9", direct: true)
        XCTAssertTrue(LinkPicker.needsInterim(from: s, to: filtered))
        XCTAssertFalse(LinkPicker.needsInterim(from: s, to: s))
    }

    /// A rule for a name on this Mac itself starts no route and protects nothing; a block of a .local name says what it
    /// can't stop.
    func testLoopbackAndMulticastRulesSayWhatTheyCantDo() {
        var s = Setup(routes: [Route(id: "us")], defaultRoute: DIRECT)
        s.sites = ["dev.localhost": "us", "nas.local": BLOCK]
        XCTAssertEqual(s.activeRoutes.map(\.id), [])
        XCTAssertNotNil(Sites.notApplied("dev.localhost", in: s))
        XCTAssertNotNil(Sites.limited("nas.local", in: s))
        XCTAssertNil(Sites.limited("printer.lan", in: s))
    }
}

// MARK: Via and the provider's own multi-hop

extension CompilerTests {
    /// The example with the US route going through the IT route first.
    fileprivate func viaSetup() -> Setup {
        var s = example
        s.routes[1].via = "it"
        return s
    }

    /// An IVPN route in the Netherlands going to its exit by IVPN's multi-hop through an entry in Switzerland: the tunnel is
    /// one WireGuard peer at the entry server's address, on the exit's forwarding port. The entry runs no tunnel.
    fileprivate func nativeHopSetup() -> (setup: Setup, links: [String: Link]) {
        var s = example
        s.routes.append(Route(id: "iv", loc: Location(provider: "ivpn", countryCode: "NL", country: "Netherlands"), hue: 3, via: "ie", viaNative: true))
        s.routes.append(Route(id: "ie", loc: Location(provider: "ivpn", countryCode: "CH", country: "Switzerland"), hue: 4))
        s.apps["com.v"] = "iv"
        var all = links(s)
        var peer = Nord.peer(sv("iv"), key)
        peer.presharedKey = key
        // Its own server's key and this account's: not another route's, as it is with a provider.
        (peer.publicKey, peer.privateKey) = (key, otherKey)
        peer.hopPort = 2049; peer.hopEntry = "10.9.7.7"; peer.endpoint = "10.9.7.7:2049"
        all["iv"] = .wg(sv("iv"), peer)
        return (s, all)
    }

    func testViaGoesThroughTheEntryTunnel() throws {
        let s = viaSetup()
        let c = try compile(s, links: LinkPicker.ported(s, links(s), step: [:]))
        let us = try XCTUnwrap(endpoints(c).first { $0["tag"] as? String == "r-us" })
        XCTAssertEqual(us["detour"] as? String, "r-it")
        XCTAssertNil(us["domain_resolver"])
        XCTAssertEqual(us["mtu"] as? Int, 1200, "a tunnel inside another one has less room")
        let entry = try XCTUnwrap(endpoints(c).first { $0["tag"] as? String == "r-it" })
        XCTAssertNil(entry["detour"])
        XCTAssertEqual(entry["mtu"] as? Int, 1280)
        XCTAssertEqual(endpoints(c).filter { $0["detour"] != nil }.count, 1)
    }

    /// An entry no app uses still runs: the route goes through it.
    func testAnEntryNobodyUsesStillGetsItsTunnel() throws {
        var s = viaSetup()
        s.apps["com.b"] = nil
        XCTAssertEqual(s.activeRoutes.map(\.id), ["nl", "us", "it"])
        let c = try compile(s)
        XCTAssertEqual(Set(endpoints(c).compactMap { $0["tag"] as? String }).isSuperset(of: ["r-us", "r-it"]), true)
        XCTAssertEqual(endpoints(c).first { $0["tag"] as? String == "r-us" }?["detour"] as? String, "r-it")
    }

    /// An entry that shares its tunnel with another route is reached by the tunnel that exists.
    func testAViaGoesThroughTheTunnelItsEntryShares() throws {
        var s = viaSetup()
        s.routes.append(Route(id: "it2", loc: s.routes[2].loc, hue: 5))
        s.apps["com.c"] = "it2"
        var all = links(s)
        all["it2"] = all["it"]
        let c = try compile(s, links: all)
        XCTAssertEqual(endpoints(c).first { $0["tag"] as? String == "r-us" }?["detour"] as? String, "r-it")
        XCTAssertNil(endpoints(c).first { $0["tag"] as? String == "r-it2" })
    }

    /// A tunnel through another route is a tunnel of its own: never the one a straight route to the same server has, and a
    /// second use of one key beside it is a clash.
    func testViaChangesTheTunnelIdentityAndClashes() throws {
        var s = example
        s.routes.append(Route(id: "us2", loc: s.routes[1].loc, hue: 3))
        s.apps["com.c"] = "us2"
        var all = links(s)
        all["us2"] = all["us"]
        XCTAssertEqual(try Compiler.shared(s, all)["us2"], "r-us", "the same server with the same login is one tunnel")
        XCTAssertEqual(Compiler.clashes(s, all), [])
        s.routes[3].via = "it"
        XCTAssertEqual(Compiler.clashes(s, all), ["us2"], "one key can't be a tunnel straight and one through another route")
        s.routes[1].via = "it"
        XCTAssertEqual(try Compiler.shared(s, all)["us2"], "r-us", "the same path is one tunnel")
        s.routes[1].via = nil; s.routes[3].via = nil
        XCTAssertNotEqual(Compiler.linkKey(s.routes[1], all["us"]!), Compiler.linkKey(Route(id: "x", loc: s.routes[1].loc, via: "it"), all["us"]!))
    }

    /// Via and Disguise are never combined: the route is refused, not compiled without one of them.
    func testDisguiseAndViaAreRefusedTogether() throws {
        var (s, all) = disguising()
        s.routes[s.routes.firstIndex { $0.id == "iv" }!].via = "it"
        XCTAssertThrowsError(try Compiler.compile(Compiler.Input(setup: s, links: LinkPicker.ported(s, all, step: [:]), apps: patterns(s), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil)))
        // The entry disguised is as bad.
        var (t, more) = disguising()
        t.routes[1].via = "iv"
        XCTAssertThrowsError(try Compiler.compile(Compiler.Input(setup: t, links: LinkPicker.ported(t, more, step: [:]), apps: patterns(t), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil)))
        _ = all; _ = more
    }

    /// A Via route whose entry has no tunnel is never compiled to go straight: the compiler refuses it, unless it is
    /// blocked, and then its traffic is refused.
    func testAViaRouteNeverGoesStraight() throws {
        let s = viaSetup()
        let all = links(s)
        func input(links: [String: Link], blocked: Set<String>) -> Compiler.Input {
            Compiler.Input(setup: s, links: LinkPicker.ported(s, links, step: [:]), blocked: blocked, apps: patterns(s), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil)
        }
        // The entry blocked, the route not: refused outright.
        XCTAssertThrowsError(try Compiler.compile(input(links: all.filter { $0.key != "it" }, blocked: ["it"])))
        XCTAssertThrowsError(try Compiler.compile(input(links: all.filter { $0.key != "it" }, blocked: [])))
        // Both blocked: nothing for either is compiled, and their apps are rejected.
        let text = try Compiler.compile(input(links: all.filter { !["it", "us"].contains($0.key) }, blocked: ["it", "us"]))
        XCTAssertNoThrow(try ConfigVet.check(text))
        let c = try parse(text)
        XCTAssertNil(endpoints(c).first { $0["tag"] as? String == "r-us" })
        // A route whose Via can't be used (it goes through a route that goes through another) is refused too.
        var chain = s
        chain.routes[2].via = "nl"
        XCTAssertThrowsError(try Compiler.compile(Compiler.Input(setup: chain, links: links(chain), apps: patterns(chain), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil)))
    }

    /// IVPN's own multi-hop is one tunnel: no detour, the peer at the entry server's address, nothing for the entry.
    func testTheProvidersMultiHopIsOneTunnel() throws {
        let (s, all) = nativeHopSetup()
        let c = try compile(s, links: LinkPicker.ported(s, all, step: [:]))
        let iv = try XCTUnwrap(endpoints(c).first { $0["tag"] as? String == "r-iv" })
        XCTAssertNil(iv["detour"])
        XCTAssertEqual(iv["mtu"] as? Int, 1280)
        let peer = try XCTUnwrap((iv["peers"] as? [O])?.first)
        XCTAssertEqual(peer["address"] as? String, "10.9.7.7")
        XCTAssertEqual(peer["port"] as? Int, 2049)
        XCTAssertEqual(peer["pre_shared_key"] as? String, key)
        XCTAssertNil(endpoints(c).first { $0["tag"] as? String == "r-ie" }, "the entry route needs no tunnel of its own")
        XCTAssertEqual(s.activeRoutes.map(\.id), ["nl", "us", "it", "iv"])
        // Without the entry's address it would be a plain tunnel to the exit itself: refused.
        var plain = all
        if case .wg(let server, var p, _, _) = all["iv"]! { p.hopEntry = nil; plain["iv"] = .wg(server, p) }
        XCTAssertThrowsError(try Compiler.compile(Compiler.Input(setup: s, links: plain, apps: patterns(s), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil)))
    }

    /// The same exit straight and by multi-hop, or by two entries, is one key in two places: the later gives way.
    func testMultiHopAndAnotherPathToTheSameExitClash() throws {
        var (s, all) = nativeHopSetup()
        s.routes.append(Route(id: "iv2", loc: Location(provider: "ivpn", countryCode: "NL", country: "Netherlands"), hue: 5))
        s.apps["com.w"] = "iv2"
        guard case .wg(let server, var straight, _, _) = all["iv"]! else { return XCTFail() }
        straight.hopEntry = nil; straight.endpoint = "\(server.ip):51820"
        all["iv2"] = .wg(server, straight)
        XCTAssertEqual(Compiler.clashes(s, all), ["iv"])
        all["iv2"] = nil
        XCTAssertEqual(Compiler.clashes(s, all), [])
    }
}

// MARK: Proxy servers

extension CompilerTests {
    private static let proxyItem = "0F6C7A44-5B1E-4B7C-9D0A-3E2B1C4D5E6F", proxyPassword = "pr0xy-pass"

    private func proxied(username: String? = "me", host: String = "203.0.113.20") -> Setup {
        var s = example
        s.routes.append(Route(id: "p1", socks5: Socks5Profile(name: "Office proxy", host: host, port: 1080, username: username, item: Self.proxyItem), hue: 4))
        s.apps["com.c"] = "p1"
        return s
    }

    private func proxyConfig(_ s: Setup, passwords: [String: String]?) throws -> String {
        var links = links(s)
        for r in s.routes { if let l = LinkPicker.imported(r), r.socks5 != nil { links[r.id] = l } }
        var i = Compiler.Input(setup: s, links: links, apps: patterns(s), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil, probe: nil)
        i.socks5 = passwords
        return try Compiler.compile(i)
    }

    private func socksOutbounds(_ config: String) throws -> [O] { ((try parse(config)["outbounds"] as? [O]) ?? []).filter { $0["type"] as? String == "socks" } }

    private var proxyApp: String { "/Applications/com.c.app/Contents/MacOS/main" }

    func testAProxyServerCompilesToASocks5Outbound() throws {
        let config = try proxyConfig(proxied(), passwords: [Self.proxyItem: Self.proxyPassword])
        let outbound = try XCTUnwrap(try socksOutbounds(config).first)
        XCTAssertEqual(outbound as NSDictionary, ["type": "socks", "tag": "r-p1", "server": "203.0.113.20", "server_port": 1080, "version": "5",
                                                  "username": "me", "password": Self.proxyPassword] as NSDictionary)
        XCTAssertEqual(try EngineWalk(config).connect(proxyApp, name: nil, ip: EngineWalk.publicAddress).prefix(9), "exit:r-p1")
        // No login: no username or password at all. A host name or an IPv6 address is the server as it was entered.
        let open = try proxyConfig(proxied(username: nil, host: "proxy.example.net"), passwords: [:])
        XCTAssertEqual(try socksOutbounds(open).first as NSDictionary?, ["type": "socks", "tag": "r-p1", "server": "proxy.example.net", "server_port": 1080,
                                                                         "version": "5"] as NSDictionary)
        XCTAssertEqual(try socksOutbounds(try proxyConfig(proxied(username: nil, host: "2001:db8::20"), passwords: [:])).first?["server"] as? String, "2001:db8::20")
        if let engine = try ProviderFixtures.engine() {
            for c in [config, open] { XCTAssertNil(ProviderFixtures.engineRefusal(c, engine), "the pinned engine refuses a proxy server") }
        }
    }

    /// The app's own check through a proxy is TCP only: the name goes to the proxy, never looked up first over UDP
    /// through it, so a proxy without UDP (ssh -D and the like) answers it. Other exits still resolve at their own DNS.
    func testTheAppsOwnCheckThroughAProxySendsTheNameToTheProxy() throws {
        let s = proxied()
        var links = links(s)
        for r in s.routes { if let l = LinkPicker.imported(r), r.socks5 != nil { links[r.id] = l } }
        var i = Compiler.Input(setup: s, links: links, apps: patterns(s), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil, probe: (port: 9999, password: "pw"))
        i.socks5 = [Self.proxyItem: Self.proxyPassword]
        let probeRules = rules(try parse(try Compiler.compile(i))).filter { $0["inbound"] as? String == "probe" }
        func of(_ tag: String) -> [O] { probeRules.filter { ($0["auth_user"] as? [String]) == [tag] } }
        XCTAssertEqual(of("r-p1").map { $0 as NSDictionary }, [["inbound": "probe", "auth_user": ["r-p1"], "outbound": "r-p1"] as NSDictionary])
        let other = try XCTUnwrap(probeRules.first { $0["action"] as? String == "resolve" }?["auth_user"] as? [String])
        XCTAssertNotEqual(other, ["r-p1"])
        XCTAssertTrue(of(other[0]).contains { $0["outbound"] as? String == other[0] })
    }

    /// Refused, never sent another way: the app on it gets no exit, and nothing of the proxy reaches the config.
    func testAProxyRouteIsRefusedUntilItCanRun() throws {
        func refused(_ s: Setup, _ passwords: [String: String]?, _ why: String) throws {
            let config = try proxyConfig(s, passwords: passwords)
            XCTAssertEqual(try socksOutbounds(config).count, 0, why)
            XCTAssertFalse(config.contains(Self.proxyPassword), why)
            XCTAssertEqual(try EngineWalk(config).connect(proxyApp, name: nil, ip: EngineWalk.publicAddress), "reject", why)
        }
        try refused(proxied(), nil, "a caller that gives no passwords runs no proxy server")
        try refused(proxied(username: nil), nil, "not even one without a login")
        try refused(proxied(), [:], "a login whose password isn't here")
        try refused(proxied(), ["another": Self.proxyPassword], "another item's password")
        var keyless = proxied(); keyless.routes[3].keyless = true
        try refused(keyless, [Self.proxyItem: Self.proxyPassword], "restored without its password")
        try refused(proxied(host: "proxy example"), [Self.proxyItem: Self.proxyPassword], "an address that isn't one")
        var port = proxied(); port.routes[3].socks5?.port = 0
        try refused(port, [Self.proxyItem: Self.proxyPassword], "no port")
        // As the default route: what would take it is refused, and the Mac isn't sent Direct.
        var deflt = proxied(); deflt.defaultRoute = "p1"; deflt.apps["com.c"] = nil
        let config = try proxyConfig(deflt, passwords: nil)
        XCTAssertEqual(try EngineWalk(config).connect(proxyApp, name: nil, ip: EngineWalk.publicAddress), "reject")
        XCTAssertEqual(Compiler.waitingProxies(Compiler.Input(setup: deflt, links: [:], apps: [:], selfPattern: "", tsSuffix: nil)), ["p1"])
    }

    /// The extension runs a proxy server the app gives it, but never seals one: a start with no app open gets the copy
    /// with its proxy routes refused, which holds no password.
    func testTheExtensionRunsAProxyServerButNeverSealsIt() throws {
        let live = try proxyConfig(proxied(), passwords: [Self.proxyItem: Self.proxyPassword])
        XCTAssertNoThrow(try ConfigVet.check(live))
        XCTAssertFalse(ConfigVet.sealable(try ConfigVet.check(live)))
        let unattended = try proxyConfig(proxied(), passwords: nil)
        XCTAssertNoThrow(try ConfigVet.check(unattended))
        XCTAssertTrue(ConfigVet.sealable(try ConfigVet.check(unattended)))
        XCTAssertFalse(unattended.contains(Self.proxyPassword))
        XCTAssertTrue(ConfigVet.sealable(try raw(example)), "every other config is sealed as before")
        // However its names are written.
        for (outbounds, type) in [("OUTBOUNDS", "socks"), ("outbounds", "SOCKS"), ("Outbounds", "Socks")] {
            var o = try parse(unattended)
            var outs = try XCTUnwrap(o.removeValue(forKey: "outbounds") as? [O])
            outs.append(["TYPE": type, "tag": "x"])
            o[outbounds] = outs
            XCTAssertFalse(ConfigVet.sealable(String(decoding: try JSONSerialization.data(withJSONObject: o), as: UTF8.self)), "\(outbounds) \(type)")
        }
        // Only version 5 to a server and port, as the compiler writes it.
        var o = try parse(live)
        var outs = try XCTUnwrap(o["outbounds"] as? [O])
        let at = try XCTUnwrap(outs.firstIndex { $0["type"] as? String == "socks" })
        for bad in [("version", "4"), ("version", nil), ("server", nil), ("server_port", "1080")] as [(String, Any?)] {
            var x = outs[at]; x[bad.0] = bad.1; outs[at] = x; o["outbounds"] = outs
            XCTAssertThrowsError(try ConfigVet.check(String(decoding: JSONSerialization.data(withJSONObject: o), as: UTF8.self)), "\(bad.0)")
            outs = try XCTUnwrap(try parse(live)["outbounds"] as? [O])
        }
    }

    /// What is sealed for a start with no app open: never a running proxy server, and nothing else changes.
    func testTheUnattendedCopyRefusesProxyServers() throws {
        let given = { (s: Setup, passwords: [String: String]?) -> Compiler.Input in
            var i = Compiler.Input(setup: s, links: self.links(s), apps: self.patterns(s), selfPattern: "", tsSuffix: nil)
            i.socks5 = passwords
            return i
        }
        XCTAssertNil(Compiler.unattended(given(example, [:])), "no proxy route: the live config is sealed")
        XCTAssertNil(Compiler.unattended(given(proxied(), nil)), "proxies already refused: the live config is sealed")
        let u = try XCTUnwrap(Compiler.unattended(given(proxied(), [Self.proxyItem: Self.proxyPassword])))
        XCTAssertNil(u.socks5)
        XCTAssertTrue(ConfigVet.sealable(try Compiler.compile(u)))
        var login = given(example, [:]); login.tsLoginPending = true
        XCTAssertEqual(Compiler.unattended(login)?.tsLoginPending, false)
    }

    /// The proxy is given each name as it is (a stand-in address comes back as its name), never one looked up here: no
    /// resolve for its apps or its websites, so their names never reach a resolver on this network.
    func testAProxyAppsNamesGoToTheProxy() throws {
        var s = proxied()
        s.sites["proxied.example"] = "p1"
        let c = try parse(try proxyConfig(s, passwords: [Self.proxyItem: Self.proxyPassword]))
        let walk = try EngineWalk(String(decoding: JSONSerialization.data(withJSONObject: c), as: UTF8.self))
        XCTAssertEqual(walk.lookup("news.example", "A"), "server:fake")
        XCTAssertEqual(walk.connect(proxyApp, name: "news.example", ip: EngineWalk.fake), "exit:r-p1 via -")
        XCTAssertEqual(walk.connect("/Applications/com.x.app/Contents/MacOS/main", name: "proxied.example", ip: EngineWalk.fake), "exit:r-p1 via -")
        let proxyRules = rules(c).filter { outbound($0) == "r-p1" || ($0["server"] as? String)?.contains("p1") == true }
        XCTAssertFalse(proxyRules.contains { action($0) == "resolve" })
        // Its other lookups (TXT, SRV…) are asked through the proxy, at a public resolver, never the local one.
        let servers = ((c["dns"] as? O)?["servers"] as? [O]) ?? []
        XCTAssertEqual(servers.first { $0["tag"] as? String == "dns-r-p1" }?["detour"] as? String, "r-p1")
        // With a filter that lives in the home network, still through the proxy, never the home tunnel.
        var filtered = proxied(); filtered.prefs.filter = Filter(id: "own", value: "192.168.178.53", routes: true)
        let fs = (((try parse(try proxyConfig(filtered, passwords: [Self.proxyItem: Self.proxyPassword])))["dns"] as? O)?["servers"] as? [O]) ?? []
        XCTAssertEqual(fs.first { $0["tag"] as? String == "dns-r-p1" }?["detour"] as? String, "r-p1")
        XCTAssertEqual(fs.first { $0["tag"] as? String == "dns-r-us" }?["detour"] as? String, Compiler.tsTag, "other routes keep the home tunnel")
        // The rules for the other routes are as before: names resolved at their exit.
        XCTAssertEqual(walk.connect("/Applications/com.a.app/Contents/MacOS/main", name: "news.example", ip: EngineWalk.fake), "exit:r-us via dns-r-us")
    }

    /// The proxy's own address and port go Direct, whoever connects; another port of that host goes as before.
    func testTrafficToTheProxyItselfGoesDirect() throws {
        var s = proxied(); s.routes[3].socks5?.port = 443
        let walk = try EngineWalk(try proxyConfig(s, passwords: [Self.proxyItem: Self.proxyPassword]))
        XCTAssertEqual(walk.connect(proxyApp, name: nil, ip: "203.0.113.20"), "exit:direct via -")
        XCTAssertEqual(walk.connect("/Applications/com.a.app/Contents/MacOS/main", name: nil, ip: "203.0.113.20"), "exit:direct via -")
        s.routes[3].socks5?.port = 1080
        XCTAssertNotEqual(try EngineWalk(try proxyConfig(s, passwords: [Self.proxyItem: Self.proxyPassword])).connect(proxyApp, name: nil, ip: "203.0.113.20"), "exit:direct via -")
        // A proxy given by name: matched by that name.
        s = proxied(host: "proxy.example.net"); s.routes[3].socks5?.port = 443
        let named = try EngineWalk(try proxyConfig(s, passwords: [Self.proxyItem: Self.proxyPassword]))
        XCTAssertEqual(named.connect(proxyApp, name: "proxy.example.net", ip: EngineWalk.fake).prefix(11), "exit:direct")
        XCTAssertEqual(Compiler.proxyGuard(Socks5Profile(name: "x", host: "2001:db8::1", port: 1080, item: Self.proxyItem)) as J,
                       ["ip_cidr": ["2001:db8::1/128"], "port": [1080], "outbound": "direct"])
    }

    /// A proxy on this Mac as the default route: its own program goes Direct (it would carry its own traffic back into
    /// itself), and without that program known and found, the default is refused, never Direct.
    func testALocalDefaultProxyKeepsItsOwnProgramDirect() throws {
        var s = proxied(host: "127.0.0.1")
        s.defaultRoute = "p1"; s.apps["com.c"] = nil
        let passwords = [Self.proxyItem: Self.proxyPassword]
        let other = "/Applications/com.z.app/Contents/MacOS/main", proxyProgram = "/Applications/com.p.app/Contents/MacOS/main"
        XCTAssertEqual(try EngineWalk(try proxyConfig(s, passwords: passwords)).connect(other, name: nil, ip: EngineWalk.publicAddress), "reject", "no proxy program named")
        s.routes[3].socks5?.proxyApp = "com.p"
        XCTAssertEqual(try EngineWalk(try proxyConfig(s, passwords: passwords)).connect(other, name: nil, ip: EngineWalk.publicAddress), "reject", "named but not found here")
        func config(_ s: Setup) throws -> EngineWalk {
            var links = links(s)
            links["p1"] = LinkPicker.imported(s.routes[3])
            var i = Compiler.Input(setup: s, links: links, apps: patterns(s).merging(["com.p": [pat("com.p")]]) { $1 },
                                   selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil, probe: nil)
            i.socks5 = passwords
            return try EngineWalk(try Compiler.compile(i))
        }
        let walk = try config(s)
        XCTAssertEqual(walk.connect(other, name: nil, ip: EngineWalk.publicAddress), "exit:r-p1 via -")
        XCTAssertEqual(walk.connect(proxyProgram, name: nil, ip: EngineWalk.publicAddress), "exit:direct via -")
        // Even when the user put it on the proxy route itself.
        s.apps["com.p"] = "p1"
        XCTAssertEqual(try config(s).connect(proxyProgram, name: nil, ip: EngineWalk.publicAddress), "exit:direct via -")
        // And a website rule never sends it into its proxy.
        s.sites["proxied.example"] = "p1"
        XCTAssertEqual(try config(s).connect(proxyProgram, name: "proxied.example", ip: EngineWalk.fake), "exit:direct via -")
        XCTAssertEqual(try config(s).connect(other, name: "proxied.example", ip: EngineWalk.fake), "exit:r-p1 via -")
        s.sites = [:]
        // A proxy on another machine needs no such program as the default.
        var remote = proxied(); remote.defaultRoute = "p1"; remote.apps["com.c"] = nil
        XCTAssertEqual(try EngineWalk(try proxyConfig(remote, passwords: passwords)).connect(other, name: nil, ip: EngineWalk.publicAddress), "exit:r-p1 via -")
        XCTAssertTrue(Socks5Profile(name: "x", host: "localhost", port: 1, item: Self.proxyItem).onThisMac)
        XCTAssertTrue(Socks5Profile(name: "x", host: "::1", port: 1, item: Self.proxyItem).onThisMac)
        XCTAssertFalse(Socks5Profile(name: "x", host: "127.example.net", port: 1, item: Self.proxyItem).onThisMac)
    }

    /// A proxy route that can't run refuses its apps on the local and home networks too; a Direct website rule the user
    /// made still goes Direct.
    func testARefusedProxyAppDoesntGetOutOnTheLocalNetwork() throws {
        var s = proxied(); s.sites["printer.example"] = DIRECT
        let walk = try EngineWalk(try proxyConfig(s, passwords: nil))
        XCTAssertEqual(walk.connect(proxyApp, name: nil, ip: "10.0.0.20"), "reject")
        XCTAssertEqual(walk.connect(proxyApp, name: "printer.example", ip: EngineWalk.fake), "exit:direct via local")
        // A running one keeps the local network as Settings say, like every route.
        XCTAssertEqual(try EngineWalk(try proxyConfig(proxied(), passwords: [Self.proxyItem: Self.proxyPassword])).connect(proxyApp, name: nil, ip: "10.0.0.20"), "exit:direct via -")
    }

    func testProxyRoutesShareAnOutboundOnlyWithOneLogin() throws {
        let a = Socks5Profile(name: "A", host: "203.0.113.20", port: 1080, username: "me", item: Self.proxyItem)
        var b = a; b.name = "B"
        XCTAssertEqual(Compiler.linkKey(Route(id: "a", socks5: a), .socks5(sv("a"), a)), Compiler.linkKey(Route(id: "b", socks5: b), .socks5(sv("b"), b)))
        var other = a; other.item = UUID().uuidString
        XCTAssertNotEqual(Compiler.linkKey(Route(id: "a", socks5: a), .socks5(sv("a"), a)), Compiler.linkKey(Route(id: "c", socks5: other), .socks5(sv("c"), other)))
        // A link is saved with the tunnels: never with a password, which the profile doesn't hold.
        let saved = String(decoding: try JSONEncoder().encode(Link.socks5(sv("a"), a)), as: UTF8.self)
        XCTAssertEqual(try JSONDecoder().decode(Link.self, from: Data(saved.utf8)), .socks5(sv("a"), a))
        XCTAssertFalse(saved.lowercased().contains("password"))
    }
}

// MARK: Proxy servers in the engine


extension CompilerTests {
    /// A TCP server answering every connection with `reply`, and a UDP one echoing what it gets: what a proxy reaches.
    private final class Target: @unchecked Sendable {
        let tcp: NWListener, udp: NWListener
        init(reply: String) throws {
            tcp = try NWListener(using: .tcp, on: .any)
            udp = try NWListener(using: .udp, on: .any)
            tcp.newConnectionHandler = { c in
                c.start(queue: .global())
                c.send(content: Data(reply.utf8), completion: .contentProcessed { _ in c.cancel() })
            }
            udp.newConnectionHandler = { c in
                c.start(queue: .global())
                c.receiveMessage { data, _, _, _ in c.send(content: Data("echo:".utf8) + (data ?? Data()), completion: .contentProcessed { _ in }) }
            }
            tcp.start(queue: .global()); udp.start(queue: .global())
        }
        func ports() -> (Int, Int)? {
            for _ in 0..<50 {
                if let t = tcp.port?.rawValue, let u = udp.port?.rawValue, t != 0, u != 0 { return (Int(t), Int(u)) }
                Thread.sleep(forTimeInterval: 0.05)
            }
            return nil
        }
        deinit { tcp.cancel(); udp.cancel() }
    }

    private func command(_ path: String, _ args: [String], timeout: TimeInterval = 8) -> (Int32, String) {
        let p = Process(), out = Pipe()
        p.executableURL = URL(fileURLWithPath: path); p.arguments = args
        p.standardOutput = out; p.standardError = out
        guard (try? p.run()) != nil else { return (-1, "") }
        let deadline = Date().addingTimeInterval(timeout)
        while p.isRunning && Date() < deadline { Thread.sleep(forTimeInterval: 0.05) }
        if p.isRunning { p.terminate() }
        p.waitUntilExit()
        return (p.terminationStatus, String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self))
    }

    private func engine(_ bin: URL, _ config: [String: Any], in dir: URL, _ name: String) throws -> (Process, URL) {
        let d = dir.appending(path: name), log = dir.appending(path: "\(name).log")
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        try JSONSerialization.data(withJSONObject: config).write(to: d.appending(path: "config.json"))
        FileManager.default.createFile(atPath: log.path, contents: nil)
        let p = Process()
        p.executableURL = bin; p.arguments = ["run", "-D", d.path, "-c", d.appending(path: "config.json").path]
        let handle = try FileHandle(forWritingTo: log)
        p.standardOutput = handle; p.standardError = handle
        try p.run()
        return (p, log)
    }

    private func waitFor(_ log: URL, _ text: String) -> Bool {
        for _ in 0..<100 {
            if (try? String(contentsOf: log, encoding: .utf8))?.contains(text) == true { return true }
            Thread.sleep(forTimeInterval: 0.05)
        }
        return false
    }

    /// The compiled config in the pinned engine, with a real SOCKS5 server (the engine's own) on this Mac: an app's TCP
    /// and UDP go through it, each name sent to it as a name; lookups are answered with stand-ins, never asked here; the
    /// proxy's own address and port go Direct; and once the proxy is gone, its apps are refused, never sent Direct. The
    /// tun is the one thing swapped: a local SOCKS inbound stands for it (curl), and local UDP ones for DNS and nc. The
    /// engine finds no program behind those, so the proxy is the default route here (with its own program, as one on this
    /// Mac needs), and connections with no program follow it.
    func testAProxyServerCarriesAppsThroughTheEngine() throws {
        guard let bin = try ProviderFixtures.engine() else { throw XCTSkip("sing-box-cli-mac not found: run tools/build-cli.sh") }
        let target = try Target(reply: "through-the-proxy")
        let (tcpPort, udpPort) = try XCTUnwrap(target.ports())
        let base = 30_000 + Int.random(in: 0..<20_000)
        let (socksPort, inPort, dnsPort, udpIn) = (base, base + 1, base + 2, base + 3)
        let dir = FileManager.default.temporaryDirectory.appending(path: "unbraid-proxy-\(UUID())")
        defer { try? FileManager.default.removeItem(at: dir) }

        // The proxy: the engine's own SOCKS5 server, with a login, that knows the test names.
        let server: [String: Any] = [
            "log": ["level": "debug"],
            "dns": ["servers": [["type": "hosts", "tag": "h", "predefined": ["proxied.test": "127.0.0.1", "udp.test": "127.0.0.1"]]], "final": "h"],
            "inbounds": [["type": "socks", "tag": "s", "listen": "127.0.0.1", "listen_port": socksPort, "users": [["username": "me", "password": Self.proxyPassword]]]],
            "outbounds": [["type": "direct", "tag": "d"]], "route": ["final": "d", "default_domain_resolver": "h"],
        ]
        // The setup: a proxy on this Mac as the default route.
        let x = Socks5Profile(name: "Local proxy", host: "127.0.0.1", port: socksPort, username: "me", item: Self.proxyItem, proxyApp: "/usr/local/bin/proxy")
        let s = Setup(routes: [Route(id: "p1", socks5: x)], defaultRoute: "p1", favorites: [])
        var input = Compiler.Input(setup: s, links: ["p1": try XCTUnwrap(LinkPicker.imported(s.routes[0]))],
                                   apps: ["/usr/local/bin/proxy": [Compiler.pattern(forPath: "/usr/local/bin/proxy")]],
                                   selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil, probe: nil, ownerless: .followsDefault)
        input.socks5 = [Self.proxyItem: Self.proxyPassword]
        var client = try parse(try Compiler.compile(input))
        client["log"] = ["level": "debug"]
        client["inbounds"] = [["type": "mixed", "tag": "tun", "listen": "127.0.0.1", "listen_port": inPort],
                              ["type": "direct", "tag": "dnsin", "listen": "127.0.0.1", "listen_port": dnsPort, "network": "udp", "override_address": "172.19.0.2", "override_port": 53],
                              ["type": "direct", "tag": "udpin", "listen": "127.0.0.1", "listen_port": udpIn, "network": "udp", "override_address": "udp.test", "override_port": udpPort]]
        var route = try XCTUnwrap(client["route"] as? O); route["auto_detect_interface"] = nil; client["route"] = route

        let (proxy, proxyLog) = try engine(bin, server, in: dir, "proxy")
        defer { if proxy.isRunning { proxy.terminate() } }
        let (unbraid, log) = try engine(bin, client, in: dir, "unbraid")
        defer { if unbraid.isRunning { unbraid.terminate() } }
        XCTAssertTrue(waitFor(proxyLog, "tcp server started") && waitFor(log, "started"), "engines didn't start")
        Thread.sleep(forTimeInterval: 0.5)

        // A lookup gets a stand-in; nothing is asked of a resolver here.
        let fake = command("/usr/bin/dig", ["+short", "@127.0.0.1", "-p", "\(dnsPort)", "proxied.test", "A"]).1.trimmingCharacters(in: .whitespacesAndNewlines)
        XCTAssertTrue(EngineWalk.inCidr(fake, ConfigVet.fakeRanges[0]), "stand-in: \(fake)")
        // TCP to that name: through the proxy, which is given the name itself.
        let url = "http://proxied.test:\(tcpPort)/"
        let got = command("/usr/bin/curl", ["-s", "-m", "5", "--http0.9", "-x", "socks5://127.0.0.1:\(inPort)", "--resolve", "proxied.test:\(tcpPort):\(fake)", url])
        XCTAssertEqual(got.1, "through-the-proxy", "curl \(got.0)")
        XCTAssertTrue(waitFor(proxyLog, "[me] inbound connection to proxied.test:\(tcpPort)"), "the proxy got the name")
        // UDP: through the proxy too (SOCKS5 UDP ASSOCIATE), the name sent as a name.
        let echoed = command("/bin/sh", ["-c", "printf ping | /usr/bin/nc -u -w 2 127.0.0.1 \(udpIn)"])
        XCTAssertEqual(echoed.1, "echo:ping")
        XCTAssertTrue(waitFor(proxyLog, "inbound packet connection to udp.test:\(udpPort)"), "the proxy carried the datagram")
        // The proxy's own address and port: Direct, never into the proxy itself.
        _ = command("/usr/bin/curl", ["-s", "-m", "3", "-x", "socks5://127.0.0.1:\(inPort)", "http://127.0.0.1:\(socksPort)/"])
        XCTAssertTrue(waitFor(log, "outbound/direct[direct]: outbound connection to 127.0.0.1:\(socksPort)"), "the loop guard")
        // No proxy: refused, never Direct.
        proxy.terminate(); proxy.waitUntilExit()
        let dead = command("/usr/bin/curl", ["-s", "-m", "5", "--http0.9", "-x", "socks5://127.0.0.1:\(inPort)", "--resolve", "proxied.test:\(tcpPort):\(fake)", url])
        XCTAssertNotEqual(dead.1, "through-the-proxy")
        let text = (try? String(contentsOf: log, encoding: .utf8)) ?? ""
        XCTAssertFalse(text.contains("outbound/direct[direct]: outbound connection to proxied.test"), "a proxy app went Direct")
        XCTAssertFalse(text.contains("dns: exchanged proxied.test") && text.contains("=> route(local)"), "a name was asked here")
        XCTAssertFalse(text.contains(Self.proxyPassword))
    }
}

// MARK: - Mullvad's Shadowsocks Disguise

extension CompilerTests {
    private static let hop = SsHop(server: "149.22.83.102", port: 8388, method: "aes-256-gcm", password: "test-password")

    /// Two Mullvad routes on two relays among the example's, each tunnel carrying a UDP Shadowsocks hop (as the picker
    /// hands it over with the page's Disguise on): the relay stays the WireGuard peer's address in the link.
    fileprivate func mullvading(_ on: Bool = true, hop: (String) -> SsHop = { _ in CompilerTests.hop }) -> (setup: Setup, links: [String: Link]) {
        var s = example
        for (id, hue) in [("m1", 3), ("m2", 4)] {
            s.routes.append(Route(id: id, loc: Location(provider: "mullvad", countryId: 0, countryCode: "SE", country: "Sweden"), hue: hue))
            s.apps["com.\(id)"] = id
        }
        if on { s.opts["mullvad"] = ["disguise": "on"] }
        var all = links(s)
        for id in ["m1", "m2"] {
            var peer = Nord.peer(sv(id), key)
            peer.ss = hop(id)
            all[id] = .wg(sv(id), peer)
        }
        return (s, all)
    }

    /// Each disguised relay's tunnel goes through its own UDP Shadowsocks hop; the engine and the extension accept it.
    func testMullvadShadowsocksTunnelGoesThroughUdpHop() throws {
        let (s, all) = mullvading(true) { id in SsHop(server: id == "m1" ? "149.22.83.102" : "149.22.83.103", port: 8388, method: "aes-256-gcm", password: "pw-\(id)") }
        let picked = LinkPicker.ported(s, all, step: [:])
        let c = try compile(s, links: picked)
        let hops = ((c["outbounds"] as? [[String: Any]]) ?? []).filter { $0["type"] as? String == "shadowsocks" }
        XCTAssertEqual(hops.compactMap { $0["tag"] as? String }.sorted(), ["ss-r-m1", "ss-r-m2"])
        for id in ["m1", "m2"] {
            let e = try XCTUnwrap(endpoints(c).first { $0["tag"] as? String == "r-\(id)" })
            XCTAssertEqual(e["detour"] as? String, "ss-r-\(id)")
            XCTAssertEqual(e["mtu"] as? Int, 1280)
            XCTAssertNil(e["junk"])
            let peer = try XCTUnwrap((e["peers"] as? [[String: Any]])?.first)
            XCTAssertEqual(peer["address"] as? String, "127.0.0.1", "the peer is the hop's far end, as the engine sees it")
            XCTAssertEqual(peer["port"] as? Int, 51820, "the relay's own WireGuard port")
            let hop = try XCTUnwrap(hops.first { $0["tag"] as? String == "ss-r-\(id)" })
            XCTAssertEqual(hop["server"] as? String, id == "m1" ? "149.22.83.102" : "149.22.83.103")
            XCTAssertEqual(hop["server_port"] as? Int, 8388)
            XCTAssertEqual(hop["method"] as? String, "aes-256-gcm")
            XCTAssertEqual(hop["password"] as? String, "pw-\(id)")
            XCTAssertEqual(hop["network"] as? String, "udp")
            XCTAssertNil(hop["plugin"])
            XCTAssertNil(hop["detour"])
            // The hop only ever carries the tunnel: no rule, final route or resolver names it.
            XCTAssertFalse(rules(c).contains { outbound($0) == "ss-r-\(id)" })
            XCTAssertNotEqual(final(c), "ss-r-\(id)")
            XCTAssertFalse(dnsServers(c).contains { $0["detour"] as? String == "ss-r-\(id)" })
        }
        XCTAssertEqual(endpoints(c).filter { $0["detour"] != nil }.count, 2, "no other tunnel has a hop")
        // The loopback address lives in the engine's config only: the relay is still the link's own endpoint.
        for id in ["m1", "m2"] {
            guard case .wg(_, let peer, _, _)? = picked[id] else { return XCTFail("no tunnel") }
            XCTAssertEqual(peer.endpoint, "\(sv(id).ip):51820")
            XCTAssertEqual(peer.mtu, 1280)
            XCTAssertEqual(peer.junk, 0)
        }
        // Off, the same links are plain: no hop, no detour, the relay itself.
        let (plain, plainLinks) = mullvading(false)
        let p = try compile(plain, links: LinkPicker.ported(plain, plainLinks, step: [:]))
        XCTAssertFalse(endpoints(p).contains { $0["detour"] != nil })
        XCTAssertFalse(((p["outbounds"] as? [[String: Any]]) ?? []).contains { $0["type"] as? String == "shadowsocks" })
        let plainPeer = try XCTUnwrap((endpoints(p).first { $0["tag"] as? String == "r-m1" }?["peers"] as? [[String: Any]])?.first)
        XCTAssertEqual(plainPeer["address"] as? String, sv("m1").ip)
    }

    /// The port setting never moves a disguised tunnel: it keeps the relay's own port, whatever the page says.
    func testMullvadShadowsocksIgnoresPortAndEntrySettings() throws {
        let (base, all) = mullvading()
        var s = base
        s.opts["mullvad"]?["port"] = "443"
        s.opts["mullvad"]?["junk"] = "on"
        s.opts["mullvad"]?["mtu"] = "1420"
        let picked = LinkPicker.ported(s, all, step: ["m1": 3])
        guard case .wg(_, let peer, _, _)? = picked["m1"] else { return XCTFail("no tunnel") }
        XCTAssertEqual(peer.endpoint, "\(sv("m1").ip):51820")
        XCTAssertEqual(peer.mtu, 1280)
        XCTAssertEqual(peer.junk, 0)
        XCTAssertEqual(peer.ss, Self.hop)
    }

    /// Routes on one relay, one key and one hop are one tunnel; a different hop to the same relay and key is a clash the
    /// compiler refuses, never two tunnels with one WireGuard identity.
    func testMullvadShadowsocksHopsShareOnlyWhenIdentical() throws {
        var s = example
        s.routes.append(Route(id: "m1", loc: Location(provider: "mullvad", countryId: 0, countryCode: "SE", country: "Sweden"), hue: 3))
        s.routes.append(Route(id: "m2", loc: Location(provider: "mullvad", countryId: 0, countryCode: "SE", country: "Sweden"), hue: 4))
        s.apps["com.m1"] = "m1"; s.apps["com.m2"] = "m2"
        s.opts["mullvad"] = ["disguise": "on"]
        var peer = Nord.peer(sv("m1"), key)
        peer.ss = Self.hop
        var all = links(s)
        all["m1"] = .wg(sv("m1"), peer)
        all["m2"] = .wg(sv("m1"), peer)
        let tags = try Compiler.shared(s, all)
        XCTAssertEqual(tags["m1"], tags["m2"])
        let c = try compile(s, links: LinkPicker.ported(s, all, step: [:]))
        XCTAssertEqual(((c["outbounds"] as? [[String: Any]]) ?? []).filter { $0["type"] as? String == "shadowsocks" }.count, 1)
        // Any part of the hop makes another tunnel (and, on one relay and key, a clash).
        let route = try XCTUnwrap(s.route("m1"))
        for change in [{ (h: inout SsHop) in h.server = "149.22.83.103" }, { $0.port = 8389 }, { $0.method = "chacha20-ietf-poly1305" }, { $0.password = "other-password" }] as [(inout SsHop) -> Void] {
            var other = peer
            change(&other.ss!)
            XCTAssertNotEqual(Compiler.linkKey(route, .wg(sv("m1"), peer)), Compiler.linkKey(route, .wg(sv("m1"), other)))
            var clash = all
            clash["m2"] = .wg(sv("m1"), other)
            XCTAssertEqual(Compiler.clashes(s, clash), ["m2"])
            XCTAssertThrowsError(try Compiler.shared(s, clash))
        }
        // The password is never in the key itself.
        XCTAssertFalse(Compiler.linkKey(route, .wg(sv("m1"), peer)).contains("test-password"))
        // A plain imported tunnel and a disguised one to one relay with one key clash, in either order.
        var plain = peer
        plain.ss = nil
        for first in [true, false] {
            var t = s
            t.routes.removeAll { $0.id == "m2" }
            let imported = Route(id: "imp", wg: plain, hue: 5)
            t.routes = first ? [imported] + t.routes : t.routes + [imported]
            t.apps["com.imp"] = "imp"
            var both = all
            both["m2"] = nil
            both["imp"] = .wg(sv("m1"), plain)
            XCTAssertEqual(Compiler.clashes(t, both).count, 1, "first: \(first)")
            XCTAssertThrowsError(try Compiler.shared(t, both), "first: \(first)")
        }
    }

    /// A hop that can't be compiled safely is refused, never turned into a plain tunnel or a different one.
    func testMullvadShadowsocksRefusesWhatItCannotCarry() throws {
        let (s, all) = mullvading()
        func compiles(_ links: [String: Link], _ setup: Setup? = nil) -> Bool {
            (try? Compiler.compile(Compiler.Input(setup: setup ?? s, links: links, apps: patterns(setup ?? s), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil))) != nil
        }
        func change(_ f: (inout WgPeer) -> Void) -> [String: Link] {
            var links = all
            if case .wg(let server, var peer, let ports, let entries) = links["m1"]! { f(&peer); links["m1"] = .wg(server, peer, ports: ports, entries: entries) }
            return links
        }
        XCTAssertTrue(compiles(all))
        // The relay's own port, as digits: nothing else is a port to send a hop to.
        for endpoint in ["10.9.1.1", "10.9.1.1:", "10.9.1.1:0", "10.9.1.1:65536", "10.9.1.1:+1", "10.9.1.1:x"] {
            XCTAssertFalse(compiles(change { $0.endpoint = endpoint }), endpoint)
        }
        // A hop the server data can't make into a valid one.
        for bad in [SsHop(server: "203.0.113.5", port: 8388, method: "aes-256-gcm", password: "p"), SsHop(server: "192.0.0.8", port: 8388, method: "aes-256-gcm", password: "p"),
                    SsHop(server: "10.0.0.1", port: 8388, method: "aes-256-gcm", password: "p"), SsHop(server: "vpn.example", port: 8388, method: "aes-256-gcm", password: "p"),
                    SsHop(server: "149.22.83.102", port: 0, method: "aes-256-gcm", password: "p"), SsHop(server: "149.22.83.102", port: 8388, method: "aes-256-cfb", password: "p"),
                    SsHop(server: "149.22.83.102", port: 8388, method: "aes-256-gcm", password: "")] {
            XCTAssertFalse(compiles(change { $0.ss = bad }), "\(bad)")
        }
        // Disguise on and no hop is never a plain tunnel; a second kind of hop is never compiled beside it.
        XCTAssertFalse(compiles(change { $0.ss = nil }))
        XCTAssertFalse(compiles(change { $0.vmess = Vmess(server: "149.22.83.102", port: 80, uuid: "27de860d-5601-412d-8b71-baa048a94b98") }))
    }

    /// Via and the Shadowsocks hop are never combined, at either end and not by the provider's own multi-hop.
    func testMullvadShadowsocksAndViaAreRefusedTogether() throws {
        let (base, all) = mullvading()
        var s = base
        s.routes[s.routes.firstIndex { $0.id == "m1" }!].via = "it"
        func compiles(_ s: Setup, _ links: [String: Link]) -> Bool {
            (try? Compiler.compile(Compiler.Input(setup: s, links: links, apps: patterns(s), selfPattern: Compiler.pattern(forPath: selfApp), tsSuffix: nil))) != nil
        }
        XCTAssertFalse(compiles(s, all))
        var t = mullvading().setup
        t.routes[t.routes.firstIndex { $0.id == "it" }!].via = "m1"
        XCTAssertFalse(compiles(t, mullvading().links))
        // The provider's multi-hop (an entry address) is its own tunnel: the hop can't ride on it either.
        var (u, hopped) = mullvading()
        if case .wg(let server, var peer, let ports, let entries) = hopped["m1"]! { peer.hopPort = 2049; peer.hopEntry = "10.9.7.7"; hopped["m1"] = .wg(server, peer, ports: ports, entries: entries) }
        u.routes[u.routes.firstIndex { $0.id == "m1" }!].via = "m2"
        u.routes[u.routes.firstIndex { $0.id == "m1" }!].viaNative = true
        XCTAssertFalse(compiles(u, hopped))
    }

    /// Tailscale may run for an exit route alone: what this Mac shares needs Reach your tailnet.
    func testOnlyReachYourTailnetLetsTheMacShare() throws {
        let exit = Route(id: "test", tsExit: "100.64.0.7")
        var input = Compiler.Input(setup: Setup(routes: [exit], defaultRoute: exit.id), links: [:], apps: [:], selfPattern: "")
        XCTAssertFalse(ConfigVet.reachesTailnet(try Compiler.compile(input)))
        input.setup.home.tailscale = true
        XCTAssertTrue(ConfigVet.reachesTailnet(try ConfigVet.check(Compiler.compile(input))))
        XCTAssertFalse(ConfigVet.reachesTailnet(try Compiler.compile(Compiler.pausedInput(input))))
        XCTAssertFalse(ConfigVet.reachesTailnet("{}"))
    }

    func testSharedNetworks() throws {
        let exit = Route(id: "test", tsExit: "100.64.0.7")
        var input = Compiler.Input(setup: Setup(routes: [exit], defaultRoute: exit.id), links: [:], apps: [:], selfPattern: "")
        input.networks = ["192.168.21.0/24", "10.42.0.0/24"]
        XCTAssertFalse(try Compiler.compile(input).contains("advertise_routes"))
        input.setup.home.tailscale = true
        let run = try ConfigVet.check(Compiler.compile(input))
        XCTAssertEqual(ConfigVet.sharesNetworks(run), input.networks.sorted())
        XCTAssertNotNil(exitNodeEndpoint(try parse(run))?["exit_node"])
        XCTAssertFalse(try Compiler.compile(Compiler.pausedInput(input)).contains("advertise_routes"))
    }

    /// "Offer this Mac as an exit node" reaches the engine only where the plan says: with Reach your tailnet on and no
    /// exit node in use, and never in a pause, a deny-all or the fallback.
    func testThisMacIsOfferedAsAnExitNodeOnlyByThePlan() throws {
        var setup = Setup(routes: [], defaultRoute: DIRECT)
        setup.home.tailscale = true
        func offers(_ make: (inout Compiler.Input) -> Void = { _ in }) throws -> Bool {
            var input = Compiler.Input(setup: setup, links: [:], apps: [:], selfPattern: "")
            input.exitNode = true
            make(&input)
            return try Compiler.compile(input).contains("advertise_exit_node")
        }
        XCTAssertTrue(try offers())
        // One key of the endpoint, and nothing about where anything goes.
        var input = Compiler.Input(setup: setup, links: [:], apps: [:], selfPattern: "")
        let without = try Compiler.compile(input)
        input.exitNode = true
        let key = try XCTUnwrap(try Compiler.compile(input).range(of: #""advertise_exit_node"\s*:\s*true,?\s*"#, options: .regularExpression))
        XCTAssertEqual(try Compiler.compile(input).replacingCharacters(in: key, with: "").filter { !$0.isWhitespace }, without.filter { !$0.isWhitespace })
        var deny = Compiler.Input(setup: setup, links: [:], apps: [:], selfPattern: "")
        deny.exitNode = true
        XCTAssertFalse(try Compiler.denyAll(deny).contains("advertise_exit_node"), "A deny-all")
        XCTAssertFalse(try Compiler.compile(Compiler.pausedInput(deny)).contains("advertise_exit_node"), "Paused")
        setup.home.tailscale = false
        XCTAssertFalse(try offers(), "Reach your tailnet off: an exit node alone offers nothing")
        setup.home.tailscale = true
        let exit = Route(id: "ts-exit", tsExit: "100.64.0.5")
        setup.routes.append(exit)
        setup.defaultRoute = exit.id
        XCTAssertFalse(try offers(), "An exit node in use")
        XCTAssertFalse(try Compiler.fallback(prefs: Prefs(), selfPattern: "").contains("advertise_exit_node"), "The fallback")
    }
}

extension CompilerTests {
    private func netbirdSetup() -> Setup {
        var s = Setup(routes: [], defaultRoute: DIRECT)
        s.home.netbird = true
        s.home.nbManagementUrl = "https://management.mesh.example.org"
        s.home.nbPrivateKey = Data(repeating: 1, count: 32).base64EncodedString()
        s.home.nbSuffixAllowed = "mesh.example.org"
        return s
    }

    func testNetbirdReportedRulesUseAndroidSpecificity() throws {
        var s = netbirdSetup()
        s.prefs.netbirdDns = true
        s.prefs.dnsRules = [.init(names: "a.example", server: "192.168.1.1", via: .netbird)]
        func report(_ name: String, _ address: String? = nil) -> TsDns.Route {
            .init(names: name, servers: address.map { [.init(addr: $0, tailnet: true, useWithExitNode: false)] } ?? [], applies: true)
        }
        s.home.nbDns = [report("*.example"), report("b.example"), report("b.example", "100.101.0.53"),
                        report("*.c.example"), report("c.example", "100.101.0.54")]
        let raw = try Compiler.compile(.init(setup: s, links: [:], apps: [:], selfPattern: "unbraid"))
        let walk = try EngineWalk(ConfigVet.check(raw))
        for name in ["b.example", "x.c.example", "z.example"] {
            XCTAssertEqual(walk.lookup(name, "TXT"), "server:dns-netbird", name)
        }
        for name in ["x.a.example", "x.b.example", "c.example"] {
            XCTAssertTrue(walk.lookup(name, "TXT").hasPrefix("server:dns-rule-"), name)
        }
    }

    func testNetbirdRefusedRecordsKeepTheirExactScope() throws {
        var s = netbirdSetup()
        s.prefs.netbirdDns = true
        s.home.nbDns = [.init(names: "app.example", servers: [], applies: true),
                        .init(names: "*.dev.example", servers: [], applies: true)]
        var input = Compiler.Input(setup: s, links: [:], apps: [:], selfPattern: "unbraid")
        var walk = try EngineWalk(ConfigVet.check(Compiler.compile(input)))
        for name in ["app.example", "x.y.dev.example"] {
            XCTAssertEqual(walk.lookup(name, "TXT"), "server:dns-netbird", name)
        }
        input.setup.home.nbRefused = true
        walk = try EngineWalk(ConfigVet.check(Compiler.compile(input)))
        for name in ["app.example", "x.y.dev.example"] {
            XCTAssertEqual(walk.lookup(name, "TXT"), "rcode:REFUSED", name)
            XCTAssertEqual(walk.dial(path("Other"), name: name, answer: ["192.0.2.10"]), "reject", name)
        }
        for name in ["x.app.example", "dev.example"] {
            XCTAssertEqual(walk.lookup(name, "TXT"), "server:local", name)
        }
        for config in [try Compiler.compile(Compiler.pausedInput(input)), try Compiler.denyAll(input),
                       try Compiler.staleFallback(s, selfPattern: input.selfPattern, apps: [:])] {
            let held = try EngineWalk(ConfigVet.check(config))
            XCTAssertEqual(held.lookup("app.example", "TXT"), "rcode:REFUSED")
            XCTAssertEqual(held.lookup("x.dev.example", "TXT"), "rcode:REFUSED")
            XCTAssertEqual(held.lookup("x.app.example", "TXT"), "server:local")
            XCTAssertEqual(held.lookup("dev.example", "TXT"), "server:local")
        }
    }

    func testNetbirdPeerWaitsForItsNetwork() throws {
        for tailnet in [false, true] {
            var s = netbirdSetup()
            s.home.tailscale = tailnet
            var input = Compiler.Input(setup: s, links: [:], apps: [:], selfPattern: "unbraid")
            for own in [nil, "100.102.0.0/16", "100.101.0.0/16"] {
                input.nbNets = .init(own: own)
                let walk = try EngineWalk(ConfigVet.check(Compiler.compile(input)))
                let ready = own == "100.101.0.0/16"
                XCTAssertEqual(walk.lookup("nas.netbird.cloud", "A") { _, _, _ in
                    .init(rcode: "NOERROR", addresses: ["100.101.0.7"])
                }, ready ? "rcode:NOERROR" : "rcode:REFUSED")
                XCTAssertEqual(walk.lookup("gone.netbird.cloud", "A") { _, _, _ in
                    .init(rcode: "NXDOMAIN", addresses: [])
                }, "rcode:NXDOMAIN")
            }
        }
    }

    func testNetbirdPeerDomainRecordsCanPointToOtherNetworks() throws {
        var s = netbirdSetup()
        s.routes = example.routes
        s.defaultRoute = example.defaultRoute
        s.prefs.lan = true
        s.prefs.netbirdDns = true
        s.home.wg = WgPeer(name: "Home", privateKey: key, address: ["10.6.0.2/32"], publicKey: otherKey,
                          endpoint: "192.0.2.1:51820", allowedIps: ["10.6.0.0/24"], dns: [])
        s.home.nbDns = [.init(names: "web.mesh.example.org", servers: [], applies: true),
                        .init(names: "*.dev.mesh.example.org", servers: [], applies: true)]
        let input = Compiler.Input(setup: s, links: links(s), apps: [:], selfPattern: "unbraid")
        let walk = try EngineWalk(ConfigVet.check(Compiler.compile(input)))
        for name in ["web.mesh.example.org", "x.dev.mesh.example.org"] {
            XCTAssertEqual(walk.lookup(name, "A"), "server:dns-netbird", name)
        }
        for (ip, exit) in [("192.0.2.3", "r-nl"), ("10.6.0.3", "home-wg"), ("192.168.1.3", "direct")] {
            XCTAssertTrue(walk.connect(path("Other"), name: nil, ip: ip).hasPrefix("exit:\(exit) "), ip)
        }
        XCTAssertEqual(walk.lookup("nas.mesh.example.org", "A") { _, _, _ in
            .init(rcode: "NOERROR", addresses: ["10.20.0.7"])
        }, "rcode:REFUSED")
    }

    func testSavedDeviceAddressesFollowTheCurrentAnsweringNetwork() throws {
        var s = netbirdSetup()
        s.home.netbird = false
        s.home.tailscale = true
        s.routes = [.init(id: "nb", nbExit: "peer-1")]
        s.defaultRoute = "nb"
        let input = Compiler.Input(setup: s, links: [:], apps: [:], selfPattern: "unbraid")
        let walk = try EngineWalk(ConfigVet.check(Compiler.compile(input)))
        XCTAssertEqual(walk.dial(path("Other"), name: "nas.tail.ts.net", answer: ["100.101.0.7"]), "reject")
        XCTAssertTrue(walk.dial(path("Other"), name: "www.example.org", answer: ["192.0.2.3"]).hasPrefix("exit:home-nb "))
    }

    func testNetbirdReportsLeaveTailnetRulesAndFillTheirCarve() throws {
        var s = netbirdSetup()
        s.prefs.netbirdDns = true
        s.prefs.tailnetDns = true
        s.home.tailscale = true
        s.home.tsControlUrl = "https://control.example.org"
        s.home.tsDns = try XCTUnwrap(TsDns.parse("""
        {"available":true,"controlURL":"https://control.example.org","tailnet":"corp.example","selfUser":"userid:42",
         "magicDNS":true,"magicDNSSuffix":"magic.corp.example","routes":[
           {"domain":"corp.example","resolvers":[{"addr":"100.64.0.53","tailnet":true}]}]}
        """))
        let inside = TsDns.Server(addr: "100.101.0.53", tailnet: true, useWithExitNode: false)
        s.home.nbDns = [.init(names: "example", servers: [inside], applies: true),
                        .init(names: "corp.example", servers: [inside], applies: true),
                        .init(names: "x.corp.example", servers: [inside], applies: true),
                        .init(names: "y.corp.example", servers: [], applies: true)]
        var input = Compiler.Input(setup: s, links: [:], apps: [:], selfPattern: "unbraid")
        func resolver(_ name: String, _ input: Compiler.Input) throws -> String? {
            let raw = try ConfigVet.check(Compiler.compile(input))
            let tag = try EngineWalk(raw).lookup(name, "TXT").replacingOccurrences(of: "server:", with: "")
            let dns = try XCTUnwrap(try parse(raw)["dns"] as? O)
            return (dns["servers"] as? [O])?.first { $0["tag"] as? String == tag }?["server"] as? String
        }
        for name in ["corp.example", "x.corp.example", "y.corp.example", "z.corp.example"] {
            XCTAssertEqual(try resolver(name, input), "100.64.0.53", name)
        }
        XCTAssertEqual(try resolver("other.example", input), "100.101.0.53")
        XCTAssertEqual(try resolver("db.magic.corp.example", input), "100.101.0.53")
        for raw in [try Compiler.compile(Compiler.pausedInput(input)), try Compiler.denyAll(input),
                    try Compiler.staleFallback(input.setup, selfPattern: input.selfPattern, apps: [:])] {
            let held = try EngineWalk(ConfigVet.check(raw))
            for name in ["other.example", "db.magic.corp.example"] { XCTAssertEqual(held.lookup(name, "TXT"), "rcode:REFUSED", name) }
        }
        input.setup.home.nbDns = [.init(names: "*.corp.example", servers: [], applies: true)]
        let walk = try EngineWalk(ConfigVet.check(Compiler.compile(input)))
        XCTAssertEqual(walk.lookup("db.magic.corp.example", "TXT"), "rcode:REFUSED")
        input.setup.home.tailscale = false
        XCTAssertEqual(try EngineWalk(ConfigVet.check(Compiler.compile(input))).lookup("x.corp.example", "TXT"), "server:dns-netbird")
    }

    func testNetbirdReportStopsAtAnUnusablePrivateResolver() throws {
        var s = netbirdSetup()
        s.prefs.netbirdDns = true
        s.routes = example.routes
        s.defaultRoute = example.defaultRoute
        let outside = TsDns.Server(addr: "192.0.2.53:53", tailnet: false, useWithExitNode: false)
        var input = Compiler.Input(setup: s, links: links(s), apps: [:], selfPattern: "unbraid")
        for bad in ["192.168.1.1:53", "", "[fd00::53]:53", "192.168.1.1:5353"] {
            input.setup.home.nbDns = [.init(names: "corp.example", servers: [
                .init(addr: bad, tailnet: false, useWithExitNode: false), outside
            ], applies: true)]
            let walk = try EngineWalk(ConfigVet.check(Compiler.compile(input)))
            XCTAssertEqual(walk.lookup("db.corp.example", "TXT"), "rcode:REFUSED", bad)
        }
        input.setup.home.nbDns = [.init(names: "corp.example", servers: [outside], applies: true)]
        let raw = try ConfigVet.check(Compiler.compile(input))
        XCTAssertTrue(try EngineWalk(raw).lookup("db.corp.example", "TXT").hasPrefix("server:dns-rule-"))
    }

    func testNetbirdRecordsCannotOverrideAWebsiteBlock() throws {
        var s = netbirdSetup()
        s.prefs.netbirdDns = true
        s.routes = [.init(id: "nb", nbExit: "peer-1")]
        s.sites = ["corp.example": BLOCK, "nas.corp.example": "nb"]
        var input = Compiler.Input(setup: s, links: [:], apps: [:], selfPattern: "unbraid")
        for name in ["x.nas.corp.example", "*.nas.corp.example"] {
            for servers in [[], [.init(addr: "100.101.0.53", tailnet: true, useWithExitNode: false)] as [TsDns.Server]] {
                if name.hasPrefix("*."), !servers.isEmpty { continue }
                input.setup.home.nbDns = [.init(names: name, servers: servers, applies: true)]
                input.blocked = []
                var walk = try EngineWalk(ConfigVet.check(Compiler.compile(input)))
                XCTAssertNotEqual(walk.lookup("x.nas.corp.example", "TXT"), "rcode:REFUSED", name)
                input.blocked = ["nb"]
                walk = try EngineWalk(ConfigVet.check(Compiler.compile(input)))
                XCTAssertEqual(walk.lookup("x.nas.corp.example", "TXT"), "rcode:REFUSED", name)
                XCTAssertEqual(walk.dial(path("Other"), name: "x.nas.corp.example", answer: ["100.101.0.7"]), "reject", name)
            }
        }
    }

    /// The networks behind NetBird are its server's to name: with no tunnel up, a blocked app reaches none of them on this
    /// network, nor does an app the fallback holds, printer or not.
    func testNetbirdNetworksAreHeldWhenTheTunnelIsPausedOrDenied() throws {
        var s = netbirdSetup()
        s.prefs.killLevel = .internet
        s.prefs.lan = true
        s.routes = [.init(id: "vpn", loc: Location())]
        s.apps = ["blocked": BLOCK, "held": "vpn"]
        var i = Compiler.Input(setup: s, links: [:], apps: ["blocked": ["^/blocked$"], "held": ["^/held$"]], selfPattern: "unbraid")
        i.nbNets = .init(own: "100.101.0.0/16", routed: ["10.20.0.0/16"])
        func modes(_ i: Compiler.Input) throws -> [String] {
            [try Compiler.compile(Compiler.pausedInput(i)), try Compiler.denyAll(i),
             try Compiler.staleFallback(i.setup, selfPattern: i.selfPattern, apps: i.apps)]
        }
        for (n, raw) in try modes(i).enumerated() {
            let walk = try EngineWalk(ConfigVet.check(raw))
            for ip in ["100.101.0.7", "10.20.7.1"] {
                XCTAssertEqual(walk.connect("/blocked", name: nil, ip: ip), "reject", "\(ip) in mode \(n)")
                if n == 2 { XCTAssertEqual(walk.connect("/held", name: nil, ip: ip), "reject", ip) }
            }
        }
        var without = i
        without.setup.home.netbird = false
        let kept = try EngineWalk(ConfigVet.check(modes(without)[2]))
        for app in ["/blocked", "/held"] {
            XCTAssertNotEqual(kept.connect(app, name: nil, ip: "10.20.7.1"), "reject", "\(app) keeps the local network without NetBird")
        }
        // Not set up yet: nothing changes.
        i.setup.home.nbPrivateKey = nil
        var off = i
        off.setup.home.netbird = false
        XCTAssertEqual(try modes(i), try modes(off))
    }

    /// A tailnet's public resolver asked through NetBird's exit, with the access to NetBird's own network off.
    func testAPublicResolverThroughNetbirdsExitNeedsNoHomeAccess() throws {
        var input = effectivePreviewInput()
        let netbird = netbirdSetup().home
        input.setup.home.nbManagementUrl = netbird.nbManagementUrl
        input.setup.home.nbPrivateKey = netbird.nbPrivateKey
        input.setup.home.tsDns = try Self.previewTailnet()
        input.setup.routes.append(.init(id: "nb", nbExit: "peer-1"))
        input.setup.defaultRoute = "nb"
        let raw = try Compiler.compile(input)
        let servers = try XCTUnwrap((parse(raw)["dns"] as? O)?["servers"] as? [O])
        XCTAssertTrue(servers.contains { $0["detour"] as? String == "home-nb" })
        XCTAssertFalse(servers.contains { $0["type"] as? String == "netbird" })
        XCTAssertNoThrow(try ConfigVet.check(raw, tailnetDNSEnabled: true, hasTailnetDNSCopy: true))
    }

    /// Tailscale at home, a NetBird exit without NetBird at home, and one local name: refused, so it couldn't connect.
    func testNetbirdForItsExitOnlyBesideTailscaleAndALocalName() throws {
        var s = netbirdSetup()
        s.home.netbird = false
        s.home.nbManagementUrl = "https://api.netbird.io"
        s.home.nbSuffixAllowed = nil
        s.home.tailscale = true
        s.routes = [.init(id: "nb", nbExit: "peer-1")]
        s.defaultRoute = "nb"
        s.prefs.dnsRules = [.init(names: "lab.example", server: "100.64.0.53", via: .tailscale)]
        let raw = try Compiler.compile(.init(setup: s, links: [:], apps: [:], selfPattern: "unbraid"))
        let walk = try EngineWalk(ConfigVet.check(raw))
        XCTAssertEqual(walk.dial(path("Other"), name: "nas.tail1234.ts.net", answer: ["192.0.2.10"]), "reject")
    }

    /// With "Use your NetBird network's rules" off, a record of the network's own answers only with an address in it.
    func testNetbirdRecordsNeedItsRulesOn() throws {
        var s = netbirdSetup()
        s.home.nbDns = [.init(names: "web.mesh.example.org", servers: [], applies: true)]
        func answer(_ on: Bool) throws -> String {
            s.prefs.netbirdDns = on
            var i = Compiler.Input(setup: s, links: [:], apps: [:], selfPattern: "unbraid")
            i.nbNets = .init(own: "100.101.0.0/16")
            return try EngineWalk(ConfigVet.check(Compiler.compile(i)))
                .lookup("web.mesh.example.org", "A") { _, _, _ in .init(rcode: "NOERROR", addresses: ["192.168.1.3"]) }
        }
        XCTAssertEqual(try answer(true), "server:dns-netbird")
        XCTAssertEqual(try answer(false), "rcode:REFUSED")
    }

    /// The same where one of the user's DNS rules answers the names.
    func testAnUnusedWebsiteUnderABlockedDnsRuleOpensNothing() throws {
        var s = netbirdSetup()
        s.prefs.dnsRules = [.init(names: "example.org", server: "100.101.0.53", via: .netbird)]
        s.sites = ["example.org": BLOCK, "nas.mesh.example.org": DIRECT]
        let input = Compiler.Input(setup: s, links: [:], apps: [:], selfPattern: "unbraid")
        let walk = try EngineWalk(ConfigVet.check(Compiler.compile(input)))
        for name in ["files.example.org", "nas.mesh.example.org", "x.nas.mesh.example.org"] {
            XCTAssertEqual(walk.dial(path("Other"), name: name, answer: ["192.0.2.10"]), "reject", name)
        }
    }

    /// A website whose rule isn't in use opens nothing under a blocked one, on NetBird as elsewhere.
    func testAnUnusedWebsiteOpensNothingUnderABlockedOneOnNetbird() throws {
        var s = netbirdSetup()
        s.prefs.netbirdDns = true
        s.routes = [.init(id: "nb", nbExit: "peer-1")]
        s.sites = ["mesh.example.org": BLOCK, "nas.mesh.example.org": "nb"]
        let input = Compiler.Input(setup: s, links: [:], apps: [:], selfPattern: "unbraid")
        let walk = try EngineWalk(ConfigVet.check(Compiler.compile(input)))
        for name in ["mesh.example.org", "nas.mesh.example.org", "x.nas.mesh.example.org"] {
            XCTAssertEqual(walk.lookup(name, "TXT"), "rcode:REFUSED", name)
            XCTAssertEqual(walk.dial(path("Other"), name: name, answer: ["100.101.0.7"]), "reject", name)
        }
    }

    func testCoveredRoutedNetbirdNetworksDoNotChangeTheRules() throws {
        var input = Compiler.Input(setup: netbirdSetup(), links: [:], apps: [:], selfPattern: "unbraid")
        input.setup.prefs.lan = false
        input.nbNets = .init(own: "100.101.0.0/16", routed: ["10.20.0.0/16", "10.21.0.0/16"])
        var overlapping = input
        overlapping.nbNets.routed.insert("10.20.7.0/24", at: 0)
        XCTAssertEqual(Compiler.nbHome(input.setup, overlapping.nbNets), input.nbNets)
        XCTAssertEqual(try Compiler.compile(overlapping), try Compiler.compile(input))
        overlapping.setup.prefs.lan = true
        XCTAssertEqual(Compiler.nbHome(overlapping.setup, overlapping.nbNets), overlapping.nbNets)
        overlapping.setup.prefs.lan = false
        overlapping.nbNets.routed = ["10.20.7.0/24"]
        let walk = try EngineWalk(ConfigVet.check(Compiler.compile(overlapping)))
        XCTAssertTrue(walk.connect(path("Other"), name: nil, ip: "10.20.7.1").hasPrefix("exit:home-nb "))
        XCTAssertTrue(walk.connect(path("Other"), name: nil, ip: "10.20.8.1").hasPrefix("exit:direct "))
    }

    func testClaimedNetbirdPeerRangeCannotDisplaceUserNetworks() throws {
        var s = netbirdSetup()
        s.home.tailscale = true
        s.home.subnets = ["192.168.7.0/24"]
        var input = Compiler.Input(setup: s, links: [:], apps: [:], selfPattern: "unbraid")
        for own in ["100.64.0.0/10", "192.168.7.0/24", "0.0.0.0/0", "invalid"] {
            input.nbNets = .init(own: own)
            XCTAssertNil(Compiler.nbHome(s, input.nbNets).own, own)
            let walk = try EngineWalk(ConfigVet.check(Compiler.compile(input)))
            for address in ["100.64.0.9", "192.168.7.4"] {
                XCTAssertTrue(walk.connect(path("Other"), name: nil, ip: address).hasPrefix("exit:home-ts "), own)
            }
            XCTAssertTrue(walk.connect(path("Other"), name: nil, ip: "192.0.2.3").hasPrefix("exit:direct "), own)
        }
    }

    func testNetbirdEndpointAndDomain() throws {
        var s = netbirdSetup()
        s.home.nbSignInHost = "login.mesh.example.org"
        var i = Compiler.Input(setup: s, links: [:], apps: [:], selfPattern: "unbraid")
        let raw = try Compiler.compile(i)
        let config = try parse(raw)
        let endpoint = try XCTUnwrap((config["endpoints"] as? [O])?.first)
        XCTAssertEqual(Set(endpoint.keys), ["type", "tag", "management_url", "private_key", "hostname"])
        XCTAssertEqual(endpoint["type"] as? String, "netbird")
        XCTAssertEqual(endpoint["tag"] as? String, "home-nb")
        i.setup.home.nbHost = ""; i.setup.home.nbSetupKey = ""
        XCTAssertEqual(try Compiler.compile(i), raw, "An empty name or setup key is none")
        i.setup.home.nbHost = nil; i.setup.home.nbSetupKey = nil
        let walk = try EngineWalk(ConfigVet.check(raw))
        for name in ["peer.netbird.cloud", "peer.netbird.selfhosted", "peer.mesh.example.org", "x.management.mesh.example.org"] {
            XCTAssertEqual(walk.lookup(name, "TXT"), "server:dns-netbird", name)
            XCTAssertEqual(walk.dial(path("Other"), name: name, answer: ["192.0.2.10"]), "reject", name)
        }
        for name in ["management.mesh.example.org", "login.mesh.example.org", "notnetbird.cloud"] {
            XCTAssertEqual(walk.lookup(name, "TXT"), "server:local", name)
        }
        i.setup.home.netbird = false
        XCTAssertFalse(try Compiler.compile(i).contains("home-nb"))
    }

    /// A NetBird exit lets its sign-in's hosts out: the extension gets the rules without them, to run if the app goes away.
    func testTheRulesAfterANetbirdSignInLetNothingOut() throws {
        var s = netbirdSetup()
        s.home.nbSignInHost = "login.mesh.example.org"
        XCTAssertNil(Compiler.withoutSignIn(Compiler.Input(setup: s, links: [:], apps: [:], selfPattern: "unbraid")), "No exit: nothing is out")
        s.routes = [.init(id: "nb", nbExit: "exit-1")]
        s.defaultRoute = "nb"
        let out = Compiler.Input(setup: s, links: [:], apps: [:], selfPattern: "unbraid")
        let back = try XCTUnwrap(Compiler.withoutSignIn(out))
        s.home.nbSignInHost = nil
        let plain = Compiler.Input(setup: s, links: [:], apps: [:], selfPattern: "unbraid")
        XCTAssertEqual(try Compiler.compile(back), try Compiler.compile(plain))
        XCTAssertNotEqual(try Compiler.compile(out), try Compiler.compile(plain))
        XCTAssertNil(Compiler.withoutSignIn(plain))
        XCTAssertNoThrow(try ConfigVet.check(Compiler.compile(out)))
    }

    /// The app's own tests reach a NetBird exit as any other tunnel, alone or beside a provider's: with the DNS of a route
    /// on it, Direct beside it to compare with, and never an exit that is blocked or no longer offered.
    func testTheAppsOwnTestsReachANetbirdExit() throws {
        var s = netbirdSetup()
        s.home.netbird = false
        s.routes = [.init(id: "nb", nbExit: "peer-1"), .init(id: "nb2", nbExit: "peer-1"), nl()]
        s.defaultRoute = "nb"
        for beside in [false, true] {
            s.apps = beside ? ["com.a": "nl", "com.b": "nb2"] : [:]
            var i = Compiler.Input(setup: s, links: beside ? ["nl": .wg(sv("nl"), Nord.peer(sv("nl"), key))] : [:], apps: patterns(s),
                                   selfPattern: "unbraid", probe: (port: 40123, password: "p"))
            let tunnels = beside ? ["r-nl": "dns-r-nl"] : [:]
            XCTAssertEqual(try Compiler.probeDNS(i), tunnels.merging(["home-nb": "dns-r-nb", "direct": "local"]) { $1 })
            let config = try parse(ConfigVet.check(Compiler.compile(i)))
            XCTAssertNotNil(dnsServer(config, "dns-r-nb"))
            let users = beside ? ["home-nb", "home-nb/nb", "home-nb/nb2"] : ["home-nb"]
            XCTAssertTrue(rules(config).contains { $0["inbound"] as? String == "probe" && $0["auth_user"] as? [String] == users && $0["outbound"] as? String == "home-nb" })

            i.offeredNetbirdExits = ["another"]
            XCTAssertNil(try Compiler.probeDNS(i)["home-nb"], "no longer offered")
            i.offeredNetbirdExits = nil
            i.blocked = ["nb", "nb2"]
            XCTAssertNil(try Compiler.probeDNS(i)["home-nb"], "blocked")
            XCTAssertEqual(try Compiler.probeDNS(i)["direct"] != nil, beside, "nothing else to test, no way in")
        }
    }

    /// Every recorded example, with a NetBird account saved but switched off: byte for byte the configuration it had.
    func testNetbirdOffLeavesEveryRecordedConfigurationAlone() throws {
        for (name, input) in try goldenInputs() {
            var off = input
            let nb = netbirdSetup().home
            off.setup.home.nbManagementUrl = nb.nbManagementUrl; off.setup.home.nbPrivateKey = nb.nbPrivateKey
            off.setup.home.nbSuffixAllowed = nb.nbSuffixAllowed; off.setup.home.nbSignInHost = "login.mesh.example.org"
            off.setup.home.nbDns = [.init(names: "host.mesh.example.org", servers: [], applies: true)]
            off.setup.prefs.netbirdDns = true
            off.nbNets = .init(own: "100.101.0.0/16", routed: ["10.77.0.0/16"])
            off.offeredNetbirdExits = ["peer-1"]
            XCTAssertFalse(off.setup.home.netbird, name)
            XCTAssertEqual(try Compiler.compile(off), try Compiler.compile(input), name)
            XCTAssertEqual(try Compiler.denyAll(off), try Compiler.denyAll(input), name)
            XCTAssertEqual(try Compiler.staleFallback(off.setup, selfPattern: off.selfPattern, apps: off.apps),
                           try Compiler.staleFallback(input.setup, selfPattern: input.selfPattern, apps: input.apps), name)
        }
    }

    func testNetbirdExitSelectionAndRefusals() throws {
        var s = netbirdSetup()
        s.home.netbird = false
        s.routes = [.init(id: "first", nbExit: "peer-1"), .init(id: "second", nbExit: "peer-2")]
        s.defaultRoute = "second"
        s.apps = ["first": "first"]
        var i = Compiler.Input(setup: s, links: [:], apps: ["first": [Compiler.pattern(forPath: path("First"))]], selfPattern: "unbraid")
        let raw = try Compiler.compile(i)
        let walk = try EngineWalk(ConfigVet.check(raw))
        XCTAssertEqual(walk.connect(path("First"), name: nil, ip: "192.0.2.10"), "reject")
        XCTAssertEqual(walk.connect(path("Other"), name: nil, ip: "192.0.2.10"), "exit:home-nb via dns-r-second")
        i.blocked = ["second"]
        let gone = try Compiler.compile(i)
        XCTAssertFalse(gone.contains("home-nb"))
        XCTAssertEqual(try EngineWalk(gone).connect(path("Other"), name: nil, ip: "192.0.2.10"), "reject")
    }
}

extension CompilerTests {
    func testNetbirdNetworkOrderAndConflictingPeerAddresses() throws {
        var s = netbirdSetup()
        s.home.tailscale = true
        s.home.subnets = ["192.168.7.0/24"]
        s.home.wg = WgPeer(name: "Home", privateKey: key, address: ["192.168.6.2/32"], publicKey: otherKey,
                          endpoint: "192.0.2.1:51820", allowedIps: ["192.168.6.0/24"], dns: [])
        s.prefs.lan = true
        var i = Compiler.Input(setup: s, links: [:], apps: [:], selfPattern: "unbraid")
        i.nbNets = .init(own: "100.101.0.0/16", routed: ["192.168.0.0/16", "0.0.0.0/0", "192.0.2.0/24"])
        let walk = try EngineWalk(ConfigVet.check(Compiler.compile(i)))
        for (ip, tag) in [("100.101.0.7", "home-nb"), ("100.64.0.9", "home-ts"), ("192.168.7.4", "home-ts"), ("192.168.6.4", "home-wg"),
                          ("192.168.5.1", "home-nb"), ("192.0.2.10", "direct")] {
            XCTAssertTrue(walk.connect(path("Other"), name: nil, ip: ip).hasPrefix("exit:\(tag) "), ip)
        }
        let name = "peer.netbird.cloud"
        for (ip, expected) in [("100.101.0.7", "rcode:NOERROR"), ("100.64.0.9", "rcode:REFUSED"), ("192.0.2.10", "rcode:REFUSED")] {
            XCTAssertEqual(walk.lookup(name, "A") { _, _, _ in .init(rcode: "NOERROR", addresses: [ip]) }, expected, ip)
        }
    }

    func testNetbirdDNSRulePlacementAndRefusal() throws {
        var s = netbirdSetup()
        s.prefs.netbirdDns = true
        let resolver = TsDns.Server(addr: "100.101.0.53:53", tailnet: true, useWithExitNode: false)
        s.home.nbDns = [.init(names: "report.example.org", servers: [resolver], applies: true),
                        .init(names: "report.mesh.example.org", servers: [resolver], applies: true)]
        s.prefs.dnsRules = [.init(names: "local.example.org", server: "100.101.0.54", via: .netbird)]
        var i = Compiler.Input(setup: s, links: [:], apps: [:], selfPattern: "unbraid")
        var walk = try EngineWalk(ConfigVet.check(Compiler.compile(i)))
        XCTAssertTrue(walk.lookup("a.local.example.org", "TXT").hasPrefix("server:dns-rule-"))
        XCTAssertTrue(walk.lookup("a.report.example.org", "TXT").hasPrefix("server:dns-rule-"))
        XCTAssertEqual(walk.lookup("a.report.mesh.example.org", "TXT"), "server:dns-netbird")
        i.setup.prefs.netbirdDns = false
        walk = try EngineWalk(ConfigVet.check(Compiler.compile(i)))
        XCTAssertEqual(walk.lookup("a.report.mesh.example.org", "TXT"), "server:dns-netbird")
        XCTAssertEqual(walk.lookup("a.report.example.org", "TXT"), "server:local")
        i.setup.prefs.netbirdDns = true
        i.setup.home.nbRefused = true
        walk = try EngineWalk(ConfigVet.check(Compiler.compile(i)))
        XCTAssertEqual(walk.lookup("a.report.mesh.example.org", "TXT"), "rcode:REFUSED")
        XCTAssertEqual(walk.lookup("a.report.example.org", "TXT"), "rcode:REFUSED")
        i.setup.home.netbird = false
        walk = try EngineWalk(ConfigVet.check(Compiler.compile(i)))
        XCTAssertEqual(walk.lookup("a.local.example.org", "TXT"), "rcode:REFUSED")
    }
}

extension CompilerTests {
    func testNetbirdAndTailnetChooseTheMoreSpecificDomain() throws {
        var s = netbirdSetup()
        s.home.nbSuffixAllowed = "example.org"
        s.home.tailscale = true
        s.home.tsControlUrl = "https://control.example.org"
        var i = Compiler.Input(setup: s, links: [:], apps: [:], selfPattern: "unbraid", tsSuffix: "tail.example.org")
        i.nbNets = .init(own: "100.101.0.0/16")
        var walk = try EngineWalk(ConfigVet.check(Compiler.compile(i)))
        XCTAssertEqual(walk.lookup("peer.tail.example.org", "TXT"), "server:dns-tailnet")
        XCTAssertEqual(walk.lookup("peer.mesh.example.org", "TXT"), "server:dns-netbird")
        let answer = EngineWalk.DNSAnswer(rcode: "NOERROR", addresses: ["100.101.0.7"])
        XCTAssertEqual(walk.lookup("peer.tail.example.org", "A") { _, _, _ in answer }, "server:fake")
        for network in ["tcp", "udp", "icmp"] {
            XCTAssertEqual(walk.dial(path("Other"), name: "peer.tail.example.org", answer: answer.addresses, network: network), "exit:home-ts 100.101.0.7")
            XCTAssertTrue(walk.connect(path("Other"), name: nil, ip: "100.101.0.7", network: network).hasPrefix("exit:home-nb "))
        }
        XCTAssertEqual(walk.lookup("peer.tail.example.org", "A", inbound: "") { _, _, _ in answer }, "server:dns-tailnet")
        i.setup.sites["blocked.tail.example.org"] = BLOCK
        walk = try EngineWalk(ConfigVet.check(Compiler.compile(i)))
        XCTAssertEqual(walk.dial(path("Other"), name: "blocked.tail.example.org", answer: answer.addresses), "reject")

        i.setup.home.nbSuffixAllowed = "mesh.tail.example.org"
        walk = try EngineWalk(ConfigVet.check(Compiler.compile(i)))
        XCTAssertEqual(walk.lookup("peer.mesh.tail.example.org", "TXT"), "server:dns-netbird")
        i.setup.home.nbSuffixAllowed = "tail.example.org"
        walk = try EngineWalk(ConfigVet.check(Compiler.compile(i)))
        XCTAssertEqual(walk.lookup("peer.tail.example.org", "TXT"), "server:dns-tailnet")
    }

    /// The pause the app builds from its own paused setup holds the same names as the compiler's own stand-in.
    func testAPauseHoldsTheNamesOfTheSetupItReplaces() throws {
        var s = netbirdSetup()
        s.prefs.netbirdDns = true
        s.home.nbDns = [.init(names: "report.example", servers: [], applies: true)]
        let i = Compiler.Input(setup: s, links: [:], apps: [:], selfPattern: "unbraid")
        var paused = i
        paused.setup = Compiler.pausedSetup(s)
        paused.holdNames(of: s)
        XCTAssertEqual(paused.heldNetbird, Compiler.pausedInput(i).heldNetbird)
        XCTAssertTrue(paused.needsPauseTunnel)
        let walk = try EngineWalk(ConfigVet.check(Compiler.compile(paused)))
        for name in ["peer.mesh.example.org", "report.example"] {
            XCTAssertEqual(walk.lookup(name, "TXT"), "rcode:REFUSED", name)
        }
        // The name of a filter under NetBird's domain is one of them.
        var filtered = i
        filtered.setup.prefs.filter = Filter(id: "own", value: "tls://dns.mesh.example.org", routes: true, direct: true)
        let raw = try ConfigVet.check(Compiler.compile(Compiler.pausedInput(filtered)))
        XCTAssertEqual(try dnsServer(parse(raw), "dns-filter")?["domain_resolver"] as? String, "dns-filter-refused")
        // Nothing to hold and nothing blocked: the pause still stops the tunnel.
        let plain = Setup(routes: [], defaultRoute: DIRECT)
        var none = Compiler.Input(setup: Compiler.pausedSetup(plain), links: [:], apps: [:], selfPattern: "unbraid")
        none.holdNames(of: plain)
        XCTAssertFalse(none.needsPauseTunnel)
    }

    /// NetBird's names alone don't keep the engine running through a pause; beside a block or a local name they are held.
    func testNetbirdsNamesAloneDontKeepAPauseRunning() throws {
        var s = netbirdSetup()
        s.prefs.netbirdDns = true
        s.home.nbDns = [.init(names: "report.example", servers: [], applies: true)]
        func paused(_ s: Setup) -> Compiler.Input {
            var input = Compiler.Input(setup: Compiler.pausedSetup(s), links: [:], apps: patterns(s), selfPattern: "unbraid")
            input.holdNamesWhilePaused(of: s)
            return input
        }
        XCTAssertFalse(paused(s).needsPauseTunnel)
        XCTAssertNil(paused(s).heldNetbird)
        XCTAssertTrue(paused(s).protectsTailnetDNS)
        var blocks = s, names = s
        blocks.apps = ["com.a": BLOCK]
        names.prefs.dnsRules = [.init(names: "lab.example", server: "192.0.2.53", via: .wireGuard)]
        for (what, s) in [("a blocked app", blocks), ("a local name", names)] {
            let input = paused(s)
            XCTAssertTrue(input.needsPauseTunnel, what)
            let walk = try EngineWalk(ConfigVet.check(Compiler.compile(input)))
            for name in ["peer.mesh.example.org", "report.example"] { XCTAssertEqual(walk.lookup(name, "TXT"), "rcode:REFUSED", "\(what) \(name)") }
        }
    }

    /// A filter on the NetBird server's own host keeps its name during a pause, as the host does for everything else.
    func testAFilterOnTheNetbirdServersHostWorksThroughAPause() throws {
        var s = netbirdSetup()
        s.apps = ["com.a": BLOCK]
        let host = try XCTUnwrap(DnsRules.netbirdHosts(s.home).first { Sites.under($0, "mesh.example.org") })
        for (name, boot) in [(host, "local"), ("dns.mesh.example.org", "dns-filter-refused")] {
            s.prefs.filter = Filter(id: "own", value: "tls://\(name)", routes: true, direct: true)
            let raw = try ConfigVet.check(Compiler.compile(Compiler.pausedInput(.init(setup: s, links: [:], apps: patterns(s), selfPattern: "unbraid"))))
            XCTAssertEqual(try dnsServer(parse(raw), "dns-filter")?["domain_resolver"] as? String, boot, name)
        }
    }

    /// A filter named under a record NetBird reported: refused while NetBird waits for a new sign-in, on a proxy's route too.
    func testAFilterNamedByANetbirdRecordIsRefusedWhileItWaitsForASignIn() throws {
        var s = netbirdSetup()
        let proxy = Socks5Profile(name: "Fixture", host: "203.0.113.20", port: 1080, username: nil, item: "00000000-0000-4000-8000-000000000001")
        s.routes = [Route(id: "p", socks5: proxy)]
        s.apps = ["com.c": "p"]
        s.prefs.netbirdDns = true
        s.home.nbDns = [.init(names: "dns.mesh.example.org", servers: [], applies: true)]
        func boots(_ value: String, refused: Bool) throws -> [String: String?] {
            s.home.nbRefused = refused
            s.prefs.filter = Filter(id: "own", value: value, routes: true, direct: true)
            var input = Compiler.Input(setup: s, links: ["p": .socks5(sv("p"), proxy)], apps: patterns(s), selfPattern: "unbraid")
            input.socks5 = [:]
            let c = try parse(ConfigVet.check(Compiler.compile(input)))
            return ["dns-filter": dnsServer(c, "dns-filter")?["domain_resolver"] as? String, "dns-r-p": dnsServer(c, "dns-r-p")?["domain_resolver"] as? String]
        }
        XCTAssertEqual(try boots("tls://dns.mesh.example.org", refused: true), ["dns-filter": "dns-filter-refused", "dns-r-p": "dns-filter-refused"])
        XCTAssertEqual(try boots("tls://dns.mesh.example.org", refused: false), ["dns-filter": "dns-netbird", "dns-r-p": "boot-r-p"])
        XCTAssertEqual(try boots("tls://dns.outside.example", refused: true), ["dns-filter": "local", "dns-r-p": "boot-r-p"])
    }

    /// A DNS server found behind NetBird before is still NetBird's while it waits for a new sign-in.
    func testARememberedNetbirdFilterStaysNetbirdsWhileRefused() throws {
        var s = netbirdSetup()
        s.home.nbFilter = "10.77.0.53"
        s.prefs.filter = Filter(id: "own", value: "10.77.0.53", routes: true, direct: true)
        for refused in [false, true] {
            s.home.nbRefused = refused
            XCTAssertEqual(Compiler.homeVia(s, try XCTUnwrap(s.prefs.filter.server)), Compiler.nbTag, "\(refused)")
            let raw = try Compiler.compile(.init(setup: s, links: [:], apps: [:], selfPattern: "unbraid"))
            XCTAssertNoThrow(try ConfigVet.check(raw))
            XCTAssertEqual(try dnsServer(parse(raw), "dns-filter")?["detour"] as? String, Compiler.nbTag, "\(refused)")
        }
        s.home.netbird = false
        XCTAssertNil(Compiler.homeVia(s, try XCTUnwrap(s.prefs.filter.server)))
    }

    /// A filter whose name a tailnet rule answers through the default route: its name is asked there, the filter itself
    /// stays on each route.
    func testANamedFilterStaysOnItsRouteWhenTheDefaultRouteAnswersItsName() throws {
        var input = effectivePreviewInput()
        input.setup.home.tsDns = try Self.previewTailnet()
        input.setup.prefs.filter = Filter(id: "own", value: "tls://dns.outside.example", routes: true, direct: true)
        input.setup.sites = ["direct.example": DIRECT]
        let raw = try Compiler.compile(input)
        XCTAssertNoThrow(try ConfigVet.check(raw, tailnetDNSEnabled: true, hasTailnetDNSCopy: true))
        let c = try parse(raw)
        for (tag, detour) in [("dns-r-us", "r-us"), ("dns-r-nl", "r-nl")] {
            let server = try XCTUnwrap(dnsServer(c, tag), tag)
            XCTAssertEqual(server["detour"] as? String, detour, tag)
            let boot = try XCTUnwrap(dnsServer(c, XCTUnwrap(server["domain_resolver"] as? String)))
            XCTAssertEqual(boot["server"] as? String, "192.0.2.53", tag)
            XCTAssertEqual(boot["detour"] as? String, "r-nl", tag)
        }
        let direct = try XCTUnwrap(dnsServer(c, "dns-filter"))
        XCTAssertNil(direct["detour"])
        // No other resolver may name it from another tunnel.
        var changed = c
        var dns = try XCTUnwrap(c["dns"] as? O)
        var servers = try XCTUnwrap(dns["servers"] as? [O])
        let i = try XCTUnwrap(servers.firstIndex { $0["tag"] as? String == "dns-r-us" })
        servers.append(["type": "udp", "tag": "boot-other", "server": "192.0.2.53", "detour": "r-nl"])
        servers[i]["domain_resolver"] = "boot-other"
        dns["servers"] = servers
        changed["dns"] = dns
        XCTAssertThrowsError(try ConfigVet.check(parseString(changed), tailnetDNSEnabled: true, hasTailnetDNSCopy: true))
    }

    /// A tailnet's public resolver, asked through an OpenVPN default or an imported relay that carries TCP only.
    func testAPublicResolverThroughOpenVpnOrATcpOnlyRelay() throws {
        let ovpn = try ovpnRoute("own", "u")
        let user = Data("chacha20-ietf-poly1305:secret".utf8).base64EncodedString()
        let profile = try Manual.parseSs("ss://\(user)@203.0.113.71:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.com#Mine")
        for (route, link, kind) in [(ovpn, Link.ovpn(sv("own"), try XCTUnwrap(ovpn.ovpn)), "udp"),
                                    (Route(id: "own", ss: profile), Link.ss(sv("own"), profile), "tcp")] {
            var input = effectivePreviewInput()
            input.setup.home.tsDns = try Self.previewTailnet()
            input.setup.routes.append(route)
            input.links["own"] = link
            input.setup.defaultRoute = "own"
            let raw = try Compiler.compile(input)
            let rule = dnsServers(try parse(raw)).first { $0["server"] as? String == "192.0.2.53" && ($0["tag"] as? String)?.hasPrefix("dns-rule-") == true }
            XCTAssertEqual(rule?["detour"] as? String, "r-own", kind)
            XCTAssertEqual(rule?["type"] as? String, kind)
            XCTAssertNoThrow(try ConfigVet.check(raw, tailnetDNSEnabled: true, hasTailnetDNSCopy: true), kind)
        }
    }

    /// NetBird's public resolver, asked through a Tailscale exit used without access to the tailnet itself.
    func testANetbirdPublicResolverThroughATailscaleExitNeedsNoTailnetAccess() throws {
        var s = netbirdSetup()
        s.prefs.netbirdDns = true
        s.home.nbDns = [.init(names: "outside.example", servers: [.init(addr: "192.0.2.53", tailnet: false, useWithExitNode: true)], applies: true)]
        s.routes = [Route(id: "ts", tsExit: "100.64.0.8", tsName: "exit")]
        s.defaultRoute = "ts"
        let input = Compiler.Input(setup: s, links: links(s), apps: [:], selfPattern: "unbraid")
        let raw = try Compiler.compile(input)
        let rule = dnsServers(try parse(raw)).first { $0["server"] as? String == "192.0.2.53" }
        XCTAssertEqual(rule?["detour"] as? String, "home-ts")
        XCTAssertNoThrow(try ConfigVet.check(raw))
        // Not without the exit, and not a resolver inside the tailnet.
        for edit: (inout O) -> Void in [{ $0["exit_node"] = nil }] {
            var c = try parse(raw)
            c["endpoints"] = endpoints(c).map { e in var e = e; if e["tag"] as? String == "home-ts" { edit(&e) }; return e }
            XCTAssertThrowsError(try ConfigVet.check(parseString(c)))
        }
        XCTAssertThrowsError(try ConfigVet.check(raw.replacingOccurrences(of: "192.0.2.53", with: "100.64.0.53")))
    }

    /// An own filter whose name is a NetBird record, with a route through a SOCKS5 proxy beside it.
    func testANamedNetbirdFilterIsAcceptedBesideASocksRoute() throws {
        var s = netbirdSetup()
        let proxy = Socks5Profile(name: "Fixture", host: "203.0.113.20", port: 1080, username: nil, item: "00000000-0000-4000-8000-000000000001")
        s.routes = [Route(id: "p", socks5: proxy)]
        s.apps = ["com.c": "p"]
        s.prefs.netbirdDns = true
        s.home.nbDns = [.init(names: "dns.record.example", servers: [], applies: true)]
        s.prefs.filter = Filter(id: "own", value: "tls://dns.record.example", routes: true, direct: true)
        var input = Compiler.Input(setup: s, links: ["p": .socks5(sv("p"), proxy)], apps: patterns(s), selfPattern: "unbraid")
        input.socks5 = [:]
        let raw = try Compiler.compile(input)
        let server = try XCTUnwrap(dnsServer(parse(raw), "dns-r-p"))
        XCTAssertEqual(server["domain_resolver"] as? String, "dns-netbird")
        XCTAssertNoThrow(try ConfigVet.check(raw))
    }

    /// A network that reports more names than the extension takes keeps the tunnel: the first of each sort are used.
    func testALongNetbirdReportKeepsWithinWhatTheExtensionTakes() throws {
        var s = netbirdSetup()
        s.prefs.netbirdDns = true
        func report(_ name: String) -> TsDns.Route { .init(names: name, servers: [.init(addr: "100.101.0.53", tailnet: true, useWithExitNode: false)], applies: true) }
        s.home.nbDns = (100..<400).map { report("n\($0).example") } + (100..<400).map { report("n\($0).mesh.example.org") }
        func used(_ s: Setup) -> [String] {
            DnsRules.netbirdResolverRules(s, manual: [], tailnet: [], carved: nil, hasDefaultTunnel: false).map(\.names)
        }
        XCTAssertEqual(used(s).count, ConfigVet.maxTailnetNames)
        let raw = try Compiler.compile(.init(setup: s, links: [:], apps: [:], selfPattern: "unbraid"))
        let walk = try EngineWalk(ConfigVet.check(raw))
        XCTAssertTrue(walk.lookup("n100.example", "TXT").hasPrefix("server:dns-rule-"))
        XCTAssertEqual(walk.lookup("n399.mesh.example.org", "TXT"), "server:dns-netbird")
        // What the tailnet's rules leave to NetBird keeps its place among many shorter names.
        var beside = s
        beside.home.nbDns = (100..<400).map { report("n\($0).example") } + [report("corp.example")]
        let tailnet = [DnsRules.EffectiveRule(names: "corp.example", action: .refuse, record: nil)]
        let carved = DnsRules.netbirdResolverRules(beside, manual: [], tailnet: tailnet, carved: "a-long-team-name.corp.example", hasDefaultTunnel: false)
        XCTAssertEqual(carved.count, ConfigVet.maxTailnetNames)
        XCTAssertTrue(carved.contains { $0.names == "a-long-team-name.corp.example" })
        // One that fits is left as it is.
        s.home.nbDns = Array(s.home.nbDns.prefix(200))
        XCTAssertEqual(Set(used(s)), Set(s.home.nbDns.map(\.names)))
    }

    func testNetbirdNamesAreHeldWhenTheTunnelIsPausedOrDenied() throws {
        var s = netbirdSetup()
        s.prefs.dnsRules = [.init(names: "local.example.org", server: "192.168.1.53", via: .netbird)]
        let i = Compiler.Input(setup: s, links: [:], apps: [:], selfPattern: "unbraid")
        let paused = Compiler.pausedInput(i)
        XCTAssertTrue(paused.needsPauseTunnel)
        for raw in [try Compiler.compile(paused), try Compiler.denyAll(i),
                    try Compiler.staleFallback(s, selfPattern: i.selfPattern, apps: [:])] {
            XCTAssertFalse(raw.contains("home-nb"))
            let walk = try EngineWalk(ConfigVet.check(raw))
            XCTAssertEqual(walk.lookup("peer.mesh.example.org", "TXT"), "rcode:REFUSED")
            XCTAssertEqual(walk.lookup("host.local.example.org", "TXT"), "rcode:REFUSED")
            XCTAssertEqual(walk.dial(path("Other"), name: "peer.mesh.example.org", answer: ["192.0.2.10"]), "reject")
        }
    }

    func testTwoRoutesOnOneTunnelTestUnderTheirOwnProbeUsers() throws {
        let s = example
        let server = sv("shared")
        let shared: Link = .wg(server, Nord.peer(server, key))
        var ls = links(s)
        ls["nl"] = shared; ls["us"] = shared
        let c = try parse(raw(s, links: ls, probe: (40000, "pw")))
        let probe = (c["inbounds"] as? [O] ?? []).first { $0["tag"] as? String == Compiler.probeTag }
        let users = (probe?["users"] as? [O] ?? []).compactMap { $0["username"] as? String }
        XCTAssertTrue(users.contains("r-nl"))
        XCTAssertTrue(users.contains("r-nl/nl"))
        XCTAssertTrue(users.contains("r-nl/us"))
        let sharedRules = rules(c).filter { ($0["inbound"] as? String) == Compiler.probeTag && strings($0["auth_user"]).contains("r-nl") }
        XCTAssertFalse(sharedRules.isEmpty)
        let expected = Set(["r-nl", "r-nl/nl", "r-nl/us"])
        for r in sharedRules { XCTAssertEqual(Set(strings(r["auth_user"])), expected) }
        XCTAssertEqual(sharedRules.compactMap { outbound($0) }, ["r-nl"])
        XCTAssertNoThrow(try ConfigVet.check(raw(s, links: ls, probe: (40000, "pw"))))
    }
}
