import XCTest

final class NbStatusTests: XCTestCase {
    private let t: Int64 = 1_000_000

    private func nets(_ n: Int) -> Compiler.NbNets {
        .init(routed: (0..<n).map { "192.168.\($0).0/24" })
    }

    private func status(_ raw: String) throws -> NbStatus { try XCTUnwrap(NbStatus.parse(Data(raw.utf8))) }

    func testReadsEngineStatusAndOlderFields() throws {
        let s = try status(#"{"state":"running","ip":"100.101.0.9","fqdn":"device.netbird.cloud","network":"100.101.0.0/16","management":true,"routes":["192.168.1.0/24"],"peers":[{"fqdn":"nas.netbird.cloud","ip":"100.101.0.7","connected":true},{"ip":"100.101.0.8"}],"exit_nodes":[{"id":"exit-home","name":"box.netbird.cloud","selected":true,"online":true},{"id":"exit-2"}],"extra":1}"#)
        XCTAssertTrue(s.running)
        XCTAssertTrue(s.registered)
        XCTAssertEqual(s.networks, .init(own: "100.101.0.0/16", routed: ["192.168.1.0/24"]))
        XCTAssertEqual(s.domain, "netbird.cloud")
        XCTAssertEqual(s.exitNodes.map(\.label), ["box", "exit-2"])
        XCTAssertEqual(s.exitNodes.map(\.online), [true, false])
    }

    func testRegistrationDoesNotWaitForSignal() throws {
        let s = try status(#"{"state":"starting","error":"signal unavailable","registered":true}"#)
        XCTAssertTrue(s.registered)
        XCTAssertTrue(s.retrying)
        XCTAssertFalse(s.running)
        XCTAssertNil(s.directory())
        XCTAssertFalse(try status(#"{"state":"starting"}"#).registered)
        let failed = try status(#"{"state":"failed","needs_login":true}"#)
        XCTAssertFalse(failed.registered)
        XCTAssertTrue(failed.needsLogin)
        XCTAssertFalse(try status(#"{"state":"failed"}"#).needsLogin)
    }

    func testUnreadableIsUnknownAndFailedStartKeepsItsError() throws {
        XCTAssertNil(NbStatus.parse(nil))
        for raw in ["", "nonsense", "{\"state\":", "{}", #"{"state":"future"}"#] { XCTAssertNil(NbStatus.parse(Data(raw.utf8))) }
        let s = try status(#"{"state":"failed","error":"login: rpc error: code = PermissionDenied","management":false,"peers":null,"exit_nodes":null,"routes":null}"#)
        XCTAssertEqual(s.state, "failed")
        XCTAssertEqual(s.error, "login: rpc error: code = PermissionDenied")
        XCTAssertTrue(s.peers.isEmpty && s.exitNodes.isEmpty && s.routes.isEmpty)
    }

    func testNewNetworksDontWaitForGoneOnes() {
        var p = NbReloads()
        for n in 1...4 { XCTAssertTrue(p.due(nets(n - 1), nets(n), now: t + Int64(n) * 30_000)) }
        XCTAssertTrue(p.due(nets(4), nets(3), now: t + 145_000))
        XCTAssertTrue(p.due(nets(3), nets(4), now: t + 146_000))
        XCTAssertFalse(p.due(nets(4), nets(3), now: t + 150_000))
        XCTAssertTrue(p.due(nets(3), nets(4), now: t + 151_000))
    }

    func testGrowingNetworksAndChangingAnswersSlowDown() {
        var p = NbReloads(), running = 0
        let asked = (0..<60).filter { n in
            guard p.due(nets(running), nets(n + 1), now: t + Int64(n) * 5_000) else { return false }
            running = n + 1
            return true
        }.map { $0 * 5 }
        XCTAssertEqual(asked, [0, 5, 10, 20, 40, 80, 140, 200, 260])
        XCTAssertTrue(p.due(nets(1), nets(2), now: t + 860_000))
        XCTAssertTrue(p.due(nets(2), nets(3), now: t + 865_000))
        p = NbReloads()
        XCTAssertTrue((3...9).contains((0..<20).filter { p.due(nets(1), nets(1), now: t + Int64($0) * 5_000, dns: true) }.count))
    }

    func testDisappearingAndFlappingNetworksSlowDown() {
        var p = NbReloads(), left = 20
        let asked = stride(from: 0, to: 1_000, by: 5).filter { s in
            guard p.due(nets(left), nets(left - 1), now: t + Int64(s) * 1_000) else { return false }
            left -= 1
            return true
        }
        XCTAssertEqual(asked, [0, 10, 30, 70, 150, 310, 610, 910])
        p = NbReloads()
        var running = nets(1)
        let flaps = stride(from: t, to: 4_600_000, by: 5_000).filter { now in
            let report = nets(now / 15_000 % 2 == 0 ? 0 : 1)
            guard report != running, p.due(running, report, now: now) else { return false }
            running = report
            return true
        }
        XCTAssertEqual(flaps.first, t)
        XCTAssertLessThan(flaps.count, 40)
        XCTAssertTrue(p.due(nets(1), nets(0), now: 6_000_000))
    }

    func testDNSKeepsExactAndWildcardRecordsAndClassifiesPrivateResolvers() throws {
        let s = try status(#"{"state":"running","network":"100.101.0.0/16","routes":["192.168.1.0/24","192.0.2.0/24"],"dns":[{"names":"Corp.Example.","servers":["100.101.0.53:53"]},{"names":"lan","servers":["192.168.1.1:53","10.9.0.1:53"]},{"names":"pub.example","servers":["192.0.2.53:53"]},{"names":"own.example"},{"names":"corp.example","servers":["192.0.2.53:53"]},{"names":"corp.example"},{"names":""},{"names":"com","servers":["100.101.0.53:53"]},{"names":"co.uk","servers":["100.101.0.53:53"]},{"names":"*.bank"},{"names":"*.dev.example"}]}"#)
        func srv(_ a: String, _ inside: Bool = true) -> TsDns.Server { .init(addr: a, tailnet: inside, useWithExitNode: false) }
        XCTAssertEqual(s.dnsRoutes, [
            .init(names: "*.bank", servers: [], applies: false), .init(names: "*.dev.example", servers: [], applies: true),
            .init(names: "co.uk", servers: [srv("100.101.0.53:53")], applies: false),
            .init(names: "com", servers: [srv("100.101.0.53:53")], applies: false),
            .init(names: "corp.example", servers: [], applies: true),
            .init(names: "corp.example", servers: [srv("100.101.0.53:53")], applies: true),
            .init(names: "lan", servers: [srv("192.168.1.1:53"), srv("10.9.0.1:53", false)], applies: true),
            .init(names: "own.example", servers: [], applies: true),
            .init(names: "pub.example", servers: [srv("192.0.2.53:53", false)], applies: true)
        ])
    }

    func testSharedResolversAndNamesThatCannotApplyStayInTheReport() throws {
        let shared = try status(#"{"state":"running","network":"100.101.0.0/16","dns":[{"names":"b.example","servers":["192.168.1.1:5353","100.101.0.53:53"]},{"names":"a.example","servers":["100.101.0.53:53","192.168.1.1:5353"]}]}"#)
        let routes = shared.dnsRoutes
        XCTAssertEqual(routes.map(\.names), ["a.example", "b.example"])
        XCTAssertEqual(routes[0].servers, Array(routes[1].servers.reversed()))
        XCTAssertEqual(routes[0].servers.map(\.tailnet), [true, false])
        var moved = shared
        moved.routes = ["192.168.1.0/24"]
        XCTAssertTrue(moved.dnsRoutes[0].servers[1].tailnet)
        let unusable = try status(#"{"state":"running","network":"100.101.0.0/16","dns":[{"names":"a.example","servers":["100.101.0.53:5353","192.0.2.53:53"]},{"names":"10.in-addr.arpa","servers":["100.101.0.53:53"]},{"names":"1.0.101.100.in-addr.arpa"},{"names":"x.ts.net","servers":["192.0.2.53:53"]}]}"#).dnsRoutes
        XCTAssertEqual(unusable.map(\.names), ["10.in-addr.arpa", "a.example", "x.ts.net"])
        XCTAssertEqual(unusable.map(\.applies), [false, true, false])
        XCTAssertEqual(unusable[1].servers.map(\.addr), ["100.101.0.53:5353", "192.0.2.53:53"])
        XCTAssertEqual(NbStatus(state: "running", dns: (1...100).map { .init(names: "n\($0).example") }).dnsRoutes.count, 100)
    }

    func testDevicesKeepConnectionWordsAndAgeAtDisplayTime() throws {
        var s = try status(#"{"state":"running","ip":"100.101.0.9","ipv6":"fd00::9","fqdn":"device.netbird.cloud","management":true,"peers":[{"fqdn":"zed.netbird.cloud","ip":"100.101.0.6","key":"Z","handshake":1000},{"fqdn":"nas.netbird.cloud","ip":"100.101.0.7","key":"N","connected":true,"exit":true},{"ip":"100.101.0.8","key":"X","connected":true,"relayed":true},{"fqdn":"gone.netbird.cloud","ip":""}]}"#)
        let d = try XCTUnwrap(s.directory())
        XCTAssertEqual(d.device.name, "device")
        XCTAssertEqual(d.device.ipv6, "fd00::9")
        XCTAssertEqual(d.domain, "netbird.cloud")
        XCTAssertEqual(d.peers.map(\.name), ["100.101.0.8", "nas", "zed"])
        XCTAssertEqual(d.peers.map(\.status), ["Connected · relayed", "Connected · direct", "Not connected"])
        XCTAssertEqual(d.peers.map(\.exitOption), [false, true, false])
        XCTAssertEqual(d.peers[1].dns, "nas.netbird.cloud")
        XCTAssertEqual(d.peers.filter(\.online).count, 2)
        XCTAssertEqual(d.peers[2].line(at: Date(timeIntervalSince1970: 1_000)), "Not connected · seen just now")
        XCTAssertEqual(d.peers[2].line(at: Date(timeIntervalSince1970: 1_060)), "Not connected · seen just now")
        XCTAssertEqual(d.peers[2].line(at: Date(timeIntervalSince1970: 1_360)), "Not connected · seen 6 min ago")
        s.management = false
        XCTAssertEqual(s.directory()?.device.status, "Connected · management server unreachable")
    }

    func testSignInUsesHTTPSAndAnOriginForManagement() {
        for bad in ["http://nb.example.org", "nb.example.org", "", "https://nb.example.org/netbird"] { XCTAssertNil(NbSignIn.server(bad)) }
        for good in [NbSignIn.cloud, "https://nb.example.org:8443", " HTTPS://nb.example.org/ "] { XCTAssertNotNil(NbSignIn.server(good)) }
        XCTAssertEqual(NbSignIn.server("https://nb.example.org:8443"), "https://nb.example.org:8443")
        XCTAssertEqual(NbSignIn.page("https://login.example.org/enter?code=example")?.host, "login.example.org")
        XCTAssertNil(NbSignIn.page("http://login.example.org"))
    }

    func testSignInClearsThePageAndLeavesAnEditedAccountAlone() {
        let began = Home(nbManagementUrl: "https://nb.example.org", nbPrivateKey: "fixture-device")
        let open = NbSignIn.wayOut(began, began, host: "login.example.org", app: "org.example.browser")
        XCTAssertEqual(open.nbSignInHost, "login.example.org")
        XCTAssertEqual(open.nbSignInApp, "org.example.browser")
        var other = open
        let changes: [(String?, String)] = [("https://nb.example.org", "fixture-replacement"), ("https://other.example.org", "fixture-device"), (nil, "fixture-device")]
        for (url, key) in changes {
            other.nbManagementUrl = url; other.nbPrivateKey = key
            let outcome = NbSignIn.signedIn(began, other, key: "fixture-new", at: 7)
            XCTAssertEqual(outcome.nbPrivateKey, key)
            XCTAssertEqual(outcome.nbManagementUrl, url)
            XCTAssertNil(outcome.nbSignInHost)
            XCTAssertNil(outcome.nbSignInApp)
            XCTAssertNil(NbSignIn.wayOut(began, other, host: "login.example.org").nbSignInHost)
        }
        let fresh = Home(nbSetupKey: "fixture-enrolment", nbRefused: true)
        XCTAssertEqual(NbSignIn.signedIn(fresh, fresh, key: "fixture-device", at: 7),
                       Home(netbird: true, nbManagementUrl: NbSignIn.cloud, nbPrivateKey: "fixture-device", nbBrowserSignIn: 7))
    }

    func testSignInWords() {
        let cases: [(String?, String)] = [
            ("register: rpc error: code = PermissionDenied desc = peer limit reached", "Couldn't sign in: peer limit reached"),
            (nil, "Couldn't sign in"), (" ", "Couldn't sign in"), ("sign in: ", "Couldn't sign in"),
            ("sign in: access denied", "Couldn't sign in: access denied"), ("the sign-in page expired: start again", "The sign-in page expired. Start again."),
            ("reach the management server: certificate not trusted", "This server's certificate isn't trusted. unbraid needs one from a public certificate authority."),
            ("reach the management server: context deadline exceeded", "Couldn't reach the server. Check its address and your connection."),
            ("ask the management server: NetBird needs HTTPS", "This server's sign-in provider doesn't use HTTPS. Ask whoever runs the server to turn it on."),
            ("peer is already registered by a different User", "This Mac belongs to another NetBird user. Sign out of NetBird first.")
        ]
        for (error, said) in cases { XCTAssertEqual(NbSignIn.said(error), said) }
    }

    func testOffPauseAndForeignAreInertAndEveryReplyHasAnOwner() {
        var saved = Setup()
        saved.home = Home(netbird: true, nbManagementUrl: "https://nb.example.org", nbSetupKey: "fixture-enrolment", nbPrivateKey: "fixture-device")
        let running = saved
        func ask(on: Bool = true, paused: Bool = false, owner: Bool = true, running: Setup? = nil, generation: Int = 1) -> NbStatus.Ask? {
            NbStatus.ask(on: on, paused: paused, owner: owner, engine: "revision", generation: generation, running: running, saved: saved)
        }
        let asked = ask(running: running)
        XCTAssertNotNil(asked)
        XCTAssertNil(ask(on: false, running: running))
        XCTAssertNil(ask(paused: true, running: running))
        XCTAssertNil(ask(owner: false, running: running))
        XCTAssertNil(ask(running: Setup()))
        XCTAssertNotEqual(asked, ask(running: running, generation: 2))
        saved.home.nbSetupKey = "fixture-new-enrolment"
        XCTAssertNotEqual(asked, ask(running: running))
        saved.home.nbPrivateKey = "fixture-replacement"
        XCTAssertNil(ask(running: running))
        saved.home.netbird = false
        XCTAssertNil(ask(running: saved))
        XCTAssertEqual(NbStatus(state: "running").savedHome(saved.home, asked: asked!, filter: nil, namesDue: true), saved.home)
        XCTAssertFalse(NbStatus.Rules.report(nil, for: saved).hasReport)
        let map = NbStatus.Rules(nets: nets(1), offered: ["exit"])
        XCTAssertEqual(map.forAccount(running.home.nbAccount, running: running, saved: running), map)
        XCTAssertEqual(map.forAccount(running.home.nbAccount, running: running, saved: saved), .init())
    }

    func testRegisteredKeyIsRemovedFromTheStoreAndPreviousInput() throws {
        var s = Setup()
        s.home = Home(netbird: true, nbManagementUrl: "https://nb.example.org", nbSetupKey: "fixture-enrolment", nbNew: true, nbPrivateKey: "fixture-device")
        let ask = try XCTUnwrap(NbStatus.ask(on: true, paused: false, owner: true, engine: "revision", generation: 1, running: s, saved: s))
        let pending = try status(#"{"state":"starting","error":"signal unavailable","registered":true}"#)
        let home = pending.savedHome(s.home, asked: ask, filter: nil, namesDue: false)
        XCTAssertNil(home.nbSetupKey)
        XCTAssertFalse(home.nbNew)
        var input = Compiler.Input(setup: s, links: [:], apps: [:], selfPattern: "unbraid")
        NbStatus.Change(ask: ask, before: s.home, after: home, reload: false).remember(in: &input)
        XCTAssertEqual(input.setup.home, home)
        var changed = s.home
        changed.nbSetupKey = "fixture-updated-enrolment"
        XCTAssertEqual(pending.savedHome(changed, asked: ask, filter: nil, namesDue: false), changed)
        let refused = try status(#"{"state":"failed","needs_login":true}"#).savedHome(s.home, asked: ask, filter: nil, namesDue: false)
        XCTAssertTrue(refused.nbRefused)
        let recovered = try status(#"{"state":"running","fqdn":"device.netbird.cloud","dns":[{"names":"local.example.org"}]}"#)
        let now = recovered.savedHome(refused, asked: ask, filter: "100.101.0.53", namesDue: false)
        XCTAssertFalse(now.nbRefused)
        XCTAssertEqual(now.nbHost, "device")
        XCTAssertEqual(now.nbDns.map(\.names), ["local.example.org"])
        XCTAssertEqual(now.nbFilter, "100.101.0.53")
    }

    func testNetbirdReloadUsesCommittedSignInAndAccount() {
        var before = Setup(home: Home(netbird: true, nbManagementUrl: "https://example.org", nbPrivateKey: "fixture-device"))
        var wanted = before
        wanted.home.nbBrowserSignIn = 1
        XCTAssertTrue(LinkPicker.netbirdSignedInAgain(wanted, committed: before))
        XCTAssertFalse(LinkPicker.netbirdSignedInAgain(wanted, committed: wanted))
        before.home.nbPrivateKey = "fixture-old-device"
        XCTAssertFalse(LinkPicker.netbirdAccountCurrent(before, saved: wanted))
        XCTAssertTrue(LinkPicker.netbirdAccountCurrent(wanted, saved: wanted))
        XCTAssertTrue(LinkPicker.netbirdAccountCurrent(before, saved: nil))
        XCTAssertFalse(LinkPicker.netbirdCanInstall(before, saved: nil))
        XCTAssertFalse(LinkPicker.netbirdMayRetryInstall(before, saved: nil, ownsOperation: true))
        XCTAssertFalse(LinkPicker.netbirdMayRetryInstall(before, saved: wanted, ownsOperation: false))
        XCTAssertTrue(LinkPicker.netbirdMayRetryInstall(before, saved: wanted, ownsOperation: true))
    }

    func testNetbirdRegistrationDuringLookupOnlyConsumesMatchingKey() throws {
        let home = Home(netbird: true, nbManagementUrl: "https://example.org", nbSetupKey: "fixture-setup", nbNew: true,
                        nbPrivateKey: Data(repeating: 1, count: 32).base64EncodedString())
        let ask = NbStatus.Ask(engine: "engine", generation: 1, account: try XCTUnwrap(home.nbAccount), key: home.nbSetupKey)
        let report = try status(#"{"state":"running","management":true,"accepted":true,"fqdn":"device.example.org"}"#)
        let next = report.afterRegistration(home, asked: ask)
        XCTAssertNil(next.nbSetupKey)
        XCTAssertFalse(next.nbNew)
        XCTAssertNil(next.nbHost)
        let before = Setup(routes: [], defaultRoute: DIRECT, home: home)
        var input = Compiler.Input(setup: before, links: [:], apps: [:], selfPattern: "unbraid")
        XCTAssertTrue(try Compiler.compile(input).contains("setup_key"))
        NbStatus.Change(ask: ask, before: home, after: next, reload: false).remember(in: &input)
        XCTAssertNotEqual(before.operationalTailscaleName, input.setup.operationalTailscaleName)
        XCTAssertFalse(try Compiler.compile(input).contains("setup_key"))
        var replacement = home
        replacement.nbSetupKey = "fixture-other"
        XCTAssertEqual(report.afterRegistration(replacement, asked: ask), replacement)
    }

    func testFirstNetbirdSetupDropsOnlyTheFreshSampleRoute() {
        let fresh = Setup(home: Home(nbManagementUrl: "https://example.org", nbHost: "example-device"), pristine: true)
        let prepared = NbSignIn.preparingFirstSetup(fresh, noProviders: true)
        XCTAssertTrue(prepared.routes.isEmpty)
        XCTAssertEqual(prepared.defaultRoute, DIRECT)
        XCTAssertEqual(prepared.home, fresh.home)
        XCTAssertEqual(NbSignIn.preparingFirstSetup(fresh, noProviders: false), fresh)

        var changed = fresh
        changed.prefs.stats.toggle()
        XCTAssertEqual(NbSignIn.preparingFirstSetup(changed, noProviders: true).defaultRoute, DIRECT)
        // A server of one's own that no route uses doesn't make the sample a choice.
        changed.servers = [OwnServer(id: "own", wg: nil, ovpn: nil, ss: nil)]
        XCTAssertEqual(NbSignIn.preparingFirstSetup(changed, noProviders: true).defaultRoute, DIRECT)
        // The same default chosen again is a choice, and so is one from before this mark.
        changed = Store.edited(Store.edited(fresh) { $0.defaultRoute = DIRECT }) { $0.defaultRoute = fresh.defaultRoute }
        XCTAssertEqual(changed, fresh)
        XCTAssertEqual(NbSignIn.preparingFirstSetup(changed, noProviders: true).defaultRoute, fresh.defaultRoute)
        XCTAssertEqual(NbSignIn.preparingFirstSetup(Setup(), noProviders: true).defaultRoute, Setup().defaultRoute)
        XCTAssertTrue(Store.edited(fresh) { $0.home.nbHost = "other-device" }.pristine)
        XCTAssertFalse(Backup.contents(fresh, keys: true).pristine)
        changed = fresh
        changed.routes[0].hue += 1
        XCTAssertEqual(NbSignIn.preparingFirstSetup(changed, noProviders: true), changed)
        changed = fresh
        changed.apps["org.example.app"] = changed.defaultRoute
        XCTAssertEqual(NbSignIn.preparingFirstSetup(changed, noProviders: true), changed)
        changed = fresh
        changed.profiles = [Profile(name: "Example", defaultRoute: fresh.defaultRoute)]
        XCTAssertEqual(NbSignIn.preparingFirstSetup(changed, noProviders: true), changed)
        changed = fresh
        changed.home.nbPrivateKey = "fixture-device"
        XCTAssertEqual(NbSignIn.preparingFirstSetup(changed, noProviders: true), changed)
    }

    func testNetbirdSignOutRefusesNewExitRoutesAndAssignments() {
        let before = Setup(routes: [Route(id: "mesh", nbExit: "node")], defaultRoute: DIRECT)
        let changes: [(inout Setup) -> Void] = [
            { $0.routes.append(Route(id: "new", nbExit: "another-node")) },
            { $0.defaultRoute = "mesh" },
            { $0.apps["org.example.app"] = "mesh" },
            { $0.sites["example.org"] = "mesh" },
            { $0.profiles = [Profile(name: "Example", defaultRoute: "mesh")] },
            { $0.profiles = [Profile(name: "Example", defaultRoute: DIRECT, apps: ["org.example.app": "mesh"])] },
        ]
        for change in changes {
            var next = before
            change(&next)
            XCTAssertEqual(NbSignIn.routeChangeRefusal(from: before, to: next, signingOut: true), NbSignIn.leaving)
            XCTAssertNil(NbSignIn.routeChangeRefusal(from: before, to: next, signingOut: false))
        }
        var next = before
        next.apps["org.example.app"] = DIRECT
        XCTAssertNil(NbSignIn.routeChangeRefusal(from: before, to: next, signingOut: true))
        XCTAssertNil(NbSignIn.routeChangeRefusal(from: before, to: before, signingOut: true))
    }

    func testBlockedNetbirdBrowserStartHasAnError() {
        XCTAssertEqual(NbSignIn.startRefusal(allowed: false, signingOut: false, wipePending: false), NbSignIn.unavailable)
        XCTAssertEqual(NbSignIn.startRefusal(allowed: true, signingOut: false, wipePending: true), NbSignIn.unavailable)
        XCTAssertEqual(NbSignIn.startRefusal(allowed: true, signingOut: true, wipePending: false), NbSignIn.leaving)
        XCTAssertNil(NbSignIn.startRefusal(allowed: true, signingOut: false, wipePending: false))
    }

    func testSavedNetbirdExitLabelsSurviveRelaunchUntilALiveListArrives() throws {
        let account = "fixture-account"
        let live = try XCTUnwrap(NbStatus.parse(Data(#"{"state":"running","exit_nodes":[{"id":"example-exit","name":"office.example.org","online":true}]}"#.utf8)))
        let saved = NbStatus.SavedMap(account: account, rules: .init(), exitNodes: live.exitNodes)
        let data = try JSONEncoder().encode(saved)
        let read = try XCTUnwrap(NbStatus.SavedMap.open(data, account: account))
        let offline = NbPicker.nodes(status: nil, remembered: read.exitNodes)
        XCTAssertEqual(offline.map(\.id), ["example-exit"])
        XCTAssertEqual(offline.map(\.label), ["office"])
        XCTAssertEqual(offline.map(\.online), [false])
        XCTAssertTrue(NbPicker.nodes(status: .init(state: "running"), remembered: read.exitNodes).isEmpty)
        XCTAssertNil(NbStatus.SavedMap.open(data, account: "fixture-other"))

        let legacy = Data(#"{"account":"fixture-account","rules":{"nets":{"routed":[]},"offered":["example-exit"]}}"#.utf8)
        let older = try XCTUnwrap(NbStatus.SavedMap.open(legacy, account: account))
        XCTAssertEqual(older.rules.offered, ["example-exit"])
        XCTAssertTrue(older.exitNodes.isEmpty)
    }

    func testSealedNetbirdMapPayloadIsAccountScoped() throws {
        let account = "fixture-account"
        let rules = NbStatus.Rules(nets: .init(own: "100.101.0.0/16", routed: ["192.168.24.0/24"]), offered: ["fixture-exit"])
        let data = try JSONEncoder().encode(NbStatus.SavedMap(account: account, rules: rules))
        XCTAssertEqual(NbStatus.SavedMap.open(data, account: account)?.rules, rules)
        XCTAssertNil(NbStatus.SavedMap.open(data, account: "fixture-other"))
        XCTAssertNil(NbStatus.SavedMap.open(Data(), account: account))
        XCTAssertTrue(Store.credentialFiles.contains("netbird-map.bin"))
        XCTAssertTrue(Store.isFullDeletion(Set(Store.credentialFiles).subtracting(["netbird-map.bin", "netbird-map.bin.bad"])))
    }

    func testEndedNetbirdGrantIsStaleButUnreadableSetupWaits() {
        let saved = Setup(home: Home(netbird: true, nbManagementUrl: "https://example.org", nbPrivateKey: "fixture-device"))
        var running = saved
        running.home.nbSignInHost = "login.example.org"
        running.home.nbSignInApp = "org.example.browser"
        XCTAssertTrue(LinkPicker.netbirdGrantStale(running, saved: saved))
        XCTAssertFalse(LinkPicker.netbirdGrantStale(running, saved: running))
        XCTAssertFalse(LinkPicker.netbirdGrantStale(running, saved: nil))
    }

    func testRollbackRefusesAnotherAccountOrAnEndedLogin() {
        var saved = Setup()
        saved.home = Home(netbird: true, nbManagementUrl: "https://nb.example.org", nbPrivateKey: "fixture-device")
        let previous = saved
        XCTAssertTrue(LinkPicker.netbirdCanInstall(previous, saved: saved))
        saved.home.nbBrowserSignIn = 2
        XCTAssertFalse(LinkPicker.netbirdCanInstall(previous, saved: saved))
        XCTAssertFalse(LinkPicker.canReplayLocalDNS([], replaying: previous, saved: saved))
        saved.home.nbPrivateKey = "fixture-replacement"
        XCTAssertFalse(LinkPicker.netbirdAccountCurrent(previous, saved: saved))
        XCTAssertEqual(LinkPicker.recoverySteps([.denyAll, .previous], from: previous, to: saved), [.denyAll])
        saved.home = saved.home.withoutNetbird()
        XCTAssertFalse(LinkPicker.netbirdCanInstall(previous, saved: saved))
        XCTAssertTrue(LinkPicker.netbirdCanInstall(saved, saved: previous))
        var browser = previous
        browser.home.nbSignInHost = "login.example.org"
        XCTAssertFalse(LinkPicker.netbirdCanInstall(browser, saved: previous))
        XCTAssertTrue(LinkPicker.netbirdCanInstall(browser, saved: browser))
    }

    func testBrowserWaitsForTheRunningExitAndAccountCallsAllowAnIdleExtension() {
        let host = "login.example.org"
        var s = Setup(routes: [.init(id: "nb", nbExit: "exit")], defaultRoute: "nb")
        XCTAssertTrue(NbSignIn.pageReady(phase: .off, running: nil, host: host))
        XCTAssertFalse(NbSignIn.pageReady(phase: .on, running: s, host: host))
        XCTAssertTrue(NbSignIn.cutOff(phase: .on, running: s))
        XCTAssertFalse(NbSignIn.cutOff(phase: .connecting, running: s), "What runs next is asked again")
        XCTAssertFalse(NbSignIn.cutOff(phase: .on, running: Setup()))
        s.home.nbSignInHost = host
        XCTAssertTrue(NbSignIn.pageReady(phase: .on, running: s, host: host))
        XCTAssertTrue(Ownership.mayStage(1, running: nil))
        XCTAssertTrue(Ownership.mayStage(1, running: 1))
        XCTAssertFalse(Ownership.mayStage(1, running: 2))
        XCTAssertFalse(Ownership.mayUse(1, running: nil))
        XCTAssertFalse(Ownership.mayUse(1, running: 2))
    }

    func testWithdrawnNetbirdExitIsBlockedButKeepsReportingWithoutHomeAccess() async throws {
        let route = Route(id: "nb", nbExit: "fixture-exit")
        let home = Home(nbManagementUrl: "https://example.org", nbPrivateKey: Data(repeating: 1, count: 32).base64EncodedString())
        let s = Setup(routes: [route], defaultRoute: route.id, home: home)
        let picked = try await LinkPicker.pick(s, keep: [:], applied: nil, appliedAccounts: [:], accounts: [:], last: [:],
                                               avoid: [], offeredNetbirdExits: [], providers: { _ in nil })
        XCTAssertNotNil(picked.blocked[route.id])
        XCTAssertTrue(Compiler.waitsForNetbirdExit(s, chosen: route, offered: []))
        var input = Compiler.Input(setup: s, links: [:], blocked: [route.id], apps: [:], selfPattern: "unbraid")
        input.offeredNetbirdExits = []
        let json = try Compiler.compile(input)
        XCTAssertTrue(json.contains(Compiler.nbTag))
        XCTAssertFalse(json.contains("exit_node"))
        let walk = try EngineWalk(ConfigVet.check(json))
        XCTAssertEqual(walk.dial(nil, name: "remote.example.org", answer: [EngineWalk.publicAddress]), "reject")
        let returned = try await LinkPicker.pick(s, keep: [:], applied: nil, appliedAccounts: [:], accounts: [:], last: [:],
            avoid: [], deferred: picked.blocked, offeredNetbirdExits: ["fixture-exit"], providers: { _ in nil })
        XCTAssertNil(returned.blocked[route.id])
    }

    func testNetbirdBrowserGrantKeepsWebsiteAndLocalNameRules() throws {
        let browser = Compiler.Browser(app: "org.example.browser", patterns: ["^/Applications/Browser[.]app/Contents/MacOS/Browser$"])
        let process = "/Applications/Browser.app/Contents/MacOS/Browser"
        let route = Route(id: "nb", nbExit: "fixture-exit")
        var home = Home(netbird: true, nbManagementUrl: "https://example.org", nbPrivateKey: Data(repeating: 1, count: 32).base64EncodedString())
        home.nbSignInHost = "login.example.org"
        home.nbSignInApp = browser.app
        var s = Setup(routes: [route], defaultRoute: route.id, home: home)
        s.sites = ["blocked.example.org": BLOCK, "direct.blocked.example.org": DIRECT]
        s.prefs.dnsRules = [.init(names: "local.example.org", server: "100.101.0.54", via: .netbird)]
        var input = Compiler.Input(setup: s, links: [:], apps: [:], selfPattern: "unbraid")
        input.nbSignInBrowser = browser
        input.nbNets = .init(own: "100.101.0.0/16")
        XCTAssertEqual(Compiler.netbirdSignInExit(input, browser.app), route.id)
        XCTAssertEqual(Compiler.gated(input).setup.apps[browser.app], DIRECT)
        let walk = try EngineWalk(ConfigVet.check(Compiler.compile(input)))
        XCTAssertTrue(walk.dial(process, name: "identity.example.org", answer: [EngineWalk.publicAddress]).hasPrefix("exit:direct "))
        XCTAssertEqual(walk.dial(process, name: "x.blocked.example.org", answer: [EngineWalk.publicAddress]), "reject")
        XCTAssertTrue(walk.dial(process, name: "direct.blocked.example.org", answer: [EngineWalk.publicAddress]).hasPrefix("exit:direct "))
        XCTAssertTrue(walk.lookup("x.local.example.org", "TXT").hasPrefix("server:dns-rule-"))
        let sealed = try XCTUnwrap(Compiler.withoutSignIn(input))
        XCTAssertNil(sealed.setup.home.nbSignInApp)
        XCTAssertNil(sealed.setup.home.nbSignInHost)
        XCTAssertNil(Compiler.gated(sealed).setup.apps[browser.app])
        // Refused by the server, the exit is blocked: the browser the person let out signs in again, nothing else gets out.
        input.blocked = [route.id]
        input.setup.home.nbRefused = true
        XCTAssertEqual(Compiler.netbirdSignInExit(input, browser.app), route.id)
        let refused = try EngineWalk(ConfigVet.check(Compiler.compile(input)))
        XCTAssertTrue(refused.dial(process, name: "identity.example.org", answer: [EngineWalk.publicAddress]).hasPrefix("exit:direct "))
        XCTAssertEqual(refused.dial(process, name: "x.blocked.example.org", answer: [EngineWalk.publicAddress]), "reject")
        XCTAssertEqual(refused.dial("/Applications/Other.app/Contents/MacOS/Other", name: "identity.example.org", answer: [EngineWalk.publicAddress]), "reject")
        var closed = input
        closed.setup.home.nbSignInHost = nil
        closed.setup.home.nbSignInApp = nil
        XCTAssertEqual(try EngineWalk(ConfigVet.check(Compiler.compile(closed))).dial(process, name: "identity.example.org", answer: [EngineWalk.publicAddress]), "reject")
        input.setup.home.nbRefused = false
        input.blocked = []
        input.setup.apps[browser.app] = DIRECT
        XCTAssertNil(Compiler.netbirdSignInExit(input, browser.app))
    }

    func testSignOutChecksTheDefaultAgainAfterTheServerAnswers() {
        let route = Route(id: "nb", nbExit: "fixture-exit")
        let home = Home(nbManagementUrl: "https://example.org", nbPrivateKey: "fixture-device")
        var setup = Setup(routes: [route], defaultRoute: DIRECT, home: home)
        XCTAssertNil(NbSignIn.signOutRefusal(setup))
        setup.defaultRoute = route.id
        XCTAssertNotNil(NbSignIn.finishSignOut(&setup, was: home, result: true))
        XCTAssertEqual(setup.defaultRoute, route.id)
        XCTAssertEqual(setup.routes.map(\.id), [route.id])
        XCTAssertEqual(setup.home.nbAccount, home.nbAccount)
        setup.defaultRoute = DIRECT
        XCTAssertNil(NbSignIn.finishSignOut(&setup, was: home, result: true))
        XCTAssertNil(setup.home.nbAccount)
    }

    func testSignOutKeepsTheServerAndDropsOnlyTheNetbirdRoutes() {
        var s = Setup(routes: [.init(id: "nb", nbExit: "exit")], defaultRoute: "nb")
        s.home = Home(netbird: true, nbManagementUrl: "https://nb.example.org", nbPrivateKey: "fixture-device")
        s.apps = ["org.example.routed": "nb", "org.example.direct": DIRECT]
        XCTAssertNotNil(NbSignIn.signOutRefusal(s))
        s.defaultRoute = DIRECT
        XCTAssertNil(NbSignIn.signOutRefusal(s))
        XCTAssertEqual(NbSignIn.signOutWarning(false, was: s.home), NbSignIn.left)
        XCTAssertTrue(NbSignIn.signOutWarning(nil, was: s.home)?.contains(NbSignIn.unavailable) == true)
        NbSignIn.dropAccount(&s)
        XCTAssertEqual(s.apps, ["org.example.direct": DIRECT])
        XCTAssertTrue(s.routes.isEmpty)
        XCTAssertEqual(s.home.nbManagementUrl, "https://nb.example.org")
        XCTAssertNil(s.home.nbAccount)
        XCTAssertFalse(s.netbird)
    }

    func testReportedNamesPreserveWebsiteBlockDirectExceptionAndLocalName() throws {
        let report = try status(#"{"state":"running","network":"100.101.0.0/16","dns":[{"names":"blocked.example.org"},{"names":"*.blocked.example.org"},{"names":"local.example.org","servers":["100.101.0.53:53"]}]}"#)
        var s = Setup(routes: [], defaultRoute: DIRECT)
        s.home = Home(netbird: true, nbManagementUrl: "https://nb.example.org", nbPrivateKey: Data(repeating: 1, count: 32).base64EncodedString(), nbDns: report.dnsRoutes)
        s.sites = ["blocked.example.org": BLOCK, "direct.blocked.example.org": DIRECT]
        s.prefs.dnsRules = [.init(names: "local.example.org", server: "100.101.0.54", via: .netbird)]
        var input = Compiler.Input(setup: s, links: [:], apps: [:], selfPattern: "unbraid")
        NbStatus.Rules.report(report, for: s).write(to: &input)
        let walk = try EngineWalk(ConfigVet.check(Compiler.compile(input)))
        XCTAssertEqual(walk.lookup("x.blocked.example.org", "TXT"), "rcode:REFUSED")
        XCTAssertEqual(walk.dial(nil, name: "x.blocked.example.org", answer: [EngineWalk.publicAddress]), "reject")
        // The Direct website opens the block, and NetBird's own record answers its lookups. A stand-in address an app
        // kept from before is refused, as for every name NetBird answers.
        XCTAssertEqual(walk.lookup("direct.blocked.example.org", "TXT"), "server:dns-netbird")
        XCTAssertEqual(walk.dial(nil, name: "direct.blocked.example.org", answer: [EngineWalk.publicAddress]), "reject")
        XCTAssertTrue(walk.lookup("x.local.example.org", "TXT").hasPrefix("server:dns-rule-"))
    }

    func testExitHealthRequiresConnectedOfferedAndOnline() throws {
        let active = try status(#"{"state":"running","exit_nodes":[{"id":"online","selected":true,"online":true},{"id":"offline"},{"id":"other","online":true}]}"#)
        XCTAssertEqual(RouteHealth.netbirdExitWorks("online", status: active), true)
        XCTAssertEqual(RouteHealth.netbirdExitWorks("offline", status: active), false)
        XCTAssertEqual(RouteHealth.netbirdExitWorks("other", status: active), false)
        XCTAssertEqual(RouteHealth.netbirdExitWorks("missing", status: active), false)
        XCTAssertNil(RouteHealth.netbirdExitWorks("online", status: nil))
        XCTAssertNil(RouteHealth.netbirdExitWorks("online", status: NbStatus(state: "starting")))
        XCTAssertEqual(RouteHealth.netbirdExitWorks("online", status: NbStatus(state: "failed")), false)
        let route = Route(id: "nb", nbExit: "online"), setup = Setup(routes: [route], defaultRoute: "nb")
        var run = RunState()
        run.committed(revision: "revision", setup: setup, fresh: true)
        XCTAssertEqual(run.protection(blocked: []), false)
        run.netbirdStatus(active)
        XCTAssertEqual(run.protection(blocked: []), true)
        XCTAssertEqual(run.protection(blocked: [route.id]), false)
        func snapshot(_ phase: Snapshot.Phase, _ status: NbStatus?) -> Snapshot {
            Snapshot.make(phase: phase, since: nil, pausedUntil: nil, failed: false, edited: setup, running: setup,
                          exits: 1, week: [], answering: [route.id], netbird: status)
        }
        XCTAssertEqual(snapshot(.on, active).routes.first?.ok, true)
        XCTAssertNil(snapshot(.on, nil).routes.first?.ok)
        XCTAssertNil(snapshot(.paused, active).routes.first?.ok)
    }
}
