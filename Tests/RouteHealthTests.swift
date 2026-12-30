import XCTest

private actor AskedSites {
    private(set) var asked: [String] = []
    private(set) var stuns = 0
    func add(_ site: String) { asked.append(site) }
    func stun() { stuns += 1 }
}

final class RouteHealthTests: XCTestCase {
    private let home: Route = {
        var r = Route(id: "home")
        r.wg = WgPeer(name: "Home server", privateKey: "a", address: ["10.0.0.2/32"], publicKey: "b", endpoint: "192.0.2.10:51820", allowedIps: ["0.0.0.0/0"])
        return r
    }()
    private let pinned: Route = {
        var r = Route(id: "nl", loc: Location(provider: "mullvad", countryCode: "NL", country: "Netherlands"))
        r.loc.pinned = Server(name: "nl-ams-wg-001", host: "", ip: "", publicKey: "", load: -1)
        return r
    }()

    /// Nothing is known while not connected; a blocked route stays blocked, whether or not it is also silent.
    func testHealthOnlyWhileConnectedAndBlockedComesFirst() {
        for phase in [Snapshot.Phase.off, .connecting, .paused] {
            XCTAssertNil(RouteHealth("home", phase: phase, silent: ["home"], blocked: [:]))
        }
        XCTAssertEqual(RouteHealth("home", phase: .on, silent: ["home"], blocked: [:]), .silent)
        XCTAssertEqual(RouteHealth("home", phase: .on, silent: ["home"], blocked: ["home": "No server"]), .blocked)
        XCTAssertEqual(RouteHealth("home", phase: .on, silent: ["other"], blocked: [:]), .ok)
    }

    /// The card's text counts what can't connect, and says why the route stays where it is.
    func testExplanationCountsAndReason() {
        XCTAssertEqual(RouteHealth.explanation(home, apps: 3, sites: 1),
                       "Its 3 apps and 1 website can't connect until it answers again. unbraid can't tell whether the server or this network is the cause. unbraid keeps checking. It never moves your own server's route somewhere else. If this file came from a provider, it may have expired: download a new one.")
        XCTAssertEqual(RouteHealth.explanation(home, apps: 1, sites: 0),
                       "Its 1 app can't connect until it answers again. unbraid can't tell whether the server or this network is the cause. unbraid keeps checking. It never moves your own server's route somewhere else. If this file came from a provider, it may have expired: download a new one.")
        XCTAssertEqual(RouteHealth.explanation(pinned, apps: 0, sites: 2),
                       "Its 2 websites can't connect until it answers again. unbraid can't tell whether the server or this network is the cause. unbraid keeps checking. To use another server, click the pin at the top of its page (Change Location…).")
        XCTAssertEqual(RouteHealth.explanation(pinned, apps: 0, sites: 0),
                       "Nothing can connect through it until it answers again. unbraid can't tell whether the server or this network is the cause. unbraid keeps checking. To use another server, click the pin at the top of its page (Change Location…).")
        XCTAssertFalse(RouteHealth.explanation(nil, apps: 0, sites: 0).contains("Change Location"))
        // Another route answering meanwhile: the network reaches the internet, so the server's side is the likelier.
        XCTAssertEqual(RouteHealth.explanation(home, apps: 1, sites: 0, othersAnswer: true),
                       "Its 1 app can't connect until it answers again. Your other routes answer, so the trouble is at the server or its own connection. unbraid keeps checking. It never moves your own server's route somewhere else. If this file came from a provider, it may have expired: download a new one.")
    }

    /// A proxy route is checked like a Shadowsocks server, and one that doesn't answer says so in its own words.
    func testAProxyThatDoesntAnswerIsShownWithItsOwnText() {
        var proxy = Route(id: "p")
        proxy.socks5 = Socks5Profile(name: "Office", host: "proxy.example.net", port: 1080, item: "6F1B5D2E-2C4A-4F8E-9B1D-3A7C5E9F0B12")
        XCTAssertTrue(proxy.checksInternet)
        XCTAssertTrue(RouteHealth.offersInternetCheck(proxy))
        proxy.checkInternet = false
        XCTAssertFalse(proxy.checksInternet, "the user's switch still decides")
        XCTAssertEqual(RouteHealth.proxySilent(proxy), "The proxy didn't answer. Traffic on this route is blocked. Check the address and port.")
        XCTAssertNil(RouteHealth.proxySilent(home))
        XCTAssertNil(RouteHealth.proxySilent(nil))
    }

    /// A file imported from a provider may have expired; a provider's own route and a Tailscale exit say nothing of it.
    func testExplanationMentionsExpiryForImportedFilesOnly() {
        var ts = Route(id: "ts")
        ts.tsExit = "100.64.0.1"
        XCTAssertTrue(RouteHealth.explanation(home, apps: 1, sites: 0).contains("it may have expired: download a new one."))
        XCTAssertFalse(RouteHealth.explanation(pinned, apps: 1, sites: 0).contains("expired"))
        XCTAssertFalse(RouteHealth.explanation(ts, apps: 1, sites: 0).contains("expired"))
    }

    /// The PureVPN guide warns that its files expire when not used soon.
    func testPureVpnGuideNotesExpiry() {
        XCTAssertTrue(Providers.imports.first { $0.id == "purevpn" }?.note?.contains("30 minutes") == true)
        XCTAssertNil(Providers.imports.first { $0.id == "cyberghost" }?.note)
    }

    /// The switch is offered for an own server, not for a provider route or a Tailscale exit; it shows what is checked.
    func testInternetCheckIsOfferedForOwnServersOnly() {
        XCTAssertTrue(RouteHealth.offersInternetCheck(home))
        XCTAssertFalse(RouteHealth.offersInternetCheck(pinned))
        var ts = Route(id: "ts")
        ts.tsExit = "100.64.0.1"
        XCTAssertFalse(RouteHealth.offersInternetCheck(ts))
        var off = home
        XCTAssertTrue(off.checksInternet, "a config that carries all traffic is checked by default")
        off.checkInternet = false
        XCTAssertFalse(off.checksInternet)
        var homeOnly = home
        homeOnly.wg?.allowedIps = ["192.168.1.0/24"]
        XCTAssertFalse(homeOnly.checksInternet)
        homeOnly.checkInternet = true
        XCTAssertTrue(homeOnly.checksInternet, "an explicit choice wins over the config")
    }

    /// An exit where one of the two HTTPS sites is blocked still works; the second is asked 2 s later.
    func testASecondSiteIsAskedWhenTheFirstDoesNotAnswer() async {
        let asked = AskedSites()
        let reachable = await Health.reachable(udp: false, stun: { _ in false }, https: { site in
            await asked.add(site)
            return site == "www.cloudflare.com"
        })
        XCTAssertTrue(reachable)
        let both = await asked.asked
        XCTAssertEqual(both, ["www.google.com", "www.cloudflare.com"])
        let quick = AskedSites()
        let answered = await Health.reachable(udp: false, stun: { _ in false }, https: { site in
            await quick.add(site)
            return true
        })
        XCTAssertTrue(answered)
        let first = await quick.asked
        XCTAssertEqual(first, ["www.google.com"])
    }

    /// A UDP tunnel with no DNS address keeps the three seconds before HTTPS; only a TCP-only tunnel starts at once.
    func testAUDPTunnelWithoutAnAddressStillWaitsBeforeHTTPS() async {
        let asked = AskedSites()
        let start = ContinuousClock.now
        let reachable = await Health.reachable(udp: true, hasDNS: false, stun: { _ in
            await asked.stun()
            return false
        }, https: { site in
            await asked.add(site)
            return true
        })
        let elapsed = start.duration(to: .now)
        XCTAssertTrue(reachable)
        let stuns = await asked.stuns
        XCTAssertEqual(stuns, 0, "no DNS address to run STUN with")
        XCTAssertGreaterThanOrEqual(elapsed, .milliseconds(2900))
        let both = await asked.asked
        XCTAssertEqual(both, ["www.google.com"])
    }

    /// The words say what the checks do: about once a minute, and a server that may be fine behind a network that isn't.
    func testTheWordsMatchTheChecks() {
        XCTAssertTrue(RouteHealth.checkCaption.hasPrefix("Tests about once a minute"))
        XCTAssertGreaterThanOrEqual(HealthSchedule.every.lowerBound, 40)
        XCTAssertLessThanOrEqual(HealthSchedule.every.upperBound, 90)
        XCTAssertFalse(RouteHealth.title.contains("network"), "the network isn't blamed when it may be the server")
    }

    /// A Tailscale exit device works while it is online and the exit in use; offline it fails; anything else is unknown.
    func testExitWorks() {
        let ip = "100.64.0.9"
        func nodes(online: Bool) -> [RouteHealth.ExitDevice] { [RouteHealth.ExitDevice(name: "home-mac", ip: ip, online: online, id: "n1"), RouteHealth.ExitDevice(name: "other", ip: "100.64.0.8", online: true, id: "n2")] }
        XCTAssertEqual(RouteHealth.exitWorks(ip: ip, used: "n1", nodes: nodes(online: false)), false)
        XCTAssertEqual(RouteHealth.exitWorks(ip: ip, used: "n2", nodes: nodes(online: false)), false)
        XCTAssertEqual(RouteHealth.exitWorks(ip: ip, used: "n1", nodes: nodes(online: true)), true)
        // Another device in use (a speed test, or a switch not made yet): nothing is known about this one.
        XCTAssertNil(RouteHealth.exitWorks(ip: ip, used: "n2", nodes: nodes(online: true)))
        XCTAssertNil(RouteHealth.exitWorks(ip: ip, used: nil, nodes: nodes(online: true)))
        XCTAssertNil(RouteHealth.exitWorks(ip: ip, used: "", nodes: [RouteHealth.ExitDevice(name: "x", ip: ip, online: true)]))
        // No list, or the device isn't in it.
        XCTAssertNil(RouteHealth.exitWorks(ip: ip, used: "n1", nodes: []))
        XCTAssertNil(RouteHealth.exitWorks(ip: "100.64.0.1", used: "n1", nodes: nodes(online: false)))
    }

    func testOfflineExitText() {
        let nodes = [RouteHealth.ExitDevice(name: "home-mac", ip: "100.64.0.9", online: false, id: "n1")]
        XCTAssertEqual(RouteHealth.offlineExit(ip: "100.64.0.9", nodes: nodes)?.name, "home-mac")
        XCTAssertNil(RouteHealth.offlineExit(ip: nil, nodes: nodes))
        XCTAssertNil(RouteHealth.offlineExit(ip: "100.64.0.9", nodes: [RouteHealth.ExitDevice(name: "home-mac", ip: "100.64.0.9", online: true, id: "n1")]))
        XCTAssertEqual(RouteHealth.ExitTrouble.offline("home-mac").text, "home-mac is offline. Apps on this route have no internet.")
    }

    func testOfflineTailscaleExitsDropOnlyTheInstalledRoutes() {
        let route = Route(id: "ts", tsExit: "100.64.0.9")
        var other = Route(id: "two")
        other.tsExit = "100.64.0.9"
        let servers = ["ts": Server(name: "exit", host: "100.64.0.9", ip: "", publicKey: "", load: 0),
                       "two": Server(name: "exit", host: "100.64.0.9", ip: "", publicKey: "", load: 0)]
        let down = [RouteHealth.ExitDevice(name: "exit", ip: "100.64.0.9", online: false, id: "n1")]
        let up = [RouteHealth.ExitDevice(name: "exit", ip: "100.64.0.9", online: true, id: "n1")]
        XCTAssertEqual(RouteHealth.offlineTsExits([route, other], servers: servers, state: "Running", nodes: down), ["ts", "two"])
        XCTAssertTrue(RouteHealth.offlineTsExits([route, other], servers: servers, state: "Running", nodes: up).isEmpty)
        XCTAssertTrue(RouteHealth.offlineTsExits([route, other], servers: servers, state: "Starting", nodes: down).isEmpty)
    }

    func testAnExitSavedByItsIPv6AddressIsSeenOffline() throws {
        let down = RouteHealth.ExitDevice(name: "home-mac", ip: "100.64.0.9", online: false, id: "n1", ip6: "fd7a:115c:a1e0::9")
        XCTAssertEqual(RouteHealth.offlineExit(ip: "fd7a:115c:a1e0::9", nodes: [down])?.name, "home-mac")
        XCTAssertEqual(RouteHealth.exitWorks(ip: "fd7a:115c:a1e0:0::9", used: "n1", nodes: [down]), false)
        XCTAssertNil(RouteHealth.offlineExit(ip: "fd7a:115c:a1e0::8", nodes: [down]))
        XCTAssertNil(RouteHealth.device("", in: [.init(name: "no-v4", ip: "100.64.0.7", online: true)]))
        // The status carries the second address; one from the build before has none.
        let wire = #"{"name":"a","ip":"100.64.0.9","online":true,"id":"n1"}"#
        XCTAssertEqual(try JSONDecoder().decode(EngineWire.Tailscale.Node.self, from: Data(wire.utf8)).ip6, "")
        let node = EngineWire.Tailscale.Node(name: "a", ip: "100.64.0.9", online: true, id: "n1", ip6: "fd7a:115c:a1e0::9")
        XCTAssertEqual(try JSONDecoder().decode(EngineWire.Tailscale.Node.self, from: JSONEncoder().encode(node)).ip6, "fd7a:115c:a1e0::9")
    }

    func testAnExitIsCountedByEitherAddress() {
        let node = TsNode(name: "home-mac", ip: "100.64.0.9", online: true, id: "n1", ip6: "fd7a:115c:a1e0::9")
        XCTAssertTrue(node.isExit("100.64.0.9") && node.isExit("fd7a:115c:a1e0:0::9"))
        XCTAssertFalse(node.isExit("100.64.0.8") || node.isExit("home-mac") || node.isExit(nil))
    }

    func testWhyAnExitRouteCarriesNothing() {
        let on = RouteHealth.ExitDevice(name: "home-mac", ip: "100.64.0.9", online: true, id: "n1")
        func trouble(_ status: TailscaleStatus?, _ nodes: [RouteHealth.ExitDevice], ip: String = "100.64.0.9", listed: Bool = true) -> RouteHealth.ExitTrouble? {
            RouteHealth.exitTrouble(ip: ip, name: "home-mac", status: status, nodes: nodes, listed: listed)
        }
        XCTAssertNil(trouble(.connected, [on]))
        XCTAssertEqual(trouble(.connected, [.init(name: "home-mac", ip: "100.64.0.9", online: false)]), .offline("home-mac"))
        XCTAssertEqual(trouble(.connected, []), .gone("home-mac"))
        XCTAssertNil(trouble(.connected, [], listed: false), "Nothing is known before the first list")
        let both = RouteHealth.ExitDevice(name: "home-mac", ip: "100.64.0.9", online: true, id: "n1", ip6: "fd7a:115c:a1e0::9")
        XCTAssertNil(trouble(.connected, [both], ip: "fd7a:115c:a1e0::9"))
        XCTAssertNil(trouble(.connected, [both], ip: "FD7A:115C:A1E0:0:0:0:0:9"), "one address however it is written")
        XCTAssertEqual(trouble(.connected, [on], ip: "fd7a:115c:a1e0::9"), .gone("home-mac"))
        XCTAssertNil(trouble(.connected, [on], ip: "nas.example.org"), "a typed name isn't judged")
        XCTAssertEqual(trouble(.signInNeeded, []), .signedOut)
        XCTAssertEqual(trouble(.stopped, []), .unavailable)
        for status in [TailscaleStatus.starting, .awaitingApproval, .unknown, nil] { XCTAssertNil(trouble(status, [])) }
        XCTAssertTrue(RouteHealth.ExitTrouble.gone("a").device)
        XCTAssertFalse(RouteHealth.ExitTrouble.signedOut.device)
    }
}
