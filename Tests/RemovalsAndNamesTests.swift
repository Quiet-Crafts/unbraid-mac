import XCTest

/// What a backup counts and keeps, names cut at a space, what a removal says, and questions tied to their profile.
@MainActor
final class RemovalsAndNamesTests: XCTestCase {
    private let key = String(repeating: "A", count: 42) + "E="
    private var wg: WgPeer {
        try! WgConf.parse("[Interface]\nPrivateKey = \(key)\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = \(key)\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0\n", name: "Box")
    }
    private func nl(_ id: String, via: String? = nil) -> Route {
        Route(id: id, loc: Location(countryId: 153, countryCode: "NL", country: "Netherlands"), via: via)
    }
    private func content(_ s: Setup) throws -> Backup.Content {
        try Backup.read(Backup.export(s, app: "1.0.0", created: Date(timeIntervalSince1970: 0), keys: true))
    }

    func testABackupCountsTheChoicesAndWebsitesOfEveryProfile() {
        let work = Profile(name: "Work", defaultRoute: DIRECT, apps: ["org.example.a": DIRECT, "org.example.b": DIRECT], sites: ["example.com": DIRECT])
        var s = Setup(profiles: [Profile(name: "Home", defaultRoute: DIRECT), work], profile: "Home")
        XCTAssertEqual(Backup.Summary(s).apps, 2)
        XCTAssertEqual(Backup.Summary(s).websites, 1)
        // Outside the saved profiles the setup in use counts once too.
        s.profile = nil
        s.apps = ["org.example.c": DIRECT]
        s.sites = ["example.com": BLOCK, "example.org": DIRECT]
        XCTAssertEqual(Backup.Summary(s).apps, 3)
        XCTAssertEqual(Backup.Summary(s).websites, 2)
    }

    func testRestoreSavesAConfigKeptOnlyOnItsRouteAsAnOwnServer() throws {
        let old = Setup(routes: [Route(id: "a", wg: wg), Route(id: "b", wg: wg, hue: 1)], defaultRoute: "a")
        let restored = Backup.applied(onto: Setup(), from: try content(old), keepPrevious: false, now: .now)
        XCTAssertEqual(restored.servers.count, 1)
        XCTAssertEqual(restored.routes.map(\.own), [restored.servers.first?.id, restored.servers.first?.id])
    }

    func testAServersNameLosesTheSpaceLeftWhereItWasCut() throws {
        let long = String(repeating: "a", count: 39) + " tail"
        XCTAssertEqual(Manual.cleanName(long), String(repeating: "a", count: 39))
        var route = Route(id: "a", wg: wg)
        route.rename(long)
        XCTAssertEqual(route.wg?.name, String(repeating: "a", count: 39))
        var peer = wg
        peer.name = "Box "
        let s = Setup(routes: [Route(id: "a", wg: peer, own: "s")], defaultRoute: "a", servers: [OwnServer(id: "s", wg: peer)])
        XCTAssertEqual(Backup.contents(s, keys: true).servers.first?.name, "Box")
        XCTAssertEqual(Backup.contents(s, keys: true).routes.first?.wg?.name, "Box")
        // And it reads back trimmed.
        XCTAssertEqual(try content(s).setup.servers.first?.name, "Box")
    }

    func testANameRuleThroughTailscaleNeedsASignInToo() {
        var s = Setup()
        s.prefs.dnsRules = [DnsRule(names: "lab.example", server: "192.0.2.53", via: .tailscale)]
        let plan = Backup.Plan(setup: s, holds: Backup.Summary(s), replaces: Backup.Summary(s))
        XCTAssertEqual(BackupTexts.restoreNotes(plan, accounts: [:], tailscale: .none, tunnelUp: false).filter { $0.contains("Tailscale") },
                       ["This Mac isn't signed in to Tailscale. What goes through Tailscale is blocked until you sign in under Settings › Tailscale."])
    }

    private let lose = "1 website rule is removed. A broader rule like Direct or Block takes over. Otherwise the app's route applies."

    func testRemovingARouteNamesTheRoutesThroughItAndEveryProfilesWebsiteRules() {
        var through = nl("b", via: "a")
        through.customName = "Onward"
        let sites = ["example.com": "a"]
        let s = Setup(routes: [nl("a"), through], defaultRoute: DIRECT, sites: sites,
                      profiles: [Profile(name: "Home", defaultRoute: DIRECT, sites: sites),
                                 Profile(name: "Work", defaultRoute: DIRECT, sites: ["example.org": "a"])], profile: "Home")
        XCTAssertEqual(s.removedSiteCount(["a"]), 2)
        XCTAssertEqual(s.routeRemovalText("a", apps: 0),
                       "Onward goes through this route and will be blocked until you change Via. No apps use this route. 2 website rules are removed. A broader rule like Direct or Block takes over. Otherwise the app's route applies. This can't be undone.")
    }

    /// The default another profile loses is said with what the repair gives it.
    func testRemovingARouteSaysTheDefaultOtherProfilesGet() {
        let s = Setup(routes: [nl("a"), Route(id: "b", wg: wg, own: "s")], defaultRoute: "a",
                      servers: [OwnServer(id: "s", wg: wg)],
                      profiles: [Profile(name: "Home", defaultRoute: "a"), Profile(name: "Work", defaultRoute: "b"),
                                 Profile(name: "Trip", defaultRoute: DIRECT)], profile: "Home")
        var left = s
        left.removeRoute("b"); left.tidyProfiles()
        XCTAssertEqual(left.profiles.map(\.defaultRoute), ["a", "a", DIRECT])
        let said = "In Work, the default route becomes \(left.label("a"))."
        XCTAssertTrue(s.routeRemovalText("b", apps: 0).contains(said), s.routeRemovalText("b", apps: 0))
        XCTAssertTrue(s.serverRemovalText("s").contains(said), s.serverRemovalText("s"))
        XCTAssertFalse(s.routeRemovalText("a", apps: 0).contains("In "))
    }

    /// Another Tailscale account brings its own exit: a profile that lost its default is said to have what it really gets.
    func testAnotherAccountSaysTheDefaultEachProfileReallyGets() {
        let s = Setup(routes: [Route(id: "t", tsExit: "100.64.0.1")], defaultRoute: DIRECT, home: Home(tailscale: true),
                      profiles: [Profile(name: "Home", defaultRoute: DIRECT), Profile(name: "Work", defaultRoute: "t")], profile: "Home")
        var next = TsAccount(id: "new"), old = TsAccount(id: "")
        next.home.tailscale = true
        next.exits = [Route(id: "n", tsExit: "100.64.0.9")]
        var after = s
        after.useAccount(next, settingAside: &old)
        XCTAssertEqual(after.routes.map(\.id), ["n"])
        XCTAssertEqual(after.profiles[1].defaultRoute, DIRECT)
        XCTAssertEqual(s.otherDefaults(["t"], left: after), "In Work, the default route becomes \(after.label(DIRECT)).")
    }

    func testRemovingAServerNamesTheRoutesThroughItAndItsWebsiteRules() {
        var through = nl("b", via: "a")
        through.customName = "Onward"
        let s = Setup(routes: [Route(id: "a", wg: wg, own: "s"), through], defaultRoute: DIRECT, sites: ["example.com": "a"],
                      servers: [OwnServer(id: "s", wg: wg)])
        XCTAssertEqual(s.serverRemovalText("s"),
                       "Onward goes through it and will be blocked until you change Via. Its routes are removed. Their apps follow the default route. \(lose)")
        var unused = s
        unused.routes.removeAll { $0.id == "a" }
        XCTAssertEqual(unused.serverRemovalText("s"), "It isn't used by any route.")
    }

    func testAQuestionGoesWithTheProfileItWasAskedFor() {
        var s = Setup(profiles: [Profile(name: "Home", defaultRoute: DIRECT), Profile(name: "Work", defaultRoute: DIRECT)], profile: "Home")
        let asked = Asked(s)
        XCTAssertTrue(asked.holds(s))
        s.use("Work")
        XCTAssertFalse(asked.holds(s))
    }
}
