import XCTest

final class RouteRenameTests: XCTestCase {
    private var netherlands: Location { Location(countryCode: "NL", country: "Netherlands") }

    func testRenamedDefaultRouteShowsCustomNameAndBlankRestoresLocation() {
        var setup = Setup(routes: [Route(id: "country", loc: netherlands)], defaultRoute: "country")
        setup.routes[0].rename("  Work\n")
        XCTAssertEqual(setup.label(setup.defaultRoute), "Work")
        XCTAssertEqual(setup.routes[0].originalName, "Netherlands")

        setup.routes[0].rename(" \n")
        XCTAssertNil(setup.routes[0].customName)
        XCTAssertEqual(setup.label(setup.defaultRoute), "Netherlands")
    }

    func testChangeLocationKeepsCustomName() {
        var route = Route(id: "country", loc: netherlands)
        route.rename("Work")
        let sweden = Location(provider: "mullvad", countryCode: "SE", country: "Sweden")
        var moved = route.changingLocation(to: sweden)
        XCTAssertEqual(moved.id, route.id)
        XCTAssertEqual(moved.loc, sweden)
        XCTAssertEqual(moved.name, "Work")
        moved.rename("")
        XCTAssertEqual(moved.name, "Sweden")
    }

    func testRenameTrimsBeforeCappingAt40Characters() {
        var route = Route(id: "country", loc: netherlands)
        let expected = String(repeating: "e\u{301}", count: 40)
        route.rename("  " + expected + "extra  ")
        XCTAssertEqual(route.customName, expected)
        XCTAssertEqual(route.name.count, 40)
    }

    func testImportedRouteStillRenamesItsProfileAndIgnoresBlank() {
        let profile = WgPeer(name: "Original", privateKey: "", address: [], publicKey: "",
                             endpoint: "192.0.2.1:51820", allowedIps: [])
        var route = Route(id: "imported", wg: profile)
        route.rename("  Home server  ")
        XCTAssertEqual(route.wg?.name, "Home server")
        XCTAssertEqual(route.name, "Home server")
        route.rename("")
        XCTAssertEqual(route.wg?.name, "Home server")
        XCTAssertNil(route.customName)
    }

    private func savedSetup(named: Bool = true) throws -> Setup {
        let json = """
        {"defaultRoute":"country","routes":[
            {"id":"country","loc":{"provider":"nord","countryCode":"NL","country":"Netherlands"}\(named ? ",\"customName\":\"Work\"" : "")},
            {"id":"city","loc":{"provider":"nord","countryCode":"NL","country":"Netherlands","city":"Amsterdam"}\(named ? ",\"customName\":\"Work\"" : "")}
        ]}
        """
        return try JSONDecoder().decode(Setup.self, from: Data(json.utf8))
    }

    func testDuplicateCustomNamesUseLocations() throws {
        let setup = try savedSetup()
        XCTAssertEqual(setup.label("country"), "Work · Netherlands")
        XCTAssertEqual(setup.label("city"), "Work · Amsterdam")
    }

    func testIdenticallyNamedRoutesToSameLocationIncludeProvider() {
        var nord = Route(id: "nord", loc: netherlands)
        var mullvad = Route(id: "mullvad", loc: netherlands)
        mullvad.loc.provider = "mullvad"
        nord.rename("Work")
        mullvad.rename("Work")
        let setup = Setup(routes: [nord, mullvad], defaultRoute: nord.id)
        XCTAssertEqual(setup.label(nord.id), "Work · Netherlands · Nord")
        XCTAssertEqual(setup.label(mullvad.id), "Work · Netherlands · Mullvad")
    }

    func testSetupJSONRoundTripsCustomNamesAndReadsOlderRoutes() throws {
        let setup = try savedSetup()
        let encoded = try JSONEncoder().encode(setup)
        let decoded = try JSONDecoder().decode(Setup.self, from: encoded)
        XCTAssertEqual(decoded.label("country"), "Work · Netherlands")
        XCTAssertEqual(decoded.label("city"), "Work · Amsterdam")

        let older = try savedSetup(named: false)
        XCTAssertEqual(older.route("country")?.name, "Netherlands")
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(older), as: UTF8.self).contains("\"customName\""))
    }

    func testWidgetSnapshotKeepsLocationForActiveAndSavedRoutes() throws {
        let setup = try savedSetup()
        let snapshot = Snapshot.make(phase: .off, since: nil, pausedUntil: nil, failed: false, edited: setup,
                                     running: nil, exits: 0, week: [], savedSetupReady: true)
        XCTAssertEqual(snapshot.routes.map(\.name), ["Netherlands"])
        XCTAssertEqual(snapshot.visibleSavedRoutes(live: true).map(\.widgetName), ["Netherlands"])
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(snapshot), as: UTF8.self).contains("Work"))
    }

    func testRouteFactsKeepTheCountry() throws {
        let route = try XCTUnwrap(try savedSetup().route("city"))
        XCTAssertTrue(place(route, [:]).contains("Netherlands"))
        XCTAssertTrue(place(route, [:]).contains("Amsterdam"))
    }

    func testTrafficKeepsCapturedCustomNameAfterRouteRemoval() throws {
        let setup = try savedSetup()
        let route = try XCTUnwrap(setup.route("country"))
        let id = StatsMath.idOf(route)
        let label = try XCTUnwrap(StatsMath.capturedLabel(id, setup: setup, tsNames: [:]))
        // As the menus name it: this setup has two routes called Work, so the legend tells them apart.
        XCTAssertEqual(label.name, setup.label(route.id))
        XCTAssertTrue(label.name.hasPrefix("Work · "))
        let removed = Setup()
        XCTAssertEqual(StatsMath.exitLabel(id, setup: removed, running: setup, tsNames: [:], captured: nil, stored: label)?.name, label.name)
    }

    func testRenameDoesNotChangeCompiledConfig() throws {
        let server = Server(name: "Example", host: "peer.example", ip: "192.0.2.1", publicKey: ProviderFixtures.key, load: -1)
        let peer = WgPeer(name: server.name, privateKey: ProviderFixtures.priv, address: ["10.2.0.2/32"],
                          publicKey: server.publicKey, endpoint: "192.0.2.1:51820", allowedIps: ["0.0.0.0/0"], dns: ["10.2.0.1"])
        let before = try savedSetup(named: false)
        var input = Compiler.Input(setup: before, links: ["country": .wg(server, peer)], apps: [:],
                                   selfPattern: Compiler.pattern(forPath: "/Applications/Example.app"), tsSuffix: nil)
        let config = try Compiler.compile(input)
        input.setup = try savedSetup()
        XCTAssertTrue(try Compiler.compile(input) == config, "Renaming changed the engine configuration")
    }

    func testReviewFixes() throws {
        // A route named like Direct never reads as Direct in a menu.
        var direct = Route(id: "r1", loc: Location(provider: "nord", country: "Netherlands"))
        direct.rename("direct")
        let s = Setup(routes: [direct], defaultRoute: "r1")
        XCTAssertNotEqual(s.label("r1").lowercased(), "direct")
        XCTAssertTrue(s.label("r1").hasPrefix("direct · "))
        // Same country, another Nord group: told apart by the group, never a raw route id.
        var standard = Route(id: "a1", loc: Location(provider: "nord", country: "Netherlands"))
        var p2p = Route(id: "a2", loc: Location(provider: "nord", country: "Netherlands", group: "legacy_p2p"))
        standard.rename("Work"); p2p.rename("Work")
        let two = Setup(routes: [standard, p2p], defaultRoute: "a1")
        XCTAssertNotEqual(two.label("a1"), two.label("a2"))
        XCTAssertFalse(two.label("a2").contains("a2"))
        // A restored name keeps the rename rules.
        let long = String(repeating: "x", count: 60)
        let json = #"{"id":"r9","loc":{"provider":"nord","country":"Netherlands"},"hue":0,"customName":"  \#(long)  "}"#
        let restored = try JSONDecoder().decode(Route.self, from: Data(json.utf8))
        XCTAssertEqual(restored.customName?.count, 40)
        let blank = #"{"id":"r9","loc":{"provider":"nord","country":"Netherlands"},"hue":0,"customName":"   "}"#
        XCTAssertNil(try JSONDecoder().decode(Route.self, from: Data(blank.utf8)).customName)
    }

    func testProtonListTagNeverShowsInALabel() {
        let a = ProtonSetup.location(Location(provider: "proton"), source: .firstParty, account: UUID())
        let b = ProtonSetup.location(Location(provider: "proton"), source: .firstParty, account: UUID())
        let s = Setup(routes: [Route(id: "p1", loc: a), Route(id: "p2", loc: b)], defaultRoute: "p1")
        XCTAssertFalse(s.label("p1").contains("proton"), s.label("p1"))
        XCTAssertTrue(s.label("p1").contains("Proton VPN"))
    }

    func testPinnedServerNamesTheRoute() {
        let pin = Server(name: "nl1", host: "nl1.example", ip: "", publicKey: "", load: 0)
        let route = Route(id: "r1", loc: Location(provider: "nord", countryId: 153, countryCode: "NL", country: "Netherlands", pinned: pin))
        let setup = Setup(routes: [route], defaultRoute: "r1")
        XCTAssertEqual(setup.label("r1"), "nl1")
        let id = StatsMath.idOf(route, setup: setup)
        XCTAssertEqual(StatsMath.capturedLabel(id, setup: setup, tsNames: [:])?.name, "nl1")
    }

    func testPinnedServerNamesTheRouteInSpeedTestChoices() {
        let pin = Server(name: "nl1", host: "nl1.example", ip: "", publicKey: "", load: 0)
        let route = Route(id: "r1", loc: Location(provider: "nord", countryId: 153, countryCode: "NL", country: "Netherlands", pinned: pin))
        XCTAssertEqual(route.choiceName, "nl1")
        XCTAssertEqual(route.loc.pinName, "nl1")
        let pia = Location(provider: "pia", pinned: Server(name: "nl1", host: "nl1.example", ip: "", publicKey: "", load: 0, city: "Amsterdam"))
        XCTAssertEqual(pia.pinName, "Amsterdam · nl1")
        XCTAssertEqual(pia.label, "Amsterdam · nl1")
        let s = Setup(routes: [route], defaultRoute: route.id)
        XCTAssertEqual(StatsMath.statsExits(setup: s, stored: [:])[StatsMath.idOf(route, setup: s)]?.name, "nl1")
    }
}
