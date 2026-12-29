import XCTest

final class NbPickerTests: XCTestCase {
    func testSettingsShortcutOpensNetbirdItselfFromLocalNames() {
        var navigation = SettingsNavigation(pane: NbPicker.settingsTab, path: [NbTexts.localNamesRoute])
        navigation.open(NbPicker.settingsTab)
        XCTAssertEqual(navigation.pane, NbPicker.settingsTab)
        XCTAssertTrue(navigation.path.isEmpty)
    }

    func testNotesMatchReachAndLiveState() {
        XCTAssertEqual(NbPicker.note(reach: false, running: false, hasNodes: false, replacing: []),
                       "In Settings → NetBird, turn on “Reach your NetBird network” and connect. Or type the exit node’s network ID above.")
        XCTAssertEqual(NbPicker.note(reach: true, running: false, hasNodes: false, replacing: []),
                       "Connect to see your NetBird exit nodes, or type a network ID above.")
        XCTAssertEqual(NbPicker.note(reach: true, running: true, hasNodes: false, replacing: []),
                       "Your NetBird network offers this Mac no exit nodes.")
        XCTAssertNil(NbPicker.note(reach: true, running: true, hasNodes: true, replacing: []))
        XCTAssertEqual(NbPicker.note(reach: true, running: true, hasNodes: true, replacing: ["Work", "Travel"]),
                       "One exit node at a time. Picking another moves Work, Travel to it.")
    }

    func testTypedIDMatchesBackupAndIsOfferedOnlyWithoutALiveList() {
        XCTAssertEqual(NbPicker.typed("  Exit Node (example)  ", running: false, offered: []), "Exit Node (example)")
        XCTAssertNotNil(NbPicker.typed(String(repeating: "x", count: 253), running: false, offered: []))
        for bad in [" ", "\tNode", "a\nb", "a\u{0085}b", String(repeating: "x", count: 254), String(repeating: "😀", count: 127)] {
            XCTAssertNil(NbPicker.typed(bad, running: false, offered: []))
        }
        XCTAssertNil(NbPicker.typed("node", running: true, offered: []))
        XCTAssertNil(NbPicker.typed("node", running: false, offered: ["node"]))
        XCTAssertEqual(NbPicker.typedTitle("node"), "Use node")
        XCTAssertEqual(NbPicker.typedDetail, "As this route’s NetBird exit node")
    }

    func testGoneAndSignInCopy() throws {
        let route = Route(id: "r1", nbExit: "old", nbName: "Old\u{202E} node")
        let status = try self.status(#"{"state":"running","exit_nodes":[]}"#)
        XCTAssertEqual(NbPicker.gone(route, status: status),
                       "NetBird no longer offers this route’s exit node, Old node. This route is offline until you pick another.")
        XCTAssertNil(NbPicker.gone(route, status: nil))
        XCTAssertEqual(NbPicker.warning(route, home: ready().home, status: status)?.text,
                       "NetBird doesn't offer this exit node. This route is offline. Choose another exit.")
        XCTAssertEqual(NbPicker.signIn(home: Home(), status: nil, hasExit: true)?.picker,
                       "This Mac isn’t signed in to NetBird. Sign in, or pick another exit for this route.")
        XCTAssertNil(NbPicker.signIn(home: ready().home, status: nil, hasExit: true))
        let refused = try self.status(#"{"state":"failed","needs_login":true}"#)
        XCTAssertEqual(NbPicker.signIn(home: ready().home, status: refused, hasExit: false)?.picker,
                       "NetBird’s server refused this Mac. Sign in again, or pick another exit for this route.")
        let failed = try self.status(#"{"state":"starting","error":"unreachable"}"#)
        XCTAssertEqual(NbPicker.warning(route, home: ready().home, status: failed)?.text,
                       "NetBird couldn’t connect. This route is offline. Check NetBird in Settings.")
    }

    func testPickingMovesOtherRoutesButLeavesOtherProfilesAssignmentsAlone() throws {
        var s = ready()
        s.routes = [Route(id: "r1", nbExit: "old", nbName: "Work"), Route(id: "r2", nbExit: "old")]
        s.defaultRoute = "r1"
        s.apps = ["example.app": "r2"]
        s.profiles = [Profile(name: "Other", defaultRoute: "r1")]
        XCTAssertEqual(NbPicker.replacements("r1", in: s).map(\.id), ["r2"])
        let id = try Automation.pickExit("r1", address: "new", name: "New", signedIn: [], in: &s, netbird: true)
        XCTAssertEqual(s.defaultRoute, id)
        XCTAssertEqual(s.route(id)?.nbExit, "new")
        XCTAssertEqual(s.route("r2")?.nbExit, "new")
        XCTAssertEqual(s.route("r1")?.nbExit, "old")
        XCTAssertEqual(s.profiles.first?.defaultRoute, "r1")
    }

    func testAnIdleRouteCanBeEditedWithoutMovingTheActiveExit() throws {
        var s = ready()
        s.routes = [Route(id: "active", nbExit: "old"), Route(id: "idle", nbExit: "old")]
        s.defaultRoute = "active"
        _ = try Automation.pickExit("idle", address: "new", name: nil, signedIn: [], in: &s, netbird: true)
        XCTAssertEqual(s.route("active")?.nbExit, "old")
        XCTAssertEqual(s.route("idle")?.nbExit, "new")
    }

    func testLiveListReplacesCachedNodesEvenWhenEmptyAndLabelsAreClean() throws {
        let live = try status(#"{"state":"running","exit_nodes":[{"id":"exit-id","name":"example\u202e.lab.example"},{"id":"exit-id"}]}"#)
        let empty = try status(#"{"state":"running"}"#)
        let remembered = NbPicker.nodes(status: live, remembered: [])
        XCTAssertEqual(remembered.count, 1)
        XCTAssertEqual(remembered.first.map(NbPicker.nodeName), "example")
        XCTAssertEqual(NbPicker.nodes(status: nil, remembered: remembered), remembered)
        XCTAssertTrue(NbPicker.nodes(status: empty, remembered: remembered).isEmpty)
    }

    func testReachOffSavedKeyStillAllowsPickerAndHomeRowFollowsReach() throws {
        var s = ready()
        s.home.nbSetupKey = "fixture-setup-key"
        XCTAssertTrue(NbPicker.canPick("node", home: s.home, status: nil, supported: true))
        XCTAssertFalse(NbPicker.canPick("node", home: s.home, status: nil, supported: false))
        XCTAssertNil(NbPicker.HomeRow(home: s.home, status: nil, supported: true))
        let rows = NbPicker.Rows(setup: s, target: "", status: nil, nodes: [], query: "node", supported: true)
        XCTAssertEqual(rows.typed, "node")
        s.home.netbird = true
        XCTAssertEqual(NbPicker.HomeRow(home: s.home, status: nil, supported: true)?.detail, "NetBird")
        let running = try status(#"{"state":"running","routes":["192.168.50.0/24"]}"#)
        XCTAssertEqual(NbPicker.HomeRow(home: s.home, status: running, supported: true)?.title, "192.168.50.0/24")
        XCTAssertEqual(NbPicker.HomeRow(home: s.home, status: running, supported: true)?.detail, "NetBird · 0 devices")
        XCTAssertNil(NbPicker.HomeRow(home: s.home, status: running, supported: false))
    }

    /// Picking another exit for an app moves the route it is on, so the note names that route when anything else uses it.
    func testAnAppsOwnRouteIsNamedWhenSomethingElseUsesIt() throws {
        var s = ready()
        s.routes = [Route(id: "r1", nbExit: "old", nbName: "Work"), Route(id: "r2", nbExit: "old")]
        s.apps = ["one": "r1"]
        s.defaultRoute = DIRECT
        func named(_ target: String) -> [String] { NbPicker.replacements(target, in: s).map(\.id) }
        XCTAssertEqual(named("app:one"), [], "its alone")
        XCTAssertEqual(named("app:other"), ["r1"], "on Direct: the exit in use moves")
        s.apps["two"] = "r1"
        XCTAssertEqual(named("app:one"), ["r1"], "another app")
        s.apps = ["one": "r1"]
        s.sites = ["example.org": "r1"]
        XCTAssertEqual(named("app:one"), ["r1"], "a website")
        s.sites = [:]
        s.defaultRoute = "r1"
        XCTAssertEqual(named("app:one"), ["r1"], "the default")
        XCTAssertEqual(named("app:other"), ["r1"], "an app that follows the default")
        XCTAssertEqual(named("default"), [])
        XCTAssertEqual(named("r1"), [])
        let rows = NbPicker.Rows(setup: s, target: "app:other", status: nil, nodes: [.init(savedID: "new", label: "New")], query: "", supported: true)
        XCTAssertEqual(rows.note, "One exit node at a time. Picking another moves \(s.routes[0].name) to it.")
        // What is saved is as it was: the default moves with it.
        try Automation.pickExit("app:other", address: "new", name: "New", signedIn: [], in: &s, netbird: true)
        XCTAssertEqual(s.route(s.defaultRoute)?.nbExit, "new")
    }

    func testAnotherActiveProfileHoldsItsExitUntilSwitched() {
        var running = ready()
        running.profile = "Work"
        running.routes = [Route(id: "r1", nbExit: "old", nbName: "Office")]
        running.defaultRoute = "r1"
        var editing = running
        editing.profile = "Personal"
        XCTAssertEqual(NbPicker.profileRefusal("new", editing: editing, running: running),
                       "Work uses the NetBird exit node Office. NetBird uses one exit node at a time: pick that one here, or this one once this profile is in use.")
        XCTAssertNil(NbPicker.profileRefusal("old", editing: editing, running: running))
        XCTAssertNil(NbPicker.profileRefusal("new", editing: running, running: running))
    }

    func testNetBirdReusesExistingRouteCodeAndHasAPublicWidgetLabel() {
        let route = Route(id: "r1", nbExit: "private-node")
        XCTAssertEqual(route.code, "NB")
        XCTAssertEqual(route.ownPlace(netbirdSupported: true), "NetBird exit node")
        XCTAssertEqual(Snapshot.SavedRoute(source: .netbird, hue: 0).widgetName, "NetBird")
        XCTAssertEqual(Snapshot(netbird: "NetBird on").statusShort, "NetBird on")
        XCTAssertEqual(Route(id: "r2", tsExit: "100.64.0.1").ownPlace, "Tailscale exit")
        XCTAssertEqual(Route(id: "r2", tsExit: "100.64.0.1").code, "TS")
    }

    func testPIAPinIncludesCityWithoutChangingOtherProviders() {
        let server = Server(name: "example-1", host: "server.example.org", ip: "", publicKey: "", load: -1, city: "Example City")
        let pia = Location(provider: "pia", pinned: server)
        XCTAssertEqual(pia.pinName, "Example City · example-1")
        XCTAssertEqual(Route(id: "r1", loc: pia).nameDetail, "Example City")
        XCTAssertEqual(Route(id: "r1", loc: pia, customName: "Work").nameDetail, "Example City · example-1")
        XCTAssertEqual(Location(provider: "nord", pinned: server).pinName, "example-1")
    }

    private func ready() -> Setup {
        var s = Setup()
        s.home.nbManagementUrl = "https://netbird.example.org"
        s.home.nbPrivateKey = "fixture"
        return s
    }

    private func status(_ raw: String) throws -> NbStatus {
        try XCTUnwrap(NbStatus.parse(Data(raw.utf8)))
    }
}
