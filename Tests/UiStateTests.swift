import XCTest

/// Small pieces of app state that the views and the quit sequence rely on.
final class UiStateTests: XCTestCase {
    func testViaMarkColumnFitsTheWidestVisibleMark() {
        for height: CGFloat in [12, 13] {
            XCTAssertNil(Slash.columnWidth(for: [Bool](), height: height) { $0 })
            XCTAssertNil(Slash.columnWidth(for: [false, false], height: height) { $0 })
            let common = Slash.width(height: height, via: true)
            XCTAssertGreaterThan(common, Slash.width(height: height, via: false))
            XCTAssertEqual(Slash.columnWidth(for: [false, true], height: height) { $0 }, common)
            XCTAssertEqual(Slash.columnWidth(for: [true, false], height: height) { $0 }, common)
        }
    }

    func testViaMarkGeometryKeepsTwoDistinctBars() {
        let cases: [(height: CGFloat, bar: CGFloat, angle: CGFloat)] = [
            (12, 3, 18), (13, 3, 18), (17, 3.4, 18), (18, 3.6, 18), (10.08, 3.84, 22),
        ]
        for item in cases {
            let radians = item.angle * .pi / 180
            let separation = DoubleSlash.separation(height: item.height, barWidth: item.bar)
            let width = DoubleSlash.width(height: item.height, barWidth: item.bar, angle: item.angle)
            XCTAssertGreaterThanOrEqual(width, separation + item.bar * cos(radians) + item.height * sin(radians))
            for scale: CGFloat in [1, 2] {
                XCTAssertGreaterThanOrEqual((separation * cos(radians) - item.bar) * scale, 2 * scale)
            }
        }
        XCTAssertEqual(Slash.width(height: 12, via: false), 6)
        XCTAssertLessThanOrEqual(Slash.width(height: 12, via: true), 16)
        XCTAssertLessThan(Slash.width(height: 17, via: true) + 4, 20)

        let via = Route(id: "home", via: "entry")
        let native = Route(id: "native", viaNative: true)
        XCTAssertEqual(Setup(routes: [via, native]).viaMarks, ["home"])
        XCTAssertFalse(Route(id: DIRECT, via: "entry").viaMark)
        XCTAssertFalse(Route(id: BLOCK, via: "entry").viaMark)
    }


    func testSidebarUsesPageBlurOnlyForDarkSeeThroughGround() {
        for dark in [false, true] {
            for (preset, wash, solidity) in [("Standard", 1.0, 0.0), ("Frosted", 0.85, 0.0), ("Clear", 0.70, 0.0), ("Solid", 1.0, 1.0)] {
                let paint = SidebarPaint.layers(dark: dark, solidity: solidity, pageWash: wash)
                // Look up the flag so this regression test also builds on the base, before Layers carried a blur choice.
                let blur = Mirror(reflecting: paint).descendant("blur") as? Bool
                XCTAssertEqual(blur, dark && wash < 1, "\(preset), dark: \(dark)")
            }
        }
    }

    func testProxyOverrideShowsOnlyAnActiveUnblockedProxy() {
        let owner = "org.mozilla.firefox"
        let proxy = Socks5Profile(name: "Office proxy", host: "127.0.0.1", port: 1080, item: "4E81C740-5D00-499E-B09D-1782DBA6BE80", proxyApp: owner)
        let saved = Setup(routes: [Route(id: "nl", loc: .init(country: "Netherlands")), Route(id: "office", socks5: proxy)],
                          apps: [owner: "nl", "office-client": "office"])
        var input = Compiler.Input(setup: saved, links: [:], apps: [owner: ["firefox"]], selfPattern: "unbraid", socks5: [:])
        XCTAssertEqual(AppsSort.proxyOverrideRoutes(input, in: saved), [owner: "Office proxy"])
        XCTAssertEqual(Compiler.gated(input).setup.routeOf(owner), DIRECT)
        XCTAssertEqual(saved.routeOf(owner), "nl")
        XCTAssertTrue(AppsSort.proxyOverrideRoutes(nil, in: saved).isEmpty)
        XCTAssertTrue(AppsSort.proxyOverrideRoutes(input, in: saved, only: "nl").isEmpty)

        var block = saved
        block.apps[owner] = BLOCK
        input.setup = block
        XCTAssertEqual(Compiler.gated(input).setup.routeOf(owner), DIRECT)
        XCTAssertEqual(AppsSort.proxyOverrideRoutes(input, in: block), [owner: "Office proxy"])
        XCTAssertEqual(AppsSort.proxyOverrideRoutes(input, in: block, only: "office"), [owner: "Office proxy"])
        input.setup = saved

        input.blocked = ["office"]
        XCTAssertTrue(AppsSort.proxyOverrideRoutes(input, in: saved).isEmpty)
        input.blocked = []
        input.socks5 = nil
        XCTAssertTrue(AppsSort.proxyOverrideRoutes(input, in: saved).isEmpty)
        input.socks5 = [:]
        input.setup.apps["office-client"] = nil
        XCTAssertTrue(AppsSort.proxyOverrideRoutes(input, in: saved).isEmpty)
        input.setup.setProxyApp("office", owner, makeDefault: true)
        XCTAssertEqual(AppsSort.proxyOverrideRoutes(input, in: saved, only: "office"), [owner: "Office proxy"])
        XCTAssertEqual(input.setup.routeOf(owner), "nl")

        var direct = saved
        direct.apps[owner] = DIRECT
        input.setup = direct
        XCTAssertTrue(AppsSort.proxyOverrideRoutes(input, in: direct).isEmpty)
        input.setup = saved
        input.apps = [:]
        XCTAssertTrue(AppsSort.proxyOverrideRoutes(input, in: saved).isEmpty)
    }

    func testCombinedSpeedTestExplainsSelectionLimits() {
        let over = StatsMath.combinedSelection(selected: 13, available: 13)
        XCTAssertEqual(over.message, "13 selected. Deselect 3 to start.")
        XCTAssertFalse(over.canStart)
        XCTAssertEqual(StatsMath.combinedSelection(selected: 11, available: 13).message, "11 selected. Deselect 1 to start.")
        XCTAssertEqual(StatsMath.combinedSelection(selected: 1, available: 13).message, "Select 1 more exit to start.")
        XCTAssertFalse(StatsMath.combinedSelection(selected: 1, available: 13).canStart)
        XCTAssertEqual(StatsMath.combinedSelection(selected: 0, available: 13).message, "Select 2 more exits to start.")
        for available in 0...1 {
            let tooFew = StatsMath.combinedSelection(selected: available, available: available)
            XCTAssertEqual(tooFew.message, "Two exits are needed to compare.")
            XCTAssertFalse(tooFew.canStart)
        }
        for count in 2...10 {
            let ready = StatsMath.combinedSelection(selected: count, available: 13)
            XCTAssertTrue(ready.canStart)
            XCTAssertNil(ready.message)
        }
    }

    func testDarkSidebarWearsThePageColourAndLightKeepsItsGlass() {
        // Dark follows the page wash, light keeps its glass, and both respect the Sidebar setting.
        for (dark, solidity, pageWash, ground) in [
            (true, 0.0, 1.0, 1.0),
            (true, 0.0, 0.7, 0.7),
            (false, 0.0, 1.0, 0.0),
            (false, 1.0, 1.0, 0.0),
            (true, 0.5, 1.0, 1.0),
        ] {
            let paint = SidebarPaint.layers(dark: dark, solidity: solidity, pageWash: pageWash)
            XCTAssertEqual(paint.ground, ground)
            XCTAssertEqual(paint.surface, solidity)
        }
    }

    func testAccessibilityForcesOpaqueSidebarInBothSchemes() {
        for dark in [false, true] {
            let paint = SidebarPaint.layers(dark: dark, solidity: 0.5, pageWash: 0.7, allowsTransparency: false)
            XCTAssertEqual(paint, .init(ground: 1, surface: 0, blur: false))
        }
    }

#if UNBRAID_TESTS
    func testViaUsesFullNamesAndShortensOnlyTightRows() {
        let entry = Route(id: "de", loc: Location(countryCode: "de", country: "Germany"))
        var route = Route(id: "nl", loc: Location(countryCode: "NL", country: "Netherlands"), via: entry.id)
        XCTAssertEqual(RouteText.line("Netherlands", route: route, routes: [entry]), "Netherlands via Germany")
        XCTAssertTrue(place(route, [:], routes: [entry]).hasPrefix("Netherlands via Germany · "))
        XCTAssertEqual(RouteText.line("Netherlands", route: route, routes: [entry], compact: true), "Netherlands via DE")

        var unnamedCode = entry
        unnamedCode.loc.countryCode = nil
        XCTAssertEqual(RouteText.line("Netherlands", route: route, routes: [unnamedCode], compact: true), "Netherlands via Germany")
        route.viaNative = true
        XCTAssertEqual(RouteText.line("Netherlands", route: route, routes: [entry]), "Netherlands via Germany, one tunnel")
        XCTAssertEqual(RouteText.line("Netherlands", route: route, routes: []), "Netherlands · Entry route removed")

        let peer = WgPeer(name: "Office", privateKey: "", address: [], publicKey: "", endpoint: "192.0.2.1:51820", allowedIps: [])
        let office = Route(id: "office", wg: peer, via: entry.id)
        var other = Route(id: "other", wg: peer, via: entry.id)
        other.wg?.endpoint = "192.0.2.2:51820"
        let setup = Setup(routes: [entry, office, other])
        XCTAssertTrue(place(office, [:], routes: setup.routes, name: setup.label(office.id)).hasPrefix("Office · 192.0.2.1 via Germany · "))
        XCTAssertTrue(place(other, [:], routes: setup.routes, name: setup.label(other.id)).hasPrefix("Office · 192.0.2.2 via Germany · "))
    }

    func testRemovedViaIsNeverStraight() {
        let route = Route(id: "nl", via: "deleted")
        var setup = Setup()
        setup.routes = [route]
        let removed = ViaField(ViaChoice(entry: route.via), setup: setup, pending: route)
        XCTAssertEqual(removed.title, "Entry route removed")
        XCTAssertEqual(removed.problem, "Choose another entry or choose Straight to the server")
        XCTAssertFalse(removed.straight)

        let straight = ViaField(ViaChoice(), setup: setup, pending: route)
        XCTAssertTrue(straight.straight)
        XCTAssertEqual(straight.title, "Straight to the server")
        XCTAssertNil(straight.problem)

        let damaged = ViaField(ViaChoice(native: true), setup: setup, pending: route)
        XCTAssertFalse(damaged.straight)
        XCTAssertNotNil(damaged.problem)
    }

    func testViaPickerLabelsMatchAndExplainAnUnusableEntry() {
        let amsterdam = Route(id: "ams", loc: Location(country: "Netherlands", city: "Amsterdam"))
        let rotterdam = Route(id: "rot", loc: Location(country: "Netherlands", city: "Rotterdam", proto: "openvpn_tcp"))
        let exit = Route(id: "de", loc: Location(country: "Germany"))
        var setup = Setup()
        setup.routes = [amsterdam, rotterdam, exit]
        let usable = ViaField(ViaChoice(entry: amsterdam.id), setup: setup, pending: exit)
        XCTAssertEqual(usable.title, "Netherlands · Amsterdam")
        XCTAssertNil(usable.problem)
        let unusable = ViaField(ViaChoice(entry: rotterdam.id), setup: setup, pending: exit)
        XCTAssertEqual(unusable.title, "Netherlands · Rotterdam")
        XCTAssertEqual(unusable.problem, "Germany can go through a WireGuard route only")
        XCTAssertFalse(unusable.straight)

        var mullvad = Route(id: "mullvad-ams", loc: amsterdam.loc)
        mullvad.loc.provider = "mullvad"
        setup.routes.append(mullvad)
        XCTAssertEqual(ViaField.entryLabel(amsterdam, setup: setup, excluding: exit.id), "Netherlands · Amsterdam · Nord")
        XCTAssertEqual(ViaField(ViaChoice(entry: mullvad.id), setup: setup, pending: exit).title, "Netherlands · Amsterdam · Mullvad")
        setup.routes.append(Route(id: "other-ams", loc: amsterdam.loc))
        XCTAssertEqual(ViaField(ViaChoice(entry: amsterdam.id), setup: setup, pending: exit).title, "Netherlands · Amsterdam · Nord · ams")
    }
#endif

    func testDefaultRouteCountSeparatesInstalledChosenAndMissing() throws {
        var setup = Setup()
        setup.defaultRoute = DIRECT
        setup.apps = ["chosen": DIRECT, "system-chosen": DIRECT, "elsewhere": BLOCK, "missing": DIRECT,
                      "missing-elsewhere": BLOCK, "not-in-list": DIRECT]
        let apps = [
            AppInfo(id: "inherited", name: "", path: "", system: false),
            AppInfo(id: "chosen", name: "", path: "", system: false),
            AppInfo(id: "system-chosen", name: "", path: "", system: true),
            AppInfo(id: "system-hidden", name: "", path: "", system: true),
            AppInfo(id: "elsewhere", name: "", path: "", system: false),
            AppInfo(id: "missing", name: "", path: "", system: false, missing: true),
            AppInfo(id: "missing-elsewhere", name: "", path: "", system: false, missing: true),
            AppInfo(id: "missing-unassigned", name: "", path: "", system: false, missing: true),
        ]
        let count = try XCTUnwrap(DefaultRouteAppCount(apps, in: setup, loaded: true))
        XCTAssertEqual(count.installed, 3)
        XCTAssertEqual(count.chosen, 2)
        XCTAssertEqual(count.missing, 1)
        XCTAssertEqual(DefaultRouteAppCount.badge(count, sites: 2), "3 · 2")
        XCTAssertEqual(DefaultRouteAppCount.detail(count, sites: 2),
                       ["3 installed apps · 2 chose this route · 1 follows the default",
                        "1 app isn’t installed on this Mac", "2 websites"])
        setup.defaultRoute = BLOCK
        let changed = try XCTUnwrap(DefaultRouteAppCount(apps, in: setup, loaded: true))
        XCTAssertEqual(changed.installed, 2)
        XCTAssertEqual(changed.chosen, 1)
        XCTAssertEqual(changed.missing, 1)
    }

    func testDefaultRouteCountKeepsUnknownDistinctFromZeroAndKeepsSites() throws {
        var setup = Setup()
        setup.apps = ["missing": setup.defaultRoute, "another": setup.defaultRoute]
        let missing = [
            AppInfo(id: "missing", name: "", path: "", system: false, missing: true),
            AppInfo(id: "another", name: "", path: "", system: false, missing: true),
        ]
        let unknown = DefaultRouteAppCount(missing, in: setup, loaded: false)
        XCTAssertNil(unknown)
        XCTAssertNil(DefaultRouteAppCount.badge(unknown, sites: 0))
        XCTAssertEqual(DefaultRouteAppCount.badge(unknown, sites: 1), "1 website")
        XCTAssertEqual(DefaultRouteAppCount.detail(unknown, sites: 2), ["2 websites"])
        let count = try XCTUnwrap(DefaultRouteAppCount(missing, in: setup, loaded: true))
        XCTAssertEqual(DefaultRouteAppCount.badge(count, sites: 0), "0")
        XCTAssertEqual(DefaultRouteAppCount.detail(count, sites: 1),
                       ["0 installed apps · 0 chose this route · 0 follow the default",
                        "2 apps aren’t installed on this Mac", "1 website"])
        let empty = try XCTUnwrap(DefaultRouteAppCount([], in: setup, loaded: true))
        XCTAssertNil(empty.missingText)
        let inherited = AppInfo(id: "another-app", name: "", path: "", system: false)
        XCTAssertEqual(DefaultRouteAppCount([inherited], in: setup, loaded: true)?.breakdown,
                       "1 installed app · 0 chose this route · 1 follows the default")
    }

    /// An app left outside unbraid doesn't use the home networks, so the card doesn't say every app does.
    func testTheHomeCardNeverSaysEveryApp() {
        XCTAssertNil(homeSubtitle(rows: 1))
        XCTAssertEqual(homeSubtitle(rows: 2), "Tailscale and WireGuard")
    }

    func testHomeCardKeepsSingleNetworkIdentity() {
        var h = Home()
        XCTAssertTrue(homeRows(home: h).isEmpty)
        h.tailscale = true
        h.subnets = ["10.0.0.0/24"]
        XCTAssertEqual(homeRows(home: h), [.tailscale(subnets: h.subnets, domain: nil)])
        h = Home()
        h.wg = WgPeer(name: "Home", privateKey: "", address: [], publicKey: "",
                      endpoint: "[2001:db8::1]:51820", allowedIps: [])
        XCTAssertEqual(homeRows(home: h), [.wireGuard(host: "2001:db8::1", networks: [])])
    }

    func testHomeNetworksKeepTheirOwnRanges() {
        var h = Home()
        XCTAssertTrue(homeRows(home: h).isEmpty)
        h.subnets = ["10.0.0.0/24"]
        h.tsSuffix = "example.ts.net"
        h.wg = WgPeer(name: "Home", privateKey: "", address: ["192.168.10.2/24"], publicKey: "",
                      endpoint: "home.example:51820", allowedIps: ["0.0.0.0/0", "172.16.0.3/24", "172.16.0.0/24"])
        let wire = HomeNetwork.wireGuard(host: "home.example", networks: ["172.16.0.0/24"])
        XCTAssertEqual(homeRows(home: h), [wire])
        h.tailscale = true
        let tail = HomeNetwork.tailscale(subnets: ["10.0.0.0/24"], domain: "example.ts.net")
        XCTAssertEqual(homeRows(home: h), [tail, wire])
        h.wg?.allowedIps = ["0.0.0.0/0"]
        XCTAssertEqual(homeRows(home: h), [tail, .wireGuard(host: "home.example", networks: ["192.168.10.0/24"])])
        h.wg = nil
        XCTAssertEqual(homeRows(home: h), [tail])
        h.tsControlUrl = "https://headscale.example"
        XCTAssertEqual(homeRows(home: h), [.tailscale(subnets: h.subnets, domain: nil)])
        h.tsSuffixConfirmed = true
        XCTAssertEqual(homeRows(home: h), [tail])
        h.tailscale = false
        XCTAssertTrue(homeRows(home: h).isEmpty)
    }

    func testTailscaleStatesAreNamedOnce() {
        XCTAssertNil(TailscaleStatus(nil))
        XCTAssertEqual(TailscaleStatus("Running"), .connected)
        XCTAssertEqual(TailscaleStatus("NeedsLogin"), .signInNeeded)
        XCTAssertEqual(TailscaleStatus("NeedsMachineAuth"), .awaitingApproval)
        XCTAssertEqual(TailscaleStatus("Starting"), .starting)
        XCTAssertEqual(TailscaleStatus("NoState"), .starting)
        XCTAssertEqual(TailscaleStatus("Stopped"), .stopped)
        XCTAssertEqual(TailscaleStatus("InUseOtherUser"), .unknown)
    }

    func testBoundedWaitReturnsWhenTheWorkFinishes() async {
        let start = ContinuousClock.now
        let finished = await bounded(5) { try? await Task.sleep(for: .milliseconds(20)) }
        XCTAssertTrue(finished)
        XCTAssertLessThan(ContinuousClock.now - start, .seconds(2))
    }

    func testBoundedWaitGivesUpAtItsDeadline() async {
        let gate = AsyncStream<Void>.makeStream()
        let start = ContinuousClock.now
        // Work that never finishes on its own: held behind a gate opened only after the wait.
        let finished = await bounded(0.2) { for await _ in gate.stream { return } }
        XCTAssertFalse(finished)
        XCTAssertLessThan(ContinuousClock.now - start, .seconds(2))
        gate.continuation.yield()
        gate.continuation.finish()
    }
}
