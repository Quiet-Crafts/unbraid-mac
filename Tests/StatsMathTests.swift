import XCTest
import SQLite3

final class StatsMathTests: XCTestCase {
    func testStatsAttributionPicksTheLongestDNSRuleAheadOfAWebsite() {
        let sites = ["lab.example", "nas.lab.example", "outside.example"]
        let endings = ["example", "lab.example"]
        XCTAssertEqual(SiteMatch.attribution("NAS.LAB.EXAMPLE.", sites: sites, ruleEndings: endings),
                       .dnsRule(ending: "lab.example"))
        XCTAssertEqual(SiteMatch.attribution("lab.example", sites: [], ruleEndings: endings.reversed()),
                       .dnsRule(ending: "lab.example"))
        XCTAssertEqual(SiteMatch.attribution("outside.example", sites: sites, ruleEndings: endings),
                       .dnsRule(ending: "example"))
        XCTAssertEqual(SiteMatch.attribution("nas.lab.example", sites: sites, ruleEndings: []),
                       .website("nas.lab.example"))
        XCTAssertNil(SiteMatch.attribution("notexample", sites: sites, ruleEndings: endings))
        XCTAssertNil(SiteMatch.attribution("", sites: sites, ruleEndings: endings))
    }

    func testStatsAttributionFallsBackToWebsiteWhenDNSRulesDoNotMatch() {
        XCTAssertEqual(SiteMatch.attribution("www.example.org", sites: ["example.org"], ruleEndings: ["other.example"]),
                       .website("example.org"))
    }

    func testHistoricalViaMarksRequireAnExactCurrentOrRunningCarrier() {
        let entry = Route(id: "entry", loc: .init(countryCode: "NL"))
        let exit = Route(id: "exit", loc: .init(countryCode: "SE"), via: entry.id)
        let running = Setup(routes: [entry, exit], defaultRoute: exit.id)
        var edited = running
        edited.routes[0].loc.countryCode = "DE"

        let oldCarrier = StatsMath.idOf(exit, setup: running)
        let newCarrier = StatsMath.idOf(exit, setup: edited)
        XCTAssertNotEqual(oldCarrier, newCarrier)
        let label = StoredExit(id: oldCarrier, code: "SE", name: "Previously saved", hue: 2, via: "Via provider label")
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let day = StatsMath.dayOf(Int64(now.timeIntervalSince1970 * 1000), tz: utc)
        let original = Traffic(up: 17, down: 23)
        let source = StatsSource(exits: { [oldCarrier: label] }, perDay: { _, _ in [day: [oldCarrier: original]] },
                                 perHour: { _ in [:] }, apps: { _, _ in [] }, peaks: { _, _ in [] }, tests: { [] }, spans: { _, _ in [] })
        let applied = StatsMath.view(.week, now: now, tz: utc, setup: edited, running: running, source: source)
        let changed = StatsMath.view(.week, now: now, tz: utc, setup: edited, running: edited, source: source)
        let removed = StatsMath.view(.week, now: now, tz: utc, setup: Setup(), source: source)
        var recreated = edited
        recreated.routes[1].via = nil
        recreated.routes[1].viaNative = true
        let separate = StatsMath.view(.week, now: now, tz: utc, setup: recreated, source: source)
        XCTAssertEqual(applied.exits[oldCarrier]?.viaMark, true)
        XCTAssertEqual(applied.exits[newCarrier]?.viaMark, true)
        for v in [changed, removed, separate] {
            XCTAssertEqual(v.exits[oldCarrier]?.viaMark, false)
            XCTAssertEqual(v.exits[oldCarrier]?.name, label.name)
            XCTAssertEqual(v.exits[oldCarrier]?.via, label.via)
            XCTAssertEqual(v.byExit, applied.byExit)
        }
        XCTAssertEqual(applied.byExit, [ExitBytes(exit: oldCarrier, bytes: original)])
        XCTAssertEqual(separate.exits[StatsMath.idOf(recreated.routes[1], setup: recreated)]?.viaMark, false)
    }


    func testBestDownloadIgnoresGroupedResults() {
        let single = TestResult(at: 1, exit: "nl", via: "", server: "server", ip: "", down: 10, up: 0, idle: 0)
        let total = TestResult(at: 2, exit: "all", via: "", server: "", ip: "", down: 100, up: 0, idle: 0, grp: 2, n: 2)
        let leg = TestResult(at: 3, exit: "de", via: "", server: "server", ip: "", down: 50, up: 0, idle: 0, grp: 2, n: 2)
        XCTAssertEqual(StatsMath.bestSingleTest([total, leg, single]), single)
        XCTAssertNil(StatsMath.bestSingleTest([total, leg]))
    }
    private let ams = TimeZone(identifier: "Europe/Amsterdam")!
    private let utc = TimeZone(identifier: "UTC")!
    private let la = TimeZone(identifier: "America/Los_Angeles")!

    /// Milliseconds of a UTC moment.
    private func ms(_ y: Int, _ mo: Int, _ d: Int, _ h: Int = 0, _ mi: Int = 0) -> Int64 {
        (StatsMath.epochDay(y, mo, d) * 86_400 + Int64(h * 3600 + mi * 60)) * 1000
    }

    // MARK: Calendar

    func testDayAndHourFollowTheLocalClock() {
        // 22:30 UTC on 30 June is 00:30 on 1 July in Amsterdam (summer time) and 15:30 on 30 June in Los Angeles.
        let t = ms(2026, 6, 30, 22, 30)
        XCTAssertEqual(StatsMath.dayOf(t, tz: utc), StatsMath.epochDay(2026, 6, 30))
        XCTAssertEqual(StatsMath.dayOf(t, tz: ams), StatsMath.epochDay(2026, 7, 1))
        XCTAssertEqual(StatsMath.dayOf(t, tz: la), StatsMath.epochDay(2026, 6, 30))
        XCTAssertEqual(StatsMath.hourOf(t, tz: ams) % 24, 0)
        XCTAssertEqual(StatsMath.hourOf(t, tz: la) % 24, 15)
        // Winter time is one hour behind summer time.
        XCTAssertEqual(StatsMath.hourOf(ms(2026, 1, 15, 12), tz: ams) % 24, 13)
    }

    func testCivilDatesRoundTrip() {
        XCTAssertEqual(StatsMath.civil(0).y, 1970)
        XCTAssertEqual(StatsMath.civil(0).m, 1)
        XCTAssertEqual(StatsMath.civil(0).d, 1)
        for d in stride(from: Int64(-800), through: 30_000, by: 37) {
            let c = StatsMath.civil(d)
            XCTAssertEqual(StatsMath.epochDay(c.y, c.m, c.d), d)
        }
        let leap = StatsMath.civil(StatsMath.epochDay(2024, 2, 29))
        XCTAssertEqual([leap.y, leap.m, leap.d], [2024, 2, 29])
        XCTAssertEqual([2024, 2026].map { StatsMath.monthLength($0, 2) }, [29, 28])
        XCTAssertEqual(StatsMath.monthLength(2026, 12), 31)
        XCTAssertEqual(StatsMath.monthLength(2026, 4), 30)
    }

    func testWeeksStartOnMonday() {
        XCTAssertEqual(StatsMath.weekday(0), 3) // 1 January 1970 was a Thursday
        XCTAssertEqual(StatsMath.weekday(StatsMath.epochDay(2026, 10, 20)), 1) // Tuesday
        XCTAssertEqual(StatsMath.weekday(StatsMath.epochDay(2026, 10, 25)), 6) // Sunday
        XCTAssertEqual(StatsMath.weekday(StatsMath.epochDay(1969, 12, 29)), 0) // Monday before the epoch
    }

    func testPeriodRanges() {
        let today = StatsMath.epochDay(2026, 10, 20)
        XCTAssertTrue(Period.day.range(today: today) == (today, today))
        XCTAssertTrue(Period.week.range(today: today) == (StatsMath.epochDay(2026, 10, 19), StatsMath.epochDay(2026, 10, 25)))
        XCTAssertTrue(Period.month.range(today: today) == (StatsMath.epochDay(2026, 10, 1), StatsMath.epochDay(2026, 10, 31)))
        XCTAssertTrue(Period.month.range(today: StatsMath.epochDay(2024, 2, 10)) == (StatsMath.epochDay(2024, 2, 1), StatsMath.epochDay(2024, 2, 29)))
        // A Monday is its own week's first day, a Sunday its last.
        XCTAssertEqual(Period.week.range(today: StatsMath.epochDay(2026, 10, 19)).from, StatsMath.epochDay(2026, 10, 19))
        XCTAssertEqual(Period.week.range(today: StatsMath.epochDay(2026, 10, 25)).to, StatsMath.epochDay(2026, 10, 25))
        XCTAssertEqual(Period.allCases.map(\.label), ["Day", "Week", "Month"])
    }

    func testDaysOnDaylightSavingNightsAreNot24Hours() {
        let spring = StatsMath.epochDay(2026, 3, 29), autumn = StatsMath.epochDay(2026, 10, 25)
        func hours(_ d: Int64) -> Int64 { (StatsMath.dayStartMs(d + 1, tz: ams) - StatsMath.dayStartMs(d, tz: ams)) / StatsMath.hour }
        XCTAssertEqual(hours(spring), 23)
        XCTAssertEqual(hours(autumn), 25)
        XCTAssertEqual(hours(spring - 1), 24)
        XCTAssertEqual(StatsMath.dayStartMs(StatsMath.epochDay(2026, 7, 1), tz: ams), ms(2026, 6, 30, 22))
    }

    // MARK: Formatting

    func testByteFormatting() {
        XCTAssertTrue(StatsMath.bytes(1_234_000_000) == ("1.2", "GB"))
        XCTAssertTrue(StatsMath.bytes(1_000_000_000) == ("1.0", "GB"))
        XCTAssertTrue(StatsMath.bytes(340_400_000) == ("340", "MB"))
        XCTAssertTrue(StatsMath.bytes(2_500_000) == ("3", "MB")) // halves round up, as the Android app's
        XCTAssertTrue(StatsMath.bytes(12_345) == ("12", "kB"))
        XCTAssertTrue(StatsMath.bytes(0) == ("0", "kB"))
        XCTAssertEqual(StatsMath.bytesText(5_000_000_000), "5.0 GB")
    }

    func testSpeedFormatting() {
        XCTAssertTrue(StatsMath.rate(48_300_000) == ("48.3", "Mbps"))
        XCTAssertTrue(StatsMath.rate(140_000_000) == ("140", "Mbps"))
        XCTAssertTrue(StatsMath.rate(1_000_000) == ("1.0", "Mbps"))
        XCTAssertTrue(StatsMath.rate(640_000) == ("640", "kbps"))
        XCTAssertTrue(StatsMath.rate(100) == ("0.1", "kbps")) // small transfers don't read as zero
        XCTAssertTrue(StatsMath.rate(99) == ("0", "kbps"))
        XCTAssertEqual(StatsMath.mbps(99_950_000), "100.0")
        XCTAssertEqual(StatsMath.mbps(100_000_000), "100")
    }

    /// Shared/Units (screens and widgets): every figure as it was, except one that would round to 1000 (or 100.0
    /// Mbps), which moves up. Run under more than one locale: the decimal mark is a point whatever the region.
    func testSharedUnitsFormatting() {
        let bytes: [(Int64, String)] = [
            (0, "0 kB"), (499, "0 kB"), (12_345, "12 kB"), (999_499, "999 kB"), (999_500, "1 MB"), (999_999, "1 MB"),
            (1_000_000, "1 MB"), (2_500_000, "3 MB"), (340_400_000, "340 MB"), (999_499_999, "999 MB"),
            (999_500_000, "1.0 GB"), (999_999_999, "1.0 GB"), (1_000_000_000, "1.0 GB"), (1_234_000_000, "1.2 GB"),
            (5_000_000_000, "5.0 GB"),
        ]
        for (b, text) in bytes { XCTAssertEqual(Units.bytes(b), text, "\(b) bytes") }
        let rates: [(Double, String)] = [
            (0, "0 kbps"), (99, "0 kbps"), (100, "0 kbps"), (640_000, "640 kbps"), (999_499, "999 kbps"),
            (999_500, "1.0 Mbps"), (999_999, "1.0 Mbps"), (1_000_000, "1.0 Mbps"), (48_300_000, "48.3 Mbps"),
            (99_940_000, "99.9 Mbps"), (99_950_000, "100 Mbps"), (99_990_000, "100 Mbps"), (100_000_000, "100 Mbps"),
            (140_700_000, "140 Mbps"), (2_500_000_000, "2500 Mbps"),
        ]
        for (bps, text) in rates { XCTAssertEqual(Units.rate(bps), text, "\(bps) bps") }
        XCTAssertEqual(Units.mbps(98_300_000), "98.3")
        XCTAssertEqual(Units.mbps(99_990_000), "100")
    }

    func testDurations() {
        XCTAssertEqual(StatsMath.hm(45 * 60_000), "45 m")
        XCTAssertEqual(StatsMath.hm(200 * 60_000), "3 h 20 m")
        XCTAssertEqual(StatsMath.hm(59_999), "0 m")
        XCTAssertEqual(StatsMath.hmParts(200 * 60_000).map { $0.0 + $0.1 }, ["3h", "20m"])
        XCTAssertEqual(StatsMath.hmParts(5 * 60_000).map { $0.0 + $0.1 }, ["5m"])
    }

    func testRangeLabels() {
        let en = Locale(identifier: "en_US")
        let today = StatsMath.epochDay(2026, 10, 20)
        XCTAssertEqual(StatsMath.rangeLabel(.day, today: today, tz: utc, locale: en), "TODAY · 20 OCT")
        XCTAssertEqual(StatsMath.rangeLabel(.week, today: today, tz: utc, locale: en), "19–25 OCT")
        XCTAssertEqual(StatsMath.rangeLabel(.month, today: today, tz: utc, locale: en), "1–31 OCT")
        // A week across two months names both; across a year too.
        XCTAssertEqual(StatsMath.rangeLabel(.week, today: StatsMath.epochDay(2026, 10, 29), tz: utc, locale: en), "26 OCT – 1 NOV")
        XCTAssertEqual(StatsMath.rangeLabel(.week, today: StatsMath.epochDay(2026, 12, 30), tz: utc, locale: en), "28 DEC – 3 JAN")
        XCTAssertEqual(StatsMath.dayNames(en), ["M", "T", "W", "T", "F", "S", "S"])
    }

    // MARK: Attribution

    func testExitFollowsTheTunnelTagAndTheAppsRoute() {
        var s = Setup()
        s.routes = [Route(id: "nl"), Route(id: "se"), Route(id: "ts1", tsExit: "100.64.0.9")]
        s.defaultRoute = "nl"
        s.apps = ["com.foo": "se"]
        // Two routes sharing one tunnel: the app's own route says which.
        let tags = ["nl": "r-shared", "se": "r-shared", "ts1": "home-ts"]
        XCTAssertEqual(StatsMath.exitOf(tag: "r-shared", app: "com.foo", setup: s, tags: tags), "se")
        XCTAssertEqual(StatsMath.exitOf(tag: "r-shared", app: "com.other", setup: s, tags: tags), "nl")
        s.apps["com.bar"] = "ts1"
        XCTAssertEqual(StatsMath.exitOf(tag: "r-shared", app: "com.bar", setup: s, tags: tags), "nl") // not among the candidates
        XCTAssertEqual(StatsMath.exitOf(tag: "home-ts", app: "com.bar", setup: s, tags: tags), "ts1")
        XCTAssertEqual(StatsMath.exitOf(tag: "home-ts", app: "x", setup: s, tags: tags), "home") // another route's app reaching Tailscale
        XCTAssertEqual(StatsMath.exitOf(tag: "home-ts", app: "x", setup: s, tags: [:]), "home")
        XCTAssertEqual(StatsMath.exitOf(tag: "home-wg", app: "x", setup: s, tags: tags), "home")
        XCTAssertEqual(StatsMath.exitOf(tag: "direct", app: "x", setup: s, tags: tags), DIRECT)
        XCTAssertEqual(StatsMath.exitOf(tag: nil, app: "x", setup: s, tags: tags), DIRECT)
        XCTAssertEqual(StatsMath.exitOf(tag: "r-gone", app: "x", setup: s, tags: tags), "gone") // a route removed since
    }

    func testHomeAddressTrafficStaysHomeDuringATailscaleNodeTest() throws {
        var s = Setup()
        s.routes = [Route(id: "ts", tsExit: "100.64.0.1")]
        s.defaultRoute = "ts"
        let tags = ["ts": Compiler.tsTag]
        let node = StatsMath.tsNode + "100.64.0.9"
        XCTAssertEqual(StatsMath.exitOf(tag: Compiler.tsTag, app: "com.a", setup: s, tags: tags, byAddress: true, tested: node), StatsMath.home)
        // Older connections without the field behave as before.
        let old = Data(#"{"up":1,"down":2,"path":"/x","chain":["home-ts"],"inbound":"tun","createdAt":3,"closedAt":0}"#.utf8)
        let decoded = try JSONDecoder().decode(EngineWire.Connection.self, from: old)
        XCTAssertNil(decoded.byAddress)
        var addressed = decoded
        addressed.byAddress = true
        XCTAssertEqual(try JSONDecoder().decode(EngineWire.Connection.self, from: JSONEncoder().encode(addressed)).byAddress, true)
    }

    func testOrdinaryTrafficCountsToATestedTailscaleNode() {
        let tag = Compiler.tsTag
        let node = StatsMath.tsNode + "100.64.0.9"
        XCTAssertEqual(StatsMath.nodeExitOn(tag, testExit: node), node)
        XCTAssertNil(StatsMath.nodeExitOn("home-wg", testExit: node))
        XCTAssertNil(StatsMath.nodeExitOn("r-shared", testExit: node))
        XCTAssertNil(StatsMath.nodeExitOn(tag, testExit: "it")) // a route test doesn't move Tailscale's tunnel
        XCTAssertNil(StatsMath.nodeExitOn(tag, testExit: nil))
        var s = Setup()
        s.routes = [Route(id: "ts", tsExit: "100.64.0.1")]
        s.defaultRoute = "ts"
        let tags = ["ts": tag]
        // Home addresses and a rule's names stay home; ordinary traffic on the moved tunnel counts to the tested node.
        XCTAssertEqual(StatsMath.exitOf(tag: tag, app: "com.a", setup: s, tags: tags, byAddress: true,
                                        tested: StatsMath.nodeExitOn(tag, testExit: node)), StatsMath.home)
        XCTAssertEqual(StatsMath.exitOf(tag: tag, app: "com.a", setup: s, tags: tags, ruled: true,
                                        tested: StatsMath.nodeExitOn(tag, testExit: node)), StatsMath.home)
        XCTAssertEqual(StatsMath.exitOf(tag: tag, app: "com.a", setup: s, tags: tags,
                                        tested: StatsMath.nodeExitOn(tag, testExit: node)), node)
    }

    func testProxyTrafficIsCountedOnceUnderItsRouteAndTwoProxiesStayApart() throws {
        func proxy(_ id: String) -> Route { Route(id: id, socks5: Socks5Profile(name: id, host: "203.0.113.20", port: 1080, username: "me", item: UUID().uuidString)) }
        var s = Setup(); s.routes = [proxy("p1"), proxy("p2")]; s.defaultRoute = "p1"; s.apps = ["com.two": "p2"]
        var links: [String: Link] = [:]
        for r in s.routes { links[r.id] = LinkPicker.imported(r) }
        let tags = try Compiler.shared(s, links)
        XCTAssertNotEqual(tags["p1"], tags["p2"])
        XCTAssertEqual(StatsMath.exitOf(tag: tags["p1"], app: "com.one", setup: s, tags: tags), "p1")
        XCTAssertEqual(StatsMath.exitOf(tag: tags["p2"], app: "com.two", setup: s, tags: tags), "p2")
        // The engine reports the app's connection once, by the proxy's tag; a replay of it adds nothing.
        var ledger = Ledger()
        let ev = Ledger.Ev(kind: .new, id: "c1", total: Traffic(up: 10, down: 90), delta: Traffic(), path: "/Applications/Two.app", tag: tags["p2"], closed: true, created: 1, own: false)
        let open = { (e: Ledger.Ev) in Ledger.Conn(app: "com.two", exit: "p2", server: nil) }
        XCTAssertEqual(ledger.apply([ev], reset: false, open: open).counted.map { $0.up + $0.down }, [100])
        XCTAssertTrue(ledger.apply([ev], reset: true, open: open).counted.isEmpty)
    }

    func testTheKillSwitchTextSaysHowAProxyDiffersOnlyWhenOneExists() {
        var s = Setup()
        XCTAssertEqual(s.proxyKillNote, "")
        s.routes = [Route(id: "p", socks5: Socks5Profile(name: "p", host: "203.0.113.20", port: 1080, item: UUID().uuidString))]
        XCTAssertTrue(s.proxyKillNote.contains("If a proxy stops responding, unbraid blocks connections from apps routed through it."))
    }

    func testProcessesBelongToTheAppWhoseBundleHoldsThem() {
        let bundles = [("/Applications/Safari.app", "com.apple.Safari"),
                       ("/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app", "com.apple.Safari"),
                       ("/Applications/Foo.app", "com.foo"), ("/Applications/Foo.app/Contents/Frameworks/Bar.app", "com.foo.bar")]
        let tools: Set = ["/usr/local/bin/mytool"]
        func key(_ p: String) -> String? { StatsMath.appKey(path: p, bundles: bundles.map { (prefix: $0.0, id: $0.1) }, tools: tools) }
        XCTAssertEqual(key("/Applications/Foo.app/Contents/MacOS/Foo"), "com.foo")
        XCTAssertEqual(key("/Applications/Foo.app/Contents/Frameworks/Bar.app/Contents/MacOS/Bar"), "com.foo.bar") // longest match
        XCTAssertEqual(key("/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/Safari"), "com.apple.Safari")
        XCTAssertEqual(key("/Applications/Foo.application/x"), nil) // a prefix of the name is not a parent folder
        XCTAssertEqual(key("/usr/local/bin/mytool"), "/usr/local/bin/mytool")
        XCTAssertNil(key("/usr/bin/curl"))
        XCTAssertNil(key(""))
        XCTAssertEqual(StatsMath.outerApp("/Users/me/Downloads/Baz.app/Contents/Helpers/H.app/Contents/MacOS/H"), "/Users/me/Downloads/Baz.app")
        XCTAssertEqual(StatsMath.outerApp("/Applications/Baz.app"), "/Applications/Baz.app")
        XCTAssertNil(StatsMath.outerApp("/usr/bin/curl"))
    }

    // MARK: Sums

    func testSumsRollUpPerHourDayAppAndExit() {
        let t = ms(2026, 10, 20, 10, 15)
        var p = Pending()
        p.add(now: t, app: "a", exit: "nl", server: "nl#1", up: 10, down: 100, tz: utc)
        p.add(now: t + 60_000, app: "a", exit: "nl", server: "nl#1", up: 5, down: 50, tz: utc)
        p.add(now: t + 120_000, app: "b", exit: "nl", server: nil, up: 1, down: 2, tz: utc)
        p.add(now: t + 3_600_000, app: "a", exit: "se", server: "se#4", up: 7, down: 0, tz: utc)
        p.add(now: t, app: "a", exit: "nl", server: "x", up: 0, down: 0, tz: utc) // nothing moved: nothing kept
        p.add(now: t, app: "a", exit: "nl", server: "x", up: -3, down: -1, tz: utc)
        let day = StatsMath.dayOf(t, tz: utc), hour = StatsMath.hourOf(t, tz: utc)
        XCTAssertEqual(p.hourly[Pending.HourKey(h: hour, exit: "nl")], Pending.Sum(up: 16, down: 152))
        XCTAssertEqual(p.hourly[Pending.HourKey(h: hour + 1, exit: "se")], Pending.Sum(up: 7, down: 0))
        XCTAssertEqual(p.daily[Pending.DayKey(d: day, app: "a", exit: "nl")], Pending.Sum(up: 15, down: 150))
        XCTAssertEqual(p.daily[Pending.DayKey(d: day, app: "b", exit: "nl")], Pending.Sum(up: 1, down: 2))
        XCTAssertEqual(p.servers[Pending.ServerKey(d: day, exit: "nl", name: "nl#1")], 165)
        XCTAssertEqual(p.servers[Pending.ServerKey(d: day, exit: "se", name: "se#4")], 7)
        XCTAssertEqual(p.servers.count, 2)
        XCTAssertEqual(p.exits, ["nl", "se"])
        p.clear()
        XCTAssertTrue(p.isEmpty)
    }

    // MARK: Exit labels

    func testAnExitKeepsTheLabelCapturedWhenItsTrafficWasCounted() throws {
        let old = Route(id: "r1", loc: Location(countryId: 153, countryCode: "NL", country: "Netherlands"), hue: 2)
        var renamed = old
        renamed.loc.country = "Holland"
        let with = Setup(routes: [old], defaultRoute: "r1"), without = Setup(routes: [], defaultRoute: DIRECT)
        let id = StatsMath.idOf(old)
        // Counted while the route existed; removed from both setups before the flush: the captured label stands.
        let captured = try XCTUnwrap(StatsMath.capturedLabel(id, setup: with, tsNames: [:]))
        XCTAssertEqual(captured.name, "Netherlands")
        XCTAssertEqual(captured.hue, 2)
        XCTAssertEqual(StatsMath.exitLabel(id, setup: without, running: without, tsNames: [:], captured: captured), captured)
        // A rename in the edited setup wins over the running setup's old name.
        let newer = Setup(routes: [renamed], defaultRoute: "r1")
        XCTAssertEqual(StatsMath.exitLabel(id, setup: newer, running: with, tsNames: [:], captured: captured)?.name, "Holland")
        // Renamed, then removed while the old name still runs: the rename captured before is written...
        let capturedRename = try XCTUnwrap(StatsMath.capturedLabel(id, setup: newer, tsNames: [:]))
        XCTAssertEqual(StatsMath.exitLabel(id, setup: without, running: with, tsNames: [:], captured: capturedRename)?.name, "Holland")
        // ...and the next flush captures nothing (the route isn't in the edited setup) and keeps the stored rename.
        XCTAssertNil(StatsMath.capturedLabel(id, setup: without, tsNames: [:]))
        XCTAssertEqual(StatsMath.exitLabel(id, setup: without, running: with, tsNames: [:], captured: nil, stored: capturedRename)?.name, "Holland")
        // Nothing captured or stored: the running setup, then nothing.
        XCTAssertEqual(StatsMath.exitLabel(id, setup: without, running: with, tsNames: [:], captured: nil)?.name, "Netherlands")
        XCTAssertNil(StatsMath.exitLabel(id, setup: without, running: without, tsNames: [:], captured: nil))
        XCTAssertNil(StatsMath.exitLabel(DIRECT, setup: with, running: with, tsNames: [:], captured: nil))
        XCTAssertNil(StatsMath.capturedLabel(DIRECT, setup: with, tsNames: [:]))
    }

    func testTailscaleNodesKeepTheirNameAfterLeavingTheList() throws {
        let s = Setup(routes: [], defaultRoute: DIRECT)
        let id = StatsMath.tsNode + "100.64.0.7"
        let named = try XCTUnwrap(StatsMath.capturedLabel(id, setup: s, tsNames: [id: "homeserver"]))
        XCTAssertEqual(named.name, "homeserver")
        XCTAssertEqual(StatsMath.exitLabel(id, setup: s, running: s, tsNames: [:], captured: named)?.name, "homeserver")
        XCTAssertEqual(StatsMath.exitLabel(id, setup: s, running: s, tsNames: [:], captured: nil)?.name, "100.64.0.7")
        XCTAssertEqual(StatsMath.exitLabel(StatsMath.home, setup: s, running: s, tsNames: [:], captured: nil)?.name, "Home network")
    }

    func testTheHomeNetworkLabelFollowsTheSetupOverAStoredOne() throws {
        var s = Setup(routes: [], defaultRoute: DIRECT)
        s.home.wg = try WgConf.parse(CompilerTests.fritz, name: "Home")
        let stored = StoredExit(id: StatsMath.home, code: "HM", name: "Home network", hue: 3, via: "Tailscale")
        // Switched from Tailscale to a WireGuard home: the stored "Tailscale" is not read back.
        XCTAssertEqual(StatsMath.capturedLabel(StatsMath.home, setup: s, tsNames: [:])?.via, "WireGuard")
        XCTAssertEqual(StatsMath.exitLabel(StatsMath.home, setup: s, running: s, tsNames: [:], captured: nil, stored: stored)?.via, "WireGuard")
        XCTAssertEqual(StatsMath.exitLabel(StatsMath.home, setup: s, running: s, tsNames: [:], captured: stored, stored: stored)?.via, "WireGuard")
        // And back, and both.
        let wireGuard = StoredExit(id: StatsMath.home, code: "HM", name: "Home network", hue: 3, via: "WireGuard")
        var ts = Setup(routes: [], defaultRoute: DIRECT)
        ts.home.tailscale = true
        XCTAssertEqual(StatsMath.exitLabel(StatsMath.home, setup: ts, running: ts, tsNames: [:], captured: nil, stored: wireGuard)?.via, "Tailscale")
        ts.home.wg = s.home.wg
        XCTAssertEqual(StatsMath.exitLabel(StatsMath.home, setup: ts, running: ts, tsNames: [:], captured: nil, stored: wireGuard)?.via, "Tailscale & WireGuard")
        // Removed before its last traffic was written: the label it was counted under stands, then the stored one.
        let none = Setup(routes: [], defaultRoute: DIRECT)
        XCTAssertNil(StatsMath.capturedLabel(StatsMath.home, setup: none, tsNames: [:]))
        XCTAssertEqual(StatsMath.exitLabel(StatsMath.home, setup: none, running: none, tsNames: [:], captured: wireGuard, stored: stored)?.via, "WireGuard")
        XCTAssertEqual(StatsMath.exitLabel(StatsMath.home, setup: none, running: none, tsNames: [:], captured: nil, stored: wireGuard)?.via, "WireGuard")
        XCTAssertEqual(StatsMath.exitLabel(StatsMath.home, setup: none, running: none, tsNames: [:], captured: nil)?.name, "Home network")
        // A Tailscale exit node in use is not how home is reached: a WireGuard home stays WireGuard...
        var wgExit = s
        wgExit.routes.append(Route(id: "ts", tsExit: "homeserver", hue: 4)); wgExit.defaultRoute = "ts"
        XCTAssertTrue(wgExit.tailscale)
        XCTAssertEqual(StatsMath.capturedLabel(StatsMath.home, setup: wgExit, tsNames: [:])?.via, "WireGuard")
        XCTAssertEqual(StatsMath.exitLabel(StatsMath.home, setup: wgExit, running: wgExit, tsNames: [:], captured: nil, stored: stored)?.via, "WireGuard")
        // ...and a removed home keeps its last label while the exit node stays in use.
        var exitOnly = none
        exitOnly.routes = wgExit.routes; exitOnly.defaultRoute = "ts"
        XCTAssertTrue(exitOnly.tailscale)
        XCTAssertNil(StatsMath.capturedLabel(StatsMath.home, setup: exitOnly, tsNames: [:]))
        XCTAssertEqual(StatsMath.exitLabel(StatsMath.home, setup: exitOnly, running: exitOnly, tsNames: [:], captured: wireGuard, stored: stored)?.via, "WireGuard")
        XCTAssertEqual(StatsMath.exitLabel(StatsMath.home, setup: exitOnly, running: exitOnly, tsNames: [:], captured: nil, stored: wireGuard)?.via, "WireGuard")
    }

    func testPendingNamesEveryExitItWillWriteAndForgetsLabelsWhenCleared() {
        var p = Pending()
        p.add(now: 0, app: "a", exit: "r1", server: "s", up: 1, down: 1, tz: utc)
        p.labels["r1"] = StoredExit(id: "r1", code: "NL", name: "Netherlands", hue: 0, via: "NordVPN")
        XCTAssertEqual(p.exits, ["r1"])
        p.clear()
        XCTAssertTrue(p.labels.isEmpty)
        XCTAssertTrue(p.isEmpty)
    }

    // MARK: Reconciling events

    private func ev(_ kind: Ledger.Kind, _ id: String, total: (Int64, Int64)? = nil, delta: (Int64, Int64) = (0, 0), closed: Bool = false, created: Int64 = 0) -> Ledger.Ev {
        Ledger.Ev(kind: kind, id: id, total: total.map { Traffic(up: $0.0, down: $0.1) }, delta: Traffic(up: delta.0, down: delta.1),
                  path: "/Applications/Foo.app/x", tag: "r-nl", closed: closed, created: created, own: false)
    }
    private let open: (Ledger.Ev) -> Ledger.Conn = { _ in Ledger.Conn(app: "com.foo", exit: "nl", server: "nl#1") }
    private func sums(_ c: [Ledger.Counted]) -> [Int64] { [c.reduce(0) { $0 + $1.up }, c.reduce(0) { $0 + $1.down }] }

    func testAConnectionCountsOnceFromNewThroughUpdatesToClose() {
        var l = Ledger()
        var r = l.apply([ev(.new, "a", total: (100, 200))], reset: false, open: open)
        XCTAssertEqual(sums(r.counted), [100, 200])
        XCTAssertEqual(r.counted.first, Ledger.Counted(app: "com.foo", exit: "nl", server: "nl#1", up: 100, down: 200, kind: .new))
        XCTAssertFalse(r.batch)
        r = l.apply([ev(.update, "a", delta: (10, 20)), ev(.update, "a", delta: (1, 2))], reset: false, open: open)
        XCTAssertEqual(sums(r.counted), [11, 22])
        XCTAssertTrue(r.batch)
        r = l.apply([ev(.closed, "a", total: (150, 260), closed: true)], reset: false, open: open)
        XCTAssertEqual(sums(r.counted), [39, 38]) // 150 - 111 and 260 - 222: only what no update carried
        XCTAssertTrue(l.seen.isEmpty)
        XCTAssertTrue(l.done.contains("a"))
        r = l.apply([ev(.closed, "a", total: (150, 260), closed: true)], reset: false, open: open)
        XCTAssertTrue(r.counted.isEmpty) // a repeated close counts nothing
    }

    func testWhatWasOpenBeforeRecordingIsBaselinedNotCounted() {
        var l = Ledger()
        var r = l.apply([ev(.new, "old", total: (1000, 5000))], reset: true, open: open)
        XCTAssertTrue(r.counted.isEmpty)
        XCTAssertEqual(l.seen["old"]?.down, 5000)
        r = l.apply([ev(.update, "old", delta: (2, 3))], reset: false, open: open)
        XCTAssertEqual(sums(r.counted), [2, 3])
        r = l.apply([ev(.closed, "old", total: (1010, 5010), closed: true)], reset: false, open: open)
        XCTAssertEqual(sums(r.counted), [8, 7])
        // A replay that lists a closed, unknown connection counts none of it.
        r = l.apply([ev(.new, "gone", total: (9, 9), closed: true)], reset: true, open: open)
        XCTAssertTrue(r.counted.isEmpty)
        XCTAssertFalse(l.done.contains("gone"))
    }

    func testAReplayAddsOnlyWhatHappenedWhileNotListening() {
        var l = Ledger()
        _ = l.apply([ev(.new, "a", total: (100, 200))], reset: false, open: open)
        var r = l.apply([ev(.new, "a", total: (130, 260))], reset: true, open: open)
        XCTAssertEqual(sums(r.counted), [30, 60])
        XCTAssertEqual(l.seen["a"]?.up, 130)
        // A replay listing it closed finishes it; listing it again counts nothing.
        r = l.apply([ev(.new, "a", total: (140, 270), closed: true)], reset: true, open: open)
        XCTAssertEqual(sums(r.counted), [10, 10])
        XCTAssertNil(l.seen["a"])
        r = l.apply([ev(.new, "a", total: (140, 270), closed: true)], reset: true, open: open)
        XCTAssertTrue(r.counted.isEmpty)
    }

    func testAResubscriptionCountsConnectionsBornInTheGap() {
        var l = Ledger()
        l.countFrom = 5_000
        let r = l.apply([ev(.new, "gap", total: (10, 20), created: 6_000), ev(.new, "before", total: (7, 7), created: 4_000),
                         ev(.new, "gapClosed", total: (1, 2), closed: true, created: 5_000)], reset: true, open: open)
        XCTAssertEqual(r.counted.map(\.down), [20, 2])
        XCTAssertEqual(l.countFrom, .max) // the replay landed
    }

    func testAFullReplayDropsConnectionsTheEngineNoLongerHas() {
        var l = Ledger()
        _ = l.apply([ev(.new, "keep", total: (1, 1)), ev(.new, "lost", total: (1, 1))], reset: false, open: open)
        _ = l.apply([ev(.new, "keep", total: (2, 2))], reset: true, open: open)
        XCTAssertEqual(Set(l.seen.keys), ["keep"])
    }

    func testACloseWhoseNewWasDroppedStillCountsIfItBeganWhileListening() {
        var l = Ledger()
        l.startedAt = 10_000
        var r = l.apply([ev(.closed, "x", total: (40, 80), closed: true, created: 10_500)], reset: false, open: open)
        XCTAssertEqual(sums(r.counted), [40, 80])
        r = l.apply([ev(.closed, "y", total: (40, 80), closed: true, created: 9_000)], reset: false, open: open)
        XCTAssertTrue(r.counted.isEmpty) // began before we listened: its bytes were never ours
    }

    func testUpdatesForUnknownConnectionsAreIgnoredButMakeABatch() {
        var l = Ledger()
        let r = l.apply([ev(.update, "?", delta: (1, 1))], reset: false, open: open)
        XCTAssertTrue(r.counted.isEmpty)
        XCTAssertTrue(r.batch)
        XCTAssertTrue(l.apply([ev(.new, "n"), ev(.closed, "c")], reset: false, open: open).counted.isEmpty) // no totals, nothing to count
    }

    func testACloseWithoutTotalsRetiresAKnownConnection() {
        var l = Ledger()
        _ = l.apply([ev(.new, "peer", total: (100, 200))], reset: false, open: open)
        XCTAssertNotNil(l.seen["peer"])
        let r = l.apply([ev(.closed, "peer", closed: true)], reset: false, open: open)
        XCTAssertNil(l.seen["peer"])
        XCTAssertTrue(l.done.contains("peer"))
        XCTAssertTrue(r.counted.isEmpty)
        // The counted 200 stays the baseline: a later full close adds only the last 30, once.
        var later = l.apply([ev(.closed, "peer", total: (110, 230), closed: true)], reset: false, open: open)
        XCTAssertEqual(sums(later.counted), [10, 30])
        XCTAssertTrue(l.apply([ev(.closed, "peer", total: (110, 230), closed: true)], reset: false, open: open).counted.isEmpty)
        // A replay listing it closed is the same full close.
        var m = Ledger()
        _ = m.apply([ev(.new, "peer", total: (100, 200))], reset: false, open: open)
        _ = m.apply([ev(.closed, "peer", closed: true)], reset: false, open: open)
        later = m.apply([ev(.new, "peer", total: (110, 230), closed: true)], reset: true, open: open)
        XCTAssertEqual(sums(later.counted), [10, 30])
        XCTAssertTrue(m.apply([ev(.new, "peer", total: (110, 230), closed: true)], reset: true, open: open).counted.isEmpty)
    }

    func testReplayFromNeverStartsBeforeRecording() {
        let first = StatsMath.replayFrom(recordingStart: 10_000, lastHeard: 10_400, pending: .max)
        XCTAssertEqual(first, 10_000)
        XCTAssertEqual(StatsMath.replayFrom(recordingStart: 10_000, lastHeard: 15_000, pending: first), 10_000)
        XCTAssertEqual(StatsMath.replayFrom(recordingStart: 20_000, lastHeard: 20_100, pending: .max), 20_000)
        let gap = StatsMath.replayFrom(recordingStart: 10_000, lastHeard: 25_000, pending: .max)
        XCTAssertEqual(gap, 23_000)
        XCTAssertEqual(StatsMath.replayFrom(recordingStart: 10_000, lastHeard: 32_000, pending: gap), 23_000)
    }

    func testAFreshRecordingCountsDownloadsBeforeTheFirstSnapshot() {
        XCTAssertEqual(StatsMath.startCountFrom(recordingStart: 10_000, lastHeard: 10_500, pending: .max, resubscribe: false), 10_000)
        XCTAssertEqual(StatsMath.startCountFrom(recordingStart: 10_000, lastHeard: 10_500, pending: .max, resubscribe: true), 10_000)
        XCTAssertEqual(StatsMath.startCountFrom(recordingStart: 10_000, lastHeard: 25_000, pending: .max, resubscribe: true), 23_000)
        var l = Ledger()
        l.countFrom = StatsMath.startCountFrom(recordingStart: 10_000, lastHeard: 10_500, pending: .max, resubscribe: false)
        let r = l.apply([ev(.new, "dl", total: (100, 500), created: 10_400)], reset: true, open: open)
        XCTAssertEqual(sums(r.counted), [100, 500])
        // One already open before recording was turned on only counts what follows.
        var old = Ledger()
        old.countFrom = l.countFrom
        XCTAssertTrue(old.apply([ev(.new, "old", total: (100, 500), created: 9_000)], reset: true, open: open).counted.isEmpty)
        XCTAssertEqual(old.seen["old"]?.down, 500)
    }

    func testLiveTakesFreshOpeningBytesOnceAndSkipsBacklog() {
        func live(_ created: Int64, reset: Bool = false, exit: String = "route") -> Bool {
            Ledger.liveEvent(kind: .new, created: created, startedAt: 10_000, now: 10_500, reset: reset, exit: exit)
        }
        XCTAssertTrue(live(10_400))
        XCTAssertFalse(live(10_400, reset: true))
        XCTAssertTrue(live(10_400, exit: DIRECT))
        XCTAssertFalse(live(9_999))
        XCTAssertFalse(Ledger.liveEvent(kind: .new, created: 10_400, startedAt: 10_000, now: 11_401, reset: false, exit: "route"))
        XCTAssertTrue(Ledger.liveEvent(kind: .update, created: 0, startedAt: 10_000, now: 11_401, reset: false, exit: "route"))
        XCTAssertTrue(Ledger.liveEvent(kind: .closed, created: 10_400, startedAt: 10_000, now: 11_401, reset: false, exit: "route"))
    }

    func testLiveCountsDirectTraffic() {
        XCTAssertTrue(Ledger.liveEvent(kind: .new, created: 10_400, startedAt: 10_000, now: 10_500, reset: false, exit: DIRECT))
        XCTAssertTrue(Ledger.liveEvent(kind: .update, created: 0, startedAt: 10_000, now: 10_500, reset: false, exit: DIRECT))
        XCTAssertTrue(Ledger.liveEvent(kind: .closed, created: 10_400, startedAt: 10_000, now: 11_401, reset: false, exit: DIRECT))
    }

    func testTheClosedMemoryIsBounded() {
        var d = Ledger.Recent()
        for i in 0..<5000 { d.add("c\(i)") }
        XCTAssertEqual(d.count, 4096)
        XCTAssertFalse(d.contains("c0"))
        XCTAssertFalse(d.contains("c903"))
        XCTAssertTrue(d.contains("c904"))
        XCTAssertTrue(d.contains("c4999"))
        d.add("c4999")
        XCTAssertEqual(d.count, 4096)
        for i in 5000..<20_000 { d.add("c\(i)") }
        XCTAssertEqual(d.count, 4096)
        XCTAssertTrue(d.contains("c19999") && !d.contains("c15903") && d.contains("c15904"))
    }

    // MARK: The live window

    func testMenuRatesRequirePermissionAndFreshReadings() throws {
        let start = ContinuousClock.now
        let tick = start.advanced(by: .seconds(1))
        let reading = Live(downNow: 8_000_000, upNow: 1_000_000, sampledAt: tick)
        func rates(_ phase: Snapshot.Phase, consent: Bool = true, enabled: Bool = true,
                   since: ContinuousClock.Instant? = nil, now: ContinuousClock.Instant? = nil) -> MenuRates? {
            guard MenuRates.active(phase: phase, recording: consent, enabled: enabled) else { return nil }
            return MenuRates(reading, since: since ?? start, now: now ?? tick)
        }
        XCTAssertNil(rates(.off))
        XCTAssertNil(rates(.paused))
        XCTAssertNil(rates(.connecting))
        XCTAssertNil(rates(.on, consent: false))
        XCTAssertNil(rates(.on, enabled: false))
        XCTAssertNil(rates(.on, since: tick.advanced(by: .seconds(1))))
        XCTAssertNil(rates(.on, now: start))
        XCTAssertNil(rates(.on, now: tick.advanced(by: MenuRates.expiry)))
        XCTAssertNil(MenuRates(Live(), since: start, now: tick))
        XCTAssertNil(MenuRates(Live(downNow: -1, sampledAt: tick), since: start, now: tick))
        let current = try XCTUnwrap(rates(.on))
        XCTAssertEqual(current.down, "8.0 Mb/s")
        XCTAssertEqual(current.up, "1.0 Mb/s")
        XCTAssertEqual(current.accessible, "Download 8.0 megabits per second, upload 1.0 megabits per second")
        XCTAssertEqual(MenuRates.spoken("<1 kb/s"), "less than 1 kilobit per second")
        XCTAssertFalse(MenuRates.fits(available: 70))
        XCTAssertTrue(MenuRates.fits(available: 600))
    }

    /// The menu bar shows all traffic unbraid sees, Direct included (issue #3, "like Stats"); the Traffic view's totals
    /// and per-exit charts stay about the exits.
    func testMenuRatesCountAllTrafficDirectIncluded() throws {
        let start = ContinuousClock.now
        var known = LiveWindow()
        known.update(exit: "nl", up: 125_000, down: 0)
        let one = known.sample(prev: Live(), seconds: 1)
        XCTAssertEqual(MenuRates.text(one.upNow), "1.0 Mb/s")
        var window = LiveWindow()
        window.update(exit: "nl", up: 125_000, down: 1_000_000)
        window.update(exit: StatsMath.home, up: 250_000, down: 375_000)
        window.close(exit: "nl", up: 125_000, down: 125_000)
        window.update(exit: DIRECT, up: 9_000_000, down: 8_000_000)
        window.close(exit: DIRECT, up: 125_000, down: 125_000)
        var active = window.sample(prev: Live(), seconds: 1)
        active.sampledAt = .now
        let rates = try XCTUnwrap(MenuRates(active, since: start, now: .now))
        XCTAssertEqual(active.downNow, 12_000_000, "the exits' own total leaves Direct out")
        XCTAssertEqual(active.upNow, 4_000_000)
        XCTAssertEqual(rates.down, MenuRates.text(12_000_000 + 65_000_000))
        XCTAssertEqual(rates.up, MenuRates.text(4_000_000 + 73_000_000))
        var idle = window.sample(prev: active, seconds: 2)
        idle.sampledAt = .now
        let quiet = try XCTUnwrap(MenuRates(idle, since: start, now: .now))
        XCTAssertEqual(quiet.down, "0 kb/s")
        XCTAssertEqual(quiet.up, "0 kb/s")
    }

    func testMenuRateUnitsStayCompact() {
        for (rate, expected): (Int64, String) in [
            (0, "0 kb/s"), (1, "<1 kb/s"), (999, "<1 kb/s"), (1_000, "1 kb/s"), (240_000, "240 kb/s"), (999_500, "1.0 Mb/s"),
            (99_950_000, "100 Mb/s"), (999_500_000, "1.0 Gb/s"), (12_000_000_000, "12.0 Gb/s"),
            (Int64.max, "999+ Gb/s")
        ] { XCTAssertEqual(MenuRates.text(rate), expected) }
    }

    func testALiveSampleIsOneSecondOfDownloadAndUpload() {
        var w = LiveWindow()
        w.update(exit: "nl", up: 125_000, down: 1_000_000) // 1 MB down and 125 kB up in one second
        w.update(exit: "se", up: 0, down: 250_000)
        w.close(exit: "nl", up: 0, down: 125_000) // bytes reported at a close are drawn
        let l = w.sample(prev: Live(), seconds: 1)
        XCTAssertEqual(l.down["nl"]?.last, 9_000_000)
        XCTAssertEqual(l.down["nl"]?.count, 60)
        XCTAssertEqual(l.down["se"]?.last, 2_000_000)
        XCTAssertEqual(l.downNow, 11_000_000)
        XCTAssertEqual(l.upNow, 1_000_000)
    }

    func testDirectIsDrawnApartFromTheExits() throws {
        var w = LiveWindow()
        w.update(exit: "nl", up: 0, down: 125_000)
        w.update(exit: DIRECT, up: 50_000, down: 250_000)
        w.close(exit: DIRECT, up: 0, down: 125_000)
        var l = w.sample(prev: Live(), seconds: 1)
        XCTAssertEqual(l.direct.count, 60)
        XCTAssertEqual(l.direct.last, 3_000_000)
        // The headline, upload and per-exit series stay about the exits.
        XCTAssertNil(l.down[DIRECT])
        XCTAssertEqual(l.downNow, 1_000_000)
        XCTAssertEqual(l.upNow, 0)
        // It scrolls like an exit's series, quiet seconds as zeros.
        l = w.sample(prev: l, seconds: 2)
        let d = l.direct
        XCTAssertEqual(d.count, 60)
        XCTAssertEqual(Array(d.suffix(3)), [3_000_000, 0, 0])
    }

    func testAProgramOutsideAnyAppIsCountedUnderItsOwnPath() {
        let bundles = [(prefix: "/Applications/Safari.app", id: "com.apple.Safari")]
        let ids = ["/Applications/Other.app": "com.example.other"]
        let key = { (path: String, tools: Set<String>) in StatsMath.ownerKey(path: path, bundles: bundles, tools: tools, home: "/Users/me") { ids[$0] } }
        XCTAssertEqual(key("/Applications/Safari.app/Contents/MacOS/Safari", []), "com.apple.Safari")
        XCTAssertEqual(key("/Applications/Other.app/Contents/MacOS/Other", []), "com.example.other")
        XCTAssertEqual(key("/usr/bin/ssh", []), "/usr/bin/ssh")
        XCTAssertEqual(key("/usr/bin/ssh", ["/usr/bin/ssh"]), "/usr/bin/ssh") // the same key once added as a tool
        XCTAssertEqual(key("/Applications/Broken.app/Contents/MacOS/Broken", []), "/Applications/Broken.app/Contents/MacOS/Broken")
        XCTAssertEqual(key("", []), "?")
    }

    func testAToolRecordedWithAndWithoutTheTildeIsOneRowShownWithTheTilde() {
        let rows = [AppBytes(app: "~/bin/tool", exit: "r1", bytes: 5), AppBytes(app: "/Users/me/bin/tool", exit: "r1", bytes: 7),
                    AppBytes(app: "~/bin/tool", exit: DIRECT, bytes: 2), AppBytes(app: "com.example.app", exit: "r1", bytes: 1),
                    AppBytes(app: "/Users/me/other", exit: "r1", bytes: 3), AppBytes(app: "/Users/meagain/bin/tool", exit: "r1", bytes: 4)]
        let merged = StatsMath.sameTools(rows, home: "/Users/me")
        XCTAssertEqual(Set(merged), [AppBytes(app: "~/bin/tool", exit: "r1", bytes: 12), AppBytes(app: "~/bin/tool", exit: DIRECT, bytes: 2),
                                     AppBytes(app: "com.example.app", exit: "r1", bytes: 1), AppBytes(app: "~/other", exit: "r1", bytes: 3),
                                     AppBytes(app: "/Users/meagain/bin/tool", exit: "r1", bytes: 4)]) // not another folder that starts alike
        // A routed tool keeps the path routing knows it by, and still takes its "~" history.
        let routed = StatsMath.sameTools(rows, home: "/Users/me", routed: ["/Users/me/bin/tool"])
        XCTAssertTrue(routed.contains(AppBytes(app: "/Users/me/bin/tool", exit: "r1", bytes: 12)))
        XCTAssertEqual(StatsMath.sameTools(rows, home: "/").count, rows.count) // no home folder to write out
    }

    func testAToolReachedThroughALinkIsCountedUnderItsKeyAcrossVersions() {
        let tool = "/opt/homebrew/bin/curl"
        let patterns = [tool: [Compiler.pattern(forPath: tool),
                               Compiler.pattern(forPath: "/opt/homebrew/Cellar/curl/8.11.0/bin/curl").replacingOccurrences(of: "8\\.11\\.0", with: "[^/]+")]]
        let key = { (path: String) in StatsMath.ownerKey(path: path, bundles: [], tools: [tool], toolPatterns: patterns) { _ in nil } }
        XCTAssertEqual(key("/opt/homebrew/Cellar/curl/8.11.0/bin/curl"), tool)
        XCTAssertEqual(key("/opt/homebrew/Cellar/curl/8.12.1/bin/curl"), tool) // after `brew upgrade`
        XCTAssertEqual(key("/opt/homebrew/Cellar/wget/1.0/bin/wget"), "/opt/homebrew/Cellar/wget/1.0/bin/wget") // another tool stays apart
    }

    func testProgramsInTheHomeFolderAreKeptWithATildeAndTemporaryOnesTogether() {
        let key = { (path: String) in StatsMath.ownerKey(path: path, bundles: [], tools: [], home: "/Users/me") { _ in nil } }
        XCTAssertEqual(key("/Users/me/Projects/x/bin/tool"), "~/Projects/x/bin/tool")
        XCTAssertEqual(key("/Users/meagain/bin/tool"), "/Users/meagain/bin/tool") // another folder that starts alike
        XCTAssertEqual(key("/private/var/folders/ab/cd/T/go-build123/b001/exe/main"), StatsMath.otherPrograms)
        XCTAssertEqual(key("/Users/me/Library/Caches/Vendor/1.2/helper"), StatsMath.otherPrograms)
        XCTAssertEqual(key("/Users/me/.npm/_npx/abc/node_modules/.bin/x"), StatsMath.otherPrograms)
        XCTAssertEqual(key("/tmp/x"), StatsMath.otherPrograms)
        XCTAssertEqual(key("/opt/homebrew/bin/jq"), "/opt/homebrew/bin/jq")
        // A tool the user added keeps its own key, wherever it lives.
        XCTAssertEqual(StatsMath.ownerKey(path: "/tmp/t", bundles: [], tools: ["/tmp/t"], home: "/Users/me") { _ in nil }, "/tmp/t")
    }

    func testAClosingOnlyExitIsDrawn() {
        var w = LiveWindow()
        w.close(exit: "own", up: 10, down: 500_000)
        let l = w.sample(prev: Live(), seconds: 1)
        XCTAssertEqual(l.down["own"]?.last, 4_000_000)
    }

    func testTheSeriesScrollsAndQuietSecondsAreFilledIn() throws {
        var w = LiveWindow()
        w.update(exit: "nl", up: 0, down: 125_000)
        var l = w.sample(prev: Live(), seconds: 1)
        w.update(exit: "nl", up: 0, down: 375_000)
        l = w.sample(prev: l, seconds: 3) // three seconds passed: the bytes spread over them
        let s = try XCTUnwrap(l.down["nl"])
        XCTAssertEqual(s.count, 60)
        XCTAssertEqual(Array(s.suffix(4)), [1_000_000, 1_000_000, 1_000_000, 1_000_000])
        XCTAssertEqual(s[56], 1_000_000) // the first sample, shifted three places
        XCTAssertEqual(s[55], 0)
        // An exit that went quiet keeps scrolling with zeros.
        l = w.sample(prev: l, seconds: 1)
        XCTAssertEqual(l.down["nl"]?.last, 0)
        XCTAssertEqual(l.downNow, 0)
        // A gap over a minute clears the series.
        w.update(exit: "nl", up: 0, down: 125_000 * 100)
        l = w.sample(prev: l, seconds: 100)
        XCTAssertEqual(l.down["nl"]?.count, 60)
        XCTAssertEqual(Set(l.down["nl"] ?? []), [1_000_000])
    }

    // MARK: The read model

    func testRetiredSeriesExpireOnlyAfterTheLastNonzeroSample() {
        var window = LiveWindow()
        window.update(exit: "retired", up: 0, down: 10)
        window.update(exit: "active", up: 0, down: 10)
        var live = window.sample(prev: Live(), seconds: 1)
        live = window.sample(prev: live, seconds: 59, active: ["active"])
        XCTAssertNotNil(live.down["retired"])
        live = window.sample(prev: live, seconds: 1, active: ["active"])
        XCTAssertNil(live.down["retired"])
        XCTAssertEqual(live.down["active"], Array(repeating: 0, count: 60))
        window.update(exit: "upload", up: 10, down: 0)
        live = window.sample(prev: live, seconds: 1)
        XCTAssertNotNil(live.down["upload"])
        XCTAssertEqual(live.upNow, 80)
    }

    func testAWeekIsBuiltFromTheStoredRows() throws {
        var setup = Setup()
        setup.routes = [Route(id: "nl", loc: Location(countryCode: "NL", country: "Netherlands"), hue: 5), Route(id: "wg1", wg: WgPeer(
            name: "Fritz", privateKey: "", address: [], publicKey: "", endpoint: "", allowedIps: []))]
        let now = Date(timeIntervalSince1970: Double(ms(2026, 10, 20, 9, 30)) / 1000) // Tuesday, 11:30 in Amsterdam
        let monday = StatsMath.epochDay(2026, 10, 19), tuesday = monday + 1
        let at = { (d: Int64, h: Int) in StatsMath.dayStartMs(d, tz: self.ams) + Int64(h) * StatsMath.hour }
        let source = StatsSource(
            exits: { ["old": StoredExit(id: "old", code: "SE", name: "Sweden", hue: 2, via: "Mullvad"), "ts:1.2.3.4": StoredExit(id: "ts:1.2.3.4", code: "TS", name: "nas", hue: -1, via: "Tailscale")] },
            perDay: { from, to in
                XCTAssertEqual(from, monday); XCTAssertEqual(to, monday + 6)
                return [monday: ["nl": Traffic(up: 10, down: 90), "old": Traffic(up: 1, down: 1)], tuesday: ["nl": Traffic(up: 5, down: 15), "wg1": Traffic(up: 0, down: 40)]]
            },
            perHour: { _ in XCTFail("a week has no hours"); return [:] },
            apps: { _, _ in [AppBytes(app: "com.foo", exit: "nl", bytes: 120), AppBytes(app: "com.bar", exit: "wg1", bytes: 40)] },
            peaks: { _, _ in [(monday, "nl", Peak(down: 100, downAt: 1, up: 5, upAt: 2)), (tuesday, "nl", Peak(down: 80, downAt: 3, up: 9, upAt: 4)), (tuesday, "wg1", Peak(down: 7, downAt: 5, up: 0, upAt: 0))] },
            tests: { [
                TestResult(at: at(tuesday, 8), exit: "nl", via: "Nord", server: "nl1", ip: "1.1.1.1", down: 300, up: 100, idle: 12),
                TestResult(at: at(monday, 8), exit: "nl", via: "Nord", server: "nl1", ip: "1.1.1.1", down: 500, up: 90, idle: 11),
                TestResult(at: at(monday - 1, 23), exit: "nl", via: "Nord", server: "nl1", ip: "1.1.1.1", down: 9999, up: 1, idle: 1), // Sunday before: out
            ] },
            spans: { a, b in
                XCTAssertEqual(a, StatsMath.dayStartMs(StatsMath.epochDay(2026, 7, 27), tz: self.ams)) // 13 weeks, Monday first
                XCTAssertEqual(b, StatsMath.dayStartMs(tuesday + 1, tz: self.ams))
                return [Span(start: at(monday, 8), end: at(monday, 12), paused: false), Span(start: at(monday, 12), end: at(monday, 13), paused: true),
                        Span(start: at(tuesday, 7), end: at(tuesday, 9), paused: false)]
            })
        let v = StatsMath.view(.week, now: now, tz: ams, locale: Locale(identifier: "en_US"), setup: setup, source: source)

        XCTAssertEqual(v.from, monday); XCTAssertEqual(v.to, monday + 6)
        XCTAssertEqual(v.total, Traffic(up: 16, down: 146))
        XCTAssertEqual(v.byExit.map(\.exit), ["nl", "wg1", "old"]) // largest first
        XCTAssertEqual(v.byExit.first?.bytes, Traffic(up: 15, down: 105))
        XCTAssertEqual(v.columns.count, 7)
        XCTAssertEqual(v.labels, ["M", "T", "W", "T", "F", "S", "S"])
        XCTAssertEqual(v.columns[1]["wg1"], Traffic(up: 0, down: 40))
        XCTAssertTrue(v.columns[6].isEmpty)
        XCTAssertEqual(v.selected, 1)
        XCTAssertEqual(v.apps.count, 2)
        XCTAssertEqual(v.peaks["nl"], Peak(down: 100, downAt: 1, up: 9, upAt: 4)) // each at its own best, from different days
        XCTAssertEqual(v.dailyPeaks[tuesday], ["nl": 80, "wg1": 7])
        XCTAssertEqual(v.tests["nl"]?.down, 500)
        XCTAssertEqual(v.fastestDown("nl"), 500) // speed-test result
        XCTAssertEqual(v.fastestDown("wg1"), 0)
        XCTAssertEqual(v.fastestDown("old"), 0)
        // Exits: a route as it is now, a removed one as it was, Direct, and the unknown.
        XCTAssertEqual(v.exits[StatsMath.idOf(setup.routes[0])], ExitInfo(id: StatsMath.idOf(setup.routes[0]), code: "NL", name: "Netherlands", via: "Nord", tone: .route(5)))
        XCTAssertEqual(v.exits[StatsMath.idOf(setup.routes[1])]?.code, "WG")
        XCTAssertEqual(v.exits[StatsMath.idOf(setup.routes[1])]?.via, "WireGuard")
        XCTAssertEqual(v.exits["old"], ExitInfo(id: "old", code: "SE", title: "Sweden", via: "Unknown (older data)", tone: .route(2), older: true, storedOnly: true))
        XCTAssertEqual(v.exits["old"]?.name, "Sweden (older data)")
        XCTAssertEqual(v.exits["ts:1.2.3.4"]?.tone, .neutral)
        XCTAssertEqual(v.exits[DIRECT]?.name, "Direct")
        XCTAssertEqual(v.exits[DIRECT]?.tone, .direct)
        XCTAssertEqual(v.byProvider().map(\.name), ["Other", "Unknown (older data)"])
        XCTAssertEqual(v.byProvider().map(\.bytes), [160, 2])
        var directSource = source
        directSource.perDay = { _, _ in [monday: [DIRECT: Traffic(up: 3, down: 7)]] }
        let directView = StatsMath.view(.week, now: now, tz: ams, setup: Setup(routes: [], defaultRoute: DIRECT), source: directSource)
        XCTAssertEqual(directView.total, Traffic(up: 3, down: 7))
        XCTAssertEqual(directView.columns[0][DIRECT]?.total, 10)
        XCTAssertEqual(directView.byProvider().first?.name, "Direct, no VPN")
        XCTAssertEqual(directView.byProvider().first?.bytes, 10)
        var withDirect = v
        withDirect.byExit.append(ExitBytes(exit: DIRECT, bytes: Traffic(up: 3, down: 7)))
        XCTAssertEqual(withDirect.byProvider().first { $0.name == "Direct, no VPN" }?.bytes, 10)
        withDirect.apps = (1...7).reversed().map { AppBytes(app: "app\($0)", exit: "nl", bytes: Int64($0)) }
            + [AppBytes(app: "other", exit: "wg1", bytes: 100)]
        let lane = withDirect.appLane("nl")
        XCTAssertEqual(lane.top.map(\.app), ["app7", "app6", "app5", "app4", "app3"])
        XCTAssertEqual(lane.rest.map(\.bytes).reduce(0, +), 3)
        XCTAssertEqual(withDirect.appLane("wg1").top.map(\.app), ["other"])
        XCTAssertTrue(withDirect.appLane(DIRECT).top.isEmpty)

        // Journal: hours protected per day (paused time excluded), 13 weeks from a Monday, the future as -1.
        XCTAssertEqual(v.heatStart, StatsMath.epochDay(2026, 7, 27))
        XCTAssertEqual(v.heat.count, 91)
        XCTAssertEqual(v.heat[84], 4) // Monday
        XCTAssertEqual(v.heat[85], 2) // Tuesday
        XCTAssertEqual(v.heat[86], -1)
        XCTAssertEqual(v.heat[0], 0)
        XCTAssertEqual(v.week, [4, 2, -1, -1, -1, -1, -1])
        XCTAssertEqual(v.weekMs, 6 * StatsMath.hour)
    }

    func testADayHasTwentyFourHourBars() {
        let now = Date(timeIntervalSince1970: Double(ms(2026, 10, 20, 9, 30)) / 1000)
        let today = StatsMath.epochDay(2026, 10, 20)
        let source = StatsSource(exits: { [:] }, perDay: { _, _ in [today: ["nl": Traffic(up: 1, down: 2)]] },
                                 perHour: { day in XCTAssertEqual(day, today); return [11: ["nl": Traffic(up: 1, down: 2)]] },
                                 apps: { _, _ in [] }, peaks: { _, _ in [] }, tests: { [] }, spans: { _, _ in [] })
        let v = StatsMath.view(.day, now: now, tz: ams, setup: Setup(), source: source)
        XCTAssertEqual(v.columns.count, 24)
        XCTAssertEqual(v.columns[11]["nl"], Traffic(up: 1, down: 2))
        XCTAssertEqual(v.selected, 11) // the current local hour
        XCTAssertEqual(v.labels.filter { !$0.isEmpty }, ["00", "06", "12", "18"])
        XCTAssertEqual(v.weekMs, 0)
    }

    func testTheHomeRowShowsHowHomeIsReachedNowNotTheStoredLabel() throws {
        let now = Date(timeIntervalSince1970: Double(ms(2026, 10, 20, 9, 30)) / 1000)
        let stored = [StatsMath.home: StoredExit(id: StatsMath.home, code: "HM", name: "Home network", hue: 3, via: "Tailscale")]
        let source = StatsSource(exits: { stored }, perDay: { _, _ in [:] }, perHour: { _ in [:] }, apps: { _, _ in [] }, peaks: { _, _ in [] },
                                 tests: { [] }, spans: { _, _ in [] })
        var s = Setup()
        s.home.wg = try WgConf.parse(CompilerTests.fritz, name: "Home")
        XCTAssertEqual(StatsMath.view(.week, now: now, tz: utc, setup: s, source: source).exits[StatsMath.home]?.via, "WireGuard")
        // Home removed: the stored label stands.
        XCTAssertEqual(StatsMath.view(.week, now: now, tz: utc, setup: Setup(), source: source).exits[StatsMath.home]?.via, "Tailscale")
        // A Tailscale exit node in use doesn't make the WireGuard home "Tailscale & WireGuard", nor override a removed
        // home's stored label.
        let exitNode = Route(id: "ts", tsExit: "homeserver", hue: 4)
        s.routes.append(exitNode); s.defaultRoute = "ts"
        XCTAssertEqual(StatsMath.view(.week, now: now, tz: utc, setup: s, source: source).exits[StatsMath.home]?.via, "WireGuard")
        var exitOnly = Setup()
        exitOnly.routes.append(exitNode); exitOnly.defaultRoute = "ts"
        XCTAssertEqual(StatsMath.view(.week, now: now, tz: utc, setup: exitOnly, source: source).exits[StatsMath.home]?.via, "")
        let wgStored = [StatsMath.home: StoredExit(id: StatsMath.home, code: "HM", name: "Home network", hue: 3, via: "WireGuard")]
        let wgSource = StatsSource(exits: { wgStored }, perDay: { _, _ in [:] }, perHour: { _ in [:] }, apps: { _, _ in [] }, peaks: { _, _ in [] },
                                   tests: { [] }, spans: { _, _ in [] })
        XCTAssertEqual(StatsMath.view(.week, now: now, tz: utc, setup: exitOnly, source: wgSource).exits[StatsMath.home]?.via, "WireGuard")
    }

    func testARemovedHomeKeepsItsSavedLabelWhileATailscaleExitRouteStays() {
        let now = Date(timeIntervalSince1970: Double(ms(2026, 10, 20, 9, 30)) / 1000)
        var exitOnly = Setup()
        exitOnly.routes = [Route(id: "ts", tsExit: "homeserver", hue: 4)]
        exitOnly.defaultRoute = "ts"
        let stored = [StatsMath.home: StoredExit(id: StatsMath.home, code: "HM", name: "Home network", hue: 3, via: "Tailscale & WireGuard")]
        let source = StatsSource(exits: { stored }, perDay: { _, _ in [:] }, perHour: { _ in [:] }, apps: { _, _ in [] }, peaks: { _, _ in [] },
                                 tests: { [] }, spans: { _, _ in [] })
        XCTAssertEqual(StatsMath.view(.week, now: now, tz: utc, setup: exitOnly, source: source).exits[StatsMath.home]?.via,
                       "Tailscale & WireGuard")
    }

    func testAMonthLabelsEverySeventhDay() {
        let now = Date(timeIntervalSince1970: Double(ms(2026, 10, 20, 9, 30)) / 1000)
        let source = StatsSource(exits: { [:] }, perDay: { _, _ in [:] }, perHour: { _ in [:] }, apps: { _, _ in [] }, peaks: { _, _ in [] },
                                 tests: { [] }, spans: { _, _ in [] })
        let v = StatsMath.view(.month, now: now, tz: utc, setup: Setup(), source: source)
        XCTAssertEqual(v.columns.count, 31)
        XCTAssertEqual(v.labels.filter { !$0.isEmpty }, ["1", "8", "15", "22", "29"])
        XCTAssertEqual(v.selected, 19)
        XCTAssertTrue(v.total == Traffic())
    }
    func testNetbirdCarrierIdentity() {
        let exit = Route(id: "r1", nbExit: "example-exit", nbName: "Example exit")
        XCTAssertEqual(StatsMath.idOf(exit), "r1@6e29f07bdd")
        var changed = exit
        changed.nbName = "Renamed"
        XCTAssertEqual(StatsMath.idOf(changed), "r1@6e29f07bdd")
        changed.nbExit = "other-exit"
        XCTAssertEqual(StatsMath.idOf(changed), "r1@c6411eb445")
        XCTAssertEqual(StatsMath.idOf(Route(id: "r1", tsExit: "192.0.2.9")), "r1@3a2325c6d0")
        XCTAssertEqual(StatsMath.idOf(Route(id: "r1", loc: .init(countryId: 153, countryCode: "NL"))), "r1@9070c9d2bc")
    }

    func testCarrierIdentityAndLegacyHistory() throws {
        var r = Route(id: "r1", loc: Location(countryId: 153, countryCode: "NL", country: "Netherlands"))
        let original = StatsMath.idOf(r)
        XCTAssertEqual(original, "r1@9070c9d2bc")
        r.hue = 5; r.filter = true; r.loc.country = "Holland"
        XCTAssertEqual(StatsMath.idOf(r), original)
        r.loc.provider = "mullvad"; XCTAssertNotEqual(StatsMath.idOf(r), original)
        r.loc.provider = "nord"; r.loc.city = "Amsterdam"; XCTAssertNotEqual(StatsMath.idOf(r), original)
        r.loc.city = nil; r.loc.pinned = Server(name: "nl1", host: "nl1.example", ip: "", publicKey: "", load: 0)
        XCTAssertNotEqual(StatsMath.idOf(r), original)
        var wg = Route(id: "wg", wg: WgPeer(name: "home", privateKey: "private", address: [], publicKey: "public", endpoint: "a:51820", allowedIps: []))
        let wgID = StatsMath.idOf(wg)
        XCTAssertEqual(wgID, "wg@5d5790e0e4")
        wg.wg?.privateKey = "other"; wg.wg?.name = "renamed"; XCTAssertEqual(StatsMath.idOf(wg), wgID)
        wg.wg?.endpoint = "b:51820"; XCTAssertNotEqual(StatsMath.idOf(wg), wgID)
        wg.wg?.endpoint = "a:51820"; wg.wg?.publicKey = "other"; XCTAssertNotEqual(StatsMath.idOf(wg), wgID)
        var ss = Route(id: "ss", ss: SsProfile(name: "s", server: "a", port: 8388, method: "aes", password: "secret"))
        let ssID = StatsMath.idOf(ss)
        XCTAssertEqual(ssID, "ss@ba8a59a595")
        ss.ss?.password = "changed"; XCTAssertEqual(StatsMath.idOf(ss), ssID)
        ss.ss?.port = 8389; XCTAssertNotEqual(StatsMath.idOf(ss), ssID)
        XCTAssertFalse(wgID.contains("private")); XCTAssertFalse(wgID.contains("public")); XCTAssertFalse(ssID.contains("secret"))
        XCTAssertTrue(StatsMath.legacy("r1")); XCTAssertFalse(StatsMath.legacy(original))
        for id in [StatsMath.home, DIRECT, "ts:100.64.0.1"] { XCTAssertFalse(StatsMath.legacy(id)) }
        XCTAssertNotEqual(StatsMath.idOf(Route(id: "r1", tsExit: "100.64.0.1")), original)
        var ov = Route(id: "ov", ovpn: OvpnProfile(name: "x", config: "client\nremote a.example 1194\n<auth-user-pass>\nremote secret\n</auth-user-pass>", username: "u", password: "p"))
        let ovID = StatsMath.idOf(ov)
        XCTAssertEqual(ovID, "ov@a12a520eb9")
        ov.ovpn?.name = "renamed"; ov.ovpn?.password = "other"
        ov.ovpn?.config = "client\nremote a.example 1194\n<auth-user-pass>\nremote changed\n</auth-user-pass>"
        XCTAssertEqual(StatsMath.idOf(ov), ovID)
        ov.ovpn?.config = "client\nremote b.example 1194"; XCTAssertNotEqual(StatsMath.idOf(ov), ovID)
        ov.ovpn?.config = "client\nremote a.example 443"; XCTAssertNotEqual(StatsMath.idOf(ov), ovID)
        ov.ovpn?.config = "client\nremote a.example 1194\nproto tcp"; XCTAssertNotEqual(StatsMath.idOf(ov), ovID)
        XCTAssertEqual(StatsMath.ovpnServers("--remote \"a.example\" 1194 # comment\nport 443\nproto tcp"), ["a.example 1194", "443", "tcp"])
    }

    func testPruningDeletesAllPeaksAndKeepsRecentHistory() throws {
        var db: OpaquePointer?
        XCTAssertEqual(sqlite3_open(":memory:", &db), SQLITE_OK)
        defer { sqlite3_close(db) }
        let schema = """
        CREATE TABLE hourly(h INTEGER, exit TEXT);
        CREATE TABLE daily(d INTEGER, exit TEXT);
        CREATE TABLE server(d INTEGER, exit TEXT);
        CREATE TABLE peak(d INTEGER, exit TEXT);
        CREATE TABLE span(start INTEGER);
        CREATE TABLE exit(id TEXT);
        CREATE TABLE test(at INTEGER, exit TEXT, grp INTEGER);
        INSERT INTO peak VALUES(20000, 'recent'), (1, 'old');
        INSERT INTO daily VALUES(20000, 'recent'), (1, 'old');
        INSERT INTO exit VALUES('recent'), ('old');
        """
        XCTAssertEqual(sqlite3_exec(db, schema, nil, nil, nil), SQLITE_OK)
        for (sql, args) in StatsMath.pruneCommands(now: 20000 * 24 * StatsMath.hour, today: 20000) {
            var statement: OpaquePointer?
            XCTAssertEqual(sqlite3_prepare_v2(db, sql, -1, &statement, nil), SQLITE_OK)
            for (i, arg) in args.enumerated() { sqlite3_bind_int64(statement, Int32(i + 1), arg) }
            XCTAssertEqual(sqlite3_step(statement), SQLITE_DONE)
            sqlite3_finalize(statement)
        }
        func count(_ table: String) -> Int32 {
            var statement: OpaquePointer?
            sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM \(table)", -1, &statement, nil)
            defer { sqlite3_finalize(statement) }
            return sqlite3_step(statement) == SQLITE_ROW ? sqlite3_column_int(statement, 0) : -1
        }
        XCTAssertEqual(count("peak"), 0)
        XCTAssertEqual(count("daily"), 1)
        XCTAssertEqual(count("exit"), 1)
    }

    func testACombinedRunIsNoSingleRouteTest() {
        let now = Date(timeIntervalSince1970: 1_800_000_000), at = Int64(now.timeIntervalSince1970 * 1000)
        let rows = [TestResult(at: at, exit: "all", via: "", server: "", ip: "", down: 3, up: 3, idle: 0, grp: at, n: 2),
                    TestResult(at: at + 1, exit: "nl", via: "", server: "", ip: "", down: 1, up: 1, idle: 0, grp: at, n: 2)]
        let source = StatsSource(exits: { [:] }, perDay: { _, _ in [:] }, perHour: { _ in [:] }, apps: { _, _ in [] },
                                 peaks: { _, _ in [] }, tests: { rows }, spans: { _, _ in [] })
        let v = StatsMath.view(.day, now: now, tz: utc, setup: Setup(), source: source)
        XCTAssertTrue(v.tests.isEmpty)
        XCTAssertEqual(v.testedExits, ["nl"])
    }

    func testCountsOfOneReadInTheSingular() {
        XCTAssertEqual(StatsMath.pausesLabel(1, ms: 60_000), "pause · 1 m")
        XCTAssertEqual(StatsMath.pausesLabel(2, ms: 60_000), "pauses · 1 m")
        XCTAssertEqual(StatsMath.pausesLabel(0, ms: 0), "pauses")
        XCTAssertEqual(StatsMath.withOthers(2), "with 1 other")
        XCTAssertEqual(StatsMath.withOthers(3), "with 2 others")
        XCTAssertEqual(StatsMath.otherApps(1), "1 other app")
        XCTAssertEqual(StatsMath.otherApps(2), "2 other apps")
    }

    func testEmptySpeedsPointToHistory() {
        XCTAssertEqual(StatsMath.speedsNote([0, 0]), "No single-route tests this period. Tests of all routes together are in History.")
        XCTAssertNil(StatsMath.speedsNote([0, 1]))
    }

    func testLiveNamesAnEarlierBurstAfterTheRouteGoesQuiet() {
        var samples = [Float](repeating: 0, count: 60)
        XCTAssertEqual(StatsMath.liveSummary(samples), "Now 0 kbps · peak 0 kbps")
        samples[39] = 4_000_000
        XCTAssertEqual(StatsMath.liveSummary(samples), "Now 0 kbps · peak 4.0 Mbps 20 s ago")
        samples[59] = 5_000_000
        XCTAssertEqual(StatsMath.liveSummary(samples), "Now 5.0 Mbps · peak 5.0 Mbps")
        XCTAssertEqual(StatsMath.liveSummary([]), "Now 0 kbps · peak 0 kbps")
    }

    func testTimelineTicksFollowLocalClockChanges() {
        let ny = TimeZone(identifier: "America/New_York")!
        func hours(_ m: Int, _ d: Int) -> [Int64] {
            let ticks = StatsMath.journalTicks(StatsMath.epochDay(2025, m, d), tz: ny)
            return ticks.map { ($0 - ticks[0]) / 3_600_000 }
        }
        XCTAssertEqual(hours(3, 8), [0, 6, 12, 18, 24])
        XCTAssertEqual(hours(3, 9), [0, 5, 11, 17, 23])
        XCTAssertEqual(hours(11, 2), [0, 7, 13, 19, 25])
    }

    func testMeteredEstimateNamesThePeriodAndCountsOnlyMissingSoloTests() {
        let first = StatsMath.epochDay(2026, 12, 1), locale = Locale(identifier: "en_GB")
        let a = TestResult(at: 1, exit: "a", via: "", server: "", ip: "", down: 20_000_000, up: 20_000_000, idle: 0)
        func estimate(_ tests: [TestResult?], to: Int64 = first + 30) -> String {
            StatsMath.meteredEstimate(tests, from: first, to: to, tz: utc, locale: locale)
        }
        XCTAssertEqual(estimate([nil, nil]), "About 2.5 GB in 20 seconds on this metered connection. No solo tests (1 Dec–31 Dec). Assuming 500 Mbps each way for 2 routes.")
        XCTAssertEqual(estimate([a, nil]), "About 1.3 GB in 20 seconds on this metered connection. Based on the fastest solo tests (1 Dec–31 Dec). Assuming 500 Mbps each way for 1 route without one.")
        XCTAssertEqual(estimate([a, a], to: first), "About 0.1 GB in 20 seconds on this metered connection. Based on each route's fastest solo test (1 Dec).")
    }

    func testHistoryShowsAGroupOnceWithItsLegs() {
        let single = TestResult(at: 1, exit: "nl", via: "", server: "", ip: "", down: 1, up: 1, idle: 0)
        let total = TestResult(at: 10, exit: "all", via: "", server: "", ip: "", down: 3, up: 3, idle: 0, grp: 10, n: 2)
        let first = TestResult(at: 11, exit: "nl", via: "", server: "", ip: "", down: 1, up: 1, idle: 0, grp: 10, n: 2)
        let second = TestResult(at: 12, exit: "de", via: "", server: "", ip: "", down: 2, up: 2, idle: 0, grp: 10, n: 2)
        let rows = [second, first, total, single]
        XCTAssertEqual(StatsMath.historyRuns(rows), [total, single])
        XCTAssertEqual(StatsMath.historyLegs(total, rows: rows), [second, first])
        XCTAssertTrue(StatsMath.historyLegs(single, rows: rows).isEmpty)
    }

    func testOldTestRowsMigrateWithNoGroup() {
        var db: OpaquePointer?
        XCTAssertEqual(sqlite3_open(":memory:", &db), SQLITE_OK)
        defer { sqlite3_close(db) }
        XCTAssertEqual(sqlite3_exec(db, "CREATE TABLE test(at INTEGER PRIMARY KEY, exit TEXT); INSERT INTO test VALUES(1, 'nl')", nil, nil, nil), SQLITE_OK)
        for sql in StatsMath.testMigration { XCTAssertEqual(sqlite3_exec(db, sql, nil, nil, nil), SQLITE_OK) }
        var stmt: OpaquePointer?
        XCTAssertEqual(sqlite3_prepare_v2(db, "SELECT grp, n FROM test", -1, &stmt, nil), SQLITE_OK)
        XCTAssertEqual(sqlite3_step(stmt), SQLITE_ROW)
        XCTAssertEqual(sqlite3_column_type(stmt, 0), SQLITE_NULL); XCTAssertEqual(sqlite3_column_int(stmt, 1), 0)
        sqlite3_finalize(stmt)
    }

    func testRetentionKeepsWholeRuns() throws {
        var db: OpaquePointer?
        XCTAssertEqual(sqlite3_open(":memory:", &db), SQLITE_OK)
        defer { sqlite3_close(db) }
        XCTAssertEqual(sqlite3_exec(db, "CREATE TABLE test(at INTEGER, exit TEXT, grp INTEGER)", nil, nil, nil), SQLITE_OK)
        for i in 1...101 {
            let sql = "INSERT INTO test VALUES (\(i * 10), 'all', \(i * 10)), (\(i * 10 + 1), 'leg', \(i * 10))"
            XCTAssertEqual(sqlite3_exec(db, sql, nil, nil, nil), SQLITE_OK)
        }
        let command = try XCTUnwrap(StatsMath.pruneCommands(now: 0, today: 0).first { $0.0.hasPrefix("DELETE FROM test") })
        var stmt: OpaquePointer?
        XCTAssertEqual(sqlite3_prepare_v2(db, command.0, -1, &stmt, nil), SQLITE_OK)
        sqlite3_bind_int64(stmt, 1, command.1[0]); XCTAssertEqual(sqlite3_step(stmt), SQLITE_DONE); sqlite3_finalize(stmt)
        XCTAssertEqual(sqlite3_prepare_v2(db, "SELECT COUNT(*), COUNT(DISTINCT grp), MIN(grp) FROM test", -1, &stmt, nil), SQLITE_OK)
        XCTAssertEqual(sqlite3_step(stmt), SQLITE_ROW)
        XCTAssertEqual(sqlite3_column_int(stmt, 0), 200); XCTAssertEqual(sqlite3_column_int(stmt, 1), 100); XCTAssertEqual(sqlite3_column_int(stmt, 2), 20)
        sqlite3_finalize(stmt)
    }

    /// AirVPN and Proton give several servers one host name: a Via route pinned to another of them, on either hop, keeps
    /// its own history.
    func testAViaRouteTellsServersSharingAHostApart() {
        func pinned(_ id: String, _ provider: String, _ name: String, via: String? = nil) -> Route {
            Route(id: id, loc: Location(provider: provider, countryCode: "NL", pinned: Server(name: name, host: "nl.example.org", ip: "", publicKey: "", load: 0)), via: via)
        }
        for provider in ["airvpn", "proton", "proton-free"] {
            func id(entry: String, exit: String) -> String {
                var s = Setup()
                s.routes = [pinned("exit", provider, exit, via: "entry"), pinned("entry", provider, entry)]
                return StatsMath.idOf("exit", setup: s)
            }
            let first = id(entry: "Alpha", exit: "Beta")
            XCTAssertEqual(first, id(entry: "Alpha", exit: "Beta"))
            XCTAssertNotEqual(first, id(entry: "Alpha", exit: "Gamma"), provider)
            XCTAssertNotEqual(first, id(entry: "Gamma", exit: "Beta"), provider)
            XCTAssertNotEqual(first, id(entry: "Beta", exit: "Alpha"), provider)
        }
    }

    /// Everything else keeps the id its history was saved under: a single hop, and a Via route whose servers have host
    /// names of their own.
    func testOtherHistoriesKeepTheirIds() {
        func ids(_ provider: String, _ name: String) -> [String] {
            let server = Server(name: name, host: "nl1.example.org", ip: "", publicKey: "", load: 0)
            var s = Setup()
            s.routes = [Route(id: "exit", loc: Location(provider: provider, countryCode: "NL", pinned: server), via: "entry"),
                        Route(id: "entry", loc: Location(provider: provider, countryCode: "NL", pinned: server))]
            return [StatsMath.idOf("exit", setup: s), StatsMath.idOf("entry", setup: s)]
        }
        XCTAssertEqual(ids("mullvad", "Alpha"), ids("mullvad", "Beta"))
        XCTAssertEqual(ids("airvpn", "Alpha")[1], ids("airvpn", "Beta")[1])
    }

    func testViaStartsItsOwnSpeedHistory() {
        var setup = Setup()
        let route = Route(id: "nl", loc: Location(countryCode: "NL", country: "Netherlands"))
        setup.routes = [route, Route(id: "de", loc: Location(countryCode: "DE")), Route(id: "se")]
        let straight = StatsMath.idOf(route)
        XCTAssertEqual(straight, "nl@33ea2e286d")

        setup.routes[0].via = "de"
        let via = StatsMath.idOf("nl", setup: setup)
        XCTAssertNotEqual(via, straight)
        XCTAssertNil(StatsMath.speedTestExit(straight, running: setup))
        XCTAssertEqual(StatsMath.speedTestExit(via, running: setup), "nl")
        XCTAssertEqual(StatsMath.routeId(via), "nl")

        let at = ms(2026, 10, 20, 9)
        let now = Date(timeIntervalSince1970: Double(at) / 1000)
        let earlier = TestResult(at: at, exit: straight, via: "", server: "", ip: "", down: 100, up: 20, idle: 5)
        var source = StatsSource(exits: { [:] }, perDay: { _, _ in [:] }, perHour: { _ in [:] },
                                 apps: { _, _ in [] }, peaks: { _, _ in [] }, tests: { [earlier] }, spans: { _, _ in [] })
        let empty = StatsMath.view(.day, now: now, tz: utc, setup: setup, source: source)
        XCTAssertNil(empty.tests[via])
        XCTAssertEqual(empty.tests[straight], earlier)
        var matched = earlier
        matched.exit = via
        source.tests = { [earlier, matched] }
        XCTAssertEqual(StatsMath.view(.day, now: now, tz: utc, setup: setup, source: source).tests[via], matched)

        matched.at = ms(2026, 10, 19, 9)
        let today = StatsMath.view(.day, now: now, tz: utc, setup: setup, source: source)
        XCTAssertNil(today.tests[via])
        XCTAssertTrue(today.testedExits.contains(via))

        setup.routes[1].loc.countryCode = "SE"
        let rerouted = StatsMath.idOf("nl", setup: setup)
        XCTAssertNotEqual(rerouted, via)
        XCTAssertNil(StatsMath.speedTestExit(via, running: setup))
        XCTAssertEqual(StatsMath.speedTestExit(rerouted, running: setup), "nl")
        XCTAssertFalse(today.testedExits.contains(rerouted))
        setup.routes[1].loc.countryCode = "DE"

        setup.routes[0].viaNative = true
        XCTAssertNotEqual(StatsMath.idOf("nl", setup: setup), via)
        XCTAssertNil(StatsMath.speedTestExit(via, running: setup))
        setup.routes[0].viaNative = false
        setup.routes[0].via = "se"
        XCTAssertNotEqual(StatsMath.idOf("nl", setup: setup), via)

        setup.routes[0].via = nil
        XCTAssertEqual(StatsMath.idOf("nl", setup: setup), straight)
    }

    /// A route's week adds up every carrier it used: its current history, earlier ones and rows from before carriers.
    func testRouteIdFoldsEveryHistoryOfARoute() {
        let r = Route(id: "nl", loc: Location(provider: "mullvad", countryCode: "nl"))
        XCTAssertEqual(StatsMath.routeId(StatsMath.idOf(r)), "nl")
        XCTAssertEqual(StatsMath.routeId("nl"), "nl")
        XCTAssertEqual(StatsMath.routeId("home"), "home")
    }

    /// A node test's traffic counts to the node only after the switch to it landed, on that engine; other exits as tested.
    func testANodeTestCountsOnlyOnTheEngineItSwitched() {
        let node = StatsMath.tsNode + "100.64.0.9"
        XCTAssertNil(StatsMath.testExit(nil, switchedOn: nil, engine: [1, 2, 3]))
        XCTAssertEqual(StatsMath.testExit("it", switchedOn: nil, engine: [1, 2, 3]), "it")
        XCTAssertNil(StatsMath.testExit(node, switchedOn: nil, engine: [1, 2, 3]))
        XCTAssertEqual(StatsMath.testExit(node, switchedOn: [1, 2, 3], engine: [1, 2, 3]), node)
        XCTAssertNil(StatsMath.testExit(node, switchedOn: [1, 2, 3], engine: [1, 3, 3]))
    }

    /// The Speed Test button on an exit's page tests that exit: the running route with that identity, a node as it is,
    /// nothing when it isn't running (never another exit in its place).
    func testAnExitsSpeedTestIsThatExit() {
        var s = Setup()
        s.routes = [Route(id: "it", loc: Location(countryCode: "IT", country: "Italy")), Route(id: "nl", loc: Location(countryCode: "NL", country: "Netherlands"))]
        let it = StatsMath.idOf("it", setup: s)
        XCTAssertEqual(StatsMath.speedTestExit(it, running: s), "it")
        XCTAssertEqual(StatsMath.speedTestExit(StatsMath.tsNode + "100.64.0.9", running: s), StatsMath.tsNode + "100.64.0.9")
        var moved = s
        moved.routes[0].loc.countryCode = "FR"
        XCTAssertNil(StatsMath.speedTestExit(it, running: moved))
        XCTAssertNil(StatsMath.speedTestExit("gone@00", running: s))
    }

    func testSharedHostPinDoesNotInheritAnotherServersTest() {
        func pin(_ name: String) -> Route {
            Route(id: "entry", loc: Location(provider: "airvpn", countryCode: "US", country: "United States",
                                             pinned: Server(name: name, host: "us.vpn.airdns.org", ip: "", publicKey: "", load: 0)))
        }
        let oldSetup = Setup(routes: [pin("Aladfar")], defaultRoute: "entry")
        let id = StatsMath.idOf(oldSetup.routes[0], setup: oldSetup)
        let old = TestResult(at: ms(2026, 10, 20, 9), exit: id, via: "AirVPN", server: "Aladfar", ip: "", down: 100_000_000, up: 1, idle: 0)
        let now = Date(timeIntervalSince1970: Double(ms(2026, 10, 20, 10)) / 1000)
        let next = Setup(routes: [pin("Aquila")], defaultRoute: "entry")
        let source = StatsSource(exits: { [:] }, perDay: { _, _ in [:] }, perHour: { _ in [:] }, apps: { _, _ in [] },
                                 peaks: { _, _ in [] }, tests: { [old] }, spans: { _, _ in [] })
        let v = StatsMath.view(.day, now: now, tz: utc, setup: next, source: source)
        XCTAssertNil(v.tests[id])
    }

    func testEarlierCarrierHistoryUnderTheSameRouteNameShowsOlderData() {
        let entry = WgPeer(name: "Entry", privateKey: "private", address: ["10.0.0.2/32"], publicKey: "A",
                           endpoint: "192.0.2.1:51820", allowedIps: ["0.0.0.0/0"])
        let exit = Route(id: "exit", wg: WgPeer(name: "Exit", privateKey: "private", address: ["10.0.0.3/32"], publicKey: "X",
                                                endpoint: "192.0.2.3:51820", allowedIps: ["0.0.0.0/0"]), via: "entry")
        func through(_ peer: WgPeer) -> Setup { Setup(routes: [Route(id: "entry", wg: peer), exit], defaultRoute: "exit") }
        let running = through(entry)
        var moved = entry; moved.endpoint = "192.0.2.2:51820"; moved.publicKey = "B"
        let saved = through(moved)
        let before = StatsMath.idOf("exit", setup: running)
        let after = StatsMath.idOf("exit", setup: saved)
        XCTAssertNotEqual(before, after)
        let previous = "exit@54247ea22a"
        let stored = [previous: StoredExit(id: previous, code: "WG", name: "Exit", hue: 0, via: "WireGuard"),
                      before: StoredExit(id: before, code: "WG", name: "Exit", hue: 0, via: "WireGuard")]
        let now = Date(timeIntervalSince1970: Double(ms(2026, 10, 20, 10)) / 1000)
        let source = StatsSource(exits: { stored }, perDay: { _, _ in [:] }, perHour: { _ in [:] }, apps: { _, _ in [] },
                                 peaks: { _, _ in [] }, tests: { [] }, spans: { _, _ in [] })
        let settled = StatsMath.view(.day, now: now, tz: utc, setup: saved, source: source)
        XCTAssertEqual(settled.exits[after]?.name, "Exit")
        XCTAssertEqual(settled.exits[previous]?.name, "Exit (older data)")
        XCTAssertEqual(settled.exits[before]?.name, "Exit (older data)")
    }

    func testSharedHostPinKeepsEachTestsServer() {
        func pin(_ name: String) -> Route {
            Route(id: "entry", loc: Location(provider: "airvpn", countryCode: "US", country: "United States",
                                             pinned: Server(name: name, host: "us.vpn.airdns.org", ip: "", publicKey: "", load: 0)))
        }
        let oldSetup = Setup(routes: [pin("Aladfar")], defaultRoute: "entry")
        let id = StatsMath.idOf(oldSetup.routes[0], setup: oldSetup)
        let old = TestResult(at: 1, exit: id, via: "AirVPN", server: "Aladfar", ip: "", down: 100_000_000, up: 1, idle: 0)
        let current = Setup(routes: [pin("Aquila")], defaultRoute: "entry")
        let ex = StatsMath.statsExits(setup: current, stored: [:])[id]
        XCTAssertEqual(ex?.title, "Aquila")
        XCTAssertTrue(ex?.otherPin(old) == true)
        XCTAssertEqual(ex?.forTest(old).name, "Aladfar")
        var slower = old; slower.server = "Aquila"; slower.down = 50_000_000
        XCTAssertEqual([old, slower].filter { ex?.otherPin($0) != true }.max { $0.down < $1.down }, slower)
        let stored = [id: StoredExit(id: id, code: "US", name: "Aquila", hue: 0, via: "AirVPN")]
        let removed = StatsMath.statsExits(setup: Setup(), stored: stored)[id]
        XCTAssertEqual(removed?.forTest(old).name, "Aladfar")
        XCTAssertEqual(removed?.forTest(slower).name, "Aquila")
        XCTAssertEqual(removed?.forTest(old).name, "Aladfar")
        XCTAssertFalse(removed?.otherPin(old) == true)
        let moved = StatsMath.statsExits(setup: Setup(routes: [Route(id: "entry", loc: Location(provider: "nord", countryId: 153, countryCode: "NL", country: "Netherlands"))]), stored: stored)[id]
        XCTAssertEqual(moved?.forTest(old).name, "Aladfar")
        let nord = [id: StoredExit(id: id, code: "NL", name: "Netherlands", hue: 0, via: "Nord")]
        var nordTest = old; nordTest.via = "Nord"; nordTest.server = "NL1"
        XCTAssertEqual(StatsMath.statsExits(setup: Setup(), stored: nord)[id]?.forTest(nordTest).name, "Netherlands")
        let unpinned = Route(id: "entry", loc: Location(provider: "airvpn", countryCode: "US", country: "United States"))
        let unpinnedID = StatsMath.idOf(unpinned, setup: Setup(routes: [unpinned], defaultRoute: "entry"))
        let free = StatsMath.statsExits(setup: Setup(routes: [unpinned], defaultRoute: "entry"), stored: [:])[unpinnedID]
        XCTAssertFalse(free?.otherPin(old) == true)
    }

    func testEarlierViaHistoryUsesOlderLabels() {
        let entry = WgPeer(name: "Entry", privateKey: "private", address: ["10.0.0.2/32"], publicKey: "A",
                           endpoint: "192.0.2.1:51820", allowedIps: ["0.0.0.0/0"])
        let exit = Route(id: "exit", wg: WgPeer(name: "Exit", privateKey: "private", address: ["10.0.0.3/32"], publicKey: "X",
                                                endpoint: "192.0.2.3:51820", allowedIps: ["0.0.0.0/0"]), via: "entry")
        func through(_ peer: WgPeer) -> Setup { Setup(routes: [Route(id: "entry", wg: peer), exit], defaultRoute: "exit") }
        let running = through(entry)
        var moved = entry; moved.endpoint = "192.0.2.2:51820"; moved.publicKey = "B"
        let saved = through(moved)
        let before = StatsMath.idOf("exit", setup: running)
        let after = StatsMath.idOf("exit", setup: saved)
        let previous = "exit@54247ea22a"
        let stored = [previous: StoredExit(id: previous, code: "WG", name: "Exit", hue: 0, via: "WireGuard"),
                      before: StoredExit(id: before, code: "WG", name: "Exit", hue: 0, via: "WireGuard")]
        let during = StatsMath.statsExits(setup: saved, running: running, stored: stored)
        XCTAssertEqual(during[before]?.name, "Exit")
        XCTAssertEqual(during[after]?.name, "Exit")
        let settled = StatsMath.statsExits(setup: saved, running: saved, stored: stored)
        XCTAssertEqual(settled[after]?.name, "Exit")
        for old in [previous, before] {
            XCTAssertEqual(settled[old]?.name, "Exit (older data)")
            XCTAssertEqual(settled[old]?.label("Server"), "Server (older data)")
        }
        var direct = saved; direct.routes[1].via = nil
        let reopened = StatsMath.statsExits(setup: direct, running: nil, stored: stored)
        XCTAssertEqual(reopened[StatsMath.idOf("exit", setup: direct)]?.name, "Exit")
        XCTAssertEqual(reopened[previous]?.name, "Exit (older data)")
        XCTAssertEqual(reopened[before]?.name, "Exit (older data)")
        XCTAssertEqual(reopened[before]?.label("Server"), "Server (older data)")
        XCTAssertEqual(reopened[before]?.via, "WireGuard")
        var renamed = direct; renamed.routes[1].wg?.name = "Other"
        XCTAssertEqual(StatsMath.statsExits(setup: renamed, running: nil, stored: stored)[before]?.name, "Exit")
    }

    func testLegsSharingATunnelResolveByProbeUser() {
        let tags = ["a": "r-shared", "b": "r-shared"]
        let userA = StatsMath.combinedProbeUser("r-shared", "a", tags)
        let userB = StatsMath.combinedProbeUser("r-shared", "b", tags)
        XCTAssertEqual(userA, "r-shared/a")
        XCTAssertEqual(userB, "r-shared/b")
        XCTAssertEqual(StatsMath.testExitOn("r-shared", user: userA, testExit: nil, testTag: nil, testTags: [:]), "a")
        XCTAssertEqual(StatsMath.testExitOn("r-shared", user: userB, testExit: nil, testTag: nil, testTags: [:]), "b")
        XCTAssertNil(StatsMath.testExitOn("r-shared", user: "r-shared", testExit: nil, testTag: nil, testTags: [:]))
        XCTAssertEqual(StatsMath.combinedProbeUser("r-one", "a", ["a": "r-one", "b": "r-two"]), "r-one")
        XCTAssertEqual(StatsMath.testExitOn("r-one", user: "r-one", testExit: "a", testTag: "r-one", testTags: [:]), "a")
        XCTAssertEqual(StatsMath.testExitOn("r-one", testExit: "a", testTag: "r-one", testTags: [:]), "a")
    }

    func testTwoResultsInTheSameMillisecondArePlacedApart() {
        func test(_ at: Int64, _ exit: String, grp: Int64? = nil) -> TestResult {
            TestResult(at: at, exit: exit, via: "", server: "", ip: "", down: 1, up: 1, idle: 0, grp: grp, n: grp == nil ? 0 : 2)
        }
        let first = test(100, "nl"), second = test(100, "it")
        XCTAssertEqual(StatsMath.placeTests([first, second], taken: []).map(\.at), [100, 101])
        let placed = StatsMath.placeTests([first, second], taken: [100])
        XCTAssertEqual(placed.map(\.at), [101, 102])
        XCTAssertNil(placed[0].grp)
        let run = [test(200, "all", grp: 200), test(200, "nl", grp: 200), test(200, "it", grp: 200)]
        let moved = StatsMath.placeTests(run, taken: [200, 202])
        XCTAssertEqual(moved.map(\.at), [203, 204, 205])
        XCTAssertEqual(Set(moved.compactMap(\.grp)), [203])
        XCTAssertEqual(StatsMath.placeTests([first], taken: []).map(\.at), [100])
        XCTAssertTrue(StatsMath.placeTests([], taken: [1]).isEmpty)
    }

    /// Two labels that name a test differently are not the same label, or a row could keep the old one.
    func testExitsThatNameTestsDifferentlyAreNotEqual() {
        func exit(shared: Bool = false, stored: Bool = false) -> ExitInfo {
            ExitInfo(id: "r", code: "NL", title: "NL #1", via: "x", tone: .neutral, sharedPin: shared, storedOnly: stored)
        }
        XCTAssertEqual(exit(), exit())
        XCTAssertNotEqual(exit(), exit(shared: true))
        XCTAssertNotEqual(exit(), exit(stored: true))
    }
}
