import CoreWLAN
import XCTest

/// Profiles by Wi-Fi name: the rules, what the state machine goes by, and that with the switch off nothing differs.
final class WifiProfilesTests: XCTestCase {
    private typealias Run = AutoSwitchRun
    private let t0 = ContinuousClock.now
    private func at(_ s: Double) -> ContinuousClock.Instant { t0 + .seconds(s) }
    private let home = "en0|192.0.2.1"
    private let names = ["Home", "Work", "Travel", "Strict"]
    private let wifi = WifiNetwork(name: "Home Wi-Fi", secured: true)
    private func on(_ mark: String, _ place: String? = nil) -> Run.Event { .network(.mark(mark, place: place ?? home)) }
    private var pending: Run.Event { .network(.reading(place: home)) }

    private func rules(byName: Bool = true) -> NetworkRules {
        var r = NetworkRules()
        r.salt = "salt"
        r.remember("a", name: "Home network", profile: "Home")
        r.elsewhere = "Travel"
        r.byName = byName
        r.assign(wifi: "Home Wi-Fi", profile: "Work")
        return r
    }

    private func started(_ events: [Run.Event], rules r: NetworkRules? = nil) -> Run {
        var run = Run(rules: r ?? rules(), now: t0)
        _ = run.handle([.profiles(names), .connected(true)] + events, now: t0)
        return run
    }

    private func decided(_ a: Run.Action) -> String? { if case .decide(let m, _) = a { m } else { nil } }
    private func profile(_ a: Run.Action, _ run: Run) -> String? { decided(a).flatMap(run.rules.profile(on:)) }

    func testNamesAreKeptExactlyAndBadOnesRefused() {
        XCTAssertEqual(NetworkRules.wifiName(" Home Wi-Fi "), " Home Wi-Fi ")
        for bad in ["", "   ", "<unknown ssid>", "a\nb", String(repeating: "x", count: 33), String(repeating: "é", count: 17)] {
            XCTAssertNil(NetworkRules.wifiName(bad), bad)
        }
        var r = NetworkRules()
        for i in 0..<NetworkRules.maxWifi { XCTAssertTrue(r.assign(wifi: "n\(i)", profile: "Home")) }
        XCTAssertFalse(r.assign(wifi: "one more", profile: "Home"))
        XCTAssertTrue(r.assign(wifi: "n0", profile: "Work"), "an assigned name can still change")
        XCTAssertTrue(r.assign(wifi: "n0", profile: nil))
        XCTAssertNil(r.onWifi["n0"])
    }

    func testOnlyWifiWithAPasswordCountsAsSecured() {
        for s: CWSecurity in [.wpaPersonal, .wpa2Personal, .wpa3Personal, .wpa3Transition, .wpa2Enterprise, .wpa3Enterprise, .personal] {
            XCTAssertTrue(WifiNetwork.secured(s), "\(s.rawValue)")
        }
        for s: CWSecurity in [.none, .WEP, .dynamicWEP, .OWE, .oweTransition, .unknown] { XCTAssertFalse(WifiNetwork.secured(s), "\(s.rawValue)") }
        XCTAssertNil(WifiNetwork.read(nil, .wpa2Personal), "no name: no permission, or no Wi-Fi")
    }

    func testLocationRefusalDisablesBothCurrentWifiActionsButNotManualEntry() {
        for purpose in [WifiNetwork.NamePurpose.profile, .trust] {
            let refused = WifiNetwork.nameActions(current: nil, readable: false, saved: [], purpose: purpose)
            XCTAssertTrue(refused.currentDisabled)
            XCTAssertFalse(refused.manualDisabled)
            let allowed = WifiNetwork.nameActions(current: wifi, readable: true, saved: [], purpose: purpose)
            XCTAssertFalse(allowed.currentDisabled)
            XCTAssertFalse(allowed.manualDisabled)
        }
    }

    func testProfilesFollowRenameAndDelete() {
        var r = rules()
        r.renamed("Work", to: "Office")
        XCTAssertEqual(r.onWifi, ["Home Wi-Fi": "Office"])
        r.deleted("Office")
        XCTAssertEqual(r.onWifi, [:])
        r = rules()
        r.tidy(profiles: ["Home"])
        XCTAssertEqual(r.onWifi, ["Home Wi-Fi": "Work"])
        XCTAssertEqual(r.forSwitching(profiles: ["Home"]).onWifi, [:])
    }

    func testAFileFromBeforeIsReadAsOffAndWrittenTheSame() throws {
        let old = Data(#"{"salt":"s","known":[],"elsewhere":"Travel"}"#.utf8)
        let r = try JSONDecoder().decode(NetworkRules.self, from: old)
        XCTAssertFalse(r.byName); XCTAssertEqual(r.onWifi, [:]); XCTAssertEqual(r.elsewhere, "Travel")
        let written = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(r)) as? [String: Any])
        XCTAssertEqual(Set(written.keys), ["salt", "known", "elsewhere"])
        let full = rules()
        XCTAssertEqual(try JSONDecoder().decode(NetworkRules.self, from: JSONEncoder().encode(full)), full)
    }

    /// Off: whatever Wi-Fi is read, the machine says and does what it did without one.
    func testOffIsTodayOverRandomSequences() {
        var off = rules(byName: false)
        var plain = off; plain.onWifi = [:]
        let pool: [Run.Event] = [on("a"), on("b"), pending, .network(.offline), .connected(true), .connected(false), .pickedByHand,
                                 .busy(true), .busy(false), .sleep(true), .sleep(false), .replaced, .timer]
        let wifis: [WifiNetwork?] = [nil, wifi, .init(name: "Home Wi-Fi", secured: false), .init(name: "Other", secured: true)]
        var g = SeededGenerator(seed: 7)
        for _ in 0..<400 {
            var a = Run(rules: off, now: t0), b = Run(rules: plain, now: t0), t = 0.0
            _ = a.handle([.profiles(names), .connected(true)], now: t0); _ = b.handle([.profiles(names), .connected(true)], now: t0)
            for _ in 0..<40 {
                t += Double(Int.random(in: 0...12, using: &g))
                var event = pool.randomElement(using: &g)!
                var other = event
                if Int.random(in: 0..<10, using: &g) == 0 {
                    off.elsewhere = names.randomElement(using: &g); plain.elsewhere = off.elsewhere
                    event = .rules(off); other = .rules(plain)
                }
                let x = a.handle([event, .wifi(wifis.randomElement(using: &g)!)], now: at(t)), y = b.handle(other, now: at(t))
                XCTAssertEqual(x, y)
                XCTAssertEqual(a.here(at: at(t)), b.here(at: at(t)))
                XCTAssertEqual(a.picked, b.picked)
            }
        }
    }

    func testAWifiWithItsOwnProfileWinsOverTheRouter() {
        var run = started([on("a"), .wifi(wifi)])
        let step = run.handle(.timer, now: at(5))
        XCTAssertEqual(decided(step), "wifi:Home Wi-Fi")
        XCTAssertEqual(profile(step, run), "Work")
        XCTAssertEqual(run.router(at: at(5)), "a", "the window still marks the remembered network")
    }

    func testAnOpenLookAlikeAndAnUnnamedWifiTakeTheRouterRule() {
        for w: WifiNetwork? in [.init(name: "Home Wi-Fi", secured: false), .init(name: "Other", secured: true), nil] {
            var run = started([on("x"), .wifi(w)])
            XCTAssertEqual(profile(run.handle(.timer, now: at(5)), run), "Travel", "\(String(describing: w))")
        }
    }

    func testANameThatArrivesLateRedoesWhatWasDecidedByItself() {
        var run = started([on("a")])
        XCTAssertEqual(profile(run.handle(.timer, now: at(5)), run), "Home")
        XCTAssertEqual(run.handle(.wifi(wifi), now: at(8)), .wait(at(13)), "the settle time starts again")
        XCTAssertEqual(profile(run.handle(.timer, now: at(13)), run), "Work")
    }

    func testANameThatArrivesLateNeverUndoesAHandPick() {
        var run = started([on("a")])
        _ = run.handle(.timer, now: at(5))
        _ = run.handle(.pickedByHand, now: at(6))
        _ = run.handle(.wifi(wifi), now: at(8))
        XCTAssertNil(decided(run.handle(.timer, now: at(13))))
        // A move to another named Wi-Fi ends the pick.
        var r = run.rules
        r.assign(wifi: "Flat", profile: "Strict")
        _ = run.handle(.rules(r), now: at(14))
        _ = run.handle(.wifi(.init(name: "Flat", secured: true)), now: at(20))
        XCTAssertEqual(profile(run.handle(.timer, now: at(25)), run), "Strict")
    }

    func testPermissionTakenAwayGoesBackToTheRouterRule() {
        var run = started([on("a"), .wifi(wifi)])
        _ = run.handle(.timer, now: at(5))
        _ = run.handle(.wifi(nil), now: at(60))
        XCTAssertEqual(profile(run.handle(.timer, now: at(65)), run), "Home")
    }

    func testANameGoneForAMomentSwitchesNothing() {
        var run = started([on("a"), .wifi(wifi)])
        _ = run.handle(.timer, now: at(5))
        _ = run.handle(.wifi(nil), now: at(60))
        _ = run.handle(.wifi(wifi), now: at(61))
        XCTAssertNil(decided(run.handle(.timer, now: at(66))))
    }

    func testANamedWifiNeedsNoRouterReading() {
        var run = started([pending, .wifi(wifi)])
        XCTAssertEqual(profile(run.handle(.timer, now: at(5)), run), "Work")
    }

    func testOnlyNameRulesStillSwitch() {
        var r = NetworkRules()
        r.byName = true
        XCTAssertTrue(r.isEmpty)
        r.assign(wifi: "Home Wi-Fi", profile: "Work")
        XCTAssertFalse(r.isEmpty)
        r.byName = false
        XCTAssertTrue(r.isEmpty, "off, the kept names count for nothing")
    }

    func testTheNameOfTheLastNetworkNeverCarriesToTheNext() {
        var run = started([on("a"), .wifi(wifi)])
        _ = run.handle(.timer, now: at(5))
        _ = run.handle(.network(.offline), now: at(10))
        XCTAssertNil(run.wifi)
        _ = run.handle(on("x", "en0|198.51.100.1"), now: at(60))
        XCTAssertEqual(profile(run.handle(.timer, now: at(65)), run), "Travel")
    }

    func testRuleForThisWifiAppliesAtOnceOverAHandPick() {
        var none = rules(); none.onWifi = [:]
        var run = started([on("x"), .wifi(wifi)], rules: none)
        _ = run.handle(.timer, now: at(5))
        _ = run.handle(.pickedByHand, now: at(6))
        var r = none; r.assign(wifi: "Home Wi-Fi", profile: "Strict")
        _ = run.handle(.rules(r), now: at(10))
        XCTAssertEqual(profile(run.handle(.timer, now: at(15)), run), "Strict")
    }

    /// A decision made by name says nothing about the routers: the same router address later, without a name or a
    /// reading, is an unrecognised network, not "still that one", and a pick made there before does not stay.
    func testAnUnrecognisedNetworkAfterANamedWifiIsDecided() {
        var r = rules(); r.elsewhere = "Work"
        var run = started([on("x"), .wifi(wifi)], rules: r)
        XCTAssertEqual(profile(run.handle(.timer, now: at(5)), run), "Work")
        _ = run.handle(.pickedByHand, now: at(6))
        _ = run.handle(.network(.offline), now: at(10))
        _ = run.handle(pending, now: at(60))
        let step = run.handle(.timer, now: at(80))
        XCTAssertEqual(decided(step), AutoSwitch.unrecognised)
        XCTAssertEqual(profile(step, run), "Work")
    }

    func testAMoveToAnotherNamedWifiThroughAShortGapEndsThePick() {
        var r = rules(); r.assign(wifi: "Flat", profile: "Strict")
        var run = started([on("a"), .wifi(wifi)], rules: r)
        _ = run.handle(.timer, now: at(5))
        _ = run.handle(.pickedByHand, now: at(6))
        _ = run.handle(.network(.offline), now: at(10))
        _ = run.handle([on("a"), .wifi(.init(name: "Flat", secured: true))], now: at(13))
        XCTAssertEqual(profile(run.handle(.timer, now: at(18)), run), "Strict")
        // Back on the same Wi-Fi after a short gap, a pick holds.
        _ = run.handle(.pickedByHand, now: at(20))
        _ = run.handle(.network(.offline), now: at(30))
        _ = run.handle([on("a"), .wifi(.init(name: "Flat", secured: true))], now: at(33))
        XCTAssertNil(decided(run.handle(.timer, now: at(38))))
    }

    func testAPickOnANamedWifiEndsOnAnotherNameWithoutARuleToo() {
        var run = started([on("a"), .wifi(wifi)])
        _ = run.handle(.timer, now: at(5))
        _ = run.handle(.pickedByHand, now: at(6))
        _ = run.handle(.network(.offline), now: at(10))
        _ = run.handle([on("a"), .wifi(.init(name: "Guest", secured: true))], now: at(13))
        XCTAssertEqual(profile(run.handle(.timer, now: at(18)), run), "Home")
    }

    func testANameThatOnlyComparesEqualIsAnotherWifi() {
        XCTAssertNotEqual(WifiNetwork(name: "Caf\u{e9}", secured: true), WifiNetwork(name: "Cafe\u{301}", secured: true))
    }

    /// Open, or of a security that can't be read: never by name, however the name matches.
    /// Trusting a Wi-Fi for the pause is no rule for profiles: it never undoes a profile picked by hand.
    func testTrustingAWifiNeverUndoesAHandPick() {
        let before = rules(byName: false)
        var run = started([pending], rules: before)
        _ = run.handle(.pickedByHand, now: at(1))
        var trusting = before
        trusting.trust(wifi: "Home Wi-Fi", peer: "peer")
        _ = run.handle(.rules(trusting), now: at(2))
        XCTAssertNil(decided(run.handle(on("x"), now: at(3))))
        XCTAssertNil(decided(run.handle(.timer, now: at(20))))
        XCTAssertEqual(run.rules, trusting, "the rules a switch is checked against are the saved ones")
        // A rule for this network still applies over the pick.
        trusting.elsewhere = "Strict"
        _ = run.handle(.rules(trusting), now: at(30))
        XCTAssertEqual(profile(run.handle(.timer, now: at(40)), run), "Strict")
    }

    func testWhatTheProfilesMenuSaysOfThisWifi() {
        let office = WifiNetwork(name: "Office 5G", secured: true)
        var r = NetworkRules()
        r.assign(wifi: "Office 5G", profile: "Work")
        XCTAssertNil(r.entry(office, readable: true, profiles: ["Work"]), "the switch is off")
        XCTAssertNil(r.entry(nil, readable: false, profiles: ["Work"]), "off asks for nothing")
        r.byName = true
        XCTAssertEqual(r.entry(office, readable: true, profiles: ["Work"]), .assigned(wifi: "Office 5G", profile: "Work"))
        XCTAssertEqual(r.entry(.init(name: "Home", secured: true), readable: true, profiles: ["Work"]), .unassigned(wifi: "Home"))
        XCTAssertEqual(r.entry(nil, readable: false, profiles: ["Work"]), .unreadable)
        XCTAssertNil(r.entry(nil, readable: true, profiles: ["Work"]), "a cable")
        XCTAssertNil(r.entry(.init(name: "Office 5G", secured: false), readable: true, profiles: ["Work"]), "no password")
        XCTAssertNil(r.entry(office, readable: true, profiles: []), "nothing to assign")
        // Another spelling of the same letters is another Wi-Fi, and one list can't hold both.
        r.assign(wifi: "Caf\u{e9}", profile: "Work")
        XCTAssertNil(r.entry(.init(name: "Cafe\u{301}", secured: true), readable: true, profiles: ["Work"]))
        // A full list still shows what it holds, and offers nothing more.
        for i in 0..<NetworkRules.maxWifi { r.assign(wifi: "Wi-Fi \(i)", profile: "Work") }
        XCTAssertNil(r.entry(.init(name: "Home", secured: true), readable: true, profiles: ["Work"]))
        XCTAssertEqual(r.entry(office, readable: true, profiles: ["Work"]), .assigned(wifi: "Office 5G", profile: "Work"))
    }

    func testOpenOrUnreadableSecurityNeverMatchesAName() {
        for security: CWSecurity in [.none, .OWE, .oweTransition, .unknown] {
            XCTAssertNil(rules().wifiKey(WifiNetwork.read("Home Wi-Fi", security)), "\(security.rawValue)")
        }
        XCTAssertNotNil(rules().wifiKey(WifiNetwork.read("Home Wi-Fi", .wpa3Personal)))
    }
}

private struct SeededGenerator: RandomNumberGenerator {
    var state: UInt64
    init(seed: UInt64) { state = seed }
    mutating func next() -> UInt64 {
        state &+= 0x9E3779B97F4A7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58476D1CE4E5B9
        z = (z ^ (z >> 27)) &* 0x94D049BB133111EB
        return z ^ (z >> 31)
    }
}
