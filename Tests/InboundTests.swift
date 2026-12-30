import XCTest

/// "Let devices reach this Mac": off is today's config, every refusal, and the rules of opening and closing.
final class InboundTests: XCTestCase {

    func testServeChecksBothAddressesButAllowsOnlyTheOneWithTheChosenProgram() {
        var entry = TailnetServe.Entry(port: 443, target: 3100, web: true, program: "/Tools/Page", on: true)
        let mine = Inbound.Listener(id: 10, path: entry.program, uid: 501)
        let other = Inbound.Listener(id: 11, path: entry.program, uid: 502)
        let none = Inbound.Listener(id: -1, path: "", uid: 0)
        let changed = Inbound.Listener(id: 12, path: "/Tools/Other", uid: 501)
        func check(_ listeners: [Inbound.Listener?]) -> TailnetServe.Check {
            TailnetServe.check(3100, in: [], owner: 501, listeners: listeners)
        }
        XCTAssertEqual(check([other, mine]), .found(entry.program))
        XCTAssertEqual(check([nil, mine]), .found(entry.program))
        XCTAssertEqual(check([none, other]), .other)
        XCTAssertEqual(check([none, nil]), .unknown)
        XCTAssertEqual(check([none, none]), .none)
        XCTAssertEqual(TailnetServe.check(3100, in: [entry], owner: 501, listeners: [mine]), .listed)
        XCTAssertEqual(TailnetServe.listening(entry, owner: 501, listeners: [changed, mine]), .same)
        XCTAssertEqual(TailnetServe.listening(entry, owner: 501, listeners: [none, changed]), .another)
        XCTAssertEqual(TailnetServe.listening(entry, owner: 501, listeners: [none, none]), .none)
        XCTAssertTrue(TailnetServe.allows([entry], target: 3100, owner: 501, listener: mine))
        XCTAssertFalse(TailnetServe.allows([entry], target: 3101, owner: 501, listener: mine))
        for listener in [nil, other, none, changed, Inbound.Listener(id: 0, path: entry.program, uid: 501)] {
            XCTAssertFalse(TailnetServe.allows([entry], target: 3100, owner: 501, listener: listener))
        }
        XCTAssertFalse(TailnetServe.allows([entry], target: 3100, owner: 0, listener: .init(id: 1, path: entry.program, uid: 0)))
        entry.on = false
        XCTAssertFalse(TailnetServe.allows([entry], target: 3100, owner: 501, listener: mine))
        entry.on = true
        entry.program = "/sbin/launchd"
        XCTAssertFalse(TailnetServe.allows([entry], target: 3100, owner: 501, listener: .init(id: 1, path: entry.program, uid: 501)))
    }

    private let selfBundle = "(?i)^/Applications/unbraid\\.app/"

    private func pattern(_ path: String) -> String { Compiler.pattern(forPath: path, ignoringCase: true) }

    // MARK: The choice

    func testOnlyATailnetIPv4IsAnAddress() {
        XCTAssertTrue(Inbound.isTailnetAddress("100.64.0.1"))
        XCTAssertTrue(Inbound.isTailnetAddress("100.127.255.254"))
        for other in ["100.63.0.1", "100.128.0.1", "192.0.2.1", "100.64.0", "100.64.0.1.1", "100.064.0.1", "100.64.0.1/32", "fd7a::1", "example.org", ""] {
            XCTAssertFalse(Inbound.isTailnetAddress(other), other)
        }
    }

    func testTheRecordLearnsItsNodeAndGoesWithAnother() {
        let fresh = Inbound.Record()
        let known = fresh.noting(node: "a", address: "100.64.0.1")
        XCTAssertEqual(known, .init(node: "a", address: "100.64.0.1"))
        XCTAssertEqual(known?.noting(node: "a", address: "100.64.0.9")?.address, "100.64.0.9", "A new address of the same node")
        XCTAssertEqual(known?.noting(node: "a", address: nil)?.address, "100.64.0.1")
        XCTAssertNil(known?.noting(node: "b", address: "100.64.0.1"))
    }

    func testAChoiceHoldsForTheSameServerAndKeyWithReachOn() {
        var home = Home()
        home.tailscale = true
        home.tsAuthKey = "tskey-example"
        let marker = Inbound.Marker(home)
        XCTAssertFalse(marker.key?.contains("tskey") ?? true, "The key itself is not kept")
        XCTAssertTrue(marker.holds(home))
        var used = home
        used.tsAuthKey = nil
        XCTAssertTrue(marker.holds(used), "A used key that is removed is no other key")
        var other = home
        other.tsAuthKey = "tskey-other"
        XCTAssertFalse(marker.holds(other))
        other = home
        other.tsControlUrl = "https://headscale.example.org"
        XCTAssertFalse(marker.holds(other))
        other = home
        other.tailscale = false
        XCTAssertFalse(marker.holds(other))
    }

    // MARK: Who may be reached

    private func answer(_ found: Inbound.Listener?, ipProtocol: Int32 = 6, local: String = "100.64.0.1", port: Int32 = 8080,
                        owner: uid_t = 501, policy: Inbound.Policy? = .init(byDefault: true, refuse: [], allow: [])) -> Inbound.Answer {
        Inbound.answer(ipProtocol: ipProtocol, local: local, port: port, owner: owner, rules: policy.flatMap(Inbound.Rules.init)) { found }
    }

    func testOnlyAProgramTheOwnerRunsIsReached() {
        let mine = Inbound.Listener(id: 3, path: "/usr/local/bin/python3", uid: 501)
        XCTAssertEqual(answer(mine), .program(3))
        XCTAssertEqual(answer(nil), .unknown)
        XCTAssertEqual(answer(.init(id: -1, path: "", uid: -1)), .nobody, "Nothing listens, or on 127.0.0.1 only")
        XCTAssertEqual(answer(.init(id: 3, path: mine.path, uid: 0)), .refused, "Root")
        XCTAssertEqual(answer(.init(id: 3, path: mine.path, uid: 502)), .refused, "Another user")
        XCTAssertEqual(answer(.init(id: 3, path: mine.path, uid: -1)), .refused, "No user number")
        XCTAssertEqual(answer(.init(id: 3, path: "/sbin/launchd", uid: 501)), .refused, "A service started on demand")
        XCTAssertEqual(answer(.init(id: 3, path: "", uid: 501)), .refused)
        XCTAssertEqual(answer(mine, local: "fd7a:115c:a1e0::1"), .refused, "IPv4 only")
        XCTAssertEqual(answer(mine, policy: nil), .refused, "Not open")
        XCTAssertEqual(answer(mine, policy: .init(byDefault: true, refuse: ["("], allow: [])), .refused, "Unreadable rules")
        XCTAssertEqual(answer(mine, owner: 0), .refused)
    }

    /// The refusals the running setup makes: Block, Direct, a route that doesn't run, a saved proxy server's program
    /// and unbraid itself. An app that only follows a Direct default is reached.
    func testWhatTheSetupRefuses() {
        var setup = Setup()
        let vpn = setup.defaultRoute
        setup.apps = ["vpn": vpn, "blocked": BLOCK, "direct": DIRECT, "gone": "missing"]
        var proxy = Route(id: "p", loc: setup.routes[0].loc)
        proxy.socks5 = .init(name: "Proxy", host: "192.0.2.9", port: 1080, item: "item")
        proxy.socks5?.proxyApp = "helper"
        setup.routes.append(proxy)
        let paths = ["vpn": "/Applications/Vpn.app", "blocked": "/Applications/Blocked.app", "direct": "/Applications/Direct.app",
                     "gone": "/Applications/Gone.app", "helper": "/opt/homebrew/bin/helper"]
        var input = Compiler.Input(setup: setup, links: [:], apps: paths.mapValues { [pattern($0)] }, selfPattern: pattern("/Applications/unbraid.app/Contents/MacOS/unbraid"))
        func reached(_ input: Compiler.Input) -> Set<String> {
            let rules = Inbound.Rules(Inbound.policy(input, selfBundle: selfBundle))!
            var paths = paths.mapValues { $0.hasSuffix(".app") ? $0 + "/Contents/MacOS/x" : $0 }
            paths["unbraid"] = "/Applications/unbraid.app/Contents/MacOS/unbraid"
            paths["other"] = "/usr/local/bin/other"
            return Set(paths.filter { rules.reachable($0.value) }.keys)
        }
        XCTAssertEqual(reached(input), ["vpn", "other"])
        input.blocked = [vpn]
        XCTAssertEqual(reached(input), [], "The default's route doesn't run")
        input.blocked = []
        input.setup.defaultRoute = DIRECT
        XCTAssertEqual(reached(input), ["vpn", "other"], "A Direct default is followed")
        input.setup.defaultRoute = BLOCK
        XCTAssertEqual(reached(input), ["vpn"], "Under a Block default only apps with a route that runs")
    }

    func testAnAppInsideABundleFollowsTheDefaultNotItsOwner() {
        var setup = Setup()
        let vpn = setup.defaultRoute
        setup.apps = ["outer": vpn]
        setup.defaultRoute = BLOCK
        let input = Compiler.Input(setup: setup, links: [:], apps: ["outer": [pattern("/Applications/Outer.app")], "inner": [pattern("/Applications/Outer.app/Contents/Inner.app")]],
                                   selfPattern: pattern("/Applications/unbraid.app"))
        let rules = Inbound.Rules(Inbound.policy(input, selfBundle: selfBundle))!
        XCTAssertTrue(rules.reachable("/Applications/Outer.app/Contents/MacOS/x"))
        XCTAssertFalse(rules.reachable("/Applications/Outer.app/Contents/Inner.app/Contents/MacOS/x"))
    }

    // MARK: macOS's own services

    /// launchd holds Remote Login, File Sharing and Screen Sharing as root, on their own port, until someone connects.
    private func reaches(_ port: Int32, _ policy: Inbound.Policy?, ipProtocol: Int32 = 6) -> Inbound.Answer {
        answer(.init(id: 9, path: "/sbin/launchd", uid: 0), ipProtocol: ipProtocol, port: port, owner: 501, policy: policy)
    }

    func testTheServicesAreReachedOnTheirPortOverTCPOnlyWhenChosen() {
        let off = Inbound.Policy(byDefault: true, refuse: [], allow: [])
        var on = off
        on.sharing = true
        for port: Int32 in [22, 445, 5900] {
            XCTAssertEqual(reaches(port, off), .refused, "\(port): the choice is off")
            XCTAssertEqual(reaches(port, on), .program(9), "\(port): on, over TCP")
            XCTAssertEqual(reaches(port, on, ipProtocol: 17), .refused, "\(port): not over UDP")
        }
        for port: Int32 in [23, 88, 3283, 8080] {
            XCTAssertEqual(reaches(port, on), .refused, "\(port): no service of macOS listens here")
        }
        // Once someone has connected, the port is the service's own until it stops.
        XCTAssertEqual(answer(.init(id: 7, path: "/usr/sbin/smbd", uid: 0), port: 445, policy: on), .program(7))
        XCTAssertEqual(answer(.init(id: 7, path: "/usr/sbin/smbd", uid: 0), port: 445, policy: off), .refused)
        XCTAssertEqual(answer(.init(id: 7, path: "/usr/sbin/smbd", uid: 0), port: 5900, policy: on), .refused, "Not on another's port")
        XCTAssertEqual(answer(.init(id: 9, path: "/usr/local/sbin/smbd", uid: 0), port: 445, policy: on), .refused, "Another program root runs")
        XCTAssertEqual(answer(.init(id: 9, path: "/sbin/launchd", uid: 501), port: 445, policy: on), .refused, "launchd, but not as root")
    }

    func testTheRulesStillDecideAboutAService() {
        var on = Inbound.Policy(byDefault: true, refuse: [], allow: [], sharing: true)
        XCTAssertEqual(reaches(445, on), .program(9))
        on.refuse = [Compiler.pattern(forPath: Inbound.services[445]!)]
        XCTAssertEqual(reaches(445, on), .refused, "File Sharing on Block")
        XCTAssertEqual(reaches(5900, on), .program(9), "Screen Sharing is left")
        var closed = Inbound.Policy(byDefault: false, refuse: [], allow: [], sharing: true)
        for port: Int32 in [22, 445, 5900] {
            XCTAssertEqual(reaches(port, closed), .refused, "\(port): nothing follows a default that isn't followed")
        }
        closed.allow = [Compiler.pattern(forPath: Inbound.services[445]!)]
        XCTAssertEqual(reaches(445, closed), .program(9), "A route of its own")
        XCTAssertEqual(reaches(22, closed), .refused)
    }

    func testTheServicesAreKnown() {
        XCTAssertEqual(Inbound.services,
                       [22: "/usr/libexec/sshd-keygen-wrapper", 445: "/usr/sbin/smbd",
                        5900: "/System/Library/CoreServices/RemoteManagement/screensharingd.bundle/Contents/MacOS/screensharingd"])
        // As its own launchd files say (/System/Library/LaunchDaemons: ssh, com.apple.smbd, com.apple.screensharing).
        for (port, program) in Inbound.services {
            XCTAssertTrue(FileManager.default.isExecutableFile(atPath: program), "\(port): \(program)")
        }
    }

    func testAtLeastOneServiceIsReached() {
        var policy = Inbound.Policy(byDefault: true, refuse: [], allow: [])
        XCTAssertFalse(policy.reachesAnyService, "Off")
        policy.sharing = true
        XCTAssertTrue(policy.reachesAnyService)
        policy.refuse = Inbound.services.values.map { Compiler.pattern(forPath: $0) }.sorted()
        XCTAssertFalse(policy.reachesAnyService, "All three on Block")
        policy.refuse = [Compiler.pattern(forPath: Inbound.services[445]!)]
        XCTAssertTrue(policy.reachesAnyService, "Not all of them")
        policy.byDefault = false
        XCTAssertFalse(policy.reachesAnyService, "Nothing is let in")
        policy.allow = [Compiler.pattern(forPath: Inbound.services[5900]!)]
        XCTAssertTrue(policy.reachesAnyService, "Screen Sharing has a route of its own")
        policy.sharing = false
        XCTAssertFalse(policy.reachesAnyService, "Off, and no service is reached")
        XCTAssertFalse(Inbound.Policy(byDefault: true, refuse: ["("], allow: [], sharing: true).reachesAnyService, "Unreadable rules")
    }

    func testWhatTheSharingRowSays() {
        func line(_ main: Bool, _ on: Bool, _ blocked: Bool) -> String { InboundText.sharingLine(main: main, on: on, blocked: blocked) }
        XCTAssertEqual(line(false, true, true), "Turn on Let devices reach this Mac first.", "Never On without the switch above it")
        XCTAssertTrue(line(true, false, true).hasPrefix("Off"))
        XCTAssertTrue(line(true, true, false).hasPrefix("On · only"))
        XCTAssertTrue(line(true, true, true).hasPrefix("On · closed"))
        // Both questions and the help tell the same story.
        XCTAssertTrue(InboundText.confirm.contains { $0.contains("stay closed unless you allow them separately") })
        XCTAssertFalse(InboundText.help.contains { $0.hasPrefix("Not reachable") && $0.contains("Remote Login") })
    }

    func testAPolicyFromAnAppThatDoesNotKnowSharingAsksForNothing() throws {
        let old = #"{"revision":"r","at":1,"policy":{"byDefault":true,"refuse":[],"allow":[]}}"#
        let open = try JSONDecoder().decode(Inbound.Open.self, from: Data(old.utf8))
        XCTAssertFalse(open.policy.sharing)
        XCTAssertEqual(open.policy, Inbound.Policy(byDefault: true, refuse: [], allow: []))
        let asked = Inbound.Policy(byDefault: true, refuse: [], allow: [], sharing: true)
        let written = try JSONEncoder().encode(Inbound.Open(revision: "r", policy: asked, at: 1))
        XCTAssertEqual(try JSONDecoder().decode(Inbound.Open.self, from: written).policy, asked)
    }

    // MARK: Opening and closing

    /// The app closes one opening and asks for another at once; the extension may get to them the other way round.
    func testAnOlderOpeningNeverReplacesANewerOne() {
        var order = Inbound.Order()
        XCTAssertTrue(order.opens(501, at: 10))
        XCTAssertTrue(order.opens(501, at: 20), "Newer")
        XCTAssertFalse(order.opens(501, at: 10), "Overtaken")
        XCTAssertTrue(order.opens(502, at: 10), "Each user on their own")
        XCTAssertTrue(order.opens(501, at: 30))
        order.off(501, at: 40)
        XCTAssertFalse(order.opens(501, at: 35), "Decided before the last Off")
        XCTAssertTrue(order.opens(501, at: 50))
    }

    func testAnOffOvertakenByALaterOnRemovesNothing() {
        var order = Inbound.Order()
        order.off(501, at: 20)
        XCTAssertTrue(order.stands(501, off: 20))
        order.on(501, at: 30)
        XCTAssertFalse(order.stands(501, off: 20), "The On was accepted before the Off had finished")
        XCTAssertTrue(order.stands(502, off: 20), "Another user's On")
        order.off(501, at: 40)
        XCTAssertTrue(order.stands(501, off: 40))
    }

    func testALaterOffAlwaysWins() {
        var order = Inbound.Order()
        XCTAssertTrue(order.allows(501, at: 10))
        order.off(501, at: 20)
        order.off(501, at: 15)
        XCTAssertFalse(order.allows(501, at: 19), "Decided before the Off")
        XCTAssertFalse(order.allows(501, at: 20))
        XCTAssertTrue(order.allows(501, at: 21))
        XCTAssertTrue(order.allows(502, at: 1), "Another user's Off")
    }

    func testOneOpeningPerKeyAndOneMoreWhenTheEngineStaysShut() {
        let key = Inbound.Key(watch: 1, revision: "r", policy: .init(byDefault: true, refuse: [], allow: []), address: "100.64.0.1")
        var gate = Inbound.Gate()
        XCTAssertEqual(gate.next(nil), .keep)
        XCTAssertEqual(gate.next(key), .open(key))
        XCTAssertEqual(gate.next(key), .keep)
        XCTAssertEqual(gate.report(shut: true), .keep, "The first report may be older than the opening")
        XCTAssertEqual(gate.report(shut: false), .keep)
        XCTAssertEqual(gate.report(shut: true), .open(key))
        XCTAssertEqual(gate.report(shut: true), .keep, "Once")
        var other = key
        other.revision = "s"
        XCTAssertEqual(gate.next(other), .open(other))
        XCTAssertEqual(gate.next(nil), .close)
        XCTAssertEqual(gate.next(nil), .keep)
        XCTAssertEqual(gate.next(key), .open(key))
        gate.failed()
        XCTAssertEqual(gate.next(key), .open(key))
    }

    /// A lost opening is asked for again by itself, less and less often, and not for ever.
    func testALostOpeningIsAskedForAgain() {
        XCTAssertEqual((0..<7).map(Inbound.Gate.again(after:)), [.seconds(5), .seconds(10), .seconds(20), .seconds(40), .seconds(80), nil, nil])
    }

    func testOnlyTheEnginesReportSaysOpen() {
        func shown(signedIn: Bool = true, reach: Bool = true, choice: Bool = true, saving: Bool? = nil, failed: Bool = false, connected: Bool = true,
                   paused: Bool = false, engineOpen: Bool = true, address: String? = "100.64.0.1", opened: Bool = true) -> Inbound.Shown {
            Inbound.shown(signedIn: signedIn, reach: reach, choice: choice, saving: saving, failed: failed, connected: connected, paused: paused,
                          running: true, engineOpen: engineOpen, address: address, opened: opened)
        }
        XCTAssertEqual(shown(), .open("100.64.0.1"))
        XCTAssertEqual(shown(engineOpen: false), .waiting)
        XCTAssertEqual(shown(opened: false), .waiting)
        XCTAssertEqual(shown(engineOpen: false, address: nil), .noAddress)
        XCTAssertEqual(shown(choice: false), .off)
        XCTAssertEqual(shown(choice: false, saving: false), .turningOff, "Not off until the extension answered")
        XCTAssertEqual(shown(choice: false, failed: true), .saveFailed)
        XCTAssertEqual(shown(saving: true), .turningOn)
        XCTAssertEqual(shown(connected: false, paused: true), .paused)
        XCTAssertEqual(shown(connected: false), .unbraidOff)
        XCTAssertEqual(shown(signedIn: false), .signedOut)
        XCTAssertEqual(shown(reach: false), .reachOff)
        XCTAssertFalse(InboundText.note(on: false, address: nil).contains("IPv4"))
        XCTAssertTrue(InboundText.note(on: true, address: "100.64.0.1").contains("100.64.0.1:8080"))
    }

    // MARK: The app quits and comes back

    private func what(_ change: (inout Inbound.Held.What) -> Void = { _ in }) -> Inbound.Held.What {
        var w = Inbound.Held.What(owner: 501, revision: "r", policy: .init(byDefault: true, refuse: ["a"], allow: []), instance: 7,
                                  stableID: "n", userID: 3, addresses: ["100.64.0.1"])
        change(&w)
        return w
    }

    func testAnOpeningEndsWithItsConnectionAtOnce() {
        var held = Inbound.Held(arm: 1, what: what())
        XCTAssertEqual(held.ended(held.hold), .close, "A crash, Off, a change: nothing was said before")
        XCTAssertNil(held.takeOver(what()), "Two apps at once: the second makes an opening of its own")
        XCTAssertEqual(held.ended(.init(arm: 0, number: 0)), .nothing, "The end of an older opening")
    }

    func testAnAppThatQuitAndComesBackTakesItsOpeningOver() throws {
        var held = Inbound.Held(arm: 1, what: what())
        let first = held.hold
        held.quits(first)
        XCTAssertEqual(held.ended(first), .closeLater)
        let second = try XCTUnwrap(held.takeOver(what()))
        XCTAssertEqual(held.ended(first), .nothing, "The old connection's end, or its minute, comes after the new app")
        XCTAssertEqual(held.ended(second), .close, "Closed at once again from here on")
        XCTAssertNil(held.takeOver(what()), "Taken once")
        held.quits(first)
        XCTAssertEqual(held.ended(second), .close, "Only the one that holds it can quit")
    }

    func testAnythingElseIsAnotherOpening() {
        let changes: [(inout Inbound.Held.What) -> Void] = [
            { $0.owner = 502 }, { $0.revision = "s" }, { $0.policy.refuse = ["a", "b"] }, { $0.policy.byDefault = false },
            { $0.policy.sharing = true },
            { $0.instance = 8 }, { $0.stableID = "m" }, { $0.userID = 4 }, { $0.addresses = ["100.64.0.2"] },
        ]
        for (n, change) in changes.enumerated() {
            var held = Inbound.Held(arm: 1, what: what())
            held.quits(held.hold)
            XCTAssertNil(held.takeOver(what(change)), "\(n)")
            XCTAssertEqual(held.ended(held.hold), .closeLater, "\(n): it still closes by itself")
        }
    }

    // MARK: Offering this Mac as an exit node

    func testEveryStateOfTheExitNodeOffer() {
        func shown(signedIn: Bool = true, reach: Bool = true, exitInUse: Bool = false, choice: Bool = true, saving: Bool? = nil,
                   failed: ExitNodeOffer.Failure? = nil, approved: Bool? = true, connected: Bool = true, paused: Bool = false, running: Bool = true,
                   engineOffers: Bool = true) -> ExitNodeOffer.Shown {
            ExitNodeOffer.shown(signedIn: signedIn, reach: reach, exitInUse: exitInUse, choice: choice, saving: saving,
                                failed: failed, approved: approved, connected: connected, paused: paused, running: running,
                                engineOffers: engineOffers)
        }
        XCTAssertEqual(shown(), .sharing)
        XCTAssertEqual(shown(approved: nil), .waiting)
        XCTAssertEqual(shown(approved: false), .waiting)
        XCTAssertEqual(shown(engineOffers: false), .waiting, "The engine wasn't built to share")
        XCTAssertEqual(shown(running: false), .reconnect)
        XCTAssertEqual(shown(paused: true), .paused)
        XCTAssertEqual(shown(connected: false), .unbraidOff)
        XCTAssertEqual(shown(exitInUse: true), .exitInUse)
        XCTAssertEqual(shown(exitInUse: true, choice: false), .exitInUse, "Off: the switch is disabled")
        XCTAssertEqual(shown(choice: false), .off)
        XCTAssertEqual(shown(choice: false, saving: false), .turningOff, "Not off until the extension answered")
        XCTAssertEqual(shown(choice: false, failed: .off), .offFailed)
        XCTAssertEqual(shown(choice: false, failed: .on), .onFailed)
        XCTAssertEqual(shown(choice: false, saving: true, failed: .on), .turningOn)
        XCTAssertEqual(shown(saving: true), .turningOn)
        XCTAssertEqual(shown(signedIn: false), .signedOut)
        XCTAssertEqual(shown(reach: false), .reachOff)
        // With an exit node in use the switch can only be turned off, and never while a change waits.
        func enabled(on: Bool, saving: Bool? = nil) -> Bool {
            ExitNodeOffer.switchEnabled(signedIn: true, reach: true, exitInUse: true, on: on, saving: saving)
        }
        XCTAssertTrue(enabled(on: true))
        XCTAssertFalse(enabled(on: false))
        XCTAssertTrue(ExitNodeOffer.switchEnabled(signedIn: true, reach: true, exitInUse: false, on: false, saving: nil))
        XCTAssertFalse(enabled(on: true, saving: true))
        XCTAssertFalse(ExitNodeOffer.switchEnabled(signedIn: false, reach: true, exitInUse: false, on: false, saving: nil))
        XCTAssertFalse(ExitNodeOffer.switchEnabled(signedIn: true, reach: false, exitInUse: false, on: false, saving: nil))
    }

    func testWhatTheExitNodeRowSays() {
        func line(_ s: ExitNodeOffer.Shown) -> String { ExitNodeText.line(s) }
        XCTAssertEqual(line(.off), "Let others use this Mac's internet connection.")
        XCTAssertEqual(line(.turningOn), "Turning on…")
        XCTAssertEqual(line(.turningOff), "Turning off…")
        XCTAssertEqual(line(.waiting), "Waiting for approval in Tailscale.")
        XCTAssertEqual(line(.sharing), "Sharing this Mac's internet connection.")
        XCTAssertEqual(line(.paused), "Sharing paused. Resume unbraid to continue.")
        XCTAssertEqual(line(.unbraidOff), "Sharing stopped. Turn on unbraid to continue.")
        XCTAssertEqual(line(.reconnect), "Waiting for Tailscale to reconnect.")
        XCTAssertEqual(line(.signedOut), InboundText.line(.signedOut), "As Inbound says it")
        XCTAssertEqual(line(.reachOff), InboundText.line(.reachOff), "As Inbound says it")
        XCTAssertEqual(line(.exitInUse), "Stop using the exit node in Routes first.")
        XCTAssertEqual(line(.onFailed), "Couldn't save this choice. Try again.")
        XCTAssertEqual(line(.offFailed), "Couldn't stop sharing. Pause unbraid and try again.")
        XCTAssertEqual(ExitNodeText.section, "Share this Mac's connection")
        XCTAssertEqual(ExitNodeText.footer, "Sharing stops when you pause or turn off unbraid, or when this Mac sleeps. Only IPv4 connections are supported.")
        XCTAssertEqual(ExitNodeText.approval(name: "example-mac", ownServer: false),
                       "In Machines, open the menu for example-mac and choose Edit route settings. Select Use as exit node, then Save. Or ask your Tailscale admin.")
        XCTAssertEqual(ExitNodeText.approval(name: "example-mac", ownServer: true), "Ask your server administrator to approve example-mac.")
        XCTAssertEqual(ExitNodeText.adminConsole, "https://login.tailscale.com/admin/machines")
        XCTAssertEqual(ExitNodeText.confirmTitle, "Offer this Mac as an exit node?")
        XCTAssertEqual(ExitNodeText.confirm, [
            "People allowed by your Tailscale rules can use this Mac's regular internet connection.",
            "Their traffic bypasses unbraid's VPN routes. Websites see this network's public IP address.",
            "Tailscale approval is required. Sites that require IPv6 won't work through this Mac.",
        ])
    }

    func testLocalNetworksWords() {
        let a = LocalNetworks.State(range: "10.42.0.0/24", here: true, approved: true)
        let b = LocalNetworks.State(range: "10.43.0.0/24", here: true, approved: true)
        let pending = LocalNetworks.State(range: "10.44.0.0/24", here: true, approved: false)
        let away = LocalNetworks.State(range: "10.45.0.0/24", here: false, approved: true)
        func line(_ states: [LocalNetworks.State] = [a], signedIn: Bool = true, reach: Bool = true, saving: Bool? = nil,
                  failed: ExitNodeOffer.Failure? = nil, connected: Bool = true, paused: Bool = false, running: Bool = true) -> String {
            LocalNetworksText.line(LocalNetworksOffer.shown(signedIn: signedIn, reach: reach, choice: states.map(\.range), saving: saving,
                                                            failed: failed, states: states, connected: connected, paused: paused, running: running))
        }
        XCTAssertEqual(line(signedIn: false), "Sign in to Tailscale to use this.")
        XCTAssertEqual(line(reach: false), "Turn on Reach your tailnet first.")
        XCTAssertEqual(line([]), "Share printers, storage and other devices on networks you choose.")
        XCTAssertEqual(line(saving: true), "Turning on…")
        XCTAssertEqual(line(saving: false), "Turning off…")
        XCTAssertEqual(line([], failed: .on), "Couldn't start sharing. Try again.")
        XCTAssertEqual(line(failed: .on), "Sharing 10.42.0.0/24.", "A refused edit leaves what was shared")
        XCTAssertEqual(line(failed: .off), "Couldn't stop sharing. Pause unbraid and try again.")
        XCTAssertEqual(line(paused: true), "Sharing paused. Resume unbraid to continue.")
        XCTAssertEqual(line(connected: false), "Sharing stopped. Turn on unbraid to continue.")
        XCTAssertEqual(line(running: false), "Waiting for Tailscale to reconnect.")
        XCTAssertEqual(line([away]), "This Mac isn't connected to any selected network.")
        XCTAssertEqual(line([pending]), "Waiting for approval in Tailscale.")
        XCTAssertEqual(line(), "Sharing 10.42.0.0/24.")
        XCTAssertEqual(line([a, b]), "Sharing 2 networks.")
        XCTAssertEqual(line([a, pending, away]), "1 active, 1 awaiting approval, 1 unavailable.")
        XCTAssertEqual(line([pending, away]), "1 awaiting approval, 1 unavailable.")
        XCTAssertEqual(line([a, away]), "1 active, 1 unavailable.")
        XCTAssertEqual(line([a, pending]), "1 active, 1 awaiting approval.")
        for exit in [true, false] {
            let both = exit ? "Use as exit node and " : ""
            XCTAssertEqual(LocalNetworksText.approval(name: "Mac", ownServer: false, exit: exit, pending: [pending.range]),
                           "In Machines, open the menu for Mac and choose Edit route settings. Select \(both)the networks listed here, then Save. Or ask your Tailscale admin.\n10.44.0.0/24")
        }
    }
}
