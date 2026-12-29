import XCTest
import os

private func link(_ sv: Server) -> Link {
    .wg(sv, WgPeer(name: sv.name, privateKey: "priv", address: ["10.5.0.2/32"], publicKey: sv.publicKey, endpoint: "\(sv.ip):51820", allowedIps: ["0.0.0.0/0"]))
}

private struct Down: Error {}

/// `best` is what connect() returns for an unpinned location; a pinned one returns its own server.
private struct Fake: Provider {
    var best: [Server]
    var online = true
    var trusted = true
    var oneKey = false
    var failIfCalled = false
    var cancelBeforeReturning = false
    var missingPin = false
    var beforeConnect: (@Sendable (Location) throws -> Void)? = nil
    /// What the provider's latest list says about a kept server under the page settings.
    var suitsServer = true
    /// What the provider says about taking a disguised tunnel; nil = nothing.
    var disguise: Disguise? = nil
    /// The port the provider takes multi-hop tunnels on; nil = none.
    var hop: Int? = nil
    var ss: SsHop? = nil
    var id = "fake"
    let name = "Fake"
    let fields: [Field] = []
    let help = ""
    func signIn(_ input: [String: String]) async throws -> String { "acc" }
    func countries(_ account: String) async throws -> [Country] { [] }
    func connect(_ loc: Location, _ account: String) async throws -> Link {
        if failIfCalled { XCTFail("Offline picking called connect"); throw Down() }
        guard online else { throw Down() }
        try beforeConnect?(loc)
        if missingPin, let pin = loc.pinned { throw Catalog.Gone(provider: name, server: pin.name) }
        if cancelBeforeReturning { withUnsafeCurrentTask { $0?.cancel() } }
        return marked(link(loc.pinned ?? best[0]))
    }
    private func marked(_ l: Link) -> Link {
        guard disguise != nil || hop != nil || ss != nil, case .wg(let s, var p, let ports, let entries) = l else { return l }
        p.disguise = disguise
        p.hopPort = hop
        p.ss = ss
        return .wg(s, p, ports: ports, entries: entries)
    }
    func servers(_ loc: Location, _ account: String, limit: Int) async throws -> [Server] {
        if failIfCalled { XCTFail("Offline picking called servers"); throw Down() }
        return best
    }
    func trusts(_ link: Link, _ account: String) -> Bool { trusted }
    func suits(_ server: Server, opts: [String: String]) -> Bool { suitsServer }
}

final class LinkPickerTests: XCTestCase {
    private func server(_ n: String, ip: String? = nil, host: String = "shared.example") -> Server {
        Server(name: n, host: host, ip: ip ?? "10.0.0.\(n.count)", publicKey: "pub", load: 0)
    }

    private func setup(_ routes: Route...) -> Setup {
        Setup(routes: routes, defaultRoute: routes[0].id, apps: Dictionary(uniqueKeysWithValues: routes.dropFirst().map { ("app.\($0.id)", $0.id) }))
    }

    private func pick(_ s: Setup, _ p: Fake, last: [String: Link] = [:]) async throws -> [String: Link] {
        try await LinkPicker.pick(s, keep: [:], applied: nil, appliedAccounts: [:], accounts: ["fake": "acc"], last: last) { $0 == "fake" ? p : nil }.links
    }

    private func route(_ id: String, _ cc: String = "NL", pinned: Server? = nil) -> Route {
        Route(id: id, loc: Location(provider: "fake", countryCode: cc, pinned: pinned))
    }

    private let a = Server(name: "a", host: "shared.example", ip: "10.0.0.1", publicKey: "pub", load: 0)
    private let b = Server(name: "bb", host: "shared.example", ip: "10.0.0.9", publicKey: "pub", load: 0)

    func testRemovedPinStaysBlockedAcrossLaterPicks() async throws {
        let r = route("1", pinned: a), s = setup(r)
        let cache = [LinkPicker.cacheKey(r, account: "acc"): link(a)]
        let first = try await LinkPicker.pick(s, keep: [:], applied: nil, appliedAccounts: [:],
            accounts: ["fake": "acc"], last: cache) { _ in Fake(best: [a], missingPin: true) }
        XCTAssertTrue(first.links.isEmpty)
        XCTAssertEqual(first.blocked, ["1": .noLongerOffered(a.name)])
        var gone = LinkPicker.RemovedPins()
        gone.remember(first.blocked, setup: s, accounts: ["fake": "acc"])
        gone.update(s, accounts: ["fake": "acc"])
        // Neither a provider's saved-pin fallback, a kept link nor the offline cache can revive it.
        for offline in [false, true] {
            for keep in [[:], ["1": link(a)]] {
                let next = try await LinkPicker.pick(s, keep: keep, applied: s, appliedAccounts: ["fake": "acc"],
                    accounts: ["fake": "acc"], last: cache, gone: gone, offline: offline) { _ in
                    Fake(best: [a], failIfCalled: true)
                }
                XCTAssertTrue(next.links.isEmpty)
                XCTAssertTrue(next.remember.isEmpty)
                XCTAssertEqual(next.blocked, first.blocked)
            }
        }
        gone = LinkPicker.RemovedPins()
        let reconnected = try await LinkPicker.pick(s, keep: [:], applied: nil, appliedAccounts: [:],
            accounts: ["fake": "acc"], last: cache, gone: gone) { _ in Fake(best: [a], online: false) }
        XCTAssertEqual(reconnected.links["1"]?.server, a)
    }

    /// A pinned server left out of one readable list is looked up once more before the route is called gone: a single
    /// answer from a cache that was caught mid-update is not proof (Android 09cdf0d; L02-1, L04-2, L05-1).
    func testAPinMissingFromOneListReadIsLookedUpOnceMore() async throws {
        /// How often a provider was asked, from inside a value type.
        final class Reads: @unchecked Sendable {
            private let lock = NSLock()
            private var n = 0
            func bump() -> Int { lock.lock(); defer { lock.unlock() }; n += 1; return n }
            var count: Int { lock.lock(); defer { lock.unlock() }; return n }
        }
        /// A list whose first answer leaves the pinned server out.
        struct Blinking: Provider {
            let id = "fake", name = "Fake"
            let fields: [Field] = []
            let help = ""
            let reads: Reads
            let server: Server
            func signIn(_ input: [String: String]) async throws -> String { "acc" }
            func countries(_ account: String) async throws -> [Country] { [] }
            func connect(_ loc: Location, _ account: String) async throws -> Link {
                if reads.bump() == 1 { throw Catalog.Gone(provider: name, server: loc.pinned?.name ?? "a") }
                let sv = loc.pinned ?? server
                return .wg(sv, WgPeer(name: sv.name, privateKey: "priv", address: ["10.5.0.2/32"], publicKey: sv.publicKey,
                                      endpoint: "\(sv.ip):51820", allowedIps: ["0.0.0.0/0"]))
            }
            func servers(_ loc: Location, _ account: String, limit: Int) async throws -> [Server] { [server] }
            func trusts(_ link: Link, _ account: String) -> Bool { true }
            func suits(_ server: Server, opts: [String: String]) -> Bool { true }
        }
        let reads = Reads()
        let r = route("1", pinned: a)
        let result = try await LinkPicker.pick(setup(r), keep: [:], applied: nil, appliedAccounts: [:],
            accounts: ["fake": "acc"], last: [:]) { _ in Blinking(reads: reads, server: a) }
        XCTAssertTrue(result.blocked.isEmpty, "\(result.blocked)")
        XCTAssertEqual(result.links["1"]?.server, a)
        XCTAssertEqual(reads.count, 2, "one look-up, one retry")
    }

    /// The retry is one, never a loop: two readable lists without the pin still block it, after exactly two reads.
    func testAPinMissingFromTwoReadsIsGoneAfterTwo() async throws {
        final class Reads: @unchecked Sendable {
            private let lock = NSLock()
            private var n = 0
            func bump() -> Int { lock.lock(); defer { lock.unlock() }; n += 1; return n }
            var count: Int { lock.lock(); defer { lock.unlock() }; return n }
        }
        struct Endless: Provider {
            let id = "fake", name = "Fake"
            let fields: [Field] = []
            let help = ""
            let reads: Reads
            let server: Server
            func signIn(_ input: [String: String]) async throws -> String { "acc" }
            func countries(_ account: String) async throws -> [Country] { [] }
            func connect(_ loc: Location, _ account: String) async throws -> Link {
                _ = reads.bump()
                throw Catalog.Gone(provider: name, server: loc.pinned?.name ?? server.name)
            }
            func servers(_ loc: Location, _ account: String, limit: Int) async throws -> [Server] { [server] }
            func trusts(_ link: Link, _ account: String) -> Bool { true }
            func suits(_ server: Server, opts: [String: String]) -> Bool { true }
        }
        let reads = Reads()
        let r = route("1", pinned: a)
        let result = try await LinkPicker.pick(setup(r), keep: [:], applied: nil, appliedAccounts: [:],
            accounts: ["fake": "acc"], last: [:]) { _ in Endless(reads: reads, server: a) }
        XCTAssertEqual(result.blocked, ["1": .noLongerOffered(a.name)])
        XCTAssertTrue(result.links.isEmpty)
        XCTAssertEqual(reads.count, 2, "a second readable list without the pin is what confirms it is gone")
    }

    func testPinMissingThenOfflineKeepsTrustedCacheButAccountRefusalDoesNot() async throws {
        let held = route("held", pinned: a)
        let sibling = route("sibling", pinned: b)
        let s = setup(held, sibling)
        let cache = [LinkPicker.cacheKey(held, account: "acc"): link(a)]
        for refused in [false, true] {
            let reads = OSAllocatedUnfairLock(initialState: 0)
            let fake = Fake(best: [a], beforeConnect: { loc in
                guard loc.pinned?.name == "a" else { return }
                let count = reads.withLock { n in n += 1; return n }
                if count == 1 { throw Catalog.Gone(provider: "Fake", server: "a") }
                if refused { throw AuthError("Token refused") }
                throw Down()
            })
            let result = try await LinkPicker.pick(s, keep: [:], applied: nil, appliedAccounts: [:], accounts: ["fake": "acc"],
                                                   last: cache) { _ in fake }
            XCTAssertEqual(reads.withLock { $0 }, 2)
            if refused {
                XCTAssertTrue(result.links.isEmpty)
                for id in ["held", "sibling"] {
                    if case .refused = result.blocked[id] {} else { XCTFail("Expected account refusal for \(id)") }
                }
            } else {
                XCTAssertEqual(result.links.mapValues(\.server), ["held": a, "sibling": b])
                XCTAssertTrue(result.blocked.isEmpty)
            }
            var removed = LinkPicker.RemovedPins()
            removed.remember(result.blocked, setup: s, accounts: ["fake": "acc"])
            XCTAssertNil(removed.reason(for: held))
        }
    }

    func testAnUnusableAirvpnPinDoesNotBlockAnotherNameOnTheSameHost() async throws {
        var held = route("held", pinned: a); held.loc.provider = "airvpn"
        var healthy = route("healthy", pinned: b); healthy.loc.provider = "airvpn"
        let s = setup(held, healthy)
        let fake = Fake(best: [b], beforeConnect: { loc in
            if loc.pinned?.name == "a" { throw Catalog.UnusableKey(server: "a") }
        }, id: "airvpn")
        let result = try await LinkPicker.pick(s, keep: [:], applied: nil, appliedAccounts: [:],
                                               accounts: ["airvpn": "acc"], last: [:]) { _ in fake }
        XCTAssertEqual(result.links.mapValues(\.server), ["healthy": b])
        if case .unreachable = result.blocked[held.id] {} else { XCTFail("Expected the unusable pin to be held") }
    }

    func testRemovedPinsUseProviderAndHostname() async throws {
        let r = route("1", pinned: a)
        var sameHost = a; sameHost.ip = "10.0.0.88"; sameHost.publicKey = "new-key"
        var otherHost = a; otherHost.host = "other.example"
        let shared = route("2", "DE", pinned: sameHost)
        var otherProvider = route("3", pinned: a); otherProvider.loc.provider = "other"
        let other = route("4", pinned: otherHost)
        let s = setup(r, shared, otherProvider, other)
        var gone = LinkPicker.RemovedPins()
        gone.remember(["1": .noLongerOffered(a.name)], setup: s, accounts: ["fake": "acc"])
        let result = try await LinkPicker.pick(s, keep: [:], applied: nil, appliedAccounts: [:],
            accounts: ["fake": "acc", "other": "acc"], last: [:], gone: gone) { id in Fake(best: [a], id: id) }
        XCTAssertEqual(Set(result.blocked.keys), ["1", "2"])
        XCTAssertEqual(Set(result.links.keys), ["3", "4"])
    }

    /// AirVPN gives every server of a country one host name. Two routes pinned to two of them, restored without their
    /// addresses, keep a cached tunnel each, and one server gone doesn't block the other. NordVPN's servers can be gone
    /// for one technology and not another: a NordLynx route isn't blocked by its server leaving the OpenVPN list.
    func testPinsSharingAHostStayApart() async throws {
        let one = Server(name: "Alphard", host: "se.vpn.airdns.org", ip: "", publicKey: "", load: 0)
        let two = Server(name: "Muscida", host: "se.vpn.airdns.org", ip: "", publicKey: "", load: 0)
        func air(_ id: String, _ pin: Server) -> Route { Route(id: id, loc: Location(provider: "airvpn", countryCode: "SE", pinned: pin)) }
        let r1 = air("1", one), r2 = air("2", two)
        XCTAssertNotEqual(LinkPicker.cacheKey(r1, account: "acc"), LinkPicker.cacheKey(r2, account: "acc"))
        XCTAssertNotEqual(LinkPicker.pinKey(r1.loc), LinkPicker.pinKey(r2.loc))
        let s = setup(r1, r2)
        var gone = LinkPicker.RemovedPins()
        gone.remember(["1": .noLongerOffered(one.name)], setup: s, accounts: ["airvpn": "acc"])
        XCTAssertEqual(gone.reason(for: r1), .noLongerOffered(one.name))
        XCTAssertNil(gone.reason(for: r2))
        // A pinned server with an address keeps the key it had.
        var addressed = r1; addressed.loc.pinned?.ip = "10.0.0.1"
        XCTAssertTrue(LinkPicker.cacheKey(addressed, account: "acc").hasSuffix("|10.0.0.1"))

        let nord = Server(name: "Sweden #1", host: "se1.nordvpn.com", ip: "10.0.0.2", publicKey: "", load: 0)
        let lynx = Route(id: "3", loc: Location(provider: "nord", countryCode: "SE", pinned: nord))
        var ovpn = lynx; ovpn.id = "4"; ovpn.loc.proto = "openvpn_udp"
        XCTAssertNotEqual(LinkPicker.pinKey(lynx.loc), LinkPicker.pinKey(ovpn.loc))
        var nordGone = LinkPicker.RemovedPins()
        nordGone.remember(["4": .noLongerOffered(nord.name)], setup: setup(lynx, ovpn), accounts: ["nord": "acc"])
        XCTAssertNil(nordGone.reason(for: lynx))
        XCTAssertNotNil(nordGone.reason(for: ovpn))
    }

    func testRemovedPinsForgetChangedOrDeletedLocationsButKeepInactiveRoutes() {
        let r = route("1", pinned: a)
        var s = setup(r)
        var gone = LinkPicker.RemovedPins()
        gone.remember(["1": .noLongerOffered(a.name)], setup: s, accounts: ["fake": "acc"])
        s.defaultRoute = DIRECT
        s.routes[0].hue = 3
        gone.update(s, accounts: ["fake": "acc"])
        XCTAssertNotNil(gone.reason(for: r))
        s.routes[0].loc.countryCode = "DE"
        gone.update(s, accounts: ["fake": "acc"])
        XCTAssertNil(gone.reason(for: r))
        gone.remember(["1": .noLongerOffered(a.name)], setup: setup(r), accounts: ["fake": "acc"])
        gone.update(Setup(), accounts: ["fake": "acc"])
        XCTAssertNil(gone.reason(for: r))
    }

    func testRemovedPinsForgetOnlyTheProviderWhoseAccountChanged() async throws {
        let r = route("1", pinned: a)
        var other = route("2", pinned: a); other.loc.provider = "other"
        let s = setup(r, other), accounts = ["fake": "acc", "other": "other-acc"]
        for changed in [["other": "other-acc"], ["fake": "new-acc", "other": "other-acc"]] {
            var gone = LinkPicker.RemovedPins()
            gone.remember(["1": .noLongerOffered(a.name), "2": .noLongerOffered(a.name)], setup: s, accounts: accounts)
            gone.update(s, accounts: accounts)
            XCTAssertNotNil(gone.reason(for: r))
            gone.update(s, accounts: changed)
            XCTAssertNil(gone.reason(for: r))
            XCTAssertNotNil(gone.reason(for: other))
            gone.update(s, accounts: accounts)
            let picked = try await LinkPicker.pick(s, keep: [:], applied: nil, appliedAccounts: [:], accounts: accounts,
                                                  last: [:], gone: gone) { Fake(best: [self.a], id: $0) }
            XCTAssertEqual(picked.links["1"]?.server, a)
            XCTAssertEqual(picked.blocked, ["2": .noLongerOffered(a.name)])
        }
    }

    func testRemovedPinsForgetANewSignInWithTheSameCredentials() {
        let r = route("1", pinned: a)
        var other = route("2", pinned: a); other.loc.provider = "other"
        let s = setup(r, other), accounts = ["fake": "acc", "other": "other-acc"]
        var gone = LinkPicker.RemovedPins()
        gone.remember(["1": .noLongerOffered(a.name), "2": .noLongerOffered(a.name)], setup: s, accounts: accounts)
        gone.forget("fake")
        gone.update(s, accounts: accounts)
        XCTAssertNil(gone.reason(for: r))
        XCTAssertNotNil(gone.reason(for: other))
    }

    func testRemovedPinFromAnOlderAccountIsDiscarded() {
        let r = route("1", pinned: a), s = setup(r)
        var gone = LinkPicker.RemovedPins()
        gone.remember(["1": .noLongerOffered(a.name)], setup: s, accounts: ["fake": "old"])
        gone.update(s, accounts: ["fake": "new"])
        XCTAssertNil(gone.reason(for: r))
    }

    func testTemporaryFailureDoesNotRememberARemovedPin() {
        let r = route("1", pinned: a)
        var gone = LinkPicker.RemovedPins()
        gone.remember(["1": .unreachable("offline")], setup: setup(r), accounts: ["fake": "acc"])
        XCTAssertNil(gone.reason(for: r))
    }

    func testCancelledProviderSuccessIsDiscarded() async {
        let s = setup(route("1")), server = a
        let task = Task {
            try await LinkPicker.pick(s, keep: [:], applied: nil, appliedAccounts: [:], accounts: ["fake": "acc"], last: [:]) { _ in
                Fake(best: [server], cancelBeforeReturning: true)
            }
        }
        do { _ = try await task.value; XCTFail("A cancelled lookup returned a usable tunnel") }
        catch { XCTAssertTrue(error is CancellationError) }
    }

    func testOfflinePickingKeepsTrustedLinksAndBlocksMissingRoutesWithoutCallingProviders() async throws {
        let s = setup(route("1"), route("2", "DE"))
        let result = try await LinkPicker.pick(s, keep: ["1": link(a)], applied: s, appliedAccounts: ["fake": "acc"],
            accounts: ["fake": "acc"], last: [:], offline: true) { _ in Fake(best: [], failIfCalled: true) }
        XCTAssertEqual(result.links["1"]?.server, a)
        XCTAssertEqual(result.blocked, ["2": .waiting])
    }

    /// A kept tunnel on a server the provider's latest list no longer suits (Mullvad's owned-only setting) isn't kept;
    /// a pinned route's server always stays.
    func testKeptLinkOnAServerThatNoLongerSuitsIsNotKept() async throws {
        let s = setup(route("1")), a = self.a
        let run: (Setup, Bool) async throws -> LinkPicker.Result = { s, suits in
            try await LinkPicker.pick(s, keep: ["1": link(a)], applied: s, appliedAccounts: ["fake": "acc"],
                accounts: ["fake": "acc"], last: [:], offline: true) { _ in Fake(best: [], failIfCalled: true, suitsServer: suits) }
        }
        let kept = try await run(s, true)
        XCTAssertEqual(kept.links["1"]?.server, a)
        let dropped = try await run(s, false)
        XCTAssertTrue(dropped.links.isEmpty)
        XCTAssertEqual(dropped.blocked["1"], .waiting)
        let pinned = setup(route("1", pinned: a))
        let stays = try await run(pinned, false)
        XCTAssertEqual(stays.links["1"]?.server, a)
    }

    func testOfflinePickingUsesOnlyTheCurrentAccountsTrustedCache() async throws {
        let r = route("1"), s = setup(r)
        let cache = [LinkPicker.cacheKey(r, account: "acc"): link(a)]
        for (account, trusted, expected) in [("acc", true, true), ("other", true, false), ("acc", false, false)] {
            let result = try await LinkPicker.pick(s, keep: [:], applied: nil, appliedAccounts: [:],
                accounts: ["fake": account], last: cache, offline: true) { _ in Fake(best: [], trusted: trusted, failIfCalled: true) }
            XCTAssertEqual(result.links["1"] != nil, expected)
            XCTAssertEqual(result.blocked["1"], expected ? nil : .waiting)
        }
    }

    func testOfflinePickingDropsSignedOutAndRefusedAccountsEvenWithKeptAndCachedLinks() async throws {
        let r = route("1"), s = setup(r)
        let cache = [LinkPicker.cacheKey(r, account: "acc"): link(a)]
        for accounts in [[:], ["fake": "acc"]] {
            let result = try await LinkPicker.pick(s, keep: ["1": link(a)], applied: s, appliedAccounts: ["fake": "acc"],
                accounts: accounts, last: cache, refused: accounts.isEmpty ? [:] : ["fake": .removed("Fake")],
                offline: true) { _ in Fake(best: [], failIfCalled: true) }
            XCTAssertTrue(result.links.isEmpty)
            XCTAssertTrue(result.remember.isEmpty)
            XCTAssertEqual(result.blocked["1"], accounts.isEmpty ? .signedOut("Fake") : .removed("Fake"))
        }
    }

    func testOfflinePickingDoesNotKeepAChangedLocationOrAccount() async throws {
        let s = setup(route("1"))
        for (previous, account) in [(setup(route("1", "DE")), "acc"), (s, "other")] {
            let result = try await LinkPicker.pick(s, keep: ["1": link(a)], applied: previous, appliedAccounts: ["fake": account],
                accounts: ["fake": "acc"], last: [:], offline: true) { _ in Fake(best: [], failIfCalled: true) }
            XCTAssertTrue(result.links.isEmpty)
            XCTAssertEqual(result.blocked["1"], .waiting)
        }
    }

    func testOfflineCacheHonorsAvoidancePinsAndDialability() async throws {
        for (r, cached, expected) in [(route("1"), link(a), false), (route("1", pinned: a), link(a), true),
                                     (route("1", pinned: a), link(server("bad", ip: "")), false)] {
            let result = try await LinkPicker.pick(setup(r), keep: [:], applied: nil, appliedAccounts: [:], accounts: ["fake": "acc"],
                last: [LinkPicker.cacheKey(r, account: "acc"): cached], avoid: [LinkPicker.serverKey(r, link(a))],
                offline: true) { _ in Fake(best: [], failIfCalled: true) }
            XCTAssertEqual(result.links["1"] != nil, expected)
        }
        let pinned = route("1", pinned: b)
        let result = try await LinkPicker.pick(setup(pinned), keep: [:], applied: nil, appliedAccounts: [:], accounts: ["fake": "acc"],
            last: [LinkPicker.cacheKey(route("1", pinned: a), account: "acc"): link(a)],
            offline: true) { _ in Fake(best: [], failIfCalled: true) }
        XCTAssertEqual(result.blocked["1"], .waiting)
    }

    func testOfflineOwnedOnlyDoesNotUseUnverifiedCache() async throws {
        let r = Route(id: "1", loc: Location(provider: "mullvad"))
        var s = setup(r)
        s.opts = ["mullvad": ["owned": "on"]]
        let result = try await LinkPicker.pick(s, keep: [:], applied: nil, appliedAccounts: [:], accounts: ["mullvad": "acc"],
            last: [LinkPicker.cacheKey(r, account: "acc"): link(a)], offline: true) { _ in Fake(best: [], failIfCalled: true, id: "mullvad") }
        XCTAssertEqual(result.blocked["1"], .waiting)
    }

    /// Turning "Mullvad-owned servers only" on stops a running unpinned Mullvad route at once: the interim pick runs, and
    /// it holds the route (its kept tunnel may be on a rented server) until an owned one is found.
    func testOwnedOnlyTurnedOnStopsARunningRouteAtOnce() async throws {
        let r = Route(id: "1", loc: Location(provider: "mullvad", countryCode: "SE"))
        let before = setup(r)
        var after = before
        after.opts = ["mullvad": ["owned": "on"]]
        XCTAssertTrue(LinkPicker.needsInterim(from: before, to: after))
        XCTAssertFalse(LinkPicker.needsInterim(from: after, to: after))
        XCTAssertFalse(LinkPicker.needsInterim(from: after, to: before))
        let interim = try await LinkPicker.pick(after, keep: ["1": link(a)], applied: before, appliedAccounts: ["mullvad": "acc"],
            accounts: ["mullvad": "acc"], last: [LinkPicker.cacheKey(r, account: "acc"): link(a)], offline: true) { _ in
            Fake(best: [], failIfCalled: true, id: "mullvad")
        }
        XCTAssertEqual(interim.blocked["1"], .waiting)
        // A pinned route keeps its server: the owner chose it.
        var pinned = before
        pinned.routes[0].loc.pinned = a
        var pinnedAfter = pinned
        pinnedAfter.opts = after.opts
        XCTAssertFalse(LinkPicker.needsInterim(from: pinned, to: pinnedAfter))
    }

    /// IVPN's Disguise: on, a route never runs plain. A server with V2Ray data gets the hop and its WireGuard port; one without
    /// is held back with the reason; turning it on stops a running plain tunnel at once.
    func testDisguiseNeverRunsAPlainTunnel() async throws {
        let a = self.a
        let r = Route(id: "1", loc: Location(provider: "ivpn", countryCode: "NL"))
        let off = self.setup(r)
        var on = off
        on.opts = ["ivpn": ["disguise": "on"]]
        let vmess = Vmess(server: "149.22.83.102", port: 80, uuid: "27de860d-5601-412d-8b71-baa048a94b98")
        let data = Disguise(vmess: vmess, wgPort: 15351)
        // Turned on: the interim pick runs; turned off, or already on, it doesn't.
        XCTAssertTrue(LinkPicker.needsInterim(from: off, to: on))
        XCTAssertFalse(LinkPicker.needsInterim(from: on, to: on))
        XCTAssertFalse(LinkPicker.needsInterim(from: on, to: off))
        var pinned = off
        pinned.routes[0].loc.pinned = a
        var pinnedOn = pinned
        pinnedOn.opts = on.opts
        XCTAssertTrue(LinkPicker.needsInterim(from: pinned, to: pinnedOn), "a pinned server's tunnel is plain too")
        var imported = off
        imported.routes = [Route(id: "1", wg: WgPeer(name: "mine", privateKey: "p", address: [], publicKey: "k", endpoint: "1.2.3.4:51820", allowedIps: []))]
        var importedOn = imported
        importedOn.opts = on.opts
        XCTAssertFalse(LinkPicker.needsInterim(from: imported, to: importedOn))
        func run(_ s: Setup, keep: [String: Link] = [:], offline: Bool = false, _ p: Fake) async throws -> LinkPicker.Result {
            try await LinkPicker.pick(s, keep: keep, applied: off, appliedAccounts: ["ivpn": "acc"], accounts: ["ivpn": "acc"],
                                      last: [LinkPicker.cacheKey(r, account: "acc"): link(a)], offline: offline) { _ in p }
        }
        // A server without V2Ray data: blocked, never connected plain.
        let none = try await run(on, Fake(best: [a], id: "ivpn"))
        XCTAssertTrue(none.links.isEmpty)
        XCTAssertEqual(none.blocked["1"], .unreachable("a can't be reached through V2Ray right now. Pick another server, or turn Disguise off on the Fake page"))
        let plainOk = try await run(off, Fake(best: [a], id: "ivpn"))
        XCTAssertEqual(plainOk.links.count, 1)
        // With data: the hop, the server's own WireGuard port behind it, the small packet size.
        let ok = try await run(on, Fake(best: [a], disguise: data, id: "ivpn"))
        guard case .wg(_, let peer, _, _)? = ok.links["1"] else { return XCTFail("no tunnel") }
        XCTAssertEqual(peer.vmess, vmess)
        XCTAssertEqual(peer.endpoint, "\(a.ip):15351")
        XCTAssertEqual(peer.mtu, 1280)
        XCTAssertNil(ok.blocked["1"])
        // Off again: the same tunnel is plain, on its usual port.
        guard case .wg(_, let back, _, _)? = LinkPicker.ported(off, ok.links, step: [:])["1"] else { return XCTFail("no tunnel") }
        XCTAssertNil(back.vmess)
        XCTAssertEqual(back.endpoint, "\(a.ip):\(Ivpn.port)")
        // The interim pick (offline): a kept tunnel without data stops, one with it is re-made as the hop.
        let plain = try await run(on, keep: ["1": link(a)], offline: true, Fake(best: [], failIfCalled: true, id: "ivpn"))
        XCTAssertTrue(plain.links.isEmpty)
        XCTAssertEqual(plain.blocked["1"], .waiting)
        guard case .wg(let s0, var p0, let ports, let entries) = link(a) else { return XCTFail() }
        p0.disguise = data
        let kept = try await run(on, keep: ["1": .wg(s0, p0, ports: ports, entries: entries)], offline: true, Fake(best: [], failIfCalled: true, id: "ivpn"))
        guard case .wg(_, let again, _, _)? = kept.links["1"] else { return XCTFail("a kept disguised tunnel stands") }
        XCTAssertEqual(again.vmess, vmess)
    }

    func testAppMovedToDisguisedIvpnStaysBlockedWhenLookupFails() async throws {
        let plain = Route(id: "plain", loc: Location(provider: "mullvad", countryCode: "NL"))
        let disguised = Route(id: "disguised", loc: Location(provider: "ivpn", countryCode: "NL"))
        let app = "com.example.moved"
        let pattern = Compiler.pattern(forPath: "/Applications/Moved.app")
        let old = Setup(routes: [plain, disguised], defaultRoute: DIRECT, apps: [app: plain.id],
                        opts: ["ivpn": ["disguise": "on"]])
        var moved = old
        moved.apps[app] = disguised.id
        let accounts = ["mullvad": "acc", "ivpn": "acc"]
        let key = Data(repeating: 1, count: 32).base64EncodedString()
        let peer = WgPeer(name: a.name, privateKey: key, address: ["10.5.0.2/32"], publicKey: key,
                          endpoint: "\(a.ip):51820", allowedIps: ["0.0.0.0/0"])
        let keep: [String: Link] = [plain.id: .wg(a, peer)]
        var running = Compiler.Input(setup: old, links: keep, apps: [app: [pattern]],
                                     selfPattern: Compiler.pattern(forPath: "/Applications/unbraid.app"), tsSuffix: nil)

        func rules(_ input: Compiler.Input) throws -> [[String: Any]] {
            let json = try Compiler.compile(input)
            let config = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
            let route = try XCTUnwrap(config["route"] as? [String: Any])
            return try XCTUnwrap(route["rules"] as? [[String: Any]])
        }
        XCTAssertTrue(try rules(running).contains {
            $0["outbound"] as? String == "r-plain" && ($0["process_path_regex"] as? [String])?.contains(pattern) == true
        })

        if LinkPicker.needsInterim(from: old, to: moved) {
            let interim = try await LinkPicker.pick(moved, keep: keep, applied: old, appliedAccounts: accounts,
                accounts: accounts, last: [:], offline: true) { _ in Fake(best: [self.a], failIfCalled: true, id: "ivpn") }
            XCTAssertEqual(interim.blocked, [disguised.id: .waiting])
            running.setup = moved
            running.links = interim.links
            running.blocked = Set(interim.blocked.keys)
        }
        let failed = try await LinkPicker.pick(moved, keep: keep, applied: old, appliedAccounts: accounts,
            accounts: accounts, last: [:]) { _ in Fake(best: [self.a], online: false, id: "ivpn") }
        // Connection rejects an all-blocked final pick, so the last installed rules stay in force.
        XCTAssertTrue(LinkPicker.nothingRuns(failed.blocked, active: moved.activeRoutes.count))
        let holdRule: [String: Any] = ["action": "reject", "no_drop": true, "process_path_regex": [pattern]]
        XCTAssertTrue(try rules(running).contains { $0 as NSDictionary == holdRule as NSDictionary },
                      "The moved app must still be blocked after IVPN lookup fails")

        var oldDefault = old
        oldDefault.apps = [:]
        oldDefault.defaultRoute = plain.id
        var movedDefault = oldDefault
        movedDefault.defaultRoute = disguised.id
        XCTAssertTrue(LinkPicker.needsInterim(from: oldDefault, to: movedDefault))
    }

    /// A pinned IVPN route with Disguise on while the provider can't be reached: its saved disguised tunnel stands in, a plain
    /// one never does.
    func testPinnedDisguiseOutageUsesOnlyADisguisedCachedTunnel() async throws {
        let a = self.a
        var r = Route(id: "1", loc: Location(provider: "ivpn", countryCode: "NL"))
        r.loc.pinned = a
        var on = setup(r)
        on.opts = ["ivpn": ["disguise": "on"]]
        let data = Disguise(vmess: Vmess(server: "149.22.83.102", port: 80, uuid: "27de860d-5601-412d-8b71-baa048a94b98"), wgPort: 15351)
        guard case .wg(let s0, var p0, let ports, let entries) = link(a) else { return XCTFail() }
        p0.disguise = data
        let disguised = Link.wg(s0, p0, ports: ports, entries: entries)
        func run(_ cached: Link) async throws -> LinkPicker.Result {
            try await LinkPicker.pick(on, keep: [:], applied: nil, appliedAccounts: [:], accounts: ["ivpn": "acc"],
                                      last: [LinkPicker.cacheKey(r, account: "acc"): cached]) { _ in Fake(best: [a], online: false, id: "ivpn") }
        }
        let ok = try await run(disguised)
        guard case .wg(_, let peer, _, _)? = ok.links["1"] else { return XCTFail("the cached disguised tunnel stands in") }
        XCTAssertNotNil(peer.disguise)
        XCTAssertNil(ok.blocked["1"])
        let plain = try await run(link(a))
        XCTAssertTrue(plain.links.isEmpty, "a plain cached tunnel never stands in under Disguise")
        XCTAssertNotNil(plain.blocked["1"])
    }

    /// A tunnel that ran plain is refused once the provider page asks for a disguise, so a failed change never keeps or
    /// brings it back (`Connection.recover`); turning the disguise off again, or a tunnel that is already disguised,
    /// refuses nothing. Only the plain routes go: two routes on one server keep the disguised one.
    func testAPlainTunnelIsRefusedWhenThePageAsksForADisguise() {
        let a = self.a
        func ivpn(_ id: String, _ cc: String) -> Route { Route(id: id, loc: Location(provider: "ivpn", countryCode: cc)) }
        let data = Disguise(vmess: Vmess(server: "149.22.83.102", port: 80, uuid: "27de860d-5601-412d-8b71-baa048a94b98"), wgPort: 15351)
        guard case .wg(let server, var plain, let ports, let entries) = link(a) else { return XCTFail("no tunnel") }
        plain.disguise = data
        // Picked while Disguise was off: its server has the V2Ray data, and it still runs plain.
        let ranPlain = Link.wg(server, plain, ports: ports, entries: entries)
        var hop = plain
        hop.vmess = data.vmess
        let disguised = Link.wg(server, hop, ports: ports, entries: entries)
        func saved(_ routes: [Route], _ on: Bool) -> Setup {
            Setup(routes: routes, defaultRoute: routes[0].id, apps: [:], opts: on ? ["ivpn": ["disguise": "on"]] : [:])
        }
        let off = saved([ivpn("1", "NL")], false)
        XCTAssertEqual(LinkPicker.plainRoutes(saved: saved([ivpn("1", "NL")], true), links: ["1": ranPlain]), ["1"])
        // Disguise off on the page, or a tunnel that is already disguised: nothing to refuse.
        XCTAssertEqual(LinkPicker.plainRoutes(saved: off, links: ["1": ranPlain]), [])
        XCTAssertEqual(LinkPicker.plainRoutes(saved: saved([ivpn("1", "NL")], true), links: ["1": disguised]), [])
        // An imported tunnel is never disguised, whatever its provider's page asks.
        var imported = saved([ivpn("1", "NL")], true)
        imported.routes = [Route(id: "1", wg: WgPeer(name: "mine", privateKey: "p", address: [], publicKey: "k", endpoint: "1.2.3.4:51820", allowedIps: []))]
        XCTAssertEqual(LinkPicker.plainRoutes(saved: imported, links: ["1": ranPlain]), [])
        // Two routes on one server: the plain one is refused, the disguised one keeps running.
        let both = saved([ivpn("1", "NL"), ivpn("2", "NL")], true)
        XCTAssertEqual(LinkPicker.plainRoutes(saved: both, links: ["1": ranPlain, "2": disguised]), ["1"])
    }

    /// A Via exit whose entry ran plain is refused with it, never sent through that plain tunnel.
    func testAViaExitWhoseEntryRanPlainIsRefusedWithIt() {
        let a = self.a
        let entry = Route(id: "entry", loc: Location(provider: "ivpn", countryCode: "NL"))
        let exit = Route(id: "exit", loc: Location(provider: "ivpn", countryCode: "DE"), via: "entry")
        let off = Setup(routes: [entry, exit], defaultRoute: "exit", apps: [:])
        var on = off
        on.opts = ["ivpn": ["disguise": "on"]]
        guard case .wg(let server, var peer, let ports, let entries) = link(a) else { return XCTFail("no tunnel") }
        let plain = Link.wg(server, peer, ports: ports, entries: entries)
        peer.vmess = Vmess(server: "149.22.83.102", port: 80, uuid: "27de860d-5601-412d-8b71-baa048a94b98")
        let disguised = Link.wg(server, peer, ports: ports, entries: entries)
        XCTAssertEqual(LinkPicker.plainRoutes(saved: on, links: ["entry": plain, "exit": disguised]), ["entry", "exit"])
        // Both disguised: nothing to refuse.
        XCTAssertEqual(LinkPicker.plainRoutes(saved: on, links: ["entry": disguised, "exit": disguised]), [])
    }

    func testRecoveryRefusesPlainRoutesAfterSwitchingTheDefault() {
        let entry = Route(id: "entry", loc: Location(provider: "ivpn", countryCode: "NL"))
        let exit = Route(id: "exit", loc: Location(provider: "fake", countryCode: "DE"), via: entry.id)
        let next = route("next")
        for oldDefault in [entry.id, exit.id] {
            let ran = Setup(routes: [entry, exit, next], defaultRoute: oldDefault, apps: [:])
            var saved = ran
            saved.defaultRoute = next.id
            saved.opts = ["ivpn": ["disguise": "on"]]
            let links = oldDefault == entry.id ? [entry.id: link(a)] : [entry.id: link(a), exit.id: link(b)]
            XCTAssertEqual(Set(saved.activeRoutes.map(\.id)), [next.id])
            XCTAssertEqual(LinkPicker.plainRoutes(saved: saved, links: links), Set(links.keys))
            XCTAssertTrue(LinkPicker.plainRoutes(saved: ran, links: links).isEmpty)
        }
    }

    func testRecoveryUsesTheReplayedProviderAndViaEvenAfterTheirRoutesAreEdited() {
        let entry = Route(id: "entry", loc: Location(provider: "ivpn", countryCode: "NL"))
        let exit = Route(id: "exit", loc: Location(provider: "fake", countryCode: "DE"), via: entry.id)
        let ran = Setup(routes: [entry, exit], defaultRoute: exit.id, apps: [:])
        var saved = ran
        saved.routes = [route(entry.id), route("next")]
        saved.defaultRoute = "next"
        saved.opts = ["ivpn": ["disguise": "on"]]
        let links = [entry.id: link(a), exit.id: link(b)]
        XCTAssertEqual(LinkPicker.plainRoutes(saved: saved, links: links, replaying: ran.activeRoutes), [entry.id, exit.id])
        saved.opts = [:]
        XCTAssertTrue(LinkPicker.plainRoutes(saved: saved, links: links, replaying: ran.activeRoutes).isEmpty)
    }

    func testMullvadDisguiseRefusesPlainCachedLinks() async throws {
        let route = Route(id: "m", loc: Location(provider: "mullvad", countryCode: "SE", pinned: a))
        let off = setup(route)
        let plain = link(a)
        let cache = [LinkPicker.cacheKey(route, account: "acc"): plain]
        for value in ["on", "shadowsocks"] {
            let opts = ["disguise": value]
            var on = off
            on.opts["mullvad"] = opts
            XCTAssertFalse(LinkPicker.disguised(on, route, plain), value)
            XCTAssertFalse(LinkPicker.disguised(opts, route, plain), value)
            XCTAssertTrue(LinkPicker.needsInterim(from: off, to: on), value)
            XCTAssertThrowsError(try Compiler.shared(on, [route.id: plain]), value)
            for offline in [false, true] {
                let result = try await LinkPicker.pick(on, keep: [route.id: plain], applied: off,
                    appliedAccounts: ["mullvad": "acc"], accounts: ["mullvad": "acc"], last: cache, offline: offline) { _ in
                    Fake(best: [self.a], online: false, failIfCalled: offline, id: "mullvad")
                }
                XCTAssertNil(result.links[route.id], "\(value), offline: \(offline)")
                XCTAssertNotNil(result.blocked[route.id])
            }
            let fresh = try await LinkPicker.pick(on, keep: [:], applied: nil, appliedAccounts: [:],
                accounts: ["mullvad": "acc"], last: [:]) { _ in Fake(best: [self.a], id: "mullvad") }
            XCTAssertEqual(fresh.blocked[route.id], .unreachable("a can't be reached through Shadowsocks right now. Pick another server, or turn Disguise off on the Fake page"))
        }
    }

    /// Disguise already on, the only route edited from plain NordVPN to Mullvad (same id): no app or default moves and no
    /// switch changes, yet the running plain tunnel must stop at once. The interim pick holds the route (no cache), and a
    /// lookup that then fails leaves it blocked, never on the old tunnel.
    func testRouteEditedOntoADisguisedProviderIsHeldBeforeTheLookup() async throws {
        let old = Setup(routes: [Route(id: "1", loc: Location(provider: "nordvpn", countryCode: "SE"))], defaultRoute: "1", apps: [:],
                        opts: ["mullvad": ["disguise": "on"]])
        var edited = old
        edited.routes[0] = Route(id: "1", loc: Location(provider: "mullvad", countryCode: "SE"))
        XCTAssertTrue(LinkPicker.needsInterim(from: old, to: edited))
        XCTAssertFalse(LinkPicker.needsInterim(from: edited, to: edited))
        XCTAssertFalse(LinkPicker.needsInterim(from: edited, to: old), "moving off a disguised provider restricts nothing")
        var other = edited
        other.routes[0].loc.countryCode = "NL"
        XCTAssertFalse(LinkPicker.needsInterim(from: edited, to: other), "a disguised route that stays disguised")
        let interim = try await LinkPicker.pick(edited, keep: ["1": link(a)], applied: old, appliedAccounts: ["nordvpn": "n"],
            accounts: ["mullvad": "acc"], last: [:], offline: true) { _ in Fake(best: [self.a], failIfCalled: true, id: "mullvad") }
        XCTAssertNil(interim.links["1"])
        XCTAssertEqual(interim.blocked["1"], .waiting)
        let failed = try await LinkPicker.pick(edited, keep: ["1": link(a)], applied: old, appliedAccounts: ["nordvpn": "n"],
            accounts: ["mullvad": "acc"], last: [:]) { _ in Fake(best: [self.a], online: false, id: "mullvad") }
        XCTAssertNil(failed.links["1"], "the old plain tunnel never comes back")
        XCTAssertNotNil(failed.blocked["1"])
    }

    func testRecoveryRefusesPlainMullvadAndItsViaExit() {
        let entry = Route(id: "entry", loc: Location(provider: "mullvad", countryCode: "SE"))
        let exit = Route(id: "exit", loc: Location(provider: "fake", countryCode: "DE"), via: entry.id)
        let healthy = route("healthy")
        let ran = setup(entry, exit, healthy)
        var saved = ran
        saved.defaultRoute = healthy.id
        saved.apps = [:]
        let links = [entry.id: link(a), exit.id: link(b), healthy.id: link(b)]
        for value in ["on", "shadowsocks"] {
            saved.opts["mullvad"] = ["disguise": value]
            XCTAssertEqual(LinkPicker.plainRoutes(saved: saved, links: links, replaying: ran.activeRoutes),
                           [entry.id, exit.id], value)
        }
        saved.opts["mullvad"] = ["disguise": "v2ray"]
        XCTAssertTrue(LinkPicker.plainRoutes(saved: saved, links: links, replaying: ran.activeRoutes).isEmpty)
    }

    func testPinnedMullvadDisguiseReusesOnlyAValidHopFromItsAccount() async throws {
        let route = Route(id: "m", loc: Location(provider: "mullvad", countryCode: "SE", pinned: a))
        let off = setup(route)
        var on = off
        on.opts["mullvad"] = ["disguise": "shadowsocks"]
        guard case .wg(let server, var peer, _, _) = link(a) else { return XCTFail("no tunnel") }
        let hop = SsHop(server: "149.22.83.102", port: 8388, method: "aes-256-gcm", password: "test-password")
        peer.ss = hop
        let cached = Link.wg(server, peer, ports: [53, 51820])
        let key = LinkPicker.cacheKey(route, account: "A")
        func pick(account: String, offline: Bool, cached: Link) async throws -> LinkPicker.Result {
            try await LinkPicker.pick(on, keep: [:], applied: nil, appliedAccounts: [:], accounts: ["mullvad": account],
                                      last: [key: cached], offline: offline) { _ in
                Fake(best: [server], online: false, failIfCalled: offline, id: "mullvad")
            }
        }
        for offline in [false, true] {
            let matched = try await pick(account: "A", offline: offline, cached: cached)
            guard case .wg(_, let restored, _, _)? = matched.links[route.id] else { return XCTFail("valid cached hop was refused") }
            XCTAssertEqual(restored.ss, hop)
            XCTAssertEqual(matched.remember[key], cached, "keep the inner port in the cache")
            let wrongAccount = try await pick(account: "B", offline: offline, cached: cached)
            XCTAssertNil(wrongAccount.links[route.id])
            XCTAssertTrue(wrongAccount.remember.isEmpty)
            var invalid = peer
            invalid.ss?.port = 0
            let badHop = try await pick(account: "A", offline: offline, cached: .wg(server, invalid))
            XCTAssertNil(badHop.links[route.id])
            for special in ["203.0.113.5", "192.0.0.8", "192.0.2.5", "198.51.100.5"] {
                var documentation = peer
                documentation.ss?.server = special
                let refused = try await pick(account: "A", offline: offline, cached: .wg(server, documentation))
                XCTAssertNil(refused.links[route.id], special)
                XCTAssertTrue(refused.remember.isEmpty, special)
            }
        }
        let replay = [route.id: cached]
        XCTAssertEqual(LinkPicker.plainRoutes(saved: on, links: replay, installedSetup: off), [route.id])
        XCTAssertTrue(LinkPicker.plainRoutes(saved: on, links: replay, installedSetup: on).isEmpty)
        // The compiler carries the hop now: a replayed disguised link is one tunnel of its own.
        XCTAssertEqual(try Compiler.shared(on, replay)[route.id], "r-\(route.id)")
    }

    // MARK: Mullvad Shadowsocks: a fresh refusal is not an outage

    /// Mullvad's list as the real provider reads it: `a-with` has a dedicated ingress, `b-without` has none (and the list
    /// advertises no port range, so its own address takes no Shadowsocks).
    private func ssMullvad(readable: Bool = true) -> (provider: Mullvad, with: Server, without: Server) {
        let key = "ofyfRvMPB0PPIGGItNL+5tNdvTKXuWye5CfjPgPNvQ8="
        let list = try! Mullvad.parse(Data(#"""
        {"locations":{"nl-ams":{"country":"Netherlands","city":"Amsterdam"}},"wireguard":{"relays":[
          {"hostname":"nl-ams-wg-001","location":"nl-ams","ipv4_addr_in":"45.142.26.2","public_key":"\#(key)","weight":1,"shadowsocks_extra_addr_in":["45.142.26.12"]},
          {"hostname":"nl-ams-wg-002","location":"nl-ams","ipv4_addr_in":"45.142.26.3","public_key":"\#(key)","weight":100}]}}
        """#.utf8))
        var provider = Mullvad()
        provider.catalogue = { if readable { return list } else { throw URLError(.notConnectedToInternet) } }
        func server(_ r: Mullvad.Relay) -> Server { Server(name: r.hostname, host: r.hostname, ip: r.ip, publicKey: r.publicKey, load: 0) }
        return (provider, server(list.usable[0]), server(list.usable[1]))
    }

    private func ssRun(_ provider: Mullvad, _ route: Route, cached: Link?) async throws -> LinkPicker.Result {
        var on = setup(route)
        on.opts["mullvad"] = ["disguise": "shadowsocks"]
        let acct = Mullvad.Account(account: "1234567890123456", privateKey: "cHJpdmF0ZS1wcml2YXRlLXByaXZhdGUtcHJpdmF0ZTE=", ipv4Address: "10.66.12.34/32", deviceId: "dev-1")
        let blob = JSON.encode(acct)
        let last = cached.map { [LinkPicker.cacheKey(route, account: blob): $0] } ?? [:]
        defer { Mullvad.owned.reset() }
        return try await LinkPicker.pick(on, keep: [:], applied: nil, appliedAccounts: [:], accounts: ["mullvad": blob], last: last) { _ in provider }
    }

    private func ssCached(_ server: Server, hop: SsHop?) -> Link {
        let peer = WgPeer(name: server.name, privateKey: "k", address: ["10.66.12.34/32"], publicKey: server.publicKey,
                          endpoint: "\(server.ip):51820", allowedIps: ["0.0.0.0/0"], dns: ["10.64.0.1"], ss: hop)
        return .wg(server, peer, ports: [51820, 53, 123, 4500])
    }

    func testMullvadShadowsocksFreshNegativeIgnoresACachedHop() async throws {
        let m = ssMullvad()
        let route = Route(id: "m", loc: Location(provider: "mullvad", countryCode: "NL", pinned: m.without))
        let cached = ssCached(m.without, hop: SsHop(server: "149.22.83.102", port: 8388, method: "aes-256-gcm", password: "mullvad"))
        let result = try await ssRun(m.provider, route, cached: cached)
        XCTAssertNil(result.links[route.id], "a list that shows the pin without an ingress is an answer: the old hop must not run")
        guard case .unreachable(let why)? = result.blocked[route.id] else { return XCTFail("expected a block, got \(String(describing: result.blocked[route.id]))") }
        XCTAssertTrue(why.contains("Shadowsocks"), why)
        XCTAssertTrue(result.remember.isEmpty)
    }

    func testMullvadShadowsocksOutageRecoversOnlyThroughAValidMatchingHop() async throws {
        let m = ssMullvad(readable: false)
        let route = Route(id: "m", loc: Location(provider: "mullvad", countryCode: "NL", pinned: m.with))
        let hop = SsHop(server: "149.22.83.102", port: 8388, method: "aes-256-gcm", password: "mullvad")
        let ok = try await ssRun(m.provider, route, cached: ssCached(m.with, hop: hop))
        guard case .wg(let s, let peer, _, _)? = ok.links[route.id] else { return XCTFail("the disguised cached tunnel stands in: \(String(describing: ok.blocked[route.id]))") }
        XCTAssertEqual(s.host, m.with.host)
        XCTAssertEqual(peer.ss, hop)
        var bad = hop; bad.method = "rc4-md5"
        var badPort = hop; badPort.port = 0
        var special = hop; special.server = "203.0.113.5"
        for hop in [nil, bad, badPort, special] {
            let refused = try await ssRun(m.provider, route, cached: ssCached(m.with, hop: hop))
            XCTAssertNil(refused.links[route.id], "\(String(describing: hop))")
            XCTAssertNotNil(refused.blocked[route.id])
        }
        // A tunnel cached under another pin's key never stands in for this pin.
        let elsewhere = Route(id: "m", loc: Location(provider: "mullvad", countryCode: "NL", pinned: m.without))
        var on = setup(route)
        on.opts["mullvad"] = ["disguise": "shadowsocks"]
        let blob = JSON.encode(Mullvad.Account(account: "1234567890123456", privateKey: "cHJpdmF0ZS1wcml2YXRlLXByaXZhdGUtcHJpdmF0ZTE=", ipv4Address: "10.66.12.34/32", deviceId: "dev-1"))
        let other = try await LinkPicker.pick(on, keep: [:], applied: nil, appliedAccounts: [:], accounts: ["mullvad": blob],
                                              last: [LinkPicker.cacheKey(elsewhere, account: blob): ssCached(m.without, hop: hop)]) { _ in m.provider }
        XCTAssertNil(other.links[route.id])
    }

    func testMullvadShadowsocksAutomaticRouteTakesTheRelayWithAnIngress() async throws {
        let m = ssMullvad()
        let route = Route(id: "m", loc: Location(provider: "mullvad", countryCode: "NL"))
        for _ in 0..<20 {
            let result = try await ssRun(m.provider, route, cached: nil)
            guard case .wg(let s, let peer, _, _)? = result.links[route.id] else { return XCTFail("no tunnel: \(String(describing: result.blocked[route.id]))") }
            XCTAssertEqual(s.host, m.with.host)
            XCTAssertEqual(peer.ss?.server, "45.142.26.12")
        }
    }

    func testShadowsocksOfferValidatesHopAndInnerPort() {
        guard case .wg(let server, var peer, _, _) = link(a) else { return XCTFail("no tunnel") }
        let hop = SsHop(server: "149.22.83.102", port: 8388, method: "aes-256-gcm", password: "test-password")
        peer.ss = hop
        for method in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"] {
            peer.ss?.method = method
            XCTAssertTrue(Link.wg(server, peer).offers(.shadowsocks), method)
        }
        for address in ["149.022.83.102", "10.0.0.1", "192.0.0.8", "127.0.0.1", "198.18.0.1", "192.0.2.5", "198.51.100.5", "203.0.113.5", "vpn.example", "2001:db8::1"] {
            peer.ss?.server = address
            XCTAssertFalse(Link.wg(server, peer).offers(.shadowsocks), address)
        }
        peer.ss = hop
        for endpoint in ["1.2.3.4", "1.2.3.4:", "1.2.3.4:0", "1.2.3.4:65536", "1.2.3.4:+1"] {
            var invalid = peer
            invalid.endpoint = endpoint
            XCTAssertFalse(Link.wg(server, invalid).offers(.shadowsocks), endpoint)
        }
        peer.ss?.password = ""
        XCTAssertFalse(Link.wg(server, peer).offers(.shadowsocks))
        peer.ss = hop
        peer.ss?.method = "aes-256-cfb"
        XCTAssertFalse(Link.wg(server, peer).offers(.shadowsocks))
    }

    func testPortedStripsShadowsocksFromOffImportedAndNativeHopLinks() {
        let route = Route(id: "m", loc: Location(provider: "mullvad", countryCode: "SE"))
        var on = setup(route)
        on.opts["mullvad"] = ["disguise": "on"]
        guard case .wg(let server, var peer, _, _) = link(a) else { return XCTFail("no tunnel") }
        let hop = SsHop(server: "149.22.83.102", port: 8388, method: "aes-256-gcm", password: "test-password")
        peer.ss = hop
        func ported(_ s: Setup, _ peer: WgPeer) -> SsHop? {
            guard case .wg(_, let applied, _, _)? = LinkPicker.ported(s, [route.id: .wg(server, peer)], step: [:])[route.id] else {
                XCTFail("no tunnel")
                return nil
            }
            return applied.ss
        }
        XCTAssertEqual(ported(on, peer), hop)
        XCTAssertNil(ported(setup(route), peer))
        var imported = on
        imported.routes[0].wg = peer
        XCTAssertNil(ported(imported, peer))
        peer.hopEntry = "1.2.3.4"
        XCTAssertNil(ported(on, peer))
    }

    func testDisguiseAliasesReadAndWriteAsOnOnlyForTheMatchingProvider() throws {
        for (provider, alias, mismatch) in [("ivpn", "v2ray", "shadowsocks"), ("mullvad", "shadowsocks", "v2ray")] {
            var setup = Setup()
            setup.opts[provider] = ["disguise": alias, "port": "auto"]
            if provider == "ivpn" { XCTAssertEqual(setup.opt(provider, "disguise"), "on") }
            let bytes = try JSONEncoder().encode(setup)
            let json = try XCTUnwrap(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
            let opts = try XCTUnwrap(json["opts"] as? [String: [String: String]])
            XCTAssertEqual(opts[provider], ["disguise": "on", "port": "auto"])
            let legacy = Data(#"{"opts":{"\#(provider)":{"disguise":"\#(alias)","port":"auto"}}}"#.utf8)
            let decoded = try JSONDecoder().decode(Setup.self, from: legacy)
            XCTAssertEqual(decoded.opts[provider], opts[provider])
            let route = Route(id: "m", loc: Location(provider: provider))
            for value in [nil, "off", mismatch, "unknown"] {
                let raw = value.map { ["disguise": $0] } ?? [:]
                setup.opts[provider] = raw
                XCTAssertTrue(LinkPicker.disguised(raw, route, link(a)))
                XCTAssertTrue(LinkPicker.disguised(setup, route, link(a)))
            }
        }
    }

    func testDisguisedRoutesShareTheCapableHostWhenTheAlternativeIsPlain() async throws {
        struct Mixed: Provider {
            let first: Link, second: Link
            let id = "ivpn", name = "IVPN", help = ""
            let fields: [Field] = []
            func signIn(_ input: [String: String]) async throws -> String { "acc" }
            func countries(_ account: String) async throws -> [Country] { [] }
            func connect(_ loc: Location, _ account: String) async throws -> Link { loc.pinned == second.server ? second : first }
            func servers(_ loc: Location, _ account: String, limit: Int) async throws -> [Server] { [first.server, second.server] }
        }
        guard case .wg(let server, var peer, let ports, let entries) = link(a) else { return XCTFail() }
        peer.disguise = Disguise(vmess: Vmess(server: a.ip, port: 80, uuid: "27de860d-5601-412d-8b71-baa048a94b98"), wgPort: 15351)
        let provider = Mixed(first: .wg(server, peer, ports: ports, entries: entries), second: link(b))
        let loc = Location(provider: "ivpn", countryCode: "NL")
        var s = setup(Route(id: "1", loc: loc), Route(id: "2", loc: loc))
        s.opts = ["ivpn": ["disguise": "on"]]
        let result = try await LinkPicker.pick(s, keep: [:], applied: nil, appliedAccounts: [:], accounts: ["ivpn": "acc"], last: [:]) { _ in provider }
        XCTAssertTrue(result.blocked.isEmpty)
        for id in ["1", "2"] {
            guard case .wg(let picked, let applied, _, _)? = result.links[id] else { return XCTFail("missing route \(id)") }
            XCTAssertEqual(picked, a)
            XCTAssertEqual(applied.vmess, peer.disguise?.vmess)
        }
    }

    func testOfflineImportsStillApplyPortsAndBlockClashes() async throws {
        guard case .wg(_, var peer, _, _) = link(a) else { return XCTFail() }
        peer.mtu = 1280
        let first = Route(id: "1", wg: peer)
        peer.mtu = 1200
        let s = setup(first, Route(id: "2", wg: peer))
        let result = try await LinkPicker.pick(s, keep: [:], applied: nil, appliedAccounts: [:], accounts: [:], last: [:], offline: true) { _ in
            XCTFail("Imports do not need providers"); return nil
        }
        XCTAssertNotNil(result.links["1"])
        XCTAssertEqual(result.blocked["2"], .clash)
    }

    func testInterimDetectsAppsLeavingDirectExplicitlyAndByDefault() {
        let direct = Setup(routes: [route("v")], defaultRoute: DIRECT, apps: ["a": "v"])
        var moved = direct; moved.apps["b"] = "v"
        XCTAssertTrue(LinkPicker.needsInterim(from: direct, to: moved))
        var vpn = direct; vpn.defaultRoute = "v"; vpn.apps = ["b": DIRECT]
        moved = vpn; moved.apps = [:]
        XCTAssertTrue(LinkPicker.needsInterim(from: vpn, to: moved))
        moved = direct; moved.defaultRoute = "v"
        XCTAssertTrue(LinkPicker.needsInterim(from: direct, to: moved))
        XCTAssertFalse(LinkPicker.needsInterim(from: nil, to: moved))
        XCTAssertFalse(LinkPicker.needsInterim(from: direct, to: direct))
    }

    func testInterimDetectsNewBlocksAndRevocationButSkipsOrdinaryEdits() {
        let old = setup(route("1"), route("2", "DE"))
        var changed = old; changed.apps["blocked"] = BLOCK
        XCTAssertTrue(LinkPicker.needsInterim(from: old, to: changed))
        changed = old; changed.defaultRoute = BLOCK
        XCTAssertTrue(LinkPicker.needsInterim(from: old, to: changed))
        var blockedDefault = changed; blockedDefault.apps["excepted"] = DIRECT
        XCTAssertTrue(LinkPicker.needsInterim(from: blockedDefault, to: changed))
        XCTAssertTrue(LinkPicker.needsInterim(from: old, to: old, revoking: true))
        changed = old; changed.apps["app.2"] = "1"
        XCTAssertFalse(LinkPicker.needsInterim(from: old, to: changed))
        changed = old; changed.routes[0].loc.countryCode = "DE"
        XCTAssertFalse(LinkPicker.needsInterim(from: old, to: changed))
        changed = old; changed.apps["app.2"] = DIRECT
        XCTAssertFalse(LinkPicker.needsInterim(from: old, to: changed))
        changed = old; changed.apps["blocked"] = BLOCK
        XCTAssertFalse(LinkPicker.needsInterim(from: changed, to: old))
    }

    func testLocalNetworkHomeSubnetsAndSuffixNeedInterimWithoutSites() {
        let s = setup(route("v"), route("wait", "DE"))
        var lanOff = s; lanOff.prefs.lan = false
        XCTAssertTrue(LinkPicker.needsInterim(from: s, to: lanOff))
        XCTAssertFalse(LinkPicker.needsInterim(from: lanOff, to: s))
        let home = Setup(routes: s.routes, defaultRoute: s.defaultRoute, apps: s.apps, home: Home(tailscale: true))
        var withSubnet = home; withSubnet.home.subnets = ["10.0.0.0/8", "192.168.1.0/24"]
        XCTAssertTrue(LinkPicker.needsInterim(from: home, to: withSubnet))
        var reordered = withSubnet; reordered.home.subnets = ["192.168.1.0/24", "10.0.0.0/8"]
        XCTAssertFalse(LinkPicker.needsInterim(from: withSubnet, to: reordered))
        var off = withSubnet; off.home.tailscale = false
        XCTAssertTrue(LinkPicker.needsInterim(from: withSubnet, to: off))
        XCTAssertTrue(LinkPicker.needsInterim(from: off, to: withSubnet))
        var accepted = home; accepted.home.tsControlUrl = "https://hs.example"; accepted.home.tsSuffix = "corp.example"; accepted.home.tsSuffixConfirmed = true
        XCTAssertTrue(LinkPicker.needsInterim(from: home, to: accepted))
        XCTAssertTrue(LinkPicker.needsInterim(from: accepted, to: home))
        XCTAssertFalse(LinkPicker.needsInterim(from: accepted, to: accepted))
        XCTAssertTrue(LinkPicker.needsInterim(from: home, to: home, suffixes: (nil, "tail.example")))
    }

    func testAddingALocalDNSRuleNeedsInterimAndRestricts() {
        let old = Setup()
        var new = old
        new.prefs.dnsRules = [DnsRule(names: "lab.example", server: "192.0.2.53", via: .wireGuard)]

        XCTAssertTrue(LinkPicker.needsInterim(from: old, to: new))
        XCTAssertTrue(LinkPicker.restricts(from: old, to: new))
        XCTAssertFalse(LinkPicker.needsInterim(from: nil, to: new))
    }

    func testTheTailnetDNSSwitchNeedsInterimAndRestrictsBothWays() {
        // Review 3 (A4): only the switch changed must still retire the old resolver path on a failed provider pick.
        var old = Setup()
        old.prefs.tailnetDns = false
        var new = old
        new.prefs.tailnetDns = true
        XCTAssertTrue(LinkPicker.needsInterim(from: old, to: new))
        XCTAssertTrue(LinkPicker.restricts(from: old, to: new))
        XCTAssertTrue(LinkPicker.needsInterim(from: new, to: old))
        XCTAssertTrue(LinkPicker.restricts(from: new, to: old))
        XCTAssertFalse(LinkPicker.needsInterim(from: new, to: new))
    }

    func testTailnetDerivedRulesNeedTheSameTailscaleServerToReplay() throws {
        // no manual rule, tailnet DNS on with routes, and the same saved copy on both sides.
        var old = Setup()
        old.home.tailscale = true
        old.home.tsControlUrl = "https://old.example"
        old.home.tsDns = try XCTUnwrap(TsDns.parse(
            #"{"available":true,"controlURL":"https://old.example","routes":[{"domain":"lab.example","resolvers":[]}]}"#))
        var moved = old
        moved.home.tsControlUrl = "https://new.example"
        XCTAssertFalse(LinkPicker.canReplayLocalDNS([], replaying: old, saved: moved))
        XCTAssertEqual(LinkPicker.recoverySteps([.previous], from: old, to: moved), [])
        XCTAssertTrue(LinkPicker.canReplayLocalDNS([], replaying: old, saved: old))
        // Without tailnet rules in effect, a server change leaves replay to the other checks.
        var off = old
        off.prefs.tailnetDns = false
        var offMoved = off
        offMoved.home.tsControlUrl = "https://new.example"
        XCTAssertTrue(LinkPicker.canReplayLocalDNS([], replaying: off, saved: offMoved))
    }

    func testRemovingALocalDNSRuleRetiresTheOldResolverPath() {
        let new = Setup()
        var old = new
        old.prefs.dnsRules = [DnsRule(names: "lab.example", server: "192.0.2.53", via: .wireGuard)]

        XCTAssertTrue(LinkPicker.needsInterim(from: old, to: new))
        XCTAssertTrue(LinkPicker.restricts(from: old, to: new))
    }

    func testChangingALocalDNSResolverOrTunnelNeedsInterimAndRestricts() {
        let rule = DnsRule(names: "lab.example", server: "192.0.2.53", via: .wireGuard)
        var old = Setup()
        old.prefs.dnsRules = [rule]

        for replacement in [DnsRule(names: rule.names, server: "192.0.2.54", via: rule.via),
                            DnsRule(names: rule.names, server: rule.server, via: .tailscale)] {
            var new = old
            new.prefs.dnsRules = [replacement]
            XCTAssertTrue(LinkPicker.needsInterim(from: old, to: new), "\(replacement)")
            XCTAssertTrue(LinkPicker.restricts(from: old, to: new), "\(replacement)")
        }
    }

    func testFailedReloadCannotReplayChangedLocalDNSRules() {
        let rule = DnsRule(names: "lab.example", server: "192.0.2.53", via: .wireGuard)
        let old = Setup()
        var new = old
        new.prefs.dnsRules = [rule]
        var resolverEdited = new
        resolverEdited.prefs.dnsRules = [DnsRule(names: rule.names, server: "192.0.2.54", via: rule.via)]
        var tunnelEdited = new
        tunnelEdited.prefs.dnsRules = [DnsRule(names: rule.names, server: rule.server, via: .tailscale)]

        for (previous, saved) in [(old, new), (new, old), (new, resolverEdited), (new, tunnelEdited)] {
            let restricts = LinkPicker.restricts(from: previous, to: saved)
            let steps = Lifecycle.recovery(blocking: false, restricts: restricts, testChange: false)
            XCTAssertEqual(LinkPicker.recoverySteps(steps, from: previous, to: saved), [.denyAll])

            let afterDenyAllFails = Lifecycle.recovery(blocking: false, restricts: restricts,
                                                      testChange: false, blockerFailed: true)
            XCTAssertEqual(LinkPicker.recoverySteps(afterDenyAllFails, from: previous, to: saved), [])
        }
    }

    func testUnchangedLocalDNSRulesAllowPreviousRecoveryInEitherOrder() {
        var old = Setup()
        old.prefs.dnsRules = [DnsRule(names: "lab.example", server: "192.0.2.53", via: .wireGuard),
                             DnsRule(names: "sub.lab.example", server: "192.0.2.54", via: .tailscale)]
        var reordered = old
        reordered.prefs.dnsRules.reverse()

        let steps = Lifecycle.recovery(blocking: false, restricts: false, testChange: false)
        for saved in [old, reordered] {
            XCTAssertFalse(LinkPicker.needsInterim(from: old, to: saved))
            XCTAssertFalse(LinkPicker.restricts(from: old, to: saved))
            XCTAssertEqual(LinkPicker.recoverySteps(steps, from: old, to: saved), [.previous, .denyAll])
        }
    }

    func testChangedHomeWireGuardBlocksPreviousLocalDNSRecovery() {
        let rule = DnsRule(names: "lab.example", server: "192.0.2.53", via: .wireGuard)
        let peer = WgPeer(name: "Home", privateKey: "fixture", address: ["192.0.2.2/32"], publicKey: "peer-a",
                          endpoint: "home.example:51820", allowedIps: ["192.0.2.0/24"])
        var previous = Setup()
        previous.home.wg = peer
        previous.prefs.dnsRules = [rule]

        var replaced = peer
        replaced.publicKey = "peer-b"
        var moved = peer
        moved.endpoint = "other.example:51820"
        var readdressed = peer
        readdressed.address = ["192.0.2.3/32"]
        let steps: [Lifecycle.Recovery] = [.previous, .denyAll]
        let changes: [WgPeer?] = [replaced, moved, readdressed, nil]
        for changedPeer in changes {
            var saved = previous
            saved.home.wg = changedPeer
            XCTAssertFalse(LinkPicker.canReplayLocalDNS([rule], replaying: previous, saved: saved))
            XCTAssertEqual(LinkPicker.recoverySteps(steps, from: previous, to: saved), [.denyAll])
            XCTAssertTrue(LinkPicker.needsInterim(from: previous, to: saved))
        }

        XCTAssertTrue(LinkPicker.canReplayLocalDNS([rule], replaying: previous, saved: previous))
        XCTAssertEqual(LinkPicker.recoverySteps(steps, from: previous, to: previous), steps)

        previous.prefs.dnsRules = []
        var saved = previous
        saved.home.wg = replaced
        XCTAssertTrue(LinkPicker.canReplayLocalDNS([], replaying: previous, saved: saved))
        XCTAssertEqual(LinkPicker.recoverySteps(steps, from: previous, to: saved), steps)
        XCTAssertFalse(LinkPicker.needsInterim(from: previous, to: saved))
    }

    func testChangedTailscaleIdentityBlocksPreviousLocalDNSRecovery() {
        let rule = DnsRule(names: "lab.example", server: "100.64.0.53", via: .tailscale)
        var previous = Setup()
        previous.home.tailscale = true
        previous.home.tsEnrolled = "node-a"
        previous.prefs.dnsRules = [rule]

        var replaced = previous
        replaced.home.tsEnrolled = "node-b"
        var moved = previous
        moved.home.tsControlUrl = "https://control.example"
        var disabled = previous
        disabled.home.tailscale = false
        let steps: [Lifecycle.Recovery] = [.previous, .denyAll]
        for saved in [replaced, moved, disabled] {
            XCTAssertFalse(LinkPicker.canReplayLocalDNS([rule], replaying: previous, saved: saved))
            XCTAssertEqual(LinkPicker.recoverySteps(steps, from: previous, to: saved), [.denyAll])
            XCTAssertTrue(LinkPicker.needsInterim(from: previous, to: saved))
        }

        XCTAssertTrue(LinkPicker.canReplayLocalDNS([rule], replaying: previous, saved: previous))
        XCTAssertEqual(LinkPicker.recoverySteps(steps, from: previous, to: previous), steps)
    }

    func testReplayChecksTheCompiledRulesAgainstTheLatestSavedRules() {
        var previous = Setup()
        previous.prefs.dnsRules = [DnsRule(names: "lab.example", server: "192.0.2.53", via: .wireGuard)]
        var latest = previous
        XCTAssertTrue(LinkPicker.canReplayLocalDNS(previous.prefs.dnsRules, saved: latest))

        // A new edit can arrive after choosing the recovery steps but before swapping the engine.
        latest.prefs.dnsRules[0] = DnsRule(names: "lab.example", server: "192.0.2.54", via: .wireGuard)
        XCTAssertFalse(LinkPicker.canReplayLocalDNS(previous.prefs.dnsRules, saved: latest))
        XCTAssertTrue(LinkPicker.canReplayLocalDNS(latest.prefs.dnsRules, saved: latest))
    }

    func testDeferredBlockedRouteIsNotLookedUp() async throws {
        let s = setup(route("1"), route("2", "DE"))
        let reason = LinkPicker.Blocked.unreachable("down")
        let result = try await LinkPicker.pick(s, keep: [:], applied: nil, appliedAccounts: [:], accounts: ["fake": "acc"], last: [:], deferred: ["2": reason]) { _ in Fake(best: [self.a]) }
        XCTAssertNotNil(result.links["1"])
        XCTAssertNil(result.links["2"])
        XCTAssertEqual(result.blocked["2"], reason)
    }

    func testUnpinnedCollisionMovesToAnotherServerByIpNotHostname() async throws {
        let r = try await pick(setup(route("1"), route("2", "DE")), Fake(best: [a, b]))
        XCTAssertEqual(r["1"]?.server.name, "a")
        XCTAssertEqual(r["2"]?.server.name, "bb")
    }

    func testFailingServerIsAvoidedButPinStays() async throws {
        let movable = route("1"), pinned = route("2", "DE", pinned: a)
        let s = setup(movable, pinned), key = LinkPicker.serverKey(movable, link(a))
        let result = try await LinkPicker.pick(s, keep: ["1": link(a), "2": link(a)], applied: s,
            appliedAccounts: ["fake": "acc"], accounts: ["fake": "acc"], last: [:], avoid: [key]) { _ in Fake(best: [self.a, self.b]) }
        XCTAssertEqual(result.links["1"]?.server, b)
        XCTAssertEqual(result.links["2"]?.server, a)
    }

    func testRemovedProviderBlocksAllRoutes() async throws {
        let s = setup(route("1"), route("2", "DE"))
        let removed = LinkPicker.Blocked.removed("Fake")
        let result = try await LinkPicker.pick(s, keep: ["1": link(a)], applied: s, appliedAccounts: ["fake": "acc"],
            accounts: ["fake": "acc"], last: [:], refused: ["fake": removed]) { _ in Fake(best: [self.a]) }
        XCTAssertTrue(result.links.isEmpty)
        XCTAssertEqual(result.blocked, ["1": removed, "2": removed])
        XCTAssertEqual(removed.text, "Fake no longer has this Mac. Sign in again.")
    }

    func testPinnedCollisionSharesTheServer() async throws {
        let r = try await pick(setup(route("1", pinned: a), route("2", "DE", pinned: a)), Fake(best: [a, b]))
        XCTAssertEqual(r["1"]?.server, a)
        XCTAssertEqual(r["2"]?.server, a)
    }

    func testPinnedRouteNeverFallsBackToAnotherServer() async throws {
        let r = route("1", pinned: a)
        let other = [LinkPicker.cacheKey(route("x", pinned: b), account: "acc"): link(b)]
        let failed = try await LinkPicker.pick(setup(r), keep: [:], applied: nil, appliedAccounts: [:], accounts: ["fake": "acc"], last: other) { _ in Fake(best: [a], online: false) }
        XCTAssertNil(failed.links["1"])
        XCTAssertEqual(failed.blocked["1"], .unreachable("can't reach its servers right now"))
        let same = [LinkPicker.cacheKey(r, account: "acc"): link(a)]
        let picked = try await pick(setup(r), Fake(best: [a], online: false), last: same)
        XCTAssertEqual(picked["1"]?.server, a)
    }

    func testTunnelsWithoutAnAddressAreNeverPicked() async throws {
        let r = route("1"), nowhere = server("a", ip: "")
        let cached = try await LinkPicker.pick(setup(r), keep: [:], applied: nil, appliedAccounts: [:], accounts: ["fake": "acc"], last: [LinkPicker.cacheKey(r, account: "acc"): link(nowhere)]) { _ in Fake(best: [a], online: false) }
        XCTAssertNil(cached.links["1"])
        XCTAssertNotNil(cached.blocked["1"])
        let kept = try await LinkPicker.pick(setup(r), keep: ["1": link(nowhere)], applied: setup(r), appliedAccounts: ["fake": "acc"], accounts: ["fake": "acc"], last: [:]) { _ in Fake(best: [a]) }
        XCTAssertEqual(kept.links["1"]?.server, a)
        let invalid = try await LinkPicker.pick(setup(r), keep: [:], applied: nil, appliedAccounts: [:], accounts: ["fake": "acc"], last: [:]) { _ in Fake(best: [nowhere]) }
        XCTAssertNil(invalid.links["1"])
        XCTAssertNotNil(invalid.blocked["1"])
        XCTAssertFalse(LinkPicker.dialable(link(nowhere)))
    }

    func testUnpinnedRouteMayUseTheLastGoodTunnel() async throws {
        let r = route("1")
        let picked = try await pick(setup(r), Fake(best: [a], online: false), last: [LinkPicker.cacheKey(r, account: "acc"): link(a)])
        XCTAssertEqual(picked["1"]?.server, a)
    }

    func testAnUntrustedCachedTunnelIsNotReused() async throws {
        let r = route("1")
        let picked = try await LinkPicker.pick(setup(r), keep: [:], applied: nil, appliedAccounts: [:], accounts: ["fake": "acc"], last: [LinkPicker.cacheKey(r, account: "acc"): link(a)]) { _ in Fake(best: [a], online: false, trusted: false) }
        XCTAssertNil(picked.links["1"])
        XCTAssertNotNil(picked.blocked["1"])
    }

    func testAnUntrustedKeptTunnelIsReplaced() async throws {
        let r = route("1")
        let s = setup(r)
        let accounts = ["fake": "acc"]
        let keep = ["1": link(b)]
        let trusted = Fake(best: [a], trusted: true)
        let kept = try await LinkPicker.pick(s, keep: keep, applied: s, appliedAccounts: accounts, accounts: accounts, last: [:]) { _ in trusted }
        XCTAssertEqual(kept.links["1"]?.server, b)
        let untrusted = Fake(best: [a], trusted: false)
        let replaced = try await LinkPicker.pick(s, keep: keep, applied: s, appliedAccounts: accounts, accounts: accounts, last: [:]) { _ in untrusted }
        XCTAssertEqual(replaced.links["1"]?.server, a)
    }

    /// A taken-over tunnel's record says which accounts its links were made with: only those are kept.
    func testAKeptTunnelNeedsTheAccountItWasMadeWith() async throws {
        let s = setup(route("1"))
        let keep = ["1": link(b)]
        let p = Fake(best: [a])
        let same = try await LinkPicker.pick(s, keep: keep, applied: s, appliedAccounts: ["fake": "acc"], accounts: ["fake": "acc"], last: [:]) { _ in p }
        XCTAssertEqual(same.links["1"]?.server, b)
        let other = try await LinkPicker.pick(s, keep: keep, applied: s, appliedAccounts: [:], accounts: ["fake": "acc"], last: [:]) { _ in p }
        XCTAssertEqual(other.links["1"]?.server, a)
    }

    /// No account on either side is no match: a signed-out account's tunnel is never kept (and `trusts` vouches for a
    /// server, not for the credentials in its tunnel).
    func testASignedOutAccountsTunnelIsNeverKept() async throws {
        let s = setup(route("1"))
        let signedOut = try await LinkPicker.pick(s, keep: ["1": link(b)], applied: s, appliedAccounts: [:], accounts: [:], last: [:]) { _ in Fake(best: [a]) }
        XCTAssertNil(signedOut.links["1"])
        XCTAssertEqual(signedOut.blocked["1"], .signedOut("Fake"))
        let unknown = try await LinkPicker.pick(s, keep: ["1": link(b)], applied: s, appliedAccounts: ["fake": "acc"], accounts: ["fake": "acc"], last: [:]) { _ in nil }
        XCTAssertNil(unknown.links["1"])
        XCTAssertNotNil(unknown.blocked["1"])
    }

    func testPinnedAndUnpinnedHaveDifferentCacheKeys() {
        let loc = Location(provider: "fake", countryCode: "NL")
        func key(_ l: Location) -> String { LinkPicker.cacheKey(Route(id: "1", loc: l), account: "acc") }
        var pinnedA = loc; pinnedA.pinned = a
        var pinnedB = loc; pinnedB.pinned = b
        XCTAssertNotEqual(key(loc), key(pinnedA))
        XCTAssertNotEqual(key(pinnedA), key(pinnedB))
        // Stable between calls: it is stored with the cached tunnel.
        XCTAssertEqual(key(pinnedA), key(pinnedA))
        // Another account of the same provider has its own cache; the provider still leads the key (sign-out prunes by it).
        XCTAssertNotEqual(key(loc), LinkPicker.cacheKey(Route(id: "1", loc: loc), account: "other"))
        XCTAssertTrue(key(loc).hasPrefix("fake|"))
        // The account part is the start of its fingerprint (shared with the running record), as earlier builds wrote it.
        XCTAssertTrue(key(loc).hasPrefix("fake|@414322309db5c06d|"))
        XCTAssertTrue(Running.fingerprint("acc").hasPrefix("414322309db5c06d"))
    }

    func testDeadServerIsAvoided() async throws {
        let r = route("1")
        let dead = LinkPicker.serverKey(r, link(a))
        let p = Fake(best: [a, b])
        let picked = try await LinkPicker.pick(setup(r), keep: [:], applied: nil, appliedAccounts: [:], accounts: ["fake": "acc"], last: [:], avoid: [dead]) { _ in p }
        XCTAssertEqual(picked.links["1"]?.server.name, "bb")
    }

    func testSignedOutProviderFails() async throws {
        let picked = try await LinkPicker.pick(setup(route("1")), keep: [:], applied: nil, appliedAccounts: [:], accounts: [:], last: [:]) { _ in Fake(best: [a]) }
        XCTAssertEqual(picked.blocked["1"], .signedOut("Fake"))
        XCTAssertTrue(picked.links.isEmpty)
    }

    func testRememberHoldsProviderRoutesOnly() async throws {
        let wg = WgPeer(name: "Home", privateKey: "k", address: ["10.0.0.2/32"], publicKey: "p", endpoint: "[::1]:51820", allowedIps: ["0.0.0.0/0"])
        let s = setup(route("1"), Route(id: "2", wg: wg))
        let r = try await LinkPicker.pick(s, keep: [:], applied: nil, appliedAccounts: [:], accounts: ["fake": "acc"], last: [:]) { _ in Fake(best: [a]) }
        XCTAssertEqual(Set(r.remember.keys), [LinkPicker.cacheKey(route("1"), account: "acc")])
        XCTAssertEqual(r.links["2"]?.server.host, "[::1]")
    }

    /// A connect that finishes after its provider was signed out, or signed in to another account, caches nothing.
    /// Routes in use whose provider is signed out are named together, before any provider is asked; unused ones and
    /// imported routes don't count.
    func testSignedOutProvidersAreNamedBeforeAnyConnect() async throws {
        let s = setup(route("1"), route("2", "DE"))
        let picked = try await LinkPicker.pick(s, keep: [:], applied: nil, appliedAccounts: [:], accounts: [:], last: [:]) { _ in Fake(best: []) }
        XCTAssertEqual(picked.blocked, ["1": .signedOut("Fake"), "2": .signedOut("Fake")])
    }

    func testAnotherAccountsCachedTunnelIsNotAFallback() async throws {
        let r = route("1")
        let picked = try await LinkPicker.pick(setup(r), keep: [:], applied: nil, appliedAccounts: [:], accounts: ["fake": "new"], last: [LinkPicker.cacheKey(r, account: "old"): link(a)]) { _ in Fake(best: [a], online: false) }
        XCTAssertNil(picked.links["1"])
        XCTAssertNotNil(picked.blocked["1"])
    }

    func testClashingImportBlocksOnlyTheLaterRoute() async throws {
        guard case .wg(_, let peer, _, _) = link(a) else { return XCTFail("expected WireGuard") }
        var changed = peer
        changed.mtu = 1200
        let s = setup(Route(id: "1", wg: peer), Route(id: "2", wg: changed))
        let result = try await LinkPicker.pick(s, keep: [:], applied: nil, appliedAccounts: [:], accounts: [:], last: [:]) { _ in nil }
        XCTAssertNotNil(result.links["1"])
        XCTAssertNil(result.links["2"])
        XCTAssertEqual(result.blocked["2"], .clash)
    }

    func testSignedOutRouteDoesNotStopImportedRoute() async throws {
        guard case .wg(_, let peer, _, _) = link(a) else { return XCTFail("expected WireGuard") }
        let s = setup(route("1"), Route(id: "2", wg: peer))
        let result = try await LinkPicker.pick(s, keep: [:], applied: nil, appliedAccounts: [:], accounts: [:], last: [:]) { _ in Fake(best: [a]) }
        XCTAssertEqual(result.blocked["1"], .signedOut("Fake"))
        XCTAssertNotNil(result.links["2"])
    }

    func testRefusalBlocksKeptRoutesAndCachedCredentials() async throws {
        struct Refusing: Provider {
            let id = "fake", name = "Fake", fields: [Field] = [], help = ""
            func signIn(_ input: [String: String]) async throws -> String { "" }
            func countries(_ account: String) async throws -> [Country] { [] }
            func connect(_ loc: Location, _ account: String) async throws -> Link { throw AuthError("refused") }
            func trusts(_ link: Link, _ account: String) -> Bool { true }
        }
        let first = route("1"), second = route("2", "DE"), s = setup(first, second)
        let result = try await LinkPicker.pick(s, keep: ["1": link(a)], applied: s, appliedAccounts: ["fake": "acc"], accounts: ["fake": "acc"], last: [LinkPicker.cacheKey(second, account: "acc"): link(a)]) { _ in Refusing() }
        XCTAssertTrue(result.links.isEmpty)
        XCTAssertTrue(result.remember.isEmpty)
        XCTAssertEqual(result.blocked["1"], .refused("Fake", "refused"))
        XCTAssertEqual(result.blocked["2"], .refused("Fake", "refused"))
        let held = try await LinkPicker.pick(s, keep: ["1": link(a)], applied: s, appliedAccounts: ["fake": "acc"], accounts: ["fake": "acc"], last: [LinkPicker.cacheKey(second, account: "acc"): link(a)], refused: ["fake": .refused("Fake", "refused")]) { _ in Fake(best: [a], online: false) }
        XCTAssertTrue(held.links.isEmpty)
        XCTAssertEqual(held.blocked.count, 2)
    }

    @MainActor func testTunnelsOfAReplacedAccountAreNotCached() {
        let a = link(server("a", ip: "1.2.3.4")), b = link(server("b", ip: "1.2.3.5"))
        let add = ["fake|x|": a, "other|y|": b]
        XCTAssertEqual(Store.current(add, made: ["fake": "A", "other": "O"], now: ["fake": "A", "other": "O"]), add)
        XCTAssertEqual(Store.current(add, made: ["fake": "A", "other": "O"], now: ["fake": "B", "other": "O"]), ["other|y|": b])
        XCTAssertEqual(Store.current(add, made: ["fake": "A", "other": "O"], now: ["other": "O"]), ["other|y|": b])
        XCTAssertEqual(Store.current(add, made: [:], now: ["fake": "A"]), [:])
    }
}

extension LinkPickerTests {
    func testLastRemovedNordPinIsBlockedInRecovery() async throws {
        let pin = Server(name: "Example", host: "one.example.org", ip: "192.0.2.1", publicKey: "pub", load: 0)
        let route = Route(id: "pin", loc: Location(provider: "nord", pinned: pin))
        let s = setup(route)
        let accounts = ["nord": "acc"]
        let provider = Fake(best: [], missingPin: true, id: "nord")
        let picked = try await LinkPicker.pick(s, keep: [:], applied: s, appliedAccounts: accounts, accounts: accounts,
            last: [LinkPicker.cacheKey(route, account: "acc"): link(pin)]) { _ in provider }
        XCTAssertTrue(LinkPicker.nothingRuns(picked.blocked, active: 1))
        XCTAssertEqual(picked.blocked, [route.id: .noLongerOffered(pin.name)])
        var gone = LinkPicker.RemovedPins()
        gone.remember(picked.blocked, setup: s, accounts: accounts)
        var previous = Compiler.Input(setup: s, links: [route.id: link(pin)], apps: [:], selfPattern: "^unbraid$")
        XCTAssertTrue(gone.appliedRemovedPins(in: previous))
        XCTAssertEqual(gone.holdRemovedPins(in: &previous), picked.blocked)
        XCTAssertEqual(previous.blocked, [route.id])
        XCTAssertTrue(previous.links.isEmpty)
        XCTAssertFalse(gone.appliedRemovedPins(in: previous))
        let config = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(Compiler.compile(previous).utf8)) as? [String: Any])
        let routing = try XCTUnwrap(config["route"] as? [String: Any])
        let rules = try XCTUnwrap(routing["rules"] as? [[String: Any]])
        XCTAssertTrue(rules.contains { $0 as NSDictionary == ["action": "reject", "no_drop": true] as NSDictionary })
    }

    func testEmptyNordRecommendationsReuseOnlyTheSameAccountsStandardTunnel() async throws {
        let blob = JSON.encode(Nord.Account(token: "t", key: ProviderFixtures.priv))
        let other = JSON.encode(Nord.Account(token: "other", key: ProviderFixtures.priv))
        let calls = OSAllocatedUnfairLock(initialState: [Int]())
        var provider = Nord()
        provider.recommend = { _, limit, _ in calls.withLock { $0.append(limit) }; return [] }
        let last = link(Server(name: "Example", host: "one.example.org", ip: "192.0.2.1", publicKey: ProviderFixtures.key2, load: 0))
        for (group, savedAccount, reuses) in [(nil, blob, true), ("legacy_standard", blob, true), (nil, other, false), ("legacy_p2p", blob, false)] as [(String?, String, Bool)] {
            let route = Route(id: "nord", loc: Location(provider: "nord", group: group))
            calls.withLock { $0.removeAll() }
            let picked = try await LinkPicker.pick(setup(route), keep: [:], applied: nil, appliedAccounts: [:], accounts: ["nord": blob],
                last: [LinkPicker.cacheKey(route, account: savedAccount): last]) { _ in provider }
            XCTAssertEqual(calls.withLock { $0 }, savedAccount == blob ? [10, 3] : [3])
            if reuses {
                XCTAssertEqual(picked.links[route.id]?.server, last.server)
                XCTAssertNil(picked.blocked[route.id])
            } else {
                XCTAssertNil(picked.links[route.id])
                let suffix = group == nil ? "" : " in this group. Choose another location"
                XCTAssertEqual(picked.blocked[route.id], .unreachable("No NordVPN server for \(route.loc.label)\(suffix)"))
            }
        }
    }

    func testNordPinCacheRequiresTheRequestedHost() async throws {
        let a = Server(name: "One", host: "one.example.org", ip: "192.0.2.1", publicKey: "one", load: 0)
        let b = Server(name: "Two", host: "two.example.org", ip: a.ip, publicKey: "two", load: 0)
        let first = Route(id: "first", loc: Location(provider: "nord", countryCode: "NL", pinned: a))
        let second = Route(id: "second", loc: Location(provider: "nord", countryCode: "NL", pinned: b))
        let firstKey = LinkPicker.cacheKey(first, account: "acc"), secondKey = LinkPicker.cacheKey(second, account: "acc")
        XCTAssertNotEqual(firstKey, secondKey)
        for offline in [false, true] {
            let provider = Fake(best: [], online: false, id: "nord")
            for key in Set([firstKey, secondKey]) {
                let picked = try await LinkPicker.pick(setup(second), keep: [:], applied: nil, appliedAccounts: [:], accounts: ["nord": "acc"],
                    last: [key: link(a)], offline: offline) { _ in provider }
                XCTAssertNil(picked.links[second.id])
                XCTAssertNotNil(picked.blocked[second.id])
            }
        }
    }

    func testNordGroupLookupFailureKeepsItsMessage() async throws {
        let pin = Server(name: "Example", host: "one.example.org", ip: "192.0.2.1", publicKey: "pub", load: 0)
        let route = Route(id: "pin", loc: Location(provider: "nord", group: Nord.dedicatedIp, pinned: pin))
        let blob = JSON.encode(Nord.Account(token: "t", key: ProviderFixtures.priv))
        var provider = Nord()
        provider.dedicatedApi = { _, _ in throw URLError(.timedOut) }
        let picked = try await LinkPicker.pick(setup(route), keep: [:], applied: nil, appliedAccounts: [:],
            accounts: ["nord": blob], last: [:]) { _ in provider }
        XCTAssertEqual(picked.blocked[route.id], .unreachable("Can't check Example in this server group. Try again later"))
    }

    func testProviderSettingsAndOldCache() throws {
        let server = Server(name: "x", host: "x", ip: "198.51.100.1", publicKey: "key", load: 0)
        let peer = WgPeer(name: "x", privateKey: "k", address: ["10.0.0.2/32"], publicKey: "key", endpoint: "198.51.100.1:51820", allowedIps: ["0.0.0.0/0"])
        let route = Route(id: "r", loc: Location(provider: "mullvad"))
        var setup = Setup(routes: [route], defaultRoute: "r")
        setup.opts["mullvad"] = ["mtu": "1400"]
        let link = Link.wg(server, peer, ports: [51820, 443])
        guard case .wg(_, let result, _, _) = LinkPicker.ported(setup, ["r": link], step: [LinkPicker.serverKey(route, link): 1])["r"] else { return XCTFail("missing link") }
        XCTAssertEqual(result.endpoint, "198.51.100.1:443")
        XCTAssertEqual(result.mtu, 1400)
        setup.opts["mullvad"]?["mtu"] = "9000"
        XCTAssertEqual(setup.opt("mullvad", "mtu"), "auto")
        XCTAssertNil(setup.opt("mullvad", "unknown"))
        var encoded = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(link)) as? [String: Any])
        var wg = try XCTUnwrap(encoded["wg"] as? [String: Any])
        wg.removeValue(forKey: "ports"); wg.removeValue(forKey: "entries"); encoded["wg"] = wg
        let decoded = try JSONDecoder().decode(Link.self, from: JSONSerialization.data(withJSONObject: encoded))
        guard case .wg(_, _, let ports, let entries) = decoded else { return XCTFail("missing link") }
        XCTAssertTrue(ports.isEmpty); XCTAssertTrue(entries.isEmpty)
    }

    func testPortStepsArePerTunnel() {
        func link(_ ip: String) -> Link {
            .wg(Server(name: ip, host: ip, ip: ip, publicKey: "key", load: 0),
                WgPeer(name: ip, privateKey: "k", address: ["10.0.0.2/32"], publicKey: "key", endpoint: "\(ip):51820", allowedIps: ["0.0.0.0/0"]),
                ports: [51820, 443, 80])
        }
        let setup = Setup(routes: [Route(id: "a", loc: Location(provider: "mullvad")), Route(id: "b", loc: Location(provider: "mullvad")),
                                   Route(id: "c", loc: Location(provider: "mullvad"))], defaultRoute: "a")
        let links = ["a": link("198.51.100.1"), "b": link("198.51.100.1"), "c": link("198.51.100.2")]
        func endpoints(_ step: [String: Int]) -> [String] {
            LinkPicker.ported(setup, links, step: step).sorted { $0.key < $1.key }.compactMap { if case .wg(_, let p, _, _) = $0.value { p.endpoint } else { nil } }
        }
        func key(_ id: String) -> String { LinkPicker.serverKey(setup.route(id)!, links[id]!) }
        XCTAssertEqual(endpoints([:]), ["198.51.100.1:51820", "198.51.100.1:51820", "198.51.100.2:51820"])
        // Routes on one server step together (never two ports for one server); another server keeps its port; a step past the list wraps.
        XCTAssertEqual(key("a"), key("b")); XCTAssertNotEqual(key("a"), key("c"))
        XCTAssertEqual(endpoints([key("a"): 1]), ["198.51.100.1:443", "198.51.100.1:443", "198.51.100.2:51820"])
        XCTAssertEqual(endpoints([key("a"): 1, key("c"): 5]), ["198.51.100.1:443", "198.51.100.1:443", "198.51.100.2:80"])
        // A route moved to another provider has another key, so it starts from the first port.
        var moved = setup
        moved.routes[0] = Route(id: "a", loc: Location(provider: "ivpn"))
        XCTAssertNotEqual(LinkPicker.serverKey(moved.route("a")!, links["a"]!), key("a"))
        guard case .wg(_, let p, _, _)? = LinkPicker.ported(moved, links, step: [key("a"): 1])["a"] else { return XCTFail("no tunnel") }
        XCTAssertEqual(p.endpoint, "198.51.100.1:51820")
    }

    /// A dead route the health round moves to another server takes its port step along: the new server goes on from the
    /// port the route had reached, not from the first one again; the other routes keep their own servers' steps.
    func testAMovedRouteCarriesItsPortStep() {
        func link(_ ip: String) -> Link {
            .wg(Server(name: ip, host: ip, ip: ip, publicKey: "key", load: 0),
                WgPeer(name: ip, privateKey: "k", address: ["10.0.0.2/32"], publicKey: "key", endpoint: "\(ip):51820", allowedIps: ["0.0.0.0/0"]),
                ports: [51820, 443, 80])
        }
        let setup = Setup(routes: [Route(id: "a", loc: Location(provider: "mullvad")), Route(id: "c", loc: Location(provider: "mullvad"))], defaultRoute: "a")
        let a = setup.route("a")!, c = setup.route("c")!
        // Route a reached the third port on 198.51.100.1, then moved to 198.51.100.3.
        let step = [LinkPicker.serverKey(a, link("198.51.100.1")): 2, LinkPicker.routeStepKey(a): 2]
        let links = ["a": link("198.51.100.3"), "c": link("198.51.100.2")]
        let out = LinkPicker.ported(setup, links, step: step)
        guard case .wg(_, let pa, _, _)? = out["a"], case .wg(_, let pc, _, _)? = out["c"] else { return XCTFail("no tunnel") }
        XCTAssertEqual(pa.endpoint, "198.51.100.3:80")
        XCTAssertEqual(pc.endpoint, "198.51.100.2:51820")
        // The larger of the server's and the route's steps counts.
        let s3 = LinkPicker.serverKey(a, link("198.51.100.3"))
        XCTAssertEqual(LinkPicker.steps(setup, links, step: [s3: 1, LinkPicker.routeStepKey(a): 2])["a"], 2)
        XCTAssertEqual(LinkPicker.steps(setup, links, step: [s3: 3, LinkPicker.routeStepKey(a): 2])["a"], 3)
        XCTAssertEqual(LinkPicker.steps(setup, links, step: step)["c"], 0)
        // Automatic gives up on WireGuard once the carried step has been through every port.
        XCTAssertTrue(AutoProtocol.exhausted(ports: 3, canStep: true, step: LinkPicker.steps(setup, links, step: step)["a"] ?? 0))

        // Moved onto a server another route already uses: both take that server's step, one port for one server (two
        // would clash and block one), and the route already there shows that port works on this network.
        let both = ["a": link("198.51.100.2"), "c": link("198.51.100.2")]
        let shared = LinkPicker.ported(setup, both, step: step)
        guard case .wg(_, let sa, _, _)? = shared["a"], case .wg(_, let sc, _, _)? = shared["c"] else { return XCTFail("no tunnel") }
        XCTAssertEqual(sa.endpoint, "198.51.100.2:51820")
        XCTAssertEqual(sc.endpoint, "198.51.100.2:51820")
        XCTAssertTrue(Compiler.clashes(setup, shared).isEmpty)

        // A route the user sends to another provider or place starts from the first port: the carried step was its old one's.
        var edited = setup
        edited.routes[0] = Route(id: "a", loc: Location(provider: "mullvad", countryId: 153, countryCode: "NL", country: "Netherlands"))
        XCTAssertNotEqual(LinkPicker.routeStepKey(edited.route("a")!), LinkPicker.routeStepKey(a))
        XCTAssertEqual(LinkPicker.steps(edited, links, step: step)["a"], 0)
    }

    func testIvpnFixedPortCanBeOutsideAutomaticFallbacks() {
        let server = Server(name: "x", host: "x", ip: "1.2.3.4", publicKey: "key", load: 0)
        let peer = WgPeer(name: "x", privateKey: "k", address: ["10.0.0.2/32"], publicKey: "key", endpoint: "1.2.3.4:2049", allowedIps: ["0.0.0.0/0"])
        let route = Route(id: "r", loc: Location(provider: "ivpn"))
        var setup = Setup(routes: [route], defaultRoute: "r")
        setup.opts["ivpn"] = ["port": "9999"]
        let link = Link.wg(server, peer, ports: [2049, 443])
        guard case .wg(_, let result, _, _) = LinkPicker.ported(setup, ["r": link], step: [LinkPicker.serverKey(route, link): 1])["r"] else { return XCTFail("missing link") }
        XCTAssertEqual(result.endpoint, "1.2.3.4:9999")
    }

    func testProviderAndImportedMtuAndIdentity() {
        let server = Server(name: "x", host: "x", ip: "198.51.100.1", publicKey: "key", load: 0)
        let peer = WgPeer(name: "x", privateKey: "k", address: ["10.0.0.2/32"], publicKey: "key", endpoint: "198.51.100.1:51820", allowedIps: ["0.0.0.0/0"])
        let provider = Route(id: "p", loc: Location(provider: "mullvad"))
        let imported = Route(id: "i", wg: peer)
        var setup = Setup(routes: [provider, imported], defaultRoute: "p", apps: ["app": "i"])
        setup.opts["mullvad"] = ["mtu": "1400"]
        let links: [String: Link] = ["p": .wg(server, peer), "i": .wg(server, peer)]
        let effective = LinkPicker.ported(setup, links, step: [:])
        guard case .wg(_, let a, _, _) = effective["p"], case .wg(_, let b, _, _) = effective["i"] else { return XCTFail("missing links") }
        XCTAssertEqual(a.mtu, 1400); XCTAssertEqual(b.mtu, 1280)
        XCTAssertNotEqual(Compiler.linkKey(provider, effective["p"]!), Compiler.linkKey(imported, effective["i"]!))
    }

    func testViaFitsTheExitMtuToItsEntryTunnel() {
        let server = Server(name: "x", host: "x", ip: "198.51.100.1", publicKey: "key", load: 0)
        let peer = WgPeer(name: "x", privateKey: "k", address: ["10.0.0.2/32"], publicKey: "key", endpoint: "198.51.100.1:51820", allowedIps: ["0.0.0.0/0"])
        let entry = Route(id: "in", loc: Location(provider: "mullvad"))
        let exit = Route(id: "out", loc: Location(provider: "mullvad"), via: "in")
        var setup = Setup(routes: [entry, exit], defaultRoute: "out")
        setup.opts["mullvad"] = ["mtu": "1400"]
        let links: [String: Link] = ["in": .wg(server, peer), "out": .wg(server, peer)]
        func mtu(_ id: String, _ links: [String: Link] = links) -> Int? {
            guard case .wg(_, let p, _, _)? = LinkPicker.ported(setup, links, step: [:])[id] else { return nil }
            return p.mtu
        }
        XCTAssertEqual(mtu("in"), 1400)
        XCTAssertEqual(mtu("out"), 1320)
        XCTAssertEqual(mtu("out", ["out": links["out"]!]), 1200)
        // A restored entry's impossible size never becomes the exit's.
        setup.routes[0] = Route(id: "in", wg: peer)
        for wrong in [Int.min, 0, 80] {
            var entryPeer = peer
            entryPeer.mtu = wrong
            XCTAssertEqual(mtu("out", ["in": .wg(server, entryPeer), "out": .wg(server, peer)]), 1200)
        }
    }

    func testBlockingMigrationPreservesOldDefaultsAndOverrides() throws {
        for nord in [true, false] {
            for custom in [false, true] {
                let json = """
                {"routes":[{"id":"n","loc":{"provider":"nord"},"filter":true},{"id":"m0","loc":{"provider":"mullvad"},"filter":false},{"id":"m1","loc":{"provider":"mullvad"},"filter":true}],"prefs":{"threatProtection":\(nord),"customDns":\(custom ? "[\"9.9.9.9\"]" : "[]")}}
                """
                let setup = try JSONDecoder().decode(Setup.self, from: Data(json.utf8))
                XCTAssertEqual(setup.opt("nord", "protect"), nord ? "on" : "off")
                XCTAssertNil(setup.routes[0].filter); XCTAssertNil(setup.routes[1].filter)
                XCTAssertEqual(setup.routes[2].filter, true)
                XCTAssertEqual(setup.protects(setup.routes[0]), nord)
                let roundTrip = try JSONDecoder().decode(Setup.self, from: JSONEncoder().encode(setup))
                XCTAssertEqual(roundTrip, setup)
            }
        }
    }
}

extension LinkPickerTests {
    func testOneKeyKeepsRecommendedServerUnlessAvoided() async throws {
        let route = route("1")
        let last = [LinkPicker.cacheKey(route, account: "acc"): link(b)]
        let provider = Fake(best: [a, b], oneKey: true)
        let kept = try await pick(setup(route), provider, last: last)
        XCTAssertEqual(kept["1"]?.server, b)
        let moved = try await LinkPicker.pick(setup(route), keep: [:], applied: nil, appliedAccounts: [:], accounts: ["fake": "acc"], last: last, avoid: [LinkPicker.serverKey(route, link(b))]) { _ in provider }
        XCTAssertEqual(moved.links["1"]?.server, a)
        let dropped = try await pick(setup(route), Fake(best: [a], oneKey: true), last: last)
        XCTAssertEqual(dropped["1"]?.server, a)
    }
}

extension LinkPickerTests {
    func testAvoidedCachedServerIsNotUsedDuringOutage() async throws {
        let r = route("1")
        let cached = [LinkPicker.cacheKey(r, account: "acc"): link(a)]
        let result = try await LinkPicker.pick(setup(r), keep: [:], applied: nil, appliedAccounts: [:], accounts: ["fake": "acc"], last: cached, avoid: [LinkPicker.serverKey(r, link(a))]) { _ in Fake(best: [a], online: false, oneKey: true) }
        XCTAssertNil(result.links["1"])
        XCTAssertNotNil(result.blocked["1"])
    }

    func testPiaBlockingOverridesSurviveRoundTrip() throws {
        let json = #"{"routes":[{"id":"a","loc":{"provider":"pia"},"filter":true},{"id":"b","loc":{"provider":"pia"},"filter":false}],"opts":{"pia":{"protect":"on"}}}"#
        let saved = try JSONDecoder().decode(Setup.self, from: Data(json.utf8))
        let restored = try JSONDecoder().decode(Setup.self, from: JSONEncoder().encode(saved))
        XCTAssertEqual(restored.routes.map(\.filter), [true, false])
        XCTAssertTrue(restored.protects(restored.routes[0]))
        XCTAssertFalse(restored.protects(restored.routes[1]))
        let legacy = #"{"routes":[{"id":"a","loc":{"provider":"pia"},"filter":true},{"id":"b","loc":{"provider":"pia"},"filter":false},{"id":"c","loc":{"provider":"pia"}}]}"#
        let migrated = try JSONDecoder().decode(Setup.self, from: Data(legacy.utf8))
        XCTAssertEqual(migrated.routes.map(\.filter), [true, false, nil])
    }
}

// MARK: Via and the provider's own multi-hop

private let viaKey = "aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMTI="
private let viaOtherKey = "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30="

private func ownPeer(_ name: String, _ endpoint: String) -> WgPeer {
    WgPeer(name: name, privateKey: viaKey, address: ["10.5.0.2/32"], publicKey: viaOtherKey, endpoint: endpoint, allowedIps: ["0.0.0.0/0"])
}

final class ViaTests: XCTestCase {
    private func own(_ id: String, _ endpoint: String, via: String? = nil) -> Route {
        Route(id: id, wg: ownPeer(id, endpoint), hue: 1, via: via)
    }

    private func provider(_ id: String, _ code: String, provider: String = "fake", pinned: Server? = nil, via: String? = nil, native: Bool = false) -> Route {
        Route(id: id, loc: Location(provider: provider, countryCode: code, country: code, pinned: pinned), via: via, viaNative: native)
    }

    private func setup(_ routes: [Route], apps: [String: String] = [:], defaultRoute: String? = nil) -> Setup {
        Setup(routes: routes, defaultRoute: defaultRoute ?? routes[0].id, apps: apps)
    }

    private func pick(_ s: Setup, offline: Bool = false, last: [String: Link] = [:], keep: [String: Link] = [:], applied: Setup? = nil,
                      appliedAccounts: [String: String] = [:], providers: @escaping (String) -> (any Provider)? = { _ in nil }) async throws -> LinkPicker.Result {
        try await LinkPicker.pick(s, keep: keep, applied: applied, appliedAccounts: appliedAccounts, accounts: ["fake": "acc", "ivpn": "acc", "pia": "acc"], last: last, offline: offline, providers: providers)
    }

    private func text(_ b: LinkPicker.Blocked?) -> String { b?.text ?? "" }

    func testNativeViaExitWaitsForALiveBlankEntryKey() async throws {
        let entry = provider("entry", "CH", provider: "ivpn",
                             pinned: Server(name: "entry", host: "entry.example", ip: "1.1.1.1", publicKey: "pub", load: 0))
        let exit = provider("exit", "DE", provider: "ivpn",
                            pinned: Server(name: "exit", host: "exit.example", ip: "8.8.8.8", publicKey: "pub", load: 0),
                            via: entry.id, native: true)
        let s = setup([entry, exit], defaultRoute: exit.id)
        XCTAssertEqual(s.activeRoutes.map(\.id), [exit.id])
        for blank in [false, true] {
            let fake = Fake(best: [], beforeConnect: { loc in
                if blank && loc.pinned?.name == "entry" { throw Catalog.UnusableKey(server: "entry") }
            }, hop: 51820, id: "ivpn")
            let result = try await pick(s) { _ in fake }
            XCTAssertNil(result.links[entry.id])
            if blank {
                XCTAssertNil(result.links[exit.id])
                XCTAssertTrue(text(result.blocked[exit.id]).contains("entry"))
            } else {
                let link = try XCTUnwrap(result.links[exit.id])
                XCTAssertTrue(LinkPicker.hopped(link))
                XCTAssertTrue(result.blocked.isEmpty)
            }
        }
    }

    // MARK: Setup

    func testWhyAViaCantBeUsed() throws {
        let entry = own("e", "203.0.113.5:51820"), exit = own("x", "203.0.113.9:51820", via: "e")
        var s = setup([entry, exit])
        XCTAssertNil(s.viaProblem(exit))
        XCTAssertNil(s.viaProblem(entry), "no Via, no problem")
        func problem(_ change: (inout Setup) -> Void) -> String? { var t = s; change(&t); return t.viaProblem(t.route("x")!) }
        XCTAssertTrue(try XCTUnwrap(problem { $0.routes[1].via = "gone" }).contains("first route was removed"))
        XCTAssertTrue(try XCTUnwrap(problem { $0.routes[1].via = "x" }).contains("straight to its server only"))
        // A chain of three: the entry goes through another route itself.
        s.routes.append(own("y", "203.0.113.11:51820"))
        s.routes[0].via = "y"
        XCTAssertTrue(try XCTUnwrap(s.viaProblem(s.routes[1])).contains("straight to its server only"))
        s.routes[0].via = nil
        // Entries that can't carry one: a Tailscale exit, a Shadowsocks server with a plugin, OpenVPN.
        s.routes.append(Route(id: "ts", tsExit: "nas"))
        XCTAssertTrue(try XCTUnwrap(problem { $0.routes[1].via = "ts" }).contains("Tailscale"))
        let ss = try Manual.parseSs("ss://\(Data("chacha20-ietf-poly1305:secret".utf8).base64EncodedString())@ss.example.net:8388/?plugin=obfs-local%3Bobfs%3Dhttp#Mine", name: "Mine")
        s.routes.append(Route(id: "ss", ss: ss))
        XCTAssertTrue(try XCTUnwrap(problem { $0.routes[1].via = "ss" }).contains("plugin"))
        // Exits that can't go through one: OpenVPN, Shadowsocks, PIA, a name instead of an address.
        s.routes[1].ss = ss; s.routes[1].wg = nil
        XCTAssertTrue(try XCTUnwrap(s.viaProblem(s.routes[1])).contains("WireGuard"))
        s.routes[1] = provider("x", "NL", provider: "pia", via: "e")
        XCTAssertTrue(try XCTUnwrap(s.viaProblem(s.routes[1])).contains("contacts its server directly"))
        s.routes[1] = own("x", "vpn.example.org:51820", via: "e")
        XCTAssertTrue(try XCTUnwrap(s.viaProblem(s.routes[1])).contains("address, not a name"))
        s.routes[1] = own("x", "[2001:db8::1]:51820", via: "e")
        XCTAssertTrue(try XCTUnwrap(s.viaProblem(s.routes[1])).contains("IPv4"), "the engine's check takes plain IPv4 addresses behind another tunnel")
        // A provider's WireGuard route is fine: the provider's own servers are named by address.
        s.routes[1] = provider("x", "NL", provider: "mullvad", via: "e")
        XCTAssertNil(s.viaProblem(s.routes[1]))
        s.routes[1].loc.proto = "openvpn_udp"
        XCTAssertTrue(try XCTUnwrap(s.viaProblem(s.routes[1])).contains("WireGuard"))
    }

    func testAChangeOfAViaThatWouldStopAnotherRouteIsRefused() {
        let a = own("a", "203.0.113.5:51820"), b = own("b", "203.0.113.9:51820", via: "a"), c = own("c", "203.0.113.7:51820")
        let s = setup([a, b, c], apps: ["app.b": "b"], defaultRoute: "b")
        var saved = s
        saved.profiles = [Profile(name: "Away", defaultRoute: "b", apps: ["com.x": "b"])]
        for old in [s, saved] {
            var why: String?
            XCTAssertEqual(old.withVia("a", "c", native: false) { why = $0 }, old)
            var broken = old
            broken.routes[0].via = "c"
            XCTAssertEqual(why, broken.viaProblem(broken.route("b")!))
            XCTAssertTrue(why?.contains("straight to its server only") == true)
            XCTAssertNil(old.withVia("b", nil) { XCTFail($0) }.route("b")?.via)
        }
        let field = ViaField(ViaChoice(entry: "c"), setup: s, pending: s.route("a"))
        XCTAssertEqual(field.problem, "b can go through a route that goes straight to its server only")
    }

    /// Every route that goes through the edited one counts, not only the first.
    func testAnEditOfAnEntryIsCheckedForEveryRouteThroughIt() {
        let entry = Route(id: "in", loc: Location(provider: "ivpn"))
        let imported = own("own", "203.0.113.9:51820", via: "in")
        let native = Route(id: "one", loc: Location(provider: "ivpn"), via: "in", viaNative: true)
        for routes in [[entry, imported, native], [entry, native, imported]] {
            let s = setup(routes, apps: ["app.b": "own"], defaultRoute: "one")
            XCTAssertNil(s.viaProblem(native)); XCTAssertNil(s.viaProblem(imported))
            var why: String?
            let next = entry.changingLocation(to: Location(provider: "mullvad"))
            XCTAssertEqual(s.withRoute(next) { why = $0 }, s)
            XCTAssertNotNil(why)
        }
    }

    func testViaRefusesANamedExitButCanAlwaysBeCleared() {
        let a = own("a", "203.0.113.5:51820"), named = own("b", "vpn.example.org:51820")
        let s = setup([a, named], defaultRoute: named.id)
        var why: String?
        XCTAssertEqual(s.withVia("b", "a", native: false) { why = $0 }, s)
        var bad = named
        bad.via = "a"
        XCTAssertEqual(why, s.viaProblem(bad))
        var saved = s
        saved.routes[1].via = "a"
        XCTAssertNil(saved.withVia("b", nil, native: false) { XCTFail($0) }.route("b")?.via)
    }

    func testASecondTailscaleExitRouteIsBlockedNotTheWholeVPN() async throws {
        let a = Route(id: "a", tsExit: "100.64.0.1", tsName: "first")
        let b = Route(id: "b", tsExit: "100.64.0.2", tsName: "second")
        let s = Setup(routes: [a, b], defaultRoute: a.id, apps: ["app.b": b.id])
        let result = try await pick(s, offline: true) { _ in nil }
        XCTAssertNotNil(result.links["a"])
        XCTAssertNil(result.links["b"])
        XCTAssertEqual(result.blocked["b"], .otherExit("Tailscale uses one exit node at a time, now the one of first. Choose the same node for second"))
    }

    func testWhyAMultiHopCantBeUsed() throws {
        var s = setup([provider("e", "CH", provider: "ivpn"), provider("x", "DE", provider: "ivpn", via: "e", native: true)])
        XCTAssertNil(s.viaProblem(s.routes[1]))
        s.routes[0].loc.countryCode = "de"
        XCTAssertNil(s.viaProblem(s.routes[1]), "the countries are checked on the servers picked, not the places saved")
        s.routes[0] = provider("e", "CH", provider: "mullvad")
        XCTAssertTrue(try XCTUnwrap(s.viaProblem(s.routes[1])).contains("same provider that offers it"))
        s = setup([provider("e", "CH", provider: "mullvad"), provider("x", "DE", provider: "mullvad", via: "e", native: true)])
        XCTAssertTrue(try XCTUnwrap(s.viaProblem(s.routes[1])).contains("same provider that offers it"), "only a provider with its own multi-hop")
        s = setup([own("e", "203.0.113.5:51820"), provider("x", "DE", provider: "ivpn", via: "e", native: true)])
        XCTAssertTrue(try XCTUnwrap(s.viaProblem(s.routes[1])).contains("same provider that offers it"))
    }

    func testAnEntryRunsOnlyWhenItsViaCanBeUsed() throws {
        var s = setup([own("n", "203.0.113.1:51820"), own("e", "203.0.113.5:51820"), own("x", "203.0.113.9:51820", via: "e")], apps: ["app": "x"])
        XCTAssertEqual(s.activeRoutes.map(\.id), ["n", "e", "x"], "the entry runs though no app uses it")
        s.routes[2].via = "gone"
        XCTAssertEqual(s.activeRoutes.map(\.id), ["n", "x"])
        s = setup([provider("n", "NL"), provider("e", "CH", provider: "ivpn"), provider("x", "DE", provider: "ivpn", via: "e", native: true)], apps: ["app": "x"])
        XCTAssertEqual(s.activeRoutes.map(\.id), ["n", "x"], "one tunnel by the provider's own multi-hop needs no entry tunnel")
    }

    func testASetupWithAViaIsSavedAsFormat4AndOlderOnesAreNotChanged() throws {
        func encoded(_ s: Setup) throws -> [String: Any] { try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(s)) as? [String: Any]) }
        var s = setup([own("e", "203.0.113.5:51820"), own("x", "203.0.113.9:51820")])
        XCTAssertNil(try encoded(s)["version"], "nothing new is written without a Via")
        s.sites["example.com"] = "x"
        XCTAssertEqual(try encoded(s)["version"] as? Int, 2)
        s.routes[1].via = "e"
        let json = try encoded(s)
        XCTAssertEqual(json["version"] as? Int, 4)
        let routes = try XCTUnwrap(json["routes"] as? [[String: Any]])
        XCTAssertNil(routes[0]["via"]); XCTAssertNil(routes[0]["viaNative"])
        XCTAssertEqual(routes[1]["via"] as? String, "e")
        XCTAssertNil(routes[1]["viaNative"], "written only when set")
        let back = try JSONDecoder().decode(Setup.self, from: JSONEncoder().encode(s))
        XCTAssertEqual(back.routes[1].via, "e")
        XCTAssertFalse(back.routes[1].viaNative)
        s.routes[1] = provider("x", "DE", provider: "ivpn", via: "e", native: true)
        let native = try JSONDecoder().decode(Setup.self, from: JSONEncoder().encode(s))
        XCTAssertTrue(native.routes[1].viaNative)
        XCTAssertEqual(try encoded(s)["version"] as? Int, 4)
        // Android's field names: a setup it saved reads here, and a newer format is refused whole.
        let android = #"{"version":4,"routes":[{"id":"e","wg":{"name":"e","privateKey":"\#(viaKey)","address":["10.5.0.2/32"],"publicKey":"\#(viaOtherKey)","endpoint":"203.0.113.5:51820","allowedIps":["0.0.0.0/0"],"mtu":1420}},{"id":"x","loc":{"provider":"ivpn","countryCode":"DE"},"via":"e","viaNative":true}],"defaultRoute":"e"}"#
        let read = try JSONDecoder().decode(Setup.self, from: Data(android.utf8))
        XCTAssertEqual(read.routes[1].via, "e"); XCTAssertTrue(read.routes[1].viaNative)
        XCTAssertThrowsError(try JSONDecoder().decode(Setup.self, from: Data(#"{"version":9,"routes":[]}"#.utf8))) { XCTAssertEqual($0 as? Setup.Newer, Setup.Newer(format: 9)) }
        XCTAssertNoThrow(try JSONDecoder().decode(Setup.self, from: Data(#"{"version":3,"routes":[]}"#.utf8)))
    }

    // MARK: Picking

    func testAViaRouteGoesThroughAnEntryThatRunsAndNeverAtFullSize() async throws {
        let s = setup([own("n", "203.0.113.1:51820"), own("e", "203.0.113.5:51820"), own("x", "203.0.113.9:51820", via: "e")], apps: ["app": "x"])
        let r = try await pick(s)
        XCTAssertEqual(Set(r.links.keys), ["n", "e", "x"])
        XCTAssertTrue(r.blocked.isEmpty)
        guard case .wg(_, let peer, _, _)? = r.links["x"], case .wg(_, let entry, _, _)? = r.links["e"] else { return XCTFail() }
        XCTAssertEqual(peer.mtu, 1200)
        XCTAssertEqual(entry.mtu, 1280)
    }

    /// The entry first: the exit waits until the entry has its tunnel, and is blocked, never left straight.
    func testARouteWaitsForItsEntryAndNeverGoesStraight() async throws {
        let s = setup([own("n", "203.0.113.1:51820"), provider("e", "NL"), own("x", "203.0.113.9:51820", via: "e")], apps: ["app": "x"])
        let down = try await pick(s) { _ in Fake(best: [Server(name: "a", host: "h", ip: "10.0.0.1", publicKey: "p", load: 0)], online: false) }
        XCTAssertNil(down.links["x"])
        XCTAssertTrue(text(down.blocked["x"]).contains("waits for"), text(down.blocked["x"]))
        // Offline, with nothing remembered: the entry waits and so does the route.
        let offline = try await pick(s, offline: true) { _ in Fake(best: [], failIfCalled: true) }
        XCTAssertEqual(offline.blocked["e"], .waiting)
        XCTAssertNil(offline.links["x"])
        XCTAssertNotNil(offline.blocked["x"])
        // Once the entry is up the route goes through it.
        let up = try await pick(s) { _ in Fake(best: [Server(name: "a", host: "h", ip: "10.0.0.1", publicKey: "p", load: 0)]) }
        XCTAssertNotNil(up.links["x"]); XCTAssertNotNil(up.links["e"])
    }

    /// A route whose Via can't be used is stopped before its provider is asked anything (PIA's set-up reaches the server).
    func testAViaThatCantBeUsedIsCheckedBeforeAnyProviderIsAsked() async throws {
        let s = setup([own("e", "203.0.113.5:51820"), provider("x", "NL", provider: "pia", via: "e")], apps: ["app": "x"])
        let r = try await pick(s) { _ in Fake(best: [], failIfCalled: true, id: "pia") }
        XCTAssertNil(r.links["x"])
        XCTAssertTrue(text(r.blocked["x"]).contains("contacts its server directly"))
        // A missing entry blocks too, and the route isn't tried.
        let t = setup([own("x", "203.0.113.9:51820", via: "gone")])
        let gone = try await pick(t)
        XCTAssertNil(gone.links["x"]); XCTAssertNotNil(gone.blocked["x"])
    }

    func testDisguiseAndViaAreNeverCombined() async throws {
        var s = setup([own("e", "203.0.113.5:51820"), provider("x", "NL", provider: "ivpn", via: "e")], apps: ["app": "x"])
        s.opts["ivpn"] = ["disguise": "on"]
        let data = Disguise(vmess: Vmess(server: "149.22.83.102", port: 80, uuid: "27de860d-5601-412d-8b71-baa048a94b98"), wgPort: 15351)
        let server = Server(name: "a", host: "h", ip: "10.0.0.1", publicKey: viaOtherKey, load: 0)
        let r = try await pick(s) { _ in Fake(best: [server], disguise: data, id: "ivpn") }
        XCTAssertNil(r.links["x"])
        XCTAssertTrue(text(r.blocked["x"]).contains("Disguise doesn't work with Via"), text(r.blocked["x"]))
        // The entry disguised is as bad.
        var t = setup([provider("e", "CH", provider: "ivpn"), own("x", "203.0.113.9:51820", via: "e")], apps: ["app": "x"])
        t.opts["ivpn"] = ["disguise": "on"]
        let entry = try await pick(t) { _ in Fake(best: [server], disguise: data, id: "ivpn") }
        XCTAssertNil(entry.links["x"])
        XCTAssertTrue(text(entry.blocked["x"]).contains("Disguise doesn't work with Via"))
    }

    func testMullvadDisguiseRefusesViaFromEitherSide() async throws {
        let server = Server(name: "se1", host: "se1.example", ip: "1.2.3.4", publicKey: viaOtherKey, load: 0)
        let hop = SsHop(server: "149.22.83.102", port: 8388, method: "aes-256-gcm", password: "test-password")
        for routes in [
            [own("e", "203.0.113.5:51820"), provider("x", "SE", provider: "mullvad", via: "e")],
            [provider("e", "SE", provider: "mullvad"), own("x", "203.0.113.9:51820", via: "e")],
        ] {
            var s = setup(routes, apps: ["app": "x"])
            s.opts["mullvad"] = ["disguise": "shadowsocks"]
            for ss in [nil, hop] {
                let result = try await LinkPicker.pick(s, keep: [:], applied: nil, appliedAccounts: [:],
                    accounts: ["mullvad": "acc"], last: [:]) { _ in Fake(best: [server], ss: ss, id: "mullvad") }
                XCTAssertNil(result.links["x"])
                XCTAssertNotNil(result.blocked["x"])
                if ss != nil { XCTAssertTrue(text(result.blocked["x"]).contains("Disguise doesn't work with Via")) }
            }
        }
    }

    // MARK: The provider's own multi-hop

    private let entryServer = Server(name: "ch1", host: "ch1.example", ip: "93.184.1.1", publicKey: viaOtherKey, load: 0)
    private let exitServer = Server(name: "de1", host: "de1.example", ip: "93.184.2.2", publicKey: "exit-key", load: 0)

    private func hop() -> Setup {
        setup([provider("e", "CH", provider: "ivpn", pinned: entryServer), provider("x", "DE", provider: "ivpn", pinned: exitServer, via: "e", native: true)],
              apps: [:], defaultRoute: "x")
    }

    func testRemovedNativeEntryStaysBlockedForBothExitsDuringCatalogOutage() async throws {
        var s = hop()
        let otherExit = Server(name: "fr1", host: "fr1.example", ip: "93.184.3.3", publicKey: "other-key", load: 0)
        s.routes.append(provider("y", "FR", provider: "ivpn", pinned: otherExit, via: "e", native: true))
        s.apps["second"] = "y"
        let entry = try XCTUnwrap(s.route("e"))
        XCTAssertEqual(Set(s.activeRoutes.map(\.id)), ["x", "y"], "nothing is assigned to the entry itself")
        let accounts = ["ivpn": "acc"]
        func pickWith(_ fake: Fake, gone: LinkPicker.RemovedPins) async throws -> LinkPicker.Result {
            try await LinkPicker.pick(s, keep: [:], applied: nil, appliedAccounts: [:], accounts: accounts, last: [:], gone: gone) { _ in fake }
        }
        let entryHost = entryServer.host
        let outage = Fake(best: [], beforeConnect: { loc in
            if loc.pinned?.host == entryHost { throw Down() }
        }, hop: 2049, id: "ivpn")
        let confirmed = Fake(best: [], beforeConnect: { loc in
            if let pin = loc.pinned, pin.host == entryHost { throw Catalog.Gone(provider: "IVPN", server: pin.name) }
        }, hop: 2049, id: "ivpn")
        // Like IVPN during an unreadable catalog, this provider returns the saved, pinned server.
        let fallback = Fake(best: [], hop: 2049, id: "ivpn")
        var gone = LinkPicker.RemovedPins()
        var retry = RouteRetry<String>()
        let temporary = try await pickWith(outage, gone: gone)
        gone.remember(temporary.blocked, setup: s, accounts: accounts)
        retry.update(temporary.blocked, setup: s, removedPins: gone, revision: "same", attempted: [], now: .now)
        XCTAssertNil(gone.reason(for: entry))
        XCTAssertEqual(Set(retry.dates.keys), ["x", "y"], "an outage must stay retryable")
        let recovered = try await pickWith(fallback, gone: gone)
        XCTAssertEqual(Set(recovered.links.keys), ["x", "y"])

        let first = try await pickWith(confirmed, gone: gone)
        XCTAssertTrue(first.links.isEmpty)
        for id in ["x", "y"] { XCTAssertTrue(text(first.blocked[id]).contains("is on a server that's no longer offered")) }
        gone.remember(first.blocked, setup: s, accounts: accounts)
        gone.update(s, accounts: accounts)
        XCTAssertEqual(gone.reason(for: entry), .noLongerOffered(entryServer.name))
        for id in ["x", "y"] { XCTAssertNil(gone.reason(for: try XCTUnwrap(s.route(id))), "only the entry pin is gone") }
        retry.update(first.blocked, setup: s, removedPins: gone, revision: "same", attempted: [], now: .now)
        XCTAssertTrue(retry.dates.isEmpty, "no retry is due for a confirmed removal")

        let later = try await pickWith(fallback, gone: gone)
        XCTAssertTrue(later.links.isEmpty, "the IVPN fallback cannot put either exit back on its removed entry")
        XCTAssertEqual(Set(later.blocked.keys), ["x", "y"])
        for id in ["x", "y"] { XCTAssertEqual(text(later.blocked[id]), text(first.blocked[id])) }
    }

    func testRecoveryHoldsOnlyLinksUsingAKnownRemovedNativeEntry() async throws {
        var s = hop()
        let healthy = own("healthy", "203.0.113.8:51820")
        s.routes.append(healthy)
        s.apps["direct"] = DIRECT
        s.apps["healthy"] = healthy.id
        let live = try await pick(s) { _ in Fake(best: [self.entryServer], hop: 2049, id: "ivpn") }
        XCTAssertEqual(Set(live.links.keys), ["x", healthy.id])
        let oldHop = try XCTUnwrap(live.links["x"])
        XCTAssertTrue(LinkPicker.hopped(oldHop))

        let entryHost = entryServer.host
        let removed = try await pick(s) { _ in
            Fake(best: [], beforeConnect: { loc in
                if let pin = loc.pinned, pin.host == entryHost { throw Catalog.Gone(provider: "IVPN", server: pin.name) }
            }, hop: 2049, id: "ivpn")
        }
        XCTAssertEqual(Set(removed.links.keys), [healthy.id])
        var gone = LinkPicker.RemovedPins()
        gone.remember(removed.blocked, setup: s, accounts: ["ivpn": "acc"])
        var replay = Compiler.Input(setup: s, links: live.links, apps: [:], selfPattern: "")
        XCTAssertTrue(gone.hasAppliedRemovedNativeEntry(in: replay))
        XCTAssertEqual(Lifecycle.removedEntryRecovery(appliedHopRemoved: gone.hasAppliedRemovedNativeEntry(in: replay),
                                                      blocking: false, restricts: false, testChange: false), [.previous, .denyAll])
        XCTAssertEqual(Lifecycle.removedEntryRecovery(appliedHopRemoved: true, blocking: false, restricts: true,
                                                      testChange: false), [.denyAll, .previous])
        let held = gone.holdRemovedNativeEntries(in: &replay)
        XCTAssertEqual(held, removed.blocked)
        XCTAssertNil(replay.links["x"], "recovery must drop the old native-hop link, not replay its endpoint")
        XCTAssertEqual(replay.blocked, ["x"])
        XCTAssertEqual(replay.links[healthy.id], live.links[healthy.id])
        XCTAssertEqual(replay.setup.routeOf("direct"), DIRECT)
    }

    func testRemovedCandidateDoesNotOverrideAPreviousHealthyHopOrItsRetry() async throws {
        var old = hop()
        let healthyEntry = Server(name: "ch2", host: "ch2.example", ip: "93.184.1.2", publicKey: viaOtherKey, load: 0)
        old.routes[0].loc.pinned = healthyEntry
        let live = try await pick(old) { _ in Fake(best: [healthyEntry], hop: 2049, id: "ivpn") }
        let previous = Compiler.Input(setup: old, links: live.links, apps: [:], selfPattern: "")
        XCTAssertTrue(LinkPicker.hopped(try XCTUnwrap(previous.links["x"])))

        var edited = hop()
        let other = own("healthy", "203.0.113.8:51820")
        edited.routes.append(other)
        edited.apps["healthy"] = other.id
        var gone = LinkPicker.RemovedPins()
        gone.remember(["e": .noLongerOffered(entryServer.name)], setup: edited, accounts: ["ivpn": "acc"])
        XCTAssertNotNil(gone.nativeEntryReason(for: try XCTUnwrap(edited.route("x")), in: edited))
        XCTAssertFalse(gone.hasAppliedRemovedNativeEntry(in: previous))
        XCTAssertNil(Lifecycle.removedEntryRecovery(appliedHopRemoved: gone.hasAppliedRemovedNativeEntry(in: previous),
                                                    blocking: false, restricts: false, testChange: false))
        XCTAssertFalse(gone.hasAppliedRemovedNativeEntry(in: nil), "initial connect has no previous tunnel to replace")

        var retries = RouteRetry<String>()
        retries.update(["x": "current", other.id: "current"], attempted: [], now: .now)
        let healthyRetry = retries.dates[other.id]
        XCTAssertTrue(retries.forgetRemovedNativeEntries(in: edited, removedPins: gone))
        XCTAssertEqual(retries.dates, [other.id: try XCTUnwrap(healthyRetry)])
        XCTAssertFalse(retries.forgetRemovedNativeEntries(in: edited, removedPins: gone))
    }

    func testTheProvidersMultiHopGoesToTheEntryAddressOnTheForwardingPort() async throws {
        let s = hop()
        let r = try await pick(s) { _ in Fake(best: [self.entryServer], hop: 2049, id: "ivpn") }
        XCTAssertEqual(Set(r.links.keys), ["x"], "the entry needs no tunnel of its own")
        guard case .wg(let server, let peer, _, _)? = r.links["x"] else { return XCTFail() }
        XCTAssertEqual(server.ip, "93.184.2.2")
        XCTAssertEqual(peer.endpoint, "93.184.1.1:2049")
        XCTAssertEqual(peer.hopEntry, "93.184.1.1")
        XCTAssertEqual(peer.publicKey, "exit-key", "the exit's own key")
        XCTAssertEqual(peer.mtu, 1280, "no tunnel inside another")
        // Never kept or cached: what is remembered is the plain exit.
        guard case .wg(_, let plain, _, _)? = r.remember.first(where: { $0.key.contains("DE") })?.value else { return XCTFail("\(r.remember.keys)") }
        XCTAssertNil(plain.hopEntry)
        XCTAssertEqual(plain.endpoint, "93.184.2.2:51820")
        XCTAssertTrue(r.blocked.isEmpty)
        // Kept as it runs while nothing about it changed, though its entry has no tunnel of its own; not saved as a fallback.
        var edited = s; edited.favorites = [Location(provider: "ivpn", countryCode: "FR")]
        let kept = try await pick(edited, offline: true, keep: ["x": r.links["x"]!], applied: s, appliedAccounts: ["ivpn": "acc"]) { _ in Fake(best: [], failIfCalled: true, id: "ivpn") }
        XCTAssertEqual(kept.links["x"], r.links["x"])
        XCTAssertTrue(kept.remember.isEmpty)
        // Another entry place, or two tunnels instead: never the old path.
        var moved = s; moved.routes[0].loc.pinned = nil
        var two = s; two.routes[1].viaNative = false
        for changed in [moved, two] {
            let next = try await pick(changed, offline: true, keep: ["x": r.links["x"]!], applied: s, appliedAccounts: ["ivpn": "acc"]) { _ in Fake(best: [], failIfCalled: true, id: "ivpn") }
            XCTAssertNil(next.links["x"])
            XCTAssertNotNil(next.blocked["x"])
        }
        // Never cached.
        let cached = try await pick(s, offline: true, last: r.remember) { _ in Fake(best: [], failIfCalled: true, id: "ivpn") }
        XCTAssertNil(cached.links["x"], "the plain exit is cached, and the entry's server is only asked for online")
        XCTAssertEqual(cached.blocked["x"], .waiting)
    }

    func testAKeptMultiHopFollowsItsEntrysOwnTunnel() async throws {
        var s = hop()
        s.apps["app"] = "e"
        let fake = Fake(best: [entryServer], hop: 2049, id: "ivpn")
        let first = try await pick(s) { _ in fake }
        let other = Server(name: "ch2", host: "ch2.example", ip: "93.184.1.7", publicKey: viaOtherKey, load: 0)
        var keep = first.links
        keep["e"] = link(other)
        let next = try await pick(s, offline: true, keep: keep, applied: s, appliedAccounts: ["ivpn": "acc"]) { _ in Fake(best: [], failIfCalled: true, id: "ivpn") }
        guard case .wg(_, let moved, _, _)? = next.links["x"] else { return XCTFail("\(next.blocked)") }
        XCTAssertEqual(moved.hopEntry, "93.184.1.7")
        XCTAssertEqual(moved.endpoint, "93.184.1.7:2049")
        // The entry's own tunnel can't be made right now: the running multi-hop doesn't need it.
        keep["e"] = nil
        let alone = try await pick(s, offline: true, keep: keep, applied: s, appliedAccounts: ["ivpn": "acc"]) { _ in Fake(best: [], failIfCalled: true, id: "ivpn") }
        XCTAssertNil(alone.links["e"])
        XCTAssertNotNil(alone.blocked["e"])
        XCTAssertEqual(alone.links["x"], first.links["x"])
        // The same when the provider was asked and didn't answer.
        let down = try await pick(s, keep: keep, applied: s, appliedAccounts: ["ivpn": "acc"]) { _ in Fake(best: [], online: false, hop: 2049, id: "ivpn") }
        XCTAssertNotNil(down.blocked["e"])
        XCTAssertEqual(down.links["x"], first.links["x"], "\(down.blocked)")
        // Another account or client key never keeps it.
        let changed = try await pick(s, offline: true, keep: keep, applied: s, appliedAccounts: ["ivpn": "another"]) { _ in Fake(best: [], failIfCalled: true, id: "ivpn") }
        XCTAssertNil(changed.links["x"])
    }

    func testAMultiHopNeedsTwoCountriesAndAPortAndTwoServers() async throws {
        var same = hop()
        same.routes[0].loc.countryCode = "DE"
        let sameCountry = try await pick(same) { _ in Fake(best: [self.entryServer], hop: 2049, id: "ivpn") }
        XCTAssertNil(sameCountry.links["x"])
        XCTAssertTrue(text(sameCountry.blocked["x"]).contains("different countries"), text(sameCountry.blocked["x"]))
        let noPort = try await pick(hop()) { _ in Fake(best: [self.entryServer], id: "ivpn") }
        XCTAssertNil(noPort.links["x"])
        XCTAssertTrue(text(noPort.blocked["x"]).contains("doesn't say how to reach it by multi-hop"), text(noPort.blocked["x"]))
        // The entry's own tunnel, when an app uses it, gives its server; the same server twice is refused.
        var both = hop()
        both.apps["app"] = "e"
        both.routes[1].loc.pinned = entryServer
        let twin = try await pick(both) { _ in Fake(best: [self.entryServer], hop: 2049, id: "ivpn") }
        XCTAssertNil(twin.links["x"])
        XCTAssertTrue(text(twin.blocked["x"]).contains("same server"), text(twin.blocked["x"]))
        XCTAssertNotNil(twin.links["e"])
        let apart = try await pick({ var t = both; t.routes[1].loc.pinned = exitServer; return t }()) { _ in Fake(best: [self.entryServer], hop: 2049, id: "ivpn") }
        XCTAssertEqual(apart.links.count, 2)
        guard case .wg(_, let peer, _, _)? = apart.links["x"] else { return XCTFail() }
        XCTAssertEqual(peer.endpoint, "93.184.1.1:2049")
    }

    // MARK: Backups

    func testMovingAnAppToAViaRouteOrRemovingAnEntryTakesTheInterimPath() {
        var old = setup([own("n", "203.0.113.1:51820"), own("e", "203.0.113.5:51820"), own("x", "203.0.113.9:51820", via: "e"), own("y", "203.0.113.12:51820")], apps: ["app": "y"])
        var new = old
        new.apps["app"] = "x"
        XCTAssertTrue(LinkPicker.needsInterim(from: old, to: new), "an app moves from a single-hop route to one not running yet")
        old = new
        new.routes.removeAll { $0.id == "e" }
        XCTAssertTrue(LinkPicker.needsInterim(from: old, to: new), "the entry is gone: its route is held")
        new = old; new.routes[2].via = nil
        XCTAssertFalse(LinkPicker.needsInterim(from: old, to: new))
    }

    func testMovingAnAppOntoAnActiveNativeHopRouteTakesTheInterimPath() {
        let old = setup([provider("n", "NL"), provider("e", "CH", provider: "ivpn"), provider("x", "DE", provider: "ivpn", via: "e", native: true), provider("y", "FR")],
                        apps: ["a": "x", "b": "y"])
        var new = old
        new.apps["b"] = "x"
        XCTAssertTrue(LinkPicker.needsInterim(from: old, to: new), "its tunnel is looked up again: the app is held meanwhile")
        new = old; new.apps["a"] = "y"
        XCTAssertFalse(LinkPicker.needsInterim(from: old, to: new))
    }

    func testAOneTunnelFlagWithoutAViaIsDamageNeverAStraightRoute() async throws {
        var r = provider("x", "DE", provider: "ivpn")
        r.viaNative = true
        let s = setup([own("n", "203.0.113.1:51820"), r], apps: ["app": "x"])
        XCTAssertTrue(try XCTUnwrap(s.viaProblem(r)).contains("damaged"))
        XCTAssertNotNil(s.viaProblem(r))
        // Saved with the flag, read with it: nothing drops it silently.
        let back = try JSONDecoder().decode(Setup.self, from: JSONEncoder().encode(s))
        XCTAssertTrue(back.route("x")!.viaNative)
        let r2 = try await pick(s) { _ in Fake(best: [Server(name: "a", host: "h", ip: "93.184.1.1", publicKey: "p", load: 0)], id: "ivpn") }
        XCTAssertNil(r2.links["x"], "blocked, never connected straight")
        XCTAssertNotNil(r2.blocked["x"])
    }

    func testPausedSealHoldsARouteGivenAViaSinceTheRecord() {
        let record = setup([own("e", "203.0.113.5:51820"), own("x", "203.0.113.9:51820")], apps: ["app": "x"])
        var store = record
        XCTAssertEqual(Lifecycle.viaHeld(record: record, store: store), [])
        store.routes[1].via = "e"
        XCTAssertEqual(Lifecycle.viaHeld(record: record, store: store), ["x"])
        var same = record; same.routes[1].via = "e"
        XCTAssertEqual(Lifecycle.viaHeld(record: same, store: same), [])
        store = same; store.routes.removeAll { $0.id == "e" }
        XCTAssertEqual(Lifecycle.viaHeld(record: same, store: store), ["x"])
    }

    func testANativeHopNeverAsksAgainForAnEntryTheMainPickBlocked() async throws {
        var s = hop()
        s.apps["app"] = "e"
        var gone = LinkPicker.RemovedPins()
        gone.remember(["e": .noLongerOffered("ch1")], setup: s, accounts: ["ivpn": "acc"])
        let r = try await LinkPicker.pick(s, keep: [:], applied: nil, appliedAccounts: [:], accounts: ["ivpn": "acc"], last: [:], gone: gone) { _ in Fake(best: [self.entryServer], hop: 2049, id: "ivpn") }
        XCTAssertEqual(r.blocked["e"], .noLongerOffered("ch1"))
        XCTAssertNil(r.links["x"])
        XCTAssertTrue(text(r.blocked["x"]).contains("waits for"), text(r.blocked["x"]))
    }

    func testAChangeOfViaStopsTheRunningTunnelAtOnce() {
        let old = setup([own("n", "203.0.113.1:51820"), own("e", "203.0.113.5:51820"), own("x", "203.0.113.9:51820")], apps: ["app": "x"])
        var new = old
        XCTAssertFalse(LinkPicker.needsInterim(from: old, to: new))
        new.routes[2].via = "e"
        XCTAssertTrue(LinkPicker.needsInterim(from: old, to: new), "a tunnel running straight stops until the new path is installed")
        let was = new
        new.routes[2].via = "n"
        XCTAssertTrue(LinkPicker.needsInterim(from: was, to: new))
        new = old; new.routes[2].via = nil
        XCTAssertFalse(LinkPicker.needsInterim(from: was, to: new), "taking a Via off needs no stop")
    }
}

/// A Via the picker opened with stays as it is when only the place changes: a held or damaged one-tunnel Via never
/// turns the route straight by itself. Only a choice the user made changes it.
final class ViaChoiceTests: XCTestCase {
    func testOnlyAChosenViaChangesTheRoute() {
        var held = Route(id: "exit")
        (held.via, held.viaNative) = (nil, true)
        XCTAssertTrue(ViaChoice(entry: nil, native: true).applied(to: held) == (nil, true))
        XCTAssertTrue(ViaChoice().applied(to: held) == (nil, false))
        var two = Route(id: "exit")
        two.via = "entry"
        XCTAssertTrue(ViaChoice(entry: "entry").applied(to: two) == ("entry", false))
        XCTAssertTrue(ViaChoice(entry: "entry", native: true).applied(to: two) == ("entry", true))
        XCTAssertTrue(ViaChoice(entry: "entry", native: true).applied(to: two, native: false) == ("entry", false))
        XCTAssertTrue(ViaChoice(entry: nil, native: true).applied(to: Route(id: "straight")) == (nil, false))
    }

    /// A route switched to an own server keeps its Via as it is: a held one-tunnel Via stays (and holds the route back)
    /// rather than leaving it straight.
    func testAnOwnServerKeepsAHeldVia() {
        var r = Route(id: "exit")
        (r.via, r.viaNative) = (nil, true)
        var s = Setup(routes: [r, Route(id: "entry")], defaultRoute: "entry")
        s.addImported("exit", id: "unused", signedIn: ["nord"]) { _ in }
        XCTAssertEqual(s.route("exit")?.viaNative, true)
        XCTAssertNotNil(s.viaProblem(s.route("exit")!))
        var two = Route(id: "exit")
        two.via = "entry"
        var t = Setup(routes: [two, Route(id: "entry")], defaultRoute: "entry")
        t.addImported("exit", id: "unused", signedIn: ["nord"]) { _ in }
        XCTAssertEqual(t.route("exit")?.via, "entry")
    }
}

extension LinkPickerTests {
    func testNetbirdExitNeedsNoProviderAndAReportedRemovalBlocksIt() async throws {
        let a = Route(id: "first", nbExit: "peer-1")
        let b = Route(id: "second", nbExit: "peer-2")
        var s = Setup(routes: [a, b], defaultRoute: b.id, apps: ["first": a.id])
        s.home.nbManagementUrl = "https://management.example.org"
        s.home.nbPrivateKey = Data(repeating: 1, count: 32).base64EncodedString()
        let picked = try await LinkPicker.pick(s, keep: [:], applied: nil, appliedAccounts: [:], accounts: [:], last: [:]) { id in
            XCTFail("Unexpected provider lookup: \(id)")
            return nil
        }
        XCTAssertTrue(picked.links.isEmpty)
        XCTAssertEqual(Set(picked.blocked.keys), [a.id])
        XCTAssertEqual(picked.blocked[a.id], .otherExit("NetBird uses one exit node at a time, now the one of \(b.name). Choose the same node for \(a.name)"))
        var retry = RouteRetry<Int>()
        retry.update(picked.blocked, setup: s, removedPins: .init(), revision: 1, attempted: [], now: Date())
        XCTAssertTrue(retry.dates.isEmpty)
        let gone = try await LinkPicker.pick(s, keep: [:], applied: nil, appliedAccounts: [:], accounts: [:], last: [:],
                                             offeredNetbirdExits: ["peer-1"]) { _ in nil }
        XCTAssertEqual(Set(gone.blocked.keys), [a.id, b.id])
        XCTAssertEqual(gone.blocked[b.id], .noLongerOffered(b.name))
        var via = b
        via.via = a.id
        XCTAssertNotNil(s.viaProblem(via))
        XCTAssertFalse(RouteHealth.offersInternetCheck(b))
    }

    func testChangingWhoAnswersDeviceNamesNeverWaitsForAProvider() {
        let s = Setup(routes: [.init(id: "v", loc: .init(provider: "nord"))], defaultRoute: "v")
        var allowed = s
        allowed.home.nbSuffixAllowed = "mesh.example.org"
        XCTAssertTrue(LinkPicker.needsInterim(from: s, to: allowed))
        XCTAssertTrue(LinkPicker.needsInterim(from: allowed, to: s))
        XCTAssertFalse(LinkPicker.needsInterim(from: allowed, to: allowed))
    }

    func testTemporaryNetbirdRoutesCannotUseADifferentExit() {
        let a = Route(id: "first", nbExit: "peer-1")
        let b = Route(id: "second", nbExit: "peer-2")
        let c = Route(id: "same", nbExit: "peer-1")
        for defaultRoute in [DIRECT, a.id] {
            let s = Setup(routes: [a, b, c], defaultRoute: defaultRoute)
            let picked = TestingRoutes.choose([a.id, b.id, c.id], setup: s) { _ in nil }
            XCTAssertEqual(picked.routes, defaultRoute == DIRECT ? [a.id, c.id] : [c.id])
            XCTAssertEqual(picked.errors[b.id], "NetBird uses one exit node at a time, and another route uses it.")
        }
    }

    /// Tailscale has one exit node at a time too: a route moved to a second one is refused, not accepted and then blocked.
    func testAnAcceptedRouteEditCannotIntroduceATailscaleExitClash() {
        let a = Route(id: "first", tsExit: "100.64.0.1")
        let b = Route(id: "second", tsExit: "100.64.0.1")
        let s = Setup(routes: [a, b], defaultRoute: a.id, apps: ["app": b.id])
        var other = b
        other.tsExit = "100.64.0.2"
        var refusal: String?
        XCTAssertEqual(s.withRoute(other) { refusal = $0 }, s)
        XCTAssertEqual(refusal, "Tailscale uses one exit node at a time. Choose the same node for every Tailscale route in a profile.")
        // A clash the setup already holds stays editable.
        var held = s
        held.routes[1] = other
        var renamed = other
        renamed.tsName = "second node"
        XCTAssertEqual(held.withRoute(renamed) { XCTFail($0) }.route(b.id)?.tsName, "second node")
    }

    /// Giving an app, a website or the default a saved route on another exit node clashes; leaving one, or a change
    /// beside a clash already held, doesn't.
    func testAssigningASecondExitNodeClashesAndLeavingItDoesNot() {
        let nodes: [(String, WritableKeyPath<Route, String?>)] = [("Tailscale", \.tsExit), ("NetBird", \.nbExit)]
        for (name, node) in nodes {
            var a = Route(id: "first"), b = Route(id: "second")
            a[keyPath: node] = "100.64.0.1"; b[keyPath: node] = "100.64.0.2"
            let s = Setup(routes: [a, b], defaultRoute: DIRECT, apps: ["one": a.id])
            var app = s; app.apps["two"] = b.id
            var site = s; site.sites["example.org"] = b.id
            var byDefault = s; byDefault.defaultRoute = b.id
            for next in [app, site, byDefault] { XCTAssertEqual(next.newExitClash(s), name) }
            var same = s; same.apps["two"] = a.id
            var moved = s; moved.apps["one"] = b.id
            var beside = app; beside.apps["three"] = DIRECT
            XCTAssertNil(same.newExitClash(s))
            XCTAssertNil(moved.newExitClash(s))
            XCTAssertNil(beside.newExitClash(app))
            XCTAssertNil(s.newExitClash(app))
        }
    }

    /// "Block from your home network too" turned on: the running rules still let blocked apps reach the home network, so
    /// the new ones go in before a provider that is slow to answer.
    func testBlockingTheHomeNetworkTooDoesNotWaitForAProvider() {
        var internet = Setup(routes: [Route(id: "nl")], defaultRoute: "nl", apps: ["app": BLOCK])
        internet.prefs.lan = true
        internet.prefs.killLevel = .internet
        var home = internet
        home.prefs.killLevel = .home
        XCTAssertTrue(LinkPicker.needsInterim(from: internet, to: home))
    }

    /// Loosening it, or a level that changes nothing for blocked apps, needs no early install.
    func testOtherKillLevelChangesNeedNoEarlyInstall() {
        var home = Setup(routes: [Route(id: "nl")], defaultRoute: "nl", apps: ["app": BLOCK])
        home.prefs.lan = true
        home.prefs.killLevel = .home
        var internet = home; internet.prefs.killLevel = .internet
        var off = home; off.prefs.killLevel = .off
        XCTAssertFalse(LinkPicker.needsInterim(from: home, to: internet))
        XCTAssertFalse(LinkPicker.needsInterim(from: off, to: home))
        XCTAssertFalse(LinkPicker.needsInterim(from: internet, to: internet))
        // Nothing blocked: the level changes no app's rules.
        home.apps = [:]; internet.apps = [:]
        XCTAssertFalse(LinkPicker.needsInterim(from: internet, to: home))
    }

    func testAnAcceptedRouteEditCannotIntroduceANetbirdExitClash() {
        let a = Route(id: "first", nbExit: "peer-1")
        let b = Route(id: "second", nbExit: "peer-1")
        let s = Setup(routes: [a, b], defaultRoute: a.id, apps: ["app": b.id])
        var other = b
        other.nbExit = "peer-2"
        var refusal: String?
        XCTAssertEqual(s.withRoute(other) { refusal = $0 }, s)
        XCTAssertEqual(refusal, "NetBird uses one exit node at a time. Choose the same node for every NetBird route in a profile.")
        XCTAssertEqual(s.withVia(b.id, a.id) { refusal = $0 }, s)
        XCTAssertEqual(refusal, "A NetBird exit node can't use Via. To use this node, choose “Straight to the server” under Via first.")
    }

    func testNetbirdDNSRecoveryRequiresTheSameAccountRulesAndSuffix() {
        var s = Setup(routes: [], defaultRoute: DIRECT)
        s.home.netbird = true
        s.home.nbManagementUrl = "https://management.example.org"
        s.home.nbPrivateKey = Data(repeating: 1, count: 32).base64EncodedString()
        s.home.nbSuffixAllowed = "mesh.example.org"
        s.prefs.netbirdDns = true
        let rule = DnsRule(names: "corp.example.org", server: "100.101.0.53", via: .netbird)
        s.prefs.dnsRules = [rule]
        XCTAssertTrue(LinkPicker.canReplayLocalDNS([rule], replaying: s, saved: s))
        var saved = s
        saved.home = saved.home.withoutNetbird()
        XCTAssertFalse(LinkPicker.canReplayLocalDNS([rule], replaying: s, saved: saved))
        saved = s
        saved.home.nbDns = [.init(names: "host.mesh.example.org", servers: [], applies: true)]
        XCTAssertFalse(LinkPicker.canReplayLocalDNS([rule], replaying: s, saved: saved))
        saved = s
        saved.home.nbSuffixAllowed = nil
        XCTAssertFalse(LinkPicker.canReplayLocalDNS([rule], replaying: s, saved: saved))
        XCTAssertEqual(LinkPicker.recoverySteps([.denyAll, .previous], from: s, to: saved), [.denyAll])
        XCTAssertEqual(LinkPicker.recoverySteps([.previous], from: s, to: s), [.previous])
    }

    func testSharedHostProvidersKeepPinsOnOneHostApart() {
        let a = Server(name: "a", host: "shared.example", ip: "", publicKey: "", load: 0)
        let b = Server(name: "b", host: "shared.example", ip: "", publicKey: "", load: 0)
        for provider in ["airvpn", "proton", "proton-free"] {
            XCTAssertTrue(LinkPicker.sharedHost(provider))
            XCTAssertNotEqual(LinkPicker.pinKey(Location(provider: provider, pinned: a)),
                              LinkPicker.pinKey(Location(provider: provider, pinned: b)), provider)
        }
        for provider in ["nord", "mullvad", "pia", "ivpn"] { XCTAssertFalse(LinkPicker.sharedHost(provider)) }
    }

    /// On a Nord recommendation timeout the cached tunnel is used, not the same endpoint asked again.
    func testNordUsesAnEligibleCachedTunnelAfterOneRecommendationTimeout() async throws {
        final class Calls: @unchecked Sendable {
            private let lock = NSLock()
            private var list: [String] = []
            func add(_ s: String) { lock.lock(); list.append(s); lock.unlock() }
            var all: [String] { lock.lock(); defer { lock.unlock() }; return list }
        }
        struct NordTimeout: Provider {
            let id = "nord", name = "NordVPN"
            let fields: [Field] = [], help = ""
            let offered: [Server], cached: Server, fresh: Server
            let timeout: Error?, trustedFlag: Bool
            let calls: Calls
            let oneKey = true
            func signIn(_ input: [String: String]) async throws -> String { "" }
            func countries(_ account: String) async throws -> [Country] { [] }
            func connect(_ loc: Location, _ account: String) async throws -> Link {
                if loc.pinned != nil { calls.add("pin"); throw URLError(.timedOut) }
                calls.add("fresh")
                return link(fresh)
            }
            func servers(_ loc: Location, _ account: String, limit: Int) async throws -> [Server] {
                calls.add("list \(limit)")
                if let timeout { throw timeout }
                return offered
            }
            func trusts(_ link: Link, _ account: String) -> Bool { trustedFlag }
            func suits(_ server: Server, opts: [String: String]) -> Bool { true }
        }
        let standard = Location(provider: "nord", countryCode: "NL")
        let a = Server(name: "a", host: "a.example", ip: "192.0.2.1", publicKey: "pub", load: 0)
        let b = Server(name: "b", host: "b.example", ip: "192.0.2.2", publicKey: "pub", load: 0)
        func pick(_ error: Error?, loc: Location = standard, cached: Server? = b, trusted: Bool = true,
                  offered: [Server] = [a]) async throws -> (Server?, [String]) {
            let calls = Calls()
            let r = Route(id: "1", loc: loc)
            let p = NordTimeout(offered: offered, cached: cached ?? b, fresh: a, timeout: error, trustedFlag: trusted, calls: calls)
            let last = cached.map { [LinkPicker.cacheKey(r, account: "acc"): link($0)] } ?? [:]
            let picked = try await LinkPicker.pick(setup(r), keep: [:], applied: nil, appliedAccounts: [:],
                accounts: ["nord": "acc"], last: last) { _ in p }
            return (picked.links["1"]?.server, calls.all)
        }
        var (server, calls) = try await pick(URLError(.timedOut))
        XCTAssertEqual(server, b); XCTAssertEqual(calls, ["list 10"])
        var legacy = standard; legacy.group = "legacy_standard"; legacy.proto = "wireguard_udp"
        (server, calls) = try await pick(URLError(.cannotFindHost), loc: legacy)
        XCTAssertEqual(server, b); XCTAssertEqual(calls, ["list 10"])
        (server, calls) = try await pick(URLError(.timedOut), cached: nil)
        XCTAssertEqual(server, a); XCTAssertEqual(calls, ["fresh"])
        var privateServer = b; privateServer.ip = "127.0.0.1"
        (server, _) = try await pick(URLError(.timedOut), cached: privateServer)
        XCTAssertEqual(server, a)
        (server, _) = try await pick(URLError(.timedOut), trusted: false)
        XCTAssertEqual(server, a)
        var dedicated = standard; dedicated.group = Nord.dedicatedIp
        (server, _) = try await pick(URLError(.timedOut), loc: dedicated)
        XCTAssertEqual(server, a)
        (server, _) = try await pick(Fail("offline"))
        XCTAssertEqual(server, a)
        (server, _) = try await pick(nil)
        XCTAssertEqual(server, a)
        (server, calls) = try await pick(nil, offered: [b])
        XCTAssertEqual(server, a); XCTAssertEqual(calls, ["list 10", "pin", "fresh"])
        let refusalCalls = Calls()
        let route = Route(id: "1", loc: standard)
        let refusing = NordTimeout(offered: [a], cached: b, fresh: a, timeout: AuthError("Refused"), trustedFlag: true, calls: refusalCalls)
        let picked = try await LinkPicker.pick(setup(route), keep: [:], applied: nil, appliedAccounts: [:],
            accounts: ["nord": "acc"], last: [LinkPicker.cacheKey(route, account: "acc"): link(b)]) { _ in refusing }
        XCTAssertNil(picked.links["1"])
        XCTAssertEqual(picked.blocked["1"], LinkPicker.Blocked.refused("NordVPN", "Refused"))
    }

    func testOnlyDeadStandardNordLynxPinsCheckThePublicList() {
        let pin = Server(name: "a", host: "one.example", ip: "192.0.2.1", publicKey: "pub", load: 0)
        let loc = Location(provider: "nord", pinned: pin)
        let s = setup(Route(id: "pin", loc: loc), Route(id: "legacy", loc: Location(provider: "nord", group: "legacy_standard", pinned: pin)),
                      Route(id: "dedicated", loc: Location(provider: "nord", group: Nord.dedicatedIp, pinned: pin)),
                      Route(id: "p2p", loc: Location(provider: "nord", group: "legacy_p2p", pinned: pin)),
                      Route(id: "tcp", loc: Location(provider: "nord", proto: "openvpn_tcp", pinned: pin)),
                      Route(id: "healthy", loc: loc), Route(id: "auto", loc: Location(provider: "nord")),
                      Route(id: "other", loc: Location(provider: "mullvad", pinned: pin)))
        var links = Dictionary(uniqueKeysWithValues: s.routes.map { ($0.id, link(pin)) })
        links["tcp"] = .ovpn(pin, OvpnProfile(name: "a", config: ""))
        let dead = Set(links.keys).subtracting(["healthy"])
        XCTAssertEqual(LinkPicker.nordPinsToRefresh(s, links, dead), ["pin", "legacy"])
    }

    func testADeadNordLynxPinRefreshesItsAddressAndKey() async throws {
        let old = Server(name: "Test", host: "one.example", ip: "192.0.2.1", publicKey: "pub", load: 0)
        let fresh = Server(name: "Test", host: "one.example", ip: "192.0.2.9", publicKey: ProviderFixtures.key2, load: 5)
        let route = Route(id: "pin", loc: Location(provider: "nord", countryId: 153, pinned: old))
        let blocked = Route(id: "blocked", loc: Location(provider: "nord", group: Nord.dedicatedIp))
        let s = Setup(routes: [route, blocked], defaultRoute: route.id, apps: ["app.blocked": blocked.id])
        let running = [route.id: link(old)]
        let refresh = LinkPicker.nordPinsToRefresh(s, running, [route.id])
        XCTAssertEqual(refresh, [route.id])
        let blob = JSON.encode(Nord.Account(token: "t", key: ProviderFixtures.priv))
        var p = Nord()
        p.inPlace = { loc, server, tech, group in
            XCTAssertEqual(loc.countryId, 153); XCTAssertEqual(server, old)
            XCTAssertEqual(tech, "wireguard_udp"); XCTAssertEqual(group, "legacy_standard")
            return NordApi.Place(servers: [fresh], named: [fresh.host])
        }
        let prior: [String: LinkPicker.Blocked] = ["blocked": .unreachable("timeout")]
        let cache = [LinkPicker.cacheKey(route, account: blob): link(old)]
        let picked = try await LinkPicker.pick(s, keep: running.filter { !refresh.contains($0.key) }, applied: s, appliedAccounts: ["nord": blob],
            accounts: ["nord": blob], last: cache, deferred: prior) { $0 == "nord" ? p : nil }
        let chosen = try XCTUnwrap(picked.links[route.id])
        XCTAssertEqual(chosen.server.load, 5)
        guard case .wg(_, let peer, _, _) = chosen else { return XCTFail("expected WireGuard") }
        XCTAssertEqual(peer.endpoint, "192.0.2.9:51820")
        XCTAssertEqual(peer.publicKey, fresh.publicKey)
        XCTAssertEqual(picked.blocked, prior)
        XCTAssertFalse(LinkPicker.renewBlockedRetry(true, prior, picked.blocked))
        XCTAssertTrue(LinkPicker.renewBlockedRetry(false, prior, picked.blocked))
        XCTAssertTrue(LinkPicker.samePeer(link(old), link(old)))
        XCTAssertFalse(LinkPicker.samePeer(link(old), link(fresh)))
    }

    /// A cached Dedicated IP tunnel is trusted only for the selected city.
    func testDedicatedPinTrustedRequiresTheSelectedCity() {
        let pin = Server(name: "Dedicated #1", host: "d1.nordvpn.com", ip: "192.0.2.5", publicKey: "pub", load: 0, city: "Dallas", country: "US")
        var loc = Location(provider: "nord", countryId: 228, countryCode: "US", country: "United States", cityId: 2, city: "Miami",
                           group: Nord.dedicatedIp, pinned: pin)
        let accounts = ["nord": JSON.encode(Nord.Account(token: "t", key: "dW5icmFpZC10ZXN0LXByaXZhdGUta2V5LTAwMDAwMDE="))]
        let l = Link.wg(pin, WgPeer(name: pin.name, privateKey: "k", address: ["10.5.0.2/32"], publicKey: pin.publicKey,
                                    endpoint: "\(pin.ip):51820", allowedIps: ["0.0.0.0/0"]))
        func trusted() -> Bool {
            LinkPicker.trusted(l, Route(id: "r", loc: loc), accounts) { $0 == "nord" ? Nord() : nil }
        }
        XCTAssertFalse(trusted())
        loc.city = "Dallas"; loc.cityId = 1
        XCTAssertTrue(trusted())
        loc.city = nil; loc.cityId = nil
        XCTAssertTrue(trusted())
    }
}

extension LinkPickerTests {
    func testFragmentMtuBlocksOnlyItsRoute() async throws {
        let ex = Fixture.text("ovpn/expressvpn.ovpn")
        let good = try Manual.parseOvpn(ex, name: "Main", username: "u", password: "p")
        let old = OvpnProfile(name: "Other", config: ex.replacingOccurrences(of: "fragment 1300", with: "fragment 1300 mtu"), username: "u", password: "p")
        let s = Setup(routes: [Route(id: "main", ovpn: good), Route(id: "other", ovpn: old, own: "s")], defaultRoute: "main",
                      apps: ["app.other": "other"], servers: [OwnServer(id: "s", ovpn: old)])
        let restored = try Backup.read(Backup.export(s, app: "3.9", created: .now, keys: true)).setup
        let picked = try await LinkPicker.pick(restored, keep: [:], applied: nil, appliedAccounts: [:], accounts: [:], last: [:], offline: true) { _ in nil }
        XCTAssertEqual(Set(picked.links.keys), ["main"])
        XCTAssertEqual(picked.blocked["other"], .unreachable("The mtu option on a fragment line isn't supported."))
    }

    func testUnsupportedPluginModeBlocksOnlyItsRoute() async throws {
        let ss = SsProfile(name: "App", server: "h.example", port: 443, method: "aes-256-gcm", password: "pw",
                           plugin: "v2ray-plugin", pluginOpts: "mode=quic")
        var ws = ss; ws.pluginOpts = "mode=websocket"
        let s = Setup(routes: [Route(id: "main", ss: ws), Route(id: "other", ss: ss, own: "s")], defaultRoute: "main",
                      apps: ["app.other": "other"], servers: [OwnServer(id: "s", ss: ss)])
        let restored = try Backup.read(Backup.export(s, app: "3.9", created: .now, keys: true)).setup
        let picked = try await LinkPicker.pick(restored, keep: [:], applied: nil, appliedAccounts: [:], accounts: [:], last: [:], offline: true) { _ in nil }
        XCTAssertEqual(Set(picked.links.keys), ["main"])
        XCTAssertEqual(picked.blocked["other"], .unreachable("Use WebSocket mode for v2ray-plugin"))
        XCTAssertEqual(picked.links["main"]?.server.name, "App")
    }
}
