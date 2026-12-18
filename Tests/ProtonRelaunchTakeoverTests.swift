import Foundation
import Security
import Synchronization
import XCTest

/// Live bug (17 Dec, Proton-on build 261217215146, kill switch on): quit unbraid while Connected on a route from Proton's
/// own list, open it again, and the takeover stopped the VPN about a second later, with Connect on Demand turned off.
/// A list's revision lives only as long as the launch that loaded it, so the takeover read the running tunnel as one
/// Proton no longer vouches for and revoked it.
@MainActor
final class ProtonRelaunchTakeoverTests: XCTestCase {
    private let row = Catalog.Entry(vpn: "wireguard", country: "Germany", serverName: "DE#2",
                                    hostname: "vpn.example.com", wgpubkey: ProviderFixtures.key, ips: ["1.1.1.2"])
    private let other = Catalog.Entry(vpn: "wireguard", country: "Germany", serverName: "DE#3",
                                      hostname: "vpn3.example.com", wgpubkey: ProviderFixtures.key2, ips: ["1.1.1.3"])

    private var directory: ProtonDirectory { ProtonDirectory.paid }

    override func tearDown() {
        directory.forgetForTests()
        super.tearDown()
    }

    private func fixture() throws -> (plan: ProtonRelaunchPlan, blob: String, account: UUID) {
        let row = row
        let plan = ProtonRelaunchPlan(catalogue: .init(live: { [row] }, pinned: { .init([row], vpn: "wireguard") }))
        let imported = try plan.parseKey(["key": ProviderFixtures.conf(endpoint: "1.1.1.1:51999")])
        let blob = try XCTUnwrap(ProtonCatalogueFlag.prepare(imported, existing: true))
        let account = try XCTUnwrap(try plan.keyAccount(blob).protonSessionID)
        return (plan, blob, account)
    }

    private func publish(_ entries: [Catalog.Entry], for account: UUID) {
        let scope = ProtonSourceIdentity.Scope(account: account, plan: .paid, source: .firstParty, sourceIncarnation: UUID())
        directory.publish(ProtonCatalogue(authenticated: .init(scope: scope, entries: entries, maxTier: 2), provider: "proton"))
    }

    func testRelaunchKeepsAFirstPartyTunnelWhileItsListLoadsAndJudgesItByTheListAfter() async throws {
        let (plan, blob, account) = try fixture()
        let route = Route(id: "ch", loc: ProtonSetup.location(Location(provider: "proton", countryCode: "DE"),
                                                              source: .firstParty, account: account))
        let accounts = [plan.id: blob]
        directory.forgetForTests()
        publish([row], for: account)
        let running = try await plan.connect(route.loc, blob, sourceSelectionEnabled: true)
        XCTAssertNotNil(running.server.protonListRevision)
        XCTAssertTrue(LinkPicker.vouchedAtTakeover(running, route, accounts) { _ in plan }, "the launch that picked it")

        // Quit and open again: nothing published yet, the saved session's list loading.
        directory.forgetForTests()
        directory.expect(account)
        XCTAssertTrue(LinkPicker.vouchedAtTakeover(running, route, accounts) { _ in plan },
                      "not judged while the list loads: the takeover keeps it running and tries again")

        // Loaded again, under a new revision: judged by what the list holds.
        publish([row, other], for: account)
        XCTAssertTrue(LinkPicker.vouchedAtTakeover(running, route, accounts) { _ in plan })
        // The retried takeover then picks it from the list this launch loaded, in the same place.
        let picked = try await LinkPicker.pick(Setup(routes: [route], defaultRoute: route.id), keep: [route.id: running],
            applied: Setup(routes: [route], defaultRoute: route.id), appliedAccounts: accounts, accounts: accounts, last: [:]) { _ in plan }
        let link = try XCTUnwrap(picked.links[route.id], "\(picked.blocked)")
        // Any of the list's servers in that place (as on every connect): the list doesn't keep the one an earlier launch used.
        XCTAssertTrue(["DE#2", "DE#3"].contains(link.server.name))
        XCTAssertEqual(link.server.protonChoice, running.server.protonChoice)
        XCTAssertTrue(directory.vouches(for: link.server))

        // Loaded, so no longer loading: another account's list later leaves nothing to wait for.
        publish([row], for: UUID())
        XCTAssertFalse(LinkPicker.vouchedAtTakeover(running, route, accounts) { _ in plan })
        publish([row, other], for: account)

        // Proton no longer lists that server: revoked as before.
        publish([other], for: account)
        XCTAssertFalse(LinkPicker.vouchedAtTakeover(running, route, accounts) { _ in plan })
    }

    func testRelaunchStillRevokesWhenNothingCanVouchForTheList() async throws {
        let (plan, blob, account) = try fixture()
        let route = Route(id: "ch", loc: ProtonSetup.location(Location(provider: "proton", countryCode: "DE"),
                                                              source: .firstParty, account: account))
        let accounts = [plan.id: blob]
        directory.forgetForTests()
        publish([row], for: account)
        let running = try await plan.connect(route.loc, blob, sourceSelectionEnabled: true)

        // No saved session to load (signed out of the list while unbraid was closed).
        directory.forgetForTests()
        XCTAssertFalse(LinkPicker.vouchedAtTakeover(running, route, accounts) { _ in plan })

        // The session ended while loading.
        directory.expect(account)
        directory.clear(for: account)
        XCTAssertFalse(LinkPicker.vouchedAtTakeover(running, route, accounts) { _ in plan })

        // Another account's list: never this tunnel's.
        directory.expect(account)
        publish([row], for: UUID())
        XCTAssertTrue(LinkPicker.vouchedAtTakeover(running, route, accounts) { _ in plan }, "its own list still loads")
        directory.forgetForTests()
        publish([row], for: UUID())
        XCTAssertFalse(LinkPicker.vouchedAtTakeover(running, route, accounts) { _ in plan })

        // The account replaced since: another session ID.
        directory.forgetForTests()
        directory.expect(account)
        let imported = try plan.parseKey(["key": ProviderFixtures.conf(endpoint: "1.1.1.1:51999")])
        let replaced = try XCTUnwrap(ProtonCatalogueFlag.prepare(imported, existing: true))
        XCTAssertNotEqual(try plan.keyAccount(replaced).protonSessionID, account)
        XCTAssertFalse(LinkPicker.vouchedAtTakeover(running, route, [plan.id: replaced]) { _ in plan })
    }

    func testRelaunchKeepsAGluetunListTunnelWhileTheAccountStillUsesThatList() async throws {
        let (plan, on, account) = try fixture()
        let route = Route(id: "de", loc: ProtonSetup.location(Location(provider: "proton", countryCode: "DE"),
                                                              source: .thirdParty, account: account))
        directory.forgetForTests()
        let running = try await plan.connect(route.loc, on, sourceSelectionEnabled: true)
        XCTAssertTrue(LinkPicker.vouchedAtTakeover(running, route, [plan.id: on]) { _ in plan })

        // A new launch has a new revision for gluetun's list.
        directory.refreshedOutside()
        XCTAssertTrue(LinkPicker.vouchedAtTakeover(running, route, [plan.id: on]) { _ in plan })

        let off = try XCTUnwrap(ProtonCatalogueFlag.replacement(on, expecting: Running.fingerprint(on), on: false))
        XCTAssertFalse(LinkPicker.vouchedAtTakeover(running, route, [plan.id: off]) { _ in plan }, "the list turned off")
    }

    /// A list that never loads (Proton unreachable for good, a check that stops early) keeps it unjudged only for a while.
    func testLoadingKeepsATunnelUnjudgedOnlyForAWhileAndNotPastProtonsRefusal() async throws {
        let (plan, blob, account) = try fixture()
        let route = Route(id: "ch", loc: ProtonSetup.location(Location(provider: "proton", countryCode: "DE"),
                                                              source: .firstParty, account: account))
        directory.forgetForTests()
        publish([row], for: account)
        let running = try await plan.connect(route.loc, blob, sourceSelectionEnabled: true)
        directory.forgetForTests()
        let launch = ContinuousClock.now
        directory.expect(account, at: launch)
        XCTAssertTrue(directory.vouchesRecorded(running.server, now: launch + .seconds(14 * 60)))
        XCTAssertFalse(directory.vouchesRecorded(running.server, now: launch + ProtonDirectory.loadingGrace))
        // A second expect (the keychain opening later) doesn't restart the wait.
        directory.expect(account, at: launch + .seconds(10 * 60))
        XCTAssertFalse(directory.vouchesRecorded(running.server, now: launch + ProtonDirectory.loadingGrace))

        // Proton refused the list (or the session can't be used): nothing to wait for.
        directory.forgetForTests()
        directory.expect(account)
        directory.settled(account)
        XCTAssertFalse(LinkPicker.vouchedAtTakeover(running, route, [plan.id: blob]) { _ in plan })
    }

    func testOnlyAListThatCanStillLoadKeepsTheWait() {
        let still: [any Error] = [ProtonAuth.Failure.transportFailed, ProtonAuth.Failure.rateLimited,
                                  ProtonAuth.Failure.httpStatus(503), URLError(.notConnectedToInternet),
                                  ProtonSession.Failure.unavailable(errSecInteractionNotAllowed)]
        let final: [any Error] = [ProtonAuth.Failure.catalogueRefused, ProtonAuth.Failure.httpStatus(401),
                                  ProtonAuth.Failure.httpStatus(422), ProtonAuth.Failure.missingRefreshToken,
                                  ProtonAuth.Failure.sessionEnded, ProtonAuth.Failure.unexpectedReply, Fail("keychain"),
                                  ProtonSession.Failure.invalidSession, ProtonSession.Failure.wrongAccount]
        for error in still { XCTAssertTrue(ProtonSetup.mayStillLoad(error), "\(error)") }
        for error in final { XCTAssertFalse(ProtonSetup.mayStillLoad(error), "\(error)") }
    }

    /// A Free route on gluetun's list keeps only a server the bundled snapshot still has as free.
    func testRelaunchKeepsAFreeGluetunTunnelOnlyOnAServerStillFree() async throws {
        let free = Catalog.Entry(vpn: "wireguard", country: "Germany", serverName: "DE-FREE#1", hostname: "free.example.com",
                                 wgpubkey: ProviderFixtures.key, ips: ["1.1.1.4"], free: true)
        var paid = free
        paid.free = false
        let rows = Mutex([free])
        let plan = ProtonRelaunchFreePlan(catalogue: .init(live: { rows.withLock { $0 } },
                                                           pinned: { .init(rows.withLock { $0 }, vpn: "wireguard") }))
        let imported = try plan.parseKey(["key": ProviderFixtures.conf(endpoint: "1.1.1.1:51999")])
        let on = try XCTUnwrap(ProtonCatalogueFlag.prepare(imported, existing: true))
        let account = try XCTUnwrap(try plan.keyAccount(on).protonSessionID)
        let route = Route(id: "de", loc: ProtonSetup.location(Location(provider: plan.id, countryCode: "DE"),
                                                              source: .thirdParty, account: account))
        let running = try await plan.connect(route.loc, on, sourceSelectionEnabled: true)
        plan.directory.refreshedOutside()
        XCTAssertTrue(LinkPicker.vouchedAtTakeover(running, route, [plan.id: on]) { _ in plan })
        rows.withLock { $0 = [paid] }
        XCTAssertFalse(LinkPicker.vouchedAtTakeover(running, route, [plan.id: on]) { _ in plan }, "now a paid server")
    }
}

/// Proton with its server lists switched on, as in the Proton-on build.
private struct ProtonRelaunchPlan: ProtonPlan {
    let free = false
    let catalogue: Catalog.Source

    func trusts(_ link: Link, _ account: String) -> Bool { trusts(link, account, sourceSelectionEnabled: true) }
    func vouches(_ link: Link) -> Bool { vouches(link, sourceSelectionEnabled: true) }
    @concurrent func connect(_ loc: Location, _ account: String) async throws -> Link {
        try await connect(loc, account, sourceSelectionEnabled: true)
    }
    func vouchesRecorded(_ link: Link, account: String?) -> Bool {
        vouchesRecorded(link, account: account, sourceSelectionEnabled: true)
    }
}

private struct ProtonRelaunchFreePlan: ProtonPlan {
    let free = true
    let catalogue: Catalog.Source

    func trusts(_ link: Link, _ account: String) -> Bool { trusts(link, account, sourceSelectionEnabled: true) }
    func vouches(_ link: Link) -> Bool { vouches(link, sourceSelectionEnabled: true) }
    @concurrent func connect(_ loc: Location, _ account: String) async throws -> Link {
        try await connect(loc, account, sourceSelectionEnabled: true)
    }
    func vouchesRecorded(_ link: Link, account: String?) -> Bool {
        vouchesRecorded(link, account: account, sourceSelectionEnabled: true)
    }
}
