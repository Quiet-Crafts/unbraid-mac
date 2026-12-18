import XCTest

final class DNSConflictTests: XCTestCase {
    private let ours = DNSConflict.unbraidServers
    private let unbraid = DNSConflict.Resolver(server: "172.19.0.2", order: 103400)
    private let unbraidDefault = DNSConflict.Resolver(server: "172.19.0.2", order: 200000)
    // The observed first resolver has search domains and an utun interface, with no match domain or scoped flag.
    private let tailscale = DNSConflict.Resolver(server: "100.100.100.100", order: 100000, interfaceIndex: 7)

    func testTailscaleFirstWithSearchDomains() {
        XCTAssertEqual(DNSConflict.decide([tailscale, unbraid, unbraidDefault], ownServers: ours, connected: true), .tailscale)
    }

    func testUnbraidFirst() {
        let later = DNSConflict.Resolver(server: "100.100.100.100", order: 200000)
        let ipv6 = DNSConflict.Resolver(server: "fdfe:dcba:9876::2", order: 103400)
        for first in [unbraid, ipv6] {
            XCTAssertEqual(DNSConflict.decide([first, later], ownServers: ours, connected: true), .none)
        }
    }

    func testSupplementalAndScopedResolversDoNotWarn() {
        let supplemental = DNSConflict.Resolver(server: tailscale.server, order: 100000, matchDomain: "tail.example")
        let scoped = DNSConflict.Resolver(server: tailscale.server, order: 100000, interfaceIndex: 7, isScoped: true)
        XCTAssertEqual(DNSConflict.decide([supplemental, scoped, unbraid], ownServers: ours, connected: true), .none)
        XCTAssertEqual(DNSConflict.decide([supplemental, scoped], ownServers: ours, connected: true), .none)
    }

    func testOtherDefaultAndInactive() {
        let other = DNSConflict.Resolver(server: "192.0.2.53", order: 100000)
        XCTAssertEqual(DNSConflict.decide([other, unbraid], ownServers: ours, connected: true), .other)
        XCTAssertEqual(DNSConflict.decide([other, unbraid], ownServers: ours, connected: false), .none)
        XCTAssertEqual(DNSConflict.decide([tailscale, unbraid], ownServers: ours, connected: false), .none)
    }

    func testWarningWaitsAndClears() {
        let now = ContinuousClock.now
        var confirmation = DNSConflict.Confirmation()
        let conflict = DNSConflict.Reading(generation: 1, resolvers: [tailscale, unbraid])
        let normal = DNSConflict.Reading(generation: 2, resolvers: [unbraid])
        XCTAssertEqual(confirmation.observe(conflict, connected: true, now: now), .none)
        XCTAssertEqual(confirmation.observe(conflict, connected: true, now: now + .seconds(1)), .none)
        XCTAssertEqual(confirmation.observe(conflict, connected: true, now: now + .seconds(5)), .tailscale)
        XCTAssertEqual(confirmation.observe(normal, connected: true, now: now + .seconds(10)), .none)
        XCTAssertEqual(confirmation.observe(conflict, connected: true, now: now + .seconds(15)), .none)
        XCTAssertEqual(confirmation.observe(conflict, connected: true, now: now + .seconds(20)), .tailscale)
        XCTAssertEqual(confirmation.observe(nil, connected: true, now: now + .seconds(25)), .none)
    }

    func testNetworkChangeRestartsConfirmation() {
        let now = ContinuousClock.now
        var confirmation = DNSConflict.Confirmation()
        let before = DNSConflict.Reading(generation: 1, resolvers: [tailscale, unbraid])
        let after = DNSConflict.Reading(generation: 2, resolvers: before.resolvers)
        XCTAssertEqual(confirmation.observe(before, connected: true, now: now), .none)
        XCTAssertEqual(confirmation.observe(after, connected: true, now: now + .seconds(5)), .none)
        XCTAssertEqual(confirmation.observe(after, connected: true, now: now + .seconds(10)), .tailscale)
        XCTAssertEqual(confirmation.observe(after, connected: false, now: now + .seconds(15)), .none)
        XCTAssertEqual(confirmation.observe(after, connected: true, now: now + .seconds(20)), .none)
    }

    func testConfirmedWarningSurvivesAnUnrelatedDNSChange() {
        let tailscale = DNSConflict.Resolver(server: "100.100.100.100", order: 100000)
        let own = DNSConflict.Resolver(server: "172.19.0.2", order: 103400)
        var confirmation = DNSConflict.Confirmation()
        let start = ContinuousClock.now
        let first = DNSConflict.Reading(generation: 1, resolvers: [tailscale, own])
        XCTAssertEqual(confirmation.observe(first, connected: true, now: start), .none)
        XCTAssertEqual(confirmation.observe(first, connected: true, now: start + .seconds(5)), .tailscale)
        let churn = DNSConflict.Reading(generation: 2, resolvers: [tailscale, own])
        XCTAssertEqual(confirmation.observe(churn, connected: true, now: start + .seconds(10)), .tailscale)
        XCTAssertEqual(confirmation.observe(DNSConflict.Reading(generation: 3, resolvers: [own]), connected: true,
                                            now: start + .seconds(15)), .none)
    }
}
