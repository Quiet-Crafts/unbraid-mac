import XCTest
@testable import UnbraidTests

final class RouteRetryTests: XCTestCase {
    private typealias Recovery = MullvadRecovery
    private typealias Hop = Recovery.Ingress

    private struct RecoveryFixture {
        let start = ContinuousClock.now
        let lifetime = Recovery.Lifetime(connection: UUID(), network: UUID(), account: UUID(), device: UUID())
        let profile = UUID()
        let setup = UUID()
        let revision = UUID()
        let tunnel = "fixture-normalized-wireguard"
        let relay = Recovery.Relay(host: "fixture.example", ip: "192.0.1.40", publicKey: "fixture-public-key")
        let hops = (1...6).map { Hop(ip: "192.0.1.40", port: $0) }

        func scope(lifetime: Recovery.Lifetime? = nil, profile: UUID? = nil) -> Recovery.Scope {
            .init(lifetime: lifetime ?? self.lifetime, profile: profile ?? self.profile, setup: setup)
        }

        func members(secondary: [Hop]? = nil, other: String? = nil, eligible: Bool = true) -> [Recovery.Member] {
            [.init(id: "pin", tunnel: tunnel, current: hops[0], pinned: true, eligible: true, candidates: hops),
             .init(id: "shared", tunnel: other ?? tunnel, current: hops[0], pinned: false, eligible: eligible,
                   candidates: secondary ?? [hops[0], hops[2], hops[3], hops[4], hops[5]])]
        }

        func group(_ scope: Recovery.Scope? = nil, members: [Recovery.Member]? = nil) -> Recovery.Group {
            .init(scope: scope ?? self.scope(), revision: revision, members: members ?? self.members())
        }

        func replacing(_ group: Recovery.Group, with hop: Hop, revision: UUID) -> Recovery.Group {
            .init(scope: group.scope, revision: revision, members: group.members.map {
                .init(id: $0.id, tunnel: $0.tunnel, current: hop, pinned: $0.pinned, eligible: $0.eligible,
                      candidates: $0.candidates)
            })
        }

        func at(_ seconds: Int64) -> Recovery.Instant { start.advanced(by: .seconds(seconds)) }

        func health(_ group: Recovery.Group, from: Int64, to: Int64, hop: Hop? = nil, revision: UUID? = nil,
                    answers: [String: Bool] = ["pin": false, "shared": false]) -> Recovery.Health {
            .init(scope: group.scope, revision: revision ?? self.revision, hop: hop ?? hops[0],
                  began: at(from), ended: at(to), answered: answers)
        }
    }

    func testMullvadRecoveryUsesOneBudgetAcrossGroupAndProfileEdits() throws {
        let f = RecoveryFixture()
        var policy = Recovery(tunnel: f.tunnel, relay: f.relay)
        var history = Recovery.FailureHistory()
        let group = f.group()
        policy.updateCommitted(group)
        let first = try XCTUnwrap(policy.propose(failed: f.health(group, from: 0, to: 1), now: f.at(1),
                                                maxAge: .seconds(1), id: UUID(), history: history))
        XCTAssertEqual(first.to, f.hops[2], "The first alternate is not offered by the shared member")
        XCTAssertEqual(first.routes, ["pin", "shared"])
        XCTAssertTrue(policy.didInstall(first, revision: UUID(), at: f.at(1)))
        policy.updateCommitted(group)
        XCTAssertEqual(policy.finish(first, outcome: .failed, now: f.at(2), maxAge: .zero, history: &history), .spent)
        XCTAssertEqual(policy.finish(first, outcome: .failed, now: f.at(2), maxAge: .zero, history: &history), .ignored)

        let interrupted = try XCTUnwrap(policy.propose(failed: f.health(group, from: 2, to: 3), now: f.at(3),
                                                      maxAge: .zero, id: UUID(), history: history))
        XCTAssertEqual(interrupted.to, f.hops[3])
        XCTAssertEqual(policy.finish(interrupted, outcome: .interrupted, now: f.at(3), maxAge: .zero, history: &history),
                       .deferred)
        let changed = f.group(f.scope(profile: UUID()))
        policy.updateCommitted(changed)
        XCTAssertNil(policy.propose(failed: f.health(group, from: 3, to: 4), now: f.at(4), maxAge: .zero, id: UUID(), history: history))
        let second = try XCTUnwrap(policy.propose(failed: f.health(changed, from: 3, to: 4), now: f.at(4),
                                                 maxAge: .zero, id: UUID(), history: history))
        XCTAssertEqual(second.to, f.hops[3])
        XCTAssertTrue(policy.didInstall(second, revision: UUID(), at: f.at(4)))
        XCTAssertEqual(policy.finish(second, outcome: .failed, now: f.at(5), maxAge: .zero, history: &history), .spent)

        let one = f.group(members: [try XCTUnwrap(f.members().first)])
        policy.updateCommitted(one)
        let third = try XCTUnwrap(policy.propose(
            failed: f.health(one, from: 5, to: 6, answers: ["pin": false]), now: f.at(6), maxAge: .zero, id: UUID(), history: history
        ))
        XCTAssertEqual(third.to, f.hops[1])
        XCTAssertTrue(policy.didInstall(third, revision: UUID(), at: f.at(6)))
        XCTAssertEqual(policy.finish(third, outcome: .failed, now: f.at(7), maxAge: .zero, history: &history), .spent)
        policy.updateCommitted(group)
        XCTAssertNil(policy.propose(failed: f.health(group, from: 7, to: 8), now: f.at(8), maxAge: .zero, id: UUID(), history: history))
    }

    func testMullvadRecoveryDefersInterruptedTrialsAndIgnoresRepeatedReports() throws {
        let f = RecoveryFixture()
        var policy = Recovery(tunnel: f.tunnel, relay: f.relay)
        var history = Recovery.FailureHistory()
        let group = f.group()
        policy.updateCommitted(group)
        let old = f.health(group, from: 0, to: 1)
        let first = try XCTUnwrap(policy.propose(failed: old, now: f.at(1), maxAge: .seconds(2), id: UUID(), history: history))
        XCTAssertNil(policy.propose(failed: old, now: f.at(1), maxAge: .seconds(2), id: UUID(), history: history))
        XCTAssertEqual(policy.finish(first, outcome: .failed, now: f.at(2), maxAge: .zero, history: &history), .ignored)
        XCTAssertEqual(policy.finish(first, outcome: .interrupted, now: f.at(2), maxAge: .zero, history: &history), .deferred)
        let overlapping = f.health(group, from: 1, to: 3)
        XCTAssertNil(policy.propose(failed: overlapping, now: f.at(3), maxAge: .zero, id: UUID(), history: history))
        XCTAssertNil(policy.propose(failed: old, now: f.at(2), maxAge: .seconds(2), id: UUID(), history: history))
        let second = try XCTUnwrap(policy.propose(failed: f.health(group, from: 2, to: 3), now: f.at(3),
                                                 maxAge: .zero, id: UUID(), history: history))
        XCTAssertEqual(second.to, first.to)
        XCTAssertEqual(policy.finish(first, outcome: .failed, now: f.at(4), maxAge: .zero, history: &history), .ignored)
        XCTAssertTrue(policy.didInstall(second, revision: UUID(), at: f.at(3)))
        XCTAssertEqual(policy.finish(second, outcome: .failed, now: f.at(4), maxAge: .zero, history: &history), .spent)
    }

    func testMullvadRecoveryRequiresFreshHealthForTheInstalledGroup() throws {
        let f = RecoveryFixture()
        var policy = Recovery(tunnel: f.tunnel, relay: f.relay)
        var history = Recovery.FailureHistory()
        let group = f.group()
        policy.updateCommitted(group)
        let trial = try XCTUnwrap(policy.propose(failed: f.health(group, from: 0, to: 1), now: f.at(1),
                                                maxAge: .zero, id: UUID(), history: history))
        let revision = UUID()
        let positive = f.health(group, from: 3, to: 4, hop: trial.to, revision: revision, answers: ["pin": true, "shared": true])
        XCTAssertEqual(policy.finish(trial, outcome: .checked(positive), now: f.at(4), maxAge: .zero, history: &history), .ignored)
        XCTAssertFalse(policy.didInstall(trial, revision: group.revision, at: f.at(2)))
        XCTAssertTrue(policy.didInstall(trial, revision: revision, at: f.at(2)))
        policy.updateCommitted(group)
        XCTAssertFalse(policy.didInstall(trial, revision: UUID(), at: f.at(3)))
        let otherProfile = f.group(f.scope(profile: UUID()))
        let rejected: [Recovery.Health] = [
            f.health(group, from: 1, to: 4, hop: trial.to, revision: revision, answers: positive.answered),
            f.health(group, from: 2, to: 4, hop: trial.to, revision: revision, answers: positive.answered),
            f.health(otherProfile, from: 3, to: 4, hop: trial.to, revision: revision, answers: positive.answered),
            f.health(group, from: 3, to: 4, hop: trial.to, answers: positive.answered),
            f.health(group, from: 3, to: 4, hop: trial.to, revision: revision, answers: ["pin": true]),
            f.health(group, from: 3, to: 4, hop: trial.to, revision: revision, answers: ["pin": true, "shared": false]),
            f.health(group, from: 3, to: 4, revision: revision, answers: positive.answered),
        ]
        for report in rejected {
            XCTAssertEqual(policy.finish(trial, outcome: .checked(report), now: f.at(4), maxAge: .zero, history: &history), .ignored)
        }
        XCTAssertEqual(policy.finish(trial, outcome: .checked(positive), now: f.at(5), maxAge: .zero, history: &history), .ignored)
        XCTAssertEqual(policy.finish(trial, outcome: .checked(positive), now: f.at(5), maxAge: .seconds(1), history: &history), .confirmed)
        XCTAssertEqual(policy.finish(trial, outcome: .checked(positive), now: f.at(5), maxAge: .seconds(1), history: &history), .ignored)
        policy.updateCommitted(group)
        let stale = f.health(group, from: 5, to: 6)
        XCTAssertNil(policy.propose(failed: stale, now: f.at(6), maxAge: .zero, id: UUID(), history: history))
        policy.updateCommitted(otherProfile)
        let staleAcrossProfile = f.health(otherProfile, from: 5, to: 6)
        XCTAssertNil(policy.propose(failed: staleAcrossProfile, now: f.at(6), maxAge: .zero, id: UUID(), history: history))

        let current = f.replacing(group, with: trial.to, revision: revision)
        policy.updateCommitted(current)
        let newFailure = f.health(current, from: 5, to: 6, hop: trial.to, revision: revision)
        XCTAssertNotNil(policy.propose(failed: newFailure, now: f.at(6), maxAge: .zero, id: UUID(), history: history))
    }

    func testMullvadRecoveryNeverReusesAnUnconfirmedInstalledRevision() throws {
        let f = RecoveryFixture()
        var policy = Recovery(tunnel: f.tunnel, relay: f.relay)
        var history = Recovery.FailureHistory()
        let committed = f.group()
        policy.updateCommitted(committed)
        let trial = try XCTUnwrap(policy.propose(failed: f.health(committed, from: 0, to: 1), now: f.at(1),
                                                maxAge: .zero, id: UUID(), history: history))
        let revision = UUID()
        XCTAssertTrue(policy.didInstall(trial, revision: revision, at: f.at(2)))
        let provisional = f.replacing(committed, with: trial.to, revision: revision)
        for end in [Int64(3), 4] {
            policy.updateCommitted(provisional)
            XCTAssertNil(policy.propose(
                failed: f.health(provisional, from: end - 1, to: end, hop: trial.to, revision: revision),
                now: f.at(end), maxAge: .zero, id: UUID(), history: history
            ))
        }
        XCTAssertEqual(policy.finish(trial, outcome: .failed, now: f.at(4), maxAge: .zero, history: &history), .ignored)
        policy.updateCommitted(committed)
        let resumed = try XCTUnwrap(policy.propose(failed: f.health(committed, from: 4, to: 5), now: f.at(5),
                                                  maxAge: .zero, id: UUID(), history: history))
        XCTAssertEqual(resumed.to, trial.to, "Superseding an unconfirmed trial spends nothing")
    }

    func testMullvadRecoveryConfirmationResetsBudgetForNewCommittedEpisode() throws {
        let f = RecoveryFixture()
        var policy = Recovery(tunnel: f.tunnel, relay: f.relay)
        var history = Recovery.FailureHistory()
        let group = f.group()
        policy.updateCommitted(group)
        for end in [Int64(1), 3] {
            let failed = try XCTUnwrap(policy.propose(failed: f.health(group, from: end - 1, to: end), now: f.at(end),
                                                     maxAge: .zero, id: UUID(), history: history))
            XCTAssertTrue(policy.didInstall(failed, revision: UUID(), at: f.at(end)))
            XCTAssertEqual(policy.finish(failed, outcome: .failed, now: f.at(end + 1), maxAge: .zero, history: &history),
                           .spent)
        }
        let good = try XCTUnwrap(policy.propose(failed: f.health(group, from: 4, to: 5), now: f.at(5),
                                               maxAge: .zero, id: UUID(), history: history))
        let revision = UUID()
        XCTAssertTrue(policy.didInstall(good, revision: revision, at: f.at(5)))
        let committed = f.replacing(group, with: good.to, revision: revision)
        let passed = f.health(committed, from: 6, to: 7, hop: good.to, revision: revision,
                              answers: ["pin": true, "shared": true])
        XCTAssertEqual(policy.finish(good, outcome: .checked(passed), now: f.at(7), maxAge: .zero, history: &history),
                       .confirmed)
        policy.updateCommitted(committed)
        for end in [Int64(9), 11] {
            let move = try XCTUnwrap(policy.propose(
                failed: f.health(committed, from: end - 1, to: end, hop: good.to, revision: revision),
                now: f.at(end), maxAge: .zero, id: UUID(), history: history
            ))
            XCTAssertEqual(move.to, end == 9 ? f.hops[0] : f.hops[5])
            XCTAssertTrue(policy.didInstall(move, revision: UUID(), at: f.at(end)))
            XCTAssertEqual(policy.finish(move, outcome: .failed, now: f.at(end + 1), maxAge: .zero, history: &history),
                           .spent)
        }
    }

    func testMullvadRecoveryRejectsInconsistentGroupsAndRestartsOnlyWithFreshEvidence() throws {
        let f = RecoveryFixture()
        var policy = Recovery(tunnel: f.tunnel, relay: f.relay)
        var history = Recovery.FailureHistory()
        let members = f.members()
        let invalidPorts = [0, 65536].map { Hop(ip: f.hops[0].ip, port: $0) }
        let privateAddress = Hop(ip: "10.0.0.1", port: 53)
        let excessive = (1...9).map { Hop(ip: f.hops[0].ip, port: $0) }
        let emptyId = Recovery.Member(id: "", tunnel: f.tunnel, current: f.hops[0], pinned: false, eligible: true,
                                      candidates: [])
        let invalid: [Recovery.Group] = [f.group(members: f.members(other: "not-shared")),
                       f.group(members: f.members(secondary: [], eligible: false)), f.group(members: members + members),
                       f.group(members: [members[0], emptyId]), f.group(members: f.members(secondary: [f.hops[0]])),
                       f.group(members: f.members(secondary: excessive)),
                       f.group(members: f.members(secondary: f.hops + [f.hops[0]]))]
            + (invalidPorts + [privateAddress]).map { f.group(members: f.members(secondary: f.hops + [$0])) }
        for group in invalid {
            policy.updateCommitted(group)
            let answers = Dictionary(uniqueKeysWithValues: group.ids.map { ($0, false) })
            let failure = f.health(group, from: 0, to: 1, answers: answers)
            XCTAssertNil(policy.propose(failed: failure, now: f.at(1), maxAge: .zero, id: UUID(), history: history))
        }

        let group = f.group()
        policy.updateCommitted(group)
        let old = f.health(group, from: 0, to: 1)
        let first = try XCTUnwrap(policy.propose(failed: old, now: f.at(1), maxAge: .zero, id: UUID(), history: history))
        XCTAssertTrue(policy.didInstall(first, revision: UUID(), at: f.at(1)))
        XCTAssertEqual(policy.finish(first, outcome: .failed, now: f.at(1), maxAge: .zero, history: &history), .spent)
        policy.updateCommitted(nil)
        policy.updateCommitted(group)
        XCTAssertNil(policy.propose(failed: old, now: f.at(1), maxAge: .zero, id: UUID(), history: history))

        for reconnects in [false, true] {
            let knownLifetime = Recovery.Lifetime(connection: reconnects ? UUID() : f.lifetime.connection,
                                                  network: reconnects ? f.lifetime.network : UUID(),
                                                  account: f.lifetime.account, device: f.lifetime.device)
            let current = f.group(f.scope(lifetime: knownLifetime))
            policy.updateCommitted(current)
            XCTAssertNil(policy.propose(failed: old, now: f.at(1), maxAge: .zero, id: UUID(), history: history))
            let fresh = try XCTUnwrap(policy.propose(failed: f.health(current, from: 2, to: 3), now: f.at(3),
                                                    maxAge: .zero, id: UUID(), history: history))
            XCTAssertEqual(fresh.to, reconnects ? f.hops[3] : first.to)
            XCTAssertEqual(policy.finish(first, outcome: .failed, now: f.at(3), maxAge: .zero, history: &history), .ignored)
        }
    }


    func testMullvadRecoveryFailureHistoryIsTimedBoundedAndExact() {
        let f = RecoveryFixture()
        var history = Recovery.FailureHistory()
        func key(_ port: Int, network: UUID? = nil, device: UUID? = nil, relay: Recovery.Relay? = nil)
            -> Recovery.FailureHistory.Key {
            .init(network: network ?? f.lifetime.network, account: f.lifetime.account, device: device ?? f.lifetime.device,
                  relay: relay ?? f.relay, hop: .init(ip: f.hops[0].ip, port: port))
        }
        history.noteFailure(key(1), now: f.at(2))
        XCTAssertFalse(history.contains(key(1), now: f.at(1)), "Clock rollback supplies no positive history")
        XCTAssertTrue(history.contains(key(1), now: f.at(601)))
        XCTAssertFalse(history.contains(key(1), now: f.at(602)))
        XCTAssertFalse(history.contains(key(1, network: UUID()), now: f.at(2)))
        XCTAssertFalse(history.contains(key(1, device: UUID()), now: f.at(2)))
        let diffKey = Recovery.Relay(host: f.relay.host, ip: f.relay.ip, publicKey: "new-fixture-key")
        XCTAssertFalse(history.contains(key(1, relay: diffKey), now: f.at(2)))
        for port in 2...65 { history.noteFailure(key(port), now: f.at(2)) }
        XCTAssertFalse(history.contains(key(1), now: f.at(2)))
        XCTAssertTrue(history.contains(key(2), now: f.at(2)))
        XCTAssertTrue(history.contains(key(65), now: f.at(2)))
    }

    func testSlowLookupAndFailedApplyAdvancePastDueRoute() {
        var retry = RouteRetry<String>()
        let start = Date(timeIntervalSince1970: 1000)
        retry.update(["waiting": "edit"], attempted: [], now: start)
        let finished = start.addingTimeInterval(20)
        let attempted = retry.due(now: finished)
        XCTAssertEqual(attempted, ["waiting"])
        retry.failed(attempted: attempted, now: finished)
        XCTAssertTrue(retry.due(now: finished).isEmpty)
        XCTAssertEqual(retry.dates["waiting"], finished.addingTimeInterval(15))
        retry.update(["waiting": "edit"], attempted: [], now: finished)
        XCTAssertEqual(retry.dates["waiting"], finished.addingTimeInterval(15))
    }

    func testConfirmedRemovedPinsLoseTheirRetryDateUntilTheirLocationChanges() {
        let server = Server(name: "gone", host: "gone.example", ip: "10.0.0.1", publicKey: "pub", load: 0)
        let route = Route(id: "pin", loc: Location(provider: "fake", countryCode: "NL", pinned: server))
        let shared = Route(id: "shared", loc: Location(provider: "fake", countryCode: "DE", pinned: server))
        let waiting = Route(id: "waiting", loc: Location(provider: "fake", countryCode: "NL"))
        var setup = Setup(routes: [route, shared, waiting], defaultRoute: route.id)
        let accounts = ["fake": "acc"], now = Date(timeIntervalSince1970: 1000)
        var removed = LinkPicker.RemovedPins(), retry = RouteRetry<String>()
        let blocked: [String: LinkPicker.Blocked] = ["pin": .noLongerOffered(server.name), "shared": .waiting, "waiting": .waiting]
        retry.update(blocked, setup: setup, removedPins: removed, revision: "edit", attempted: [], now: now)
        XCTAssertEqual(Set(retry.dates.keys), ["pin", "shared", "waiting"])
        removed.remember(["pin": .noLongerOffered(server.name)], setup: setup, accounts: accounts)
        retry.update(blocked, setup: setup, removedPins: removed, revision: "edit", attempted: ["pin"], now: now)
        XCTAssertEqual(retry.dates, ["waiting": now.addingTimeInterval(5)])
        XCTAssertEqual(retry.due(now: now.addingTimeInterval(3600)), ["waiting"])
        setup.routes[0].loc.pinned = nil
        removed.update(setup, accounts: accounts)
        retry.update(blocked, setup: setup, removedPins: removed, revision: "new edit", attempted: [], now: now)
        XCTAssertEqual(Set(retry.dates.keys), ["pin", "shared", "waiting"])
    }

    func testRouteRetryStillExcludesAccountFailuresAndKeepsTemporaryFailures() {
        let reasons: [String: LinkPicker.Blocked] = ["signedOut": .signedOut("Fake"), "refused": .refused("Fake", "no"),
            "removed": .removed("Fake"), "unreachable": .unreachable("offline"), "waiting": .waiting, "clash": .clash]
        let setup = Setup(routes: reasons.keys.map { Route(id: $0, loc: Location(provider: "fake")) })
        var retry = RouteRetry<String>()
        retry.update(reasons, setup: setup, removedPins: LinkPicker.RemovedPins(), revision: "edit", attempted: [], now: .now)
        XCTAssertEqual(Set(retry.dates.keys), ["unreachable", "waiting", "clash"])
    }

    func testBackoffAndIndependentRoutes() {
        var retry = RouteRetry<Int>()
        let start = Date(timeIntervalSince1970: 1000)
        retry.update(["a": 1, "b": 1], attempted: [], now: start)
        var now = start
        for delay in [5.0, 15, 30, 60, 300, 300] {
            XCTAssertEqual(retry.dates["a"], now.addingTimeInterval(delay))
            now.addTimeInterval(delay)
            XCTAssertTrue(retry.due(now: now).contains("a"))
            retry.update(["a": 1, "b": 1], attempted: ["a"], now: now)
        }
        XCTAssertEqual(retry.dates["b"], start.addingTimeInterval(5))
    }

    func testARouteOnANetworkJustJoinedIsTriedEveryMinute() {
        var retry = RouteRetry<Int>()
        let start = Date(timeIntervalSince1970: 1000)
        retry.networkChanged(now: start)
        retry.update(["a": 1], attempted: [], now: start)
        var now = start
        for delay in [5.0, 15, 30] + Array(repeating: 60.0, count: 15) {
            XCTAssertEqual(retry.dates["a"], now.addingTimeInterval(delay))
            now.addTimeInterval(delay)
            retry.failed(attempted: ["a"], now: now)
        }
        // A quarter of an hour on, the usual wait again.
        XCTAssertEqual(retry.dates["a"], now.addingTimeInterval(300))
        // Clearing the routes keeps the network's age; a clock set back doesn't count as just joined.
        retry.networkChanged(now: now)
        retry.clear()
        retry.update(["a": 1], attempted: [], now: now)
        for _ in 0..<4 { retry.failed(attempted: ["a"], now: now.addingTimeInterval(-3600)) }
        XCTAssertEqual(retry.dates["a"], now.addingTimeInterval(-3600 + 300))
    }

    func testFailedFallbackRetryKeepsItsScheduledInputsAndBackoff() {
        var retry = RouteRetry<String>()
        let start = Date(timeIntervalSince1970: 1000)
        retry.update(["a": "running", "b": "running"], attempted: [], now: start)
        var now = start.addingTimeInterval(5)
        for delay in [15.0, 30, 60, 300, 300] {
            retry.failed(attempted: ["a"], now: now)
            XCTAssertEqual(retry.dates["a"], now.addingTimeInterval(delay))
            XCTAssertEqual(retry.dates["b"], start.addingTimeInterval(5))
            // Preparing the next fallback uses the running revision again, not the pending edit.
            retry.update(["a": "running", "b": "running"], attempted: [], now: now)
            XCTAssertEqual(retry.dates["a"], now.addingTimeInterval(delay))
            now.addTimeInterval(delay)
        }
        retry.update(["a": "edited"], attempted: [], now: now)
        XCTAssertEqual(retry.dates["a"], now.addingTimeInterval(5))
        retry.clear()
        retry.failed(attempted: ["a"], now: now)
        XCTAssertTrue(retry.dates.isEmpty)
    }

    func testRemovalReplacementSleepAndRestart() {
        var retry = RouteRetry<Int>()
        let start = Date(timeIntervalSince1970: 1000)
        retry.update(["a": 1], attempted: [], now: start)
        XCTAssertEqual(retry.due(now: start.addingTimeInterval(3600)), ["a"])
        retry.update(["a": 2], attempted: ["a"], now: start.addingTimeInterval(3600))
        XCTAssertEqual(retry.dates["a"], start.addingTimeInterval(3605))
        retry.update([:], attempted: [], now: start)
        XCTAssertTrue(retry.dates.isEmpty)
        retry = RouteRetry<Int>()
        retry.update(["a": 2], attempted: [], now: start)
        XCTAssertEqual(retry.dates["a"], start.addingTimeInterval(5))
    }

    func testNetworkBurstAndReturnToOriginal() {
        var changes = NetworkChanges<String>()
        let start = Date(timeIntervalSince1970: 1000)
        changes.observe("wifi", now: start)
        changes.observe("wifi", now: start)
        XCTAssertNil(changes.deadline)
        changes.observe("offline", now: start)
        changes.observe("ethernet", now: start.addingTimeInterval(1))
        XCTAssertFalse(changes.take(now: start.addingTimeInterval(2)))
        XCTAssertTrue(changes.take(now: start.addingTimeInterval(3)))
        changes.observe("wifi", now: start.addingTimeInterval(4))
        changes.observe("ethernet", now: start.addingTimeInterval(5))
        XCTAssertFalse(changes.take(now: start.addingTimeInterval(10)))
    }

    /// Another Wi-Fi on the same interface, its router at the same address: the Mac drops off one network and joins the
    /// other within two seconds, and both look the same once joined. Still a move; a change of nothing else isn't.
    func testANetworkJoinedAgainAfterADropIsAMove() {
        var changes = NetworkChanges<String>()
        let start = Date(timeIntervalSince1970: 1000)
        changes.observe("wifi", now: start)
        changes.observe("none", down: true, now: start.addingTimeInterval(0.5))
        changes.observe("wifi", now: start.addingTimeInterval(1))
        XCTAssertFalse(changes.take(now: start.addingTimeInterval(2)))
        XCTAssertTrue(changes.take(now: start.addingTimeInterval(3)))
        // Taken: the same network again without a drop is nothing.
        changes.observe("wifi", now: start.addingTimeInterval(4))
        XCTAssertNil(changes.deadline)
        // Down long enough to be delivered, then updates while still down: no move until a network comes.
        changes.observe("none", down: true, now: start.addingTimeInterval(5))
        XCTAssertTrue(changes.take(now: start.addingTimeInterval(7)))
        changes.observe("none", down: true, now: start.addingTimeInterval(8))
        XCTAssertNil(changes.deadline)
        // Another kind of nothing while still down (the interface list changed while offline): no move either.
        changes.observe("none, other", down: true, now: start.addingTimeInterval(8.5))
        XCTAssertTrue(changes.take(now: start.addingTimeInterval(10.5)))
        changes.observe("wifi", now: start.addingTimeInterval(11))
        XCTAssertTrue(changes.take(now: start.addingTimeInterval(13)))
        // A blip that isn't a drop (a tunnel reloading: the Wi-Fi stays) and back: nothing.
        changes.observe("wifi, blip", now: start.addingTimeInterval(14))
        changes.observe("wifi", now: start.addingTimeInterval(14.5))
        XCTAssertNil(changes.deadline)
    }
}
