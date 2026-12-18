import CryptoKit
import Darwin
import Synchronization
import XCTest

@MainActor
final class DisguiseTrialTests: XCTestCase {
    func testSignOutRestoresOnlyTheAuthorizedInstalledSetup() async throws {
        for superseded in [false, true] {
            let fixture = try await fixture()
            let baseline = try XCTUnwrap(fixture.engine.current)
            var trial = fixture.healthTrial()
            _ = try await Self.installHealthTrial(fixture, in: &trial)
            var history = MullvadRecovery.FailureHistory()
            let stage = try await healthyStage(&trial, history: &history)
            XCTAssertEqual(try fixture.endTrialInProvider(.signOut(fixture.owner + 1)), .entered(false))
            let installed = try XCTUnwrap(fixture.engine.current)
            if superseded { fixture.engine.current = try fixture.supersedingIdentity() }
            let beforeSignOut = fixture.engine.current

            XCTAssertEqual(try fixture.endTrialInProvider(.signOut(fixture.owner)), .entered(!superseded))
            if superseded {
                XCTAssertEqual(fixture.engine.current, beforeSignOut)
            } else {
                let restored = try XCTUnwrap(fixture.engine.current)
                XCTAssertEqual(restored.publication, baseline.publication)
                XCTAssertEqual(restored.installed.revision, baseline.installed.revision)
                XCTAssertEqual(restored.installed.stamp.starts, installed.installed.stamp.starts + 1)
            }
            XCTAssertEqual(trial.promote(stage), .trialEnded)
            XCTAssertEqual(try fixture.endTrialInProvider(.signOut(fixture.owner)), .entered(false))
            XCTAssertEqual(fixture.publicationAttempts, 0)
        }
    }

    func testBusySignOutDropsStagedWorkBeforeRestoration() async throws {
        let fixture = try await fixture()
        let staging = Staging(), owner = fixture.owner, other = owner + 1
        let baseline = try XCTUnwrap(fixture.engine.current)
        let basis = Staging.TrialBasis.testing(session: UUID(), uid: owner, install: baseline.installed.stamp,
                                              publication: baseline.publication)
        let epoch = staging.epoch(for: owner), otherEpoch = staging.epoch(for: other)
        let pending = try staging.stage("pending", persist: false, uid: owner, epoch: epoch)
        let unrelated = try staging.stage("unrelated", persist: false, uid: other, epoch: otherEpoch)
        let trial = try XCTUnwrap(staging.stageTrial("trial", replacing: basis, epoch: epoch))
        XCTAssertTrue(staging.takeTrial(trial.token, ticket: trial.ticket, current: basis))
        XCTAssertNotNil(staging.beginTrialSwap(trial.ticket, current: basis))
        let stamp = InstallStamp(processSession: basis.install.processSession, starts: basis.install.starts + 1)
        let run = try XCTUnwrap(staging.finishTrialSwap(trial.ticket, installed: stamp))
        var restorations = 0
        func signOut() throws -> SharedGateOutcome<Bool> {
            try staging.endTrial(.signOut(owner), lockDirectory: fixture.folder, lockIdentity: fixture.lockID,
                                 owner: owner, running: { run }, authorized: { basis.publication }, restore: {
                XCTAssertEqual($0, basis)
                restorations += 1
            })
        }

        let handle = try XCTUnwrap(fixture.lock.openHandoff())
        guard flock(handle.fileDescriptor, LOCK_EX | LOCK_NB) == 0 else { return XCTFail("Could not hold the publication lock") }
        XCTAssertEqual(try signOut(), .busy)
        XCTAssertEqual(staging.epoch(for: owner), epoch + 1)
        XCTAssertNil(staging.take(pending.token))
        XCTAssertThrowsError(try staging.stage("stale", persist: false, uid: owner, epoch: epoch))
        XCTAssertEqual(staging.epoch(for: other), otherEpoch)
        XCTAssertEqual(staging.take(unrelated.token)?.config, "unrelated")
        XCTAssertFalse(staging.mayCheckTrial(trial.ticket, running: run, authorized: basis.publication))
        XCTAssertEqual(restorations, 0)

        XCTAssertEqual(flock(handle.fileDescriptor, LOCK_UN), 0)
        XCTAssertEqual(try signOut(), .entered(true))
        XCTAssertEqual(restorations, 1)
    }

    func testWatchdogWaitsForPublicationLockAndRechecksTheWinner() async throws {
        for superseded in [false, true] {
            let fixture = try await fixture()
            var trial = fixture.healthTrial()
            _ = try await Self.installHealthTrial(fixture, in: &trial)
            let installed = fixture.engine.current
            let ticket = try await fixture.waitForTrialExpiry()
            let handle = try XCTUnwrap(fixture.lock.openHandoff())
            guard flock(handle.fileDescriptor, LOCK_EX | LOCK_NB) == 0 else { return XCTFail("Could not hold the publication lock") }
            XCTAssertEqual(try fixture.endTrialInProvider(.watchdog(ticket)), .busy)
            XCTAssertEqual(fixture.engine.current, installed)
            XCTAssertEqual(flock(handle.fileDescriptor, LOCK_UN), 0)

            let checkedLock = try XCTUnwrap(fixture.lock.openHandoff())
            if superseded { fixture.engine.current = try fixture.supersedingIdentity() }
            let beforeRetry = try XCTUnwrap(fixture.engine.current)
            var restorations = 0
            XCTAssertEqual(try fixture.endTrialInProvider(.watchdog(ticket)) {
                restorations += 1
                let acquired = flock(checkedLock.fileDescriptor, LOCK_EX | LOCK_NB)
                XCTAssertEqual(acquired, -1, "The publication lock must cover the restore callback")
                if acquired == 0 { flock(checkedLock.fileDescriptor, LOCK_UN) }
            }, .entered(!superseded))
            XCTAssertEqual(restorations, superseded ? 0 : 1)
            let afterRetry = try XCTUnwrap(fixture.engine.current)
            XCTAssertEqual(afterRetry.publication, beforeRetry.publication)
            XCTAssertEqual(afterRetry.installed.stamp.starts, beforeRetry.installed.stamp.starts + (superseded ? 0 : 1))
            XCTAssertEqual(try fixture.endTrialInProvider(.watchdog(ticket)), .entered(false))
        }
    }

    func testSupersededTrialHasNoEffects() async throws {
        for reachable: Bool? in [nil, true, false] {
            let fixture = try await fixture()
            var trial = fixture.healthTrial()
            let (key, _, _) = try await Self.installHealthTrial(fixture, in: &trial)
            let seed = ContinuousClock.now - .seconds(300)
            var history = MullvadRecovery.FailureHistory()
            history.noteFailure(key, now: seed)
            let replacement = try fixture.supersedingIdentity()
            if let reachable {
                let check = try Self.trialCheck(&trial)
                let answer = await check.probeForTesting {
                    fixture.engine.current = replacement
                    return reachable
                }
                XCTAssertEqual(trial.resolveTrial(check, result: try XCTUnwrap(answer), history: &history), .trialEnded)
            } else {
                fixture.engine.current = replacement
                XCTAssertEqual(trial.beginTrialCheck(), .trialEnded)
            }
            XCTAssertTrue(history.contains(key, now: .now))
            XCTAssertFalse(history.contains(key, now: seed + .seconds(600)))
            XCTAssertEqual(fixture.publicationAttempts, 0)
        }
    }

    func testFreshTrialHealthPromotesOnce() async throws {
        let fixture = try await fixture()
        var trial = fixture.healthTrial()
        let (key, ledger, request) = try await Self.installHealthTrial(fixture, in: &trial)
        var history = MullvadRecovery.FailureHistory()
        history.noteFailure(key, now: .now)
        let stage = try await healthyStage(&trial, history: &history)
        XCTAssertFalse(history.contains(key, now: .now))
        XCTAssertEqual(trial.promote(stage), .promoted)
        XCTAssertEqual(trial.promote(stage), .trialEnded)
        XCTAssertEqual(fixture.publicationAttempts, 1)
        XCTAssertEqual(ledger.reserve(request)?.candidate, key.hop)
        try fixture.assertSelectedTrialPublication()
    }

    func testTrialStageRejectedAfterNewCheckOrReplacement() async throws {
        for replace in [true, false] {
            let fixture = try await fixture()
            var trial = fixture.healthTrial()
            _ = try await Self.installHealthTrial(fixture, in: &trial)
            var history = MullvadRecovery.FailureHistory()
            let stage = try await healthyStage(&trial, history: &history)
            if replace {
                fixture.engine.current = try fixture.supersedingIdentity()
                XCTAssertEqual(trial.promote(stage), .trialEnded)
                XCTAssertEqual(trial.beginTrialCheck(), .trialEnded)
            } else {
                let check = try Self.trialCheck(&trial)
                XCTAssertEqual(trial.promote(stage), .retry)
                let answer = await check.probeForTesting { true }
                guard case .staged(let fresh) = trial.resolveTrial(check, result: try XCTUnwrap(answer), history: &history)
                else { throw Fail("Rejecting the older stage ended the live trial") }
                XCTAssertEqual(fixture.publicationAttempts, 0)
                XCTAssertEqual(trial.promote(fresh), .promoted)
            }
            XCTAssertEqual(fixture.publicationAttempts, replace ? 0 : 1)
        }
    }

    func testCancelledTrialPromotionRequestsRestoreWhileCurrent() async throws {
        try await Task { @MainActor in
            let fixture = try await fixture()
            var trial = fixture.healthTrial()
            _ = try await Self.installHealthTrial(fixture, in: &trial)
            var history = MullvadRecovery.FailureHistory()
            let stage = try await healthyStage(&trial, history: &history)

            withUnsafeCurrentTask { $0?.cancel() }

            XCTAssertEqual(trial.promote(stage), .restorePrevious)
            XCTAssertEqual(trial.beginTrialCheck(), .trialEnded)
            XCTAssertEqual(fixture.publicationAttempts, 0)
        }.value
    }

    func testRefusedPublishWhileCurrentRestoresThePredecessor() async throws {
        try await Task { @MainActor in
            let fixture = try await fixture()
            var trial = fixture.healthTrial()
            _ = try await Self.installHealthTrial(fixture, in: &trial)
            var history = MullvadRecovery.FailureHistory()
            let stage = try await healthyStage(&trial, history: &history)
            fixture.refusePublish = true

            XCTAssertEqual(trial.promote(stage), .restorePrevious)
            XCTAssertEqual(trial.beginTrialCheck(), .trialEnded)
            XCTAssertEqual(fixture.publicationAttempts, 1)
        }.value
    }

    func testExpiredTrialPromotionRestoresOnlyWhileCurrent() async throws {
        for superseded in [false, true] {
            let fixture = try await fixture()
            var trial = fixture.healthTrial(maxAge: .seconds(1))
            _ = try await Self.installHealthTrial(fixture, in: &trial)
            var history = MullvadRecovery.FailureHistory()
            let stage = try await healthyStage(&trial, history: &history)
            try await Task.sleep(for: .seconds(1))
            XCTAssertFalse(stage.isFresh)
            if superseded { fixture.engine.current = try fixture.supersedingIdentity() }

            XCTAssertEqual(trial.promote(stage), superseded ? .trialEnded : .restorePrevious)
            XCTAssertEqual(trial.beginTrialCheck(), .trialEnded)
            XCTAssertEqual(fixture.publicationAttempts, 0)
        }
    }

    func testInconclusiveTrialCheckAllowsRetry() async throws {
        let fixture = try await fixture()
        var trial = fixture.healthTrial()
        _ = try await Self.installHealthTrial(fixture, in: &trial)
        var history = MullvadRecovery.FailureHistory()
        let check = try Self.trialCheck(&trial)
        let answer = await check.probeForTesting { nil }
        XCTAssertEqual(trial.resolveTrial(check, result: try XCTUnwrap(answer), history: &history), .retry)
        _ = try await healthyStage(&trial, history: &history)
    }

    func testAbandonedOrMalformedTrialCheckKeepsInstalledPhaseAndFreesSlots() async throws {
        for abandon in [true, false] {
            let fixture = try await fixture()
            var trial = fixture.healthTrial()
            let (key, _, _) = try await Self.installHealthTrial(fixture, in: &trial)
            var history = MullvadRecovery.FailureHistory()
            let stale = try await healthyStage(&trial, history: &history)
            history.noteFailure(key, now: .now)
            let older = try Self.trialCheck(&trial)
            let oldAnswer = await older.probeForTesting { true }
            let latest = try Self.trialCheck(&trial)
            if abandon {
                trial.abandon(latest)
            } else {
                XCTAssertEqual(trial.resolveTrial(latest, result: try XCTUnwrap(oldAnswer), history: &history), .retry)
            }

            XCTAssertTrue(trial.hasInstalledTrialForTesting)
            XCTAssertFalse(trial.hasPromotionStageForTesting)
            XCTAssertEqual(trial.promote(stale), .retry)
            XCTAssertEqual(trial.resolveTrial(older, result: try XCTUnwrap(oldAnswer), history: &history), .retry)
            XCTAssertTrue(history.contains(key, now: .now))
            XCTAssertEqual(fixture.publicationAttempts, 0)
            for _ in 0..<4 { _ = try Self.trialCheck(&trial) }
            XCTAssertEqual(trial.beginTrialCheck(), .retry)
        }
    }

    func testPromotionPreventsFlappingBackToPreviousHop() async throws {
        let fixture = try await fixture()
        let (ledger, request, next) = try Self.retryBudget(fixture)
        var trial = fixture.healthTrial()
        let ticket = try await Self.beginRetry(&trial, ledger: ledger, request: request)
        let (run, key) = try fixture.installHealthTrial(ticket, stamp: next)
        XCTAssertEqual(trial.didInstall(ticket, run: run, matchingRoutes: Fixture.routes), .installed)
        var history = MullvadRecovery.FailureHistory()
        let stage = try await healthyStage(&trial, history: &history)
        XCTAssertEqual(trial.promote(stage), .promoted)

        var promotedPeer = request.peer
        let previous = try XCTUnwrap(promotedPeer.ss)
        promotedPeer.ss?.port = key.hop.port
        let oldHop = Mullvad.SsIngress(ip: previous.server, port: previous.port)
        for _ in 0..<4 {
            XCTAssertNil(ledger.reserve(.init(peer: promotedPeer, candidates: [oldHop], before: next)))
        }
        let nextCandidate = request.candidates[1]
        XCTAssertEqual(ledger.reserve(.init(peer: promotedPeer, candidates: [oldHop, nextCandidate], before: next))?.candidate,
                       nextCandidate)
    }

    func testFailedTrialRecordsHistoryWithoutPublishing() async throws {
        let fixture = try await fixture()
        var trial = fixture.healthTrial()
        let (key, _, _) = try await Self.installHealthTrial(fixture, in: &trial)
        let check = try Self.trialCheck(&trial)
        let answer = await check.probeForTesting { false }
        var history = MullvadRecovery.FailureHistory()
        XCTAssertEqual(trial.resolveTrial(check, result: try XCTUnwrap(answer), history: &history), .restorePrevious)
        XCTAssertTrue(history.contains(key, now: .now))
        XCTAssertEqual(trial.beginTrialCheck(), .trialEnded)
        XCTAssertEqual(fixture.publicationAttempts, 0)
    }

    private func healthyStage(_ trial: inout DisguiseTrial, history: inout MullvadRecovery.FailureHistory)
        async throws -> DisguiseTrial.PromotionStage {
        let check = try Self.trialCheck(&trial)
        let answer = await check.probeForTesting { true }
        guard case .staged(let stage) = trial.resolveTrial(check, result: try XCTUnwrap(answer), history: &history)
        else { throw Fail("Current trial did not stage a promotion") }
        return stage
    }

    static func trialCheck(_ trial: inout DisguiseTrial) throws -> DisguiseTrial.TrialCheck {
        guard case .started(let check) = trial.beginTrialCheck() else { throw Fail("Trial did not issue a check") }
        return check
    }

    static func installHealthTrial(_ fixture: Fixture, in trial: inout DisguiseTrial)
        async throws -> (MullvadRecovery.FailureHistory.Key, TrialLedger, TrialLedger.Request) {
        let (ledger, request, next) = try Self.retryBudget(fixture)
        let ticket = try await Self.beginRetry(&trial, ledger: ledger, request: request)
        let (run, key) = try fixture.installHealthTrial(ticket, stamp: next)
        XCTAssertEqual(trial.didInstall(ticket, run: run, matchingRoutes: Fixture.routes), .installed)
        return (key, ledger, request)
    }

    func testPartialMatchingInstallSpendsOnceAndEnds() async throws {
        let fixture = try await fixture()
        let (ledger, request, next) = try Self.retryBudget(fixture)
        var trial = fixture.trial()
        let ticket = try await Self.beginRetry(&trial, ledger: ledger, request: request)
        XCTAssertEqual(ticket.candidate, request.candidates[0])
        XCTAssertEqual(trial.didInstall(ticket, stamp: next, matchingRoutes: ["alias"]), .aborted)
        XCTAssertEqual(trial.didInstall(ticket, stamp: next, matchingRoutes: Fixture.routes), .ignored)

        let second = try await Self.beginRetry(&trial, ledger: ledger, request: request)
        XCTAssertEqual(second.candidate, request.candidates[1])
        XCTAssertEqual(trial.didInstall(second, stamp: next, matchingRoutes: ["primary"]), .aborted)
        let third = try await Self.beginRetry(&trial, ledger: ledger, request: request)
        XCTAssertEqual(third.candidate, request.candidates[2])
    }

    func testInterruptedInstallLeavesPairFree() async throws {
        let fixture = try await fixture()
        let (ledger, request, next) = try Self.retryBudget(fixture)
        var trial = fixture.trial()
        let ticket = try await Self.beginRetry(&trial, ledger: ledger, request: request)
        trial.interruptInstall(ticket)

        let replacement = try await Self.beginRetry(&trial, ledger: ledger, request: request)
        XCTAssertNotEqual(replacement, ticket)
        XCTAssertEqual(replacement.candidate, ticket.candidate)
        XCTAssertEqual(trial.didInstall(ticket, stamp: next, matchingRoutes: Fixture.routes), .ignored)
        XCTAssertEqual(trial.didInstall(replacement, stamp: next, matchingRoutes: Fixture.routes), .installed)
    }

    func testSixCandidatesStillCapAtThree() async throws {
        let fixture = try await fixture()
        let (ledger, request, _) = try Self.retryBudget(fixture)
        XCTAssertEqual(request.candidates.count, 6)
        // A new episode and publication on the same path still use the shared budget.
        var baseline = try fixture.identity()
        for (index, candidate) in request.candidates.prefix(3).enumerated() {
            var trial = fixture.trial()
            let current = TrialLedger.Request(peer: request.peer, candidates: request.candidates, before: baseline.installed.stamp)
            let ticket = try await Self.beginRetry(&trial, ledger: ledger, request: current)
            XCTAssertEqual(ticket.candidate, candidate)
            let nextStart = current.before.starts + 1
            let next = InstallStamp(processSession: current.before.processSession, starts: nextStart)
            XCTAssertEqual(trial.didInstall(ticket, stamp: next, matchingRoutes: Fixture.routes), .installed)
            let predecessor = baseline.publication
            baseline = try fixture.identity(starts: nextStart + 1, publication: .init(
                namespace: predecessor.namespace, generation: UInt64(index) + 2, nonce: UUID()))
            try fixture.observe(identity: baseline, predecessor: predecessor)
            ledger.observe(path: baseline.path, activePeers: [request.peer])
        }
        var trial = fixture.trial()
        let failed = try await Self.begin(&trial)
        let requested = try await Self.proposal(failed, in: &trial)
        let current = TrialLedger.Request(peer: request.peer, candidates: request.candidates, before: baseline.installed.stamp)
        let fourth = await trial.beginInstall(requested, using: ledger, request: current)
        XCTAssertNil(fourth)
    }

    func testInvalidInstallEvidenceSpendsNothing() async throws {
        let fixture = try await fixture()
        let (ledger, request, next) = try Self.retryBudget(fixture)
        var trial = fixture.trial()
        let foreign = InstallStamp(processSession: UUID(), starts: next.starts)
        let skipped = InstallStamp(processSession: next.processSession, starts: next.starts + 1)
        let invalid: [(InstallStamp, Set<String>)] = [
            (request.before, Fixture.routes), (skipped, Fixture.routes), (foreign, Fixture.routes),
            (next, []), (next, ["alias", "unrelated"])
        ]
        for (stamp, matches) in invalid {
            let ticket = try await Self.beginRetry(&trial, ledger: ledger, request: request)
            XCTAssertEqual(ticket.candidate, request.candidates[0])
            XCTAssertEqual(trial.didInstall(ticket, stamp: stamp, matchingRoutes: matches), .aborted)
        }
        let ticket = try await Self.beginRetry(&trial, ledger: ledger, request: request)
        XCTAssertEqual(ticket.candidate, request.candidates[0])
    }

    func testPathChangeAndInactivePeerClearLedger() async throws {
        let fixture = try await fixture()
        let (ledger, request, next) = try Self.retryBudget(fixture)
        var trial = fixture.trial()
        let first = try await Self.beginRetry(&trial, ledger: ledger, request: request)
        XCTAssertEqual(trial.didInstall(first, stamp: next, matchingRoutes: ["primary"]), .aborted)

        let pending = try await Self.beginRetry(&trial, ledger: ledger, request: request)
        ledger.observe(path: nil, activePeers: [])
        XCTAssertEqual(trial.didInstall(pending, stamp: next, matchingRoutes: Fixture.routes), .aborted)
        let path = try fixture.identity().path
        ledger.observe(path: path, activePeers: [request.peer])
        let samePath = try await Self.beginRetry(&trial, ledger: ledger, request: request)
        XCTAssertEqual(samePath.candidate, request.candidates[1])

        let newPath = UUID()
        ledger.observe(path: newPath, activePeers: [request.peer])
        XCTAssertEqual(trial.didInstall(samePath, stamp: next, matchingRoutes: Fixture.routes), .aborted)
        let afterMove = try await Self.beginRetry(&trial, ledger: ledger, request: request)
        XCTAssertEqual(afterMove.candidate, request.candidates[0])
        XCTAssertEqual(trial.didInstall(afterMove, stamp: next, matchingRoutes: ["alias"]), .aborted)
        ledger.observe(path: newPath, activePeers: [])
        ledger.observe(path: newPath, activePeers: [request.peer])
        let afterPrune = try await Self.beginRetry(&trial, ledger: ledger, request: request)
        XCTAssertEqual(afterPrune.candidate, request.candidates[0])
    }

    func testCatalogueRetryRequiresDeadPinnedDisguiseGroup() async throws {
        let fixture = try await fixture()
        let (ledger, request, _) = try Self.retryBudget(fixture)
        let catalogue = try Self.retryCatalogue(fixture)
        var trial = fixture.trial()
        for count in [1, 3] {
            let failed = try await Self.begin(&trial)
            let proposal = try await Self.proposal(failed, in: &trial)
            let ticket = await trial.beginInstall(proposal, using: ledger, baseline: fixture.input,
                catalogue: catalogue, before: request.before, deadTags: Self.deadTags(failed.tag, failures: count))
            XCTAssertNil(ticket)
        }

        var automatic = fixture.input
        automatic.setup.routes[0].loc.pinned = nil
        var disabled = fixture.input
        disabled.setup.opts["mullvad"] = nil
        var via = fixture.input
        via.setup.routes[1].via = "primary"
        var blocked = fixture.input
        blocked.blocked.insert("alias")
        var mixed = fixture.input
        mixed.setup.routes[1].loc.provider = "ivpn"
        for input in [automatic, disabled, via, blocked, mixed] {
            let failed = try await Self.begin(&trial)
            let proposal = try await Self.proposal(failed, in: &trial)
            let ticket = await trial.beginInstall(proposal, using: ledger, baseline: input,
                catalogue: catalogue, before: request.before, deadTags: Self.deadTags(failed.tag))
            XCTAssertNil(ticket)
        }
    }

    func testCatalogueRetryRotatesAcrossAddressesAndPortsAndStopsAfterThree() async throws {
        let fixture = try await fixture()
        let (ledger, request, next) = try Self.retryBudget(fixture)
        let catalogue = try Self.retryCatalogue(fixture)
        let currentAddress = try XCTUnwrap(request.peer.ss).server
        let expected: [Mullvad.SsIngress] = [
            .init(ip: "192.0.1.42", port: 8389),
            .init(ip: currentAddress, port: 8389),
            .init(ip: "192.0.1.42", port: 8390)
        ]
        var trial = fixture.trial()
        let failed = try await Self.begin(&trial)
        let proposal = try await Self.proposal(failed, in: &trial)
        let first = await trial.beginInstall(proposal, using: ledger, baseline: fixture.input,
            catalogue: catalogue, before: request.before, deadTags: Self.deadTags(failed.tag))
        let interrupted = try XCTUnwrap(first)
        XCTAssertEqual(interrupted.candidate, expected[0])
        trial.interruptInstall(interrupted)

        for candidate in expected {
            let failed = try await Self.begin(&trial)
            let proposal = try await Self.proposal(failed, in: &trial)
            let reserved = await trial.beginInstall(proposal, using: ledger, baseline: fixture.input,
                catalogue: catalogue, before: request.before, deadTags: Self.deadTags(failed.tag))
            let ticket = try XCTUnwrap(reserved)
            XCTAssertEqual(ticket.candidate, candidate)
            XCTAssertEqual(trial.didInstall(ticket, stamp: next, matchingRoutes: ["alias"]), .aborted)
        }
        let checked = try await Self.begin(&trial)
        let retry = try await Self.proposal(checked, in: &trial)
        let exhausted = await trial.beginInstall(retry, using: ledger, baseline: fixture.input,
            catalogue: catalogue, before: request.before, deadTags: Self.deadTags(checked.tag))
        XCTAssertNil(exhausted)
    }

    private static func deadTags(_ tag: String, failures: Int = 4) -> Set<String> {
        let start = ContinuousClock.now - .seconds(60)
        var health = HealthSchedule(now: start)
        var dead: Set<String> = []
        for index in 0..<failures {
            dead = health.finish([tag: false], regular: false,
                now: start + .seconds(20 * index), draw: 48, networkUp: true)
        }
        return dead
    }

    private static func retryCatalogue(_ fixture: Fixture) throws -> Mullvad.RelayList {
        guard case .wg(let server, let peer, _, _)? = fixture.input.links["primary"] else {
            throw Fail("Missing test peer")
        }
        let hop = try XCTUnwrap(peer.ss)
        let relay = Mullvad.Relay(hostname: server.host, location: "fixture-region", ip: server.ip,
            publicKey: server.publicKey, ssExtra: [hop.server, "192.0.1.42"])
        return .init(locations: ["fixture-region": .init(country: "Test", city: "Fixture")],
                     wireguard: .init(relays: [relay], ssRanges: [[8387, 8391]]))
    }

    private static func retryBudget(_ fixture: Fixture) throws -> (TrialLedger, TrialLedger.Request, InstallStamp) {
        guard case .wg(_, let peer, _, _)? = fixture.input.links["primary"], let hop = peer.ss else {
            throw Fail("Missing test peer")
        }
        let identity = try fixture.identity()
        let before = identity.installed.stamp
        let next = InstallStamp(processSession: before.processSession, starts: before.starts + 1)
        let ledger = TrialLedger()
        ledger.observe(path: identity.path, activePeers: [peer])
        let request = TrialLedger.Request(peer: peer, candidates: (1...6).map {
            .init(ip: hop.server, port: hop.port + $0)
        }, before: before)
        return (ledger, request, next)
    }

    private static func beginRetry(_ trial: inout DisguiseTrial, ledger: TrialLedger, request: TrialLedger.Request)
        async throws -> DisguiseTrial.InstallTicket {
        let failed = try await Self.begin(&trial)
        let requested = try await Self.proposal(failed, in: &trial)
        let ticket = await trial.beginInstall(requested, using: ledger, request: request)
        return try XCTUnwrap(ticket)
    }

    func testNewerSuccessCancelsProposal() async throws {
        let fixture = try await fixture()
        var trial = fixture.trial()
        let failure = try await Self.begin(&trial)
        let oldProposal = try await Self.proposal(failure, in: &trial)
        let recovery = try await Self.begin(&trial)

        let answered = try await Self.result(recovery, reachable: true)
        let noProposal = await trial.resolveConfirmed(recovery, result: answered)
        let stale = await trial.beginInstall(oldProposal)
        XCTAssertNil(noProposal)
        XCTAssertNil(stale)
    }

    func testPendingNewerCheckCancelsProposal() async throws {
        let fixture = try await fixture()
        var trial = fixture.trial()
        let older = try await Self.begin(&trial)
        let oldProposal = try await Self.proposal(older, in: &trial)
        let newer = try await Self.begin(&trial)

        let whilePending = await trial.beginInstall(oldProposal)
        XCTAssertNil(whilePending)
        trial.abandon(newer)
        let afterAbandon = await trial.beginInstall(oldProposal)
        XCTAssertNil(afterAbandon)
    }

    func testNewerAbandonmentRejectsOlderFailure() async throws {
        let fixture = try await fixture()
        var trial = fixture.trial()
        let older = try await Self.begin(&trial)
        let newer = try await Self.begin(&trial)
        let failed = try await Self.result(older)

        trial.abandon(newer)

        let rejected = await trial.resolveConfirmed(older, result: failed)
        XCTAssertNil(rejected)
        try await assertFourSlots(in: &trial)
    }

    func testMalformedNewerResultRejectsOlderFailure() async throws {
        let fixture = try await fixture()
        var trial = fixture.trial()
        let older = try await Self.begin(&trial)
        let newer = try await Self.begin(&trial)
        let missing = try await Self.result(newer, reachable: nil)
        let failed = try await Self.result(older)

        let malformed = await trial.resolveConfirmed(newer, result: missing)
        let outdated = await trial.resolveConfirmed(older, result: failed)
        XCTAssertNil(malformed)
        XCTAssertNil(outdated)
        try await assertFourSlots(in: &trial)
    }

    func testForeignResultDoesNotConsumeLocalCheck() async throws {
        let fixture = try await fixture()
        var local = fixture.trial()
        var other = fixture.trial()
        let check = try await Self.begin(&local)
        let foreign = try await Self.begin(&other)
        let foreignResult = try await Self.result(foreign)

        let refused = await local.resolveConfirmed(foreign, result: foreignResult)
        XCTAssertNil(refused)
        let allowed = try await Self.proposal(check, in: &local)
        let ticket = await local.beginInstall(allowed)
        let replay = await local.beginInstall(allowed)
        XCTAssertNotNil(ticket)
        XCTAssertNil(replay)
    }

    func testAnswersCollectedBeforeTheCheckAreRefused() async throws {
        let fixture = try await fixture()
        var trial = fixture.trial()
        let older = try await Self.begin(&trial)
        let oldAnswers = try await Self.result(older)
        let newer = try await Self.begin(&trial)

        let reassigned = await trial.resolveConfirmed(newer, result: oldAnswers)
        let original = await trial.resolveConfirmed(older, result: oldAnswers)
        XCTAssertNil(reassigned)
        XCTAssertNil(original)
        _ = try await Self.proposal(newer, in: &trial)
    }

    func testExpiredCompletionIsRefused() async throws {
        let fixture = try await fixture()
        var trial = fixture.trial(maxAge: .milliseconds(5))
        let check = try await Self.begin(&trial)
        let completed = try await Self.result(check)
        try await Task.sleep(for: .milliseconds(20))

        let expired = await trial.resolveConfirmed(check, result: completed)
        XCTAssertNil(expired)
    }

    func testCachedObservationAfterRestart() async throws {
        let fixture = try await fixture()
        var trial = fixture.trial()
        let check = try await Self.begin(&trial)
        let oldProposal = try await Self.proposal(check, in: &trial)
        let cached = try XCTUnwrap(fixture.engine.observed)

        let current = try fixture.identity(processSession: UUID())
        fixture.engine.current = current
        let rejected = await trial.beginInstall(oldProposal)
        let waiting = await trial.beginConfirmedCheck()
        XCTAssertNil(rejected)
        XCTAssertNil(waiting)

        try fixture.observe(identity: current)
        let sameRevision = try XCTUnwrap(fixture.engine.observed)
        XCTAssertEqual(cached.identity.installed.revision, sameRevision.identity.installed.revision)
        XCTAssertEqual(cached.identity.installed.stamp.starts, sameRevision.identity.installed.stamp.starts)
        let fresh = try await Self.begin(&trial)
        _ = try await Self.proposal(fresh, in: &trial)

        fixture.engine.current = try fixture.identity(processSession: current.installed.stamp.processSession, starts: 2)
        let afterReload = await trial.beginConfirmedCheck()
        XCTAssertNil(afterReload)
    }

    func testCachedObservationAfterPublicationReplacement() async throws {
        let fixture = try await fixture()
        var trial = fixture.trial()
        let check = try await Self.begin(&trial)
        let oldProposal = try await Self.proposal(check, in: &trial)
        fixture.engine.current = try fixture.identity(publication: .init(namespace: fixture.publication.namespace,
                                                                        generation: 2, nonce: UUID()))

        let stale = await trial.beginInstall(oldProposal)
        let waiting = await trial.beginConfirmedCheck()
        XCTAssertNil(stale)
        XCTAssertNil(waiting)
    }

    func testPublishedManifestDigestMustMatch() async throws {
        let fixture = try await fixture()
        let current = try fixture.identity()
        try fixture.observe(identity: current, digest: Data(repeating: 2, count: 32))
        let wrongDigest = await fixture.read()
        XCTAssertNil(wrongDigest)

        var input = fixture.input
        guard case .wg(let relay, var alias, let ports, let entries)? = input.links["alias"] else {
            return XCTFail("Missing alias link")
        }
        // This peer field contributes compiler evidence without changing the engine config.
        alias.hopPort = 12345
        input.links["alias"] = .wg(relay, alias, ports: ports, entries: entries)
        XCTAssertEqual(try ConfigVet.check(Compiler.compile(input)), fixture.checked)
        let other = try PromotionAuthority.Manifest(compiling: input)
        XCTAssertNotEqual(other.digest, fixture.manifest.digest)
        try fixture.observe(identity: current, proof: other)
        let wrongManifest = await fixture.read()
        XCTAssertNil(wrongManifest)

        try fixture.observe(identity: current, runtime: fixture.checked)
        let wrongRuntime = await fixture.read()
        XCTAssertNil(wrongRuntime)

        try fixture.observe(identity: current)
        let verified = await fixture.read()
        XCTAssertNotNil(verified)
    }

    func testProductionReceiptAndLockValidation() async throws {
        let fixture = try await fixture(commit: false)
        let uncommitted = await fixture.read()
        XCTAssertNil(uncommitted)
        let committed = await fixture.authority.commit(fixture.receipt)
        let replay = await fixture.authority.commit(fixture.receipt)
        XCTAssertTrue(committed)
        XCTAssertFalse(replay)
        let verified = await fixture.read()
        XCTAssertNotNil(verified)

        let lockHandle = try XCTUnwrap(fixture.lock.openHandoff())
        XCTAssertEqual(flock(lockHandle.fileDescriptor, LOCK_EX | LOCK_NB), 0)
        let busy = await fixture.read()
        XCTAssertNil(busy)
        XCTAssertEqual(flock(lockHandle.fileDescriptor, LOCK_UN), 0)

        try fixture.rotateIntent()
        let oldIntent = await fixture.read()
        XCTAssertNil(oldIntent)
        try fixture.observe(identity: fixture.identity())
        let freshIntent = await fixture.read()
        XCTAssertNotNil(freshIntent)

        try Data([0]).write(to: fixture.lockFile)
        let tornIntent = await fixture.read()
        XCTAssertNil(tornIntent)
        try fixture.rotateIntent()
        try fixture.observe(identity: fixture.identity())
        // Keep the original inode alive so the replacement cannot inherit its identity.
        try FileManager.default.moveItem(at: fixture.lockFile, to: fixture.folder.appending(path: "old.lock"))
        try Data().write(to: fixture.lockFile)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: fixture.lockFile.path)
        let wrongInode = await fixture.read()
        XCTAssertNil(wrongInode)
    }

    func testSignOutImmediatelyVoidsExistingGrant() async throws {
        let fixture = try await fixture()
        var trial = fixture.trial()
        let check = try await Self.begin(&trial)
        let oldProposal = try await Self.proposal(check, in: &trial)

        fixture.store.beginAccountSignOut("mullvad")
        XCTAssertNotNil(fixture.store.accounts["mullvad"])
        let refused = await fixture.read()
        let install = await trial.beginInstall(oldProposal)
        XCTAssertNil(refused)
        XCTAssertNil(install)

        let signedBackIn = await fixture.saveAccount()
        XCTAssertTrue(signedBackIn)
        let oldGrant = await fixture.read()
        XCTAssertNil(oldGrant)
    }

    func testProductionRefusesWithoutCombinedEngineEvidence() async throws {
        let fixture = try await fixture(commit: false)
        let authority = PromotionAuthority(store: fixture.store, directory: fixture.folder, lockIdentity: fixture.lockID,
                                           owner: fixture.owner, expected: fixture.manifest)
        let committed = await authority.commit(fixture.receipt)
        XCTAssertTrue(committed)
        let refused = await authority.read(routes: Fixture.routes)
        XCTAssertNil(refused)
    }

    private func fixture(commit: Bool = true) async throws -> Fixture {
        let fixture = try await Fixture.make()
        addTeardownBlock { try await fixture.cleanUp() }
        if commit {
            let committed = await fixture.authority.commit(fixture.receipt)
            XCTAssertTrue(committed)
        }
        return fixture
    }

    private static func begin(_ trial: inout DisguiseTrial) async throws -> DisguiseTrial.ConfirmedCheck {
        let check = await trial.beginConfirmedCheck()
        return try XCTUnwrap(check)
    }

    private static func result(_ check: DisguiseTrial.ConfirmedCheck, reachable: Bool? = false) async throws -> DisguiseTrial.ProbeResult {
        let completed = await check.probeForTesting { reachable }
        return try XCTUnwrap(completed)
    }

    private static func proposal(_ check: DisguiseTrial.ConfirmedCheck, in trial: inout DisguiseTrial) async throws -> DisguiseTrial.Proposal {
        let failed = try await Self.result(check)
        let requested = await trial.resolveConfirmed(check, result: failed)
        return try XCTUnwrap(requested)
    }

    private func assertFourSlots(in trial: inout DisguiseTrial) async throws {
        for _ in 0..<4 { _ = try await Self.begin(&trial) }
        let fifth = await trial.beginConfirmedCheck()
        XCTAssertNil(fifth)
    }

    @MainActor
    final class Fixture: DisguiseTrial.TrialAuthority {
        private struct SavedReceipt: Decodable { let identity: CommitReceipt.Identity }

        private final class TrialClock: Sendable {
            private let instant = Mutex(ContinuousClock.now)
            var now: ContinuousClock.Instant { instant.withLock { $0 } }

            func advance(to deadline: ContinuousClock.Instant) {
                instant.withLock { $0 = deadline }
            }
        }

        static let routes: Set<String> = ["primary", "alias"]
        private static let account = "fixture"
        private let suite: String
        let folder: URL
        var lockFile: URL { folder.appending(path: PublicationLock.name) }
        let lockID: SharedLockIdentity
        let lock: PublicationLock
        let owner = geteuid()
        let store: Store
        let vault: Sealed
        let receipt: CommitReceipt
        let input: Compiler.Input
        let manifest: PromotionAuthority.Manifest
        let checked: String
        let authority: PromotionAuthority
        let engine = PromotionAuthority.TestEngine()
        let publication = SealedPolicy.PublicationRecord.ID(namespace: UUID(), generation: 1, nonce: UUID())
        private let storeIdentity: CommitReceipt.Identity
        private let session = UUID()
        private let path = UUID()
        private var intent: UUID?
        private let time = TrialClock()
        private lazy var staging = Staging(now: { [time] in time.now })
        private var live: (DisguiseTrial.InstallTicket, Staging.TrialRun, PromotionAuthority.EngineIdentity,
                           MullvadRecovery.FailureHistory.Key)?
        private var prepared: PromotionAuthority.PreparedPublication?
        private var selected: SealedPolicy.PublicationRecord?
        private(set) var publicationAttempts = 0

        static func make() async throws -> Fixture {
            let suite = UUID().uuidString
            let folder = FileManager.default.temporaryDirectory.appending(path: suite)
            do {
                return try await Fixture(folder: folder, suite: suite)
            } catch {
                UserDefaults(suiteName: suite)?.removePersistentDomain(forName: suite)
                try? FileManager.default.removeItem(at: folder)
                throw error
            }
        }

        private init(folder: URL, suite: String) async throws {
            self.folder = folder
            self.suite = suite
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
            let file = folder.appending(path: PublicationLock.name)
            XCTAssertTrue(FileManager.default.createFile(atPath: file.path, contents: nil, attributes: [.posixPermissions: 0o600]))
            var info = stat()
            guard lstat(file.path, &info) == 0 else { throw Fail("Missing publication lock") }
            let lockID = SharedLockIdentity(device: info.st_dev, inode: info.st_ino)
            self.lockID = lockID
            lock = PublicationLock(directory: folder, identity: lockID)

            let key = SymmetricKey(size: .bits256)
            let vault = Sealed(dir: folder, key: { key })
            self.vault = vault
            let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
            let store = Store(dir: folder, vault: vault, defaults: defaults)
            self.store = store
            let accountSaved = await withCheckedContinuation { done in
                store.account("mullvad", Self.account) { done.resume(returning: $0) }
            }
            XCTAssertTrue(accountSaved)
            let relay = Server(name: "relay", host: "relay.example.com", ip: "192.0.1.40",
                               publicKey: Data(repeating: 1, count: 32).base64EncodedString(), load: 0)
            store.update {
                $0.routes = [Route(id: "primary", loc: Location(provider: "mullvad", pinned: relay)),
                             Route(id: "alias", loc: Location(provider: "mullvad"))]
                $0.defaultRoute = "primary"
                $0.apps = ["test.alias": "alias"]
                $0.opts = ["mullvad": ["disguise": "on"]]
            }
            let setupSaved = await withCheckedContinuation { done in
                store.confirmSetup { done.resume(returning: $0) }
            }
            XCTAssertTrue(setupSaved)
            let issued = await store.committedSetup()
            receipt = try XCTUnwrap(issued)
            let saved = try XCTUnwrap(try vault.open("commit-receipt.bin"))
            storeIdentity = try JSONDecoder().decode(SavedReceipt.self, from: saved).identity

            let wgKey = Data(repeating: 2, count: 32).base64EncodedString()
            var peer = Nord.peer(relay, wgKey)
            peer.ss = SsHop(server: "11.0.0.1", port: 8388, method: "aes-256-gcm", password: "fixture-password")
            input = Compiler.Input(setup: store.setup, links: ["primary": .wg(relay, peer), "alias": .wg(relay, peer)],
                                   apps: ["test.alias": ["^alias$"]], selfPattern: "^self$",
                                   probe: (port: 40000, password: UUID().uuidString))
            checked = try ConfigVet.check(Compiler.compile(input))
            manifest = try .init(compiling: input)
            authority = PromotionAuthority(store: store, directory: folder, lockIdentity: lockID, owner: owner,
                                           expected: manifest, testEngine: engine)
            try rotateIntent()
            try observe(identity: identity())
        }

        func cleanUp() throws {
            UserDefaults(suiteName: suite)?.removePersistentDomain(forName: suite)
            try FileManager.default.removeItem(at: folder)
        }

        func saveAccount() async -> Bool {
            await withCheckedContinuation { done in
                store.account("mullvad", Self.account) { done.resume(returning: $0) }
            }
        }

        func rotateIntent() throws {
            guard case .entered(let current) = lock.invalidate(before: { $0 }) else {
                throw Fail("Could not write publication intent")
            }
            intent = current
        }

        func identity(processSession: UUID? = nil, starts: UInt64 = 1,
                      publication: SealedPolicy.PublicationRecord.ID? = nil) throws
            -> PromotionAuthority.EngineIdentity {
            let installed = try XCTUnwrap(InstalledSetup(reply: InstalledSetupWire.reply(
                stamp: .init(processSession: processSession ?? session, starts: starts), revision: Staging.revision(checked))))
            return .init(publication: publication ?? self.publication, installed: installed, path: path)
        }

        func observe(identity: PromotionAuthority.EngineIdentity, predecessor: SealedPolicy.PublicationRecord.ID? = nil,
                     digest: Data? = nil,
                     proof: PromotionAuthority.Manifest? = nil, runtime: String? = nil) throws {
            let record = SealedPolicy.PublicationRecord(
                id: identity.publication, predecessor: predecessor, owner: owner, storeID: storeIdentity.storeID,
                setupRevision: storeIdentity.revision, accountIncarnation: storeIdentity.accountIncarnation,
                setupStamp: store.setupStamp, profile: store.setup.profileSalt, appRecordDigest: Data(repeating: 1, count: 32),
                configRevision: Staging.revision(checked), search: nil, manifestDigest: digest ?? manifest.digest)
            let baseline = try XCTUnwrap(SealedPolicy.encode(checked, owner: owner, setup: store.setupStamp))
            let seal = try XCTUnwrap(SealedPolicy.encodePublished(baseline, record: record))
            let block = 3
            engine.current = identity
            engine.observed = try .init(intent: XCTUnwrap(intent), identity: identity, seal: seal,
                                         manifest: proof ?? manifest, runtime: runtime ?? ConfigVet.owned(ConfigVet.fakeBlock(checked, block), by: owner),
                                         fakeBlock: block)
        }

        func trial(maxAge: Duration = .seconds(30)) -> DisguiseTrial {
            DisguiseTrial(authority: authority, routes: Self.routes, maxAge: maxAge)
        }

        func healthTrial(maxAge: Duration = .seconds(30)) -> DisguiseTrial {
            DisguiseTrial(authority: authority, routes: Self.routes, maxAge: maxAge, trialAuthorityForTesting: self)
        }

        func supersedingIdentity() throws -> PromotionAuthority.EngineIdentity {
            let id = SealedPolicy.PublicationRecord.ID(namespace: publication.namespace, generation: 2, nonce: UUID())
            let current = try XCTUnwrap(engine.current)
            return .init(publication: id, installed: current.installed, path: current.path)
        }

        func installHealthTrial(_ ticket: DisguiseTrial.InstallTicket, stamp: InstallStamp)
            throws -> (Staging.TrialRun, MullvadRecovery.FailureHistory.Key) {
            let baseline = try XCTUnwrap(engine.current)
            let observed = try XCTUnwrap(engine.observed)
            let candidate = try XCTUnwrap(ticket.candidate)
            var trialInput = input
            for id in Self.routes {
                guard case .wg(let relay, var peer, let ports, let entries)? = trialInput.links[id] else {
                    throw Fail("Missing trial route")
                }
                peer.ss?.port = candidate.port
                trialInput.links[id] = .wg(relay, peer, ports: ports, entries: entries)
            }
            let config = try ConfigVet.check(Compiler.compile(trialInput))
            let basis = Staging.TrialBasis.testing(session: session, uid: owner, install: baseline.installed.stamp, publication: publication)
            let staged = try XCTUnwrap(staging.stageTrial(config, replacing: basis, epoch: staging.epoch(for: owner)))
            guard staging.takeTrial(staged.token, ticket: staged.ticket, current: basis),
                  let entry = staging.beginTrialSwap(staged.ticket, current: basis) else { throw Fail("Trial staging failed") }
            let run = try XCTUnwrap(staging.finishTrialSwap(staged.ticket, installed: stamp))
            let installed = try XCTUnwrap(InstalledSetup(reply: InstalledSetupWire.reply(stamp: stamp, revision: entry.revision)))
            let current = PromotionAuthority.EngineIdentity(publication: publication, installed: installed, path: path)
            engine.current = current
            let key = MullvadRecovery.FailureHistory.Key(network: path, account: storeIdentity.accountIncarnation, device: session,
                relay: .init(host: "relay.example.com", ip: "192.0.1.40", publicKey: "fixture"), hop: candidate)
            live = (ticket, run, current, key)
            guard vault.write("config", observed.seal) else { throw Fail("Missing baseline seal") }
            let replacement = SealedPolicy.PublicationRecord(
                id: .init(namespace: publication.namespace, generation: 2, nonce: UUID()), predecessor: publication,
                owner: owner, storeID: storeIdentity.storeID, setupRevision: storeIdentity.revision,
                accountIncarnation: storeIdentity.accountIncarnation, setupStamp: store.setupStamp, profile: store.setup.profileSalt,
                appRecordDigest: Data(repeating: 2, count: 32), configRevision: entry.revision, search: nil,
                manifestDigest: try PromotionAuthority.Manifest(compiling: trialInput).digest)
            let seal = try XCTUnwrap(SealedPolicy.encode(config, owner: owner, setup: store.setupStamp))
            prepared = PromotionAuthority.PreparedPublication(in: vault, with: seal, record: replacement, intent: try XCTUnwrap(intent))
            selected = replacement
            return (run, key)
        }

        func waitForTrialExpiry() async throws -> Staging.TrialTicket {
            let (_, run, _, _) = try XCTUnwrap(live)
            let deadlineReached = try await staging.waitForTrialExpiry(run.ticket) { [time] deadline in
                time.advance(to: deadline)
            }
            XCTAssertTrue(deadlineReached)
            return run.ticket
        }

        func endTrialInProvider(_ reason: Staging.TrialEnd, beforeRestore: () -> Void = {}) throws -> SharedGateOutcome<Bool> {
            let (_, run, _, _) = try XCTUnwrap(live)
            return try staging.endTrial(reason, lockDirectory: folder, lockIdentity: lockID, owner: owner, running: {
                engine.current?.installed.stamp == run.stamp ? run : nil
            }, authorized: { engine.current?.publication }, restore: { predecessor in
                beforeRestore()
                try observe(identity: identity(processSession: predecessor.install.processSession,
                                               starts: run.stamp.starts + 1, publication: predecessor.publication))
            })
        }

        func expireTrialInProvider() async throws {
            let ticket = try await waitForTrialExpiry()
            XCTAssertEqual(try endTrialInProvider(.watchdog(ticket)), .entered(true))
        }

        func withCurrent<T>(_ ticket: DisguiseTrial.InstallTicket, run: Staging.TrialRun,
                            _ effect: (MullvadRecovery.FailureHistory.Key) -> T) -> T? {
            guard let (pending, running, identity, key) = live, pending == ticket, running == run, engine.current == identity,
                  staging.mayCheckTrial(run.ticket, running: running, authorized: engine.current?.publication) else { return nil }
            return effect(key)
        }

        var refusePublish = false

        func publish(_ stage: DisguiseTrial.PromotionStage) -> DisguiseTrial.PublishReply {
            publicationAttempts += 1
            if refusePublish { return .rejected }
            guard let prepared, let handoff = lock.openHandoff(), lock.prepare(prepared.permit) == .entered(true)
            else { return .rejected }
            guard withCurrent(stage.ticket, run: stage.run, { _ in true }) == true else { return .rejected }
            guard !Task.isCancelled, stage.isFresh else { return .restorePrevious }
            switch PromotionAuthority.compareAndPublish(prepared, lockDirectory: folder, lockIdentity: lockID,
                                                        owner: owner, using: handoff) {
            case .published: return .promoted
            case .uncertain: return .unknown
            case .busy, .refused: return .rejected
            }
        }

        func assertSelectedTrialPublication() throws {
            let seal = try XCTUnwrap(try vault.open("config"))
            XCTAssertEqual(SealedPolicy.decodeWithPublication(seal)?.publication, .published(try XCTUnwrap(selected)))
        }

        func read() async -> PromotionAuthority.ConfirmedGroup? {
            await authority.read(routes: Self.routes)
        }
    }
}
