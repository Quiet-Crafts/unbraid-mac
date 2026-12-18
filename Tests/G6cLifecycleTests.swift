import Foundation
import XCTest

@MainActor
final class G6cLifecycleTests: XCTestCase {
    private typealias Fixture = DisguiseTrialTests.Fixture
    private typealias EngineIdentity = PromotionAuthority.EngineIdentity

    func testHealthySharedTrialPromotesOnce() async throws {
        let fixture = try await confirmedFixture()
        let baseline = try XCTUnwrap(fixture.engine.current)
        let previous = try seal(in: fixture)
        var trial = fixture.healthTrial()
        let key = try await install(fixture, in: &trial)
        let candidate = try XCTUnwrap(fixture.engine.current)
        XCTAssertEqual(candidate.publication, baseline.publication)
        XCTAssertEqual(candidate.installed.stamp.processSession, baseline.installed.stamp.processSession)
        XCTAssertEqual(candidate.installed.stamp.starts, baseline.installed.stamp.starts + 1)
        XCTAssertNotEqual(candidate.installed.revision, baseline.installed.revision)
        XCTAssertTrue(try seal(in: fixture) == previous, "The trial install must leave the predecessor selected")

        var history = MullvadRecovery.FailureHistory()
        history.noteFailure(key, now: .now)
        let stage = try await healthyStage(in: &trial, history: &history)
        XCTAssertFalse(history.contains(key, now: .now))
        XCTAssertTrue(try seal(in: fixture) == previous, "A health reply alone cannot select a publication")

        XCTAssertEqual(trial.promote(stage), .promoted)
        let (bytes, record) = try selected(in: fixture)
        XCTAssertEqual(record.predecessor, baseline.publication)
        XCTAssertEqual(record.id.namespace, baseline.publication.namespace)
        XCTAssertEqual(record.id.generation, baseline.publication.generation + 1)
        XCTAssertEqual(record.configRevision, candidate.installed.revision)
        try fixture.assertSelectedTrialPublication()
        XCTAssertFalse(SealedPolicy.accepts(bytes, appStarted: false))
        XCTAssertEqual(trial.promote(stage), .trialEnded)
        XCTAssertEqual(fixture.publicationAttempts, 1)
        XCTAssertEqual(fixture.engine.current?.installed.stamp, candidate.installed.stamp)
        XCTAssertTrue(try seal(in: fixture) == bytes, "Replaying health must leave the winner selected")
    }

    func testFailedHealthRestoresThePredecessor() async throws {
        let fixture = try await confirmedFixture()
        let baseline = try XCTUnwrap(fixture.engine.current)
        let previous = try seal(in: fixture)
        var trial = fixture.healthTrial()
        let key = try await install(fixture, in: &trial)
        let candidate = try XCTUnwrap(fixture.engine.current)
        let check = try DisguiseTrialTests.trialCheck(&trial)
        let reply = await check.probeForTesting { false }
        var history = MullvadRecovery.FailureHistory()
        XCTAssertEqual(trial.resolveTrial(check, result: try XCTUnwrap(reply), history: &history), .restorePrevious)
        XCTAssertTrue(history.contains(key, now: .now))
        XCTAssertEqual(trial.beginTrialCheck(), .trialEnded)

        // The dormant app returns a restore request. The provider-side watchdog can
        // independently restore this same installed trial if the app stops responding.
        let ticket = try await fixture.waitForTrialExpiry()
        XCTAssertEqual(try fixture.endTrialInProvider(.watchdog(ticket)), .entered(true))
        let restored = try XCTUnwrap(fixture.engine.current)
        XCTAssertEqual(restored.publication, baseline.publication)
        XCTAssertEqual(restored.installed.revision, baseline.installed.revision)
        XCTAssertEqual(restored.installed.stamp.processSession, baseline.installed.stamp.processSession)
        XCTAssertEqual(restored.installed.stamp.starts, candidate.installed.stamp.starts + 1)
        XCTAssertEqual(try fixture.endTrialInProvider(.watchdog(ticket)), .entered(false))
        XCTAssertEqual(fixture.engine.current, restored)
        XCTAssertEqual(fixture.publicationAttempts, 0)
        XCTAssertTrue(try seal(in: fixture) == previous)
    }

    func testSignOutDuringTrialRejectsLateHealth() async throws {
        let fixture = try await confirmedFixture()
        let baseline = try XCTUnwrap(fixture.engine.current)
        let previous = try seal(in: fixture)
        var trial = fixture.healthTrial()
        let key = try await install(fixture, in: &trial)
        let candidate = try XCTUnwrap(fixture.engine.current)
        let check = try DisguiseTrialTests.trialCheck(&trial)

        var history = MullvadRecovery.FailureHistory()
        history.noteFailure(key, now: .now)
        var restoration: SharedGateOutcome<Bool>?
        let reply = await check.probeForTesting {
            // The provider restores while the predecessor is still authorized,
            // then the app fences the old account receipt.
            restoration = try? fixture.endTrialInProvider(.signOut(fixture.owner))
            fixture.store.beginAccountSignOut("mullvad")
            return true
        }
        XCTAssertEqual(restoration, .entered(true))
        let restored = try XCTUnwrap(fixture.engine.current)
        XCTAssertEqual(restored.publication, baseline.publication)
        XCTAssertEqual(restored.installed.revision, baseline.installed.revision)
        XCTAssertEqual(restored.installed.stamp.starts, candidate.installed.stamp.starts + 1)
        XCTAssertEqual(trial.resolveTrial(check, result: try XCTUnwrap(reply), history: &history), .trialEnded)
        XCTAssertTrue(history.contains(key, now: .now))
        let oldGrant = await fixture.read()
        XCTAssertNil(oldGrant)
        let signedBackIn = await fixture.saveAccount()
        XCTAssertTrue(signedBackIn)
        let replayedGrant = await fixture.read()
        XCTAssertNil(replayedGrant)
        XCTAssertEqual(fixture.publicationAttempts, 0)
        let (bytes, _) = try selected(in: fixture)
        XCTAssertTrue(bytes == previous)
    }

    func testWatchdogDoesNotRestoreOverNewerPublication() async throws {
        let fixture = try await confirmedFixture()
        let baseline = try XCTUnwrap(fixture.engine.current)
        var trial = fixture.healthTrial()
        _ = try await install(fixture, in: &trial)
        var history = MullvadRecovery.FailureHistory()
        let stage = try await healthyStage(in: &trial, history: &history)
        let ticket = try await fixture.waitForTrialExpiry()

        let winner = try fixture.identity(starts: stage.run.stamp.starts + 1, publication: .init(
            namespace: baseline.publication.namespace, generation: baseline.publication.generation + 1, nonce: UUID()))
        try fixture.observe(identity: winner, predecessor: baseline.publication)
        let winnerSeal = try XCTUnwrap(fixture.engine.observed).seal
        XCTAssertTrue(fixture.vault.write("config", winnerSeal))

        XCTAssertEqual(try fixture.endTrialInProvider(.watchdog(ticket)), .entered(false))
        XCTAssertEqual(trial.promote(stage), .trialEnded)
        XCTAssertEqual(fixture.engine.current, winner)
        XCTAssertTrue(try seal(in: fixture) == winnerSeal)
        XCTAssertEqual(fixture.publicationAttempts, 0)
    }

    func testRestartDiscardsStagingAndRefusesAnOldProposal() async throws {
        let fixture = try await confirmedFixture()
        let baseline = try XCTUnwrap(fixture.engine.current)
        let session = UUID()
        let basis = Staging.TrialBasis.testing(session: session, uid: fixture.owner, install: baseline.installed.stamp,
                                              publication: baseline.publication)
        let staging = Staging()
        let epoch = staging.epoch(for: fixture.owner)
        let start = try XCTUnwrap(staging.stageTrial(fixture.checked, replacing: basis, epoch: epoch))
        XCTAssertNil(staging.take(start.token), "An ordinary start must reject a trial token")
        XCTAssertFalse(staging.takeTrial(start.token, ticket: start.ticket, current: basis))
        let pending = try XCTUnwrap(staging.stageTrial(fixture.checked, replacing: basis, epoch: epoch))

        var trial = fixture.healthTrial()
        let (proposal, tag) = try await propose(in: &trial)
        let restarted = try fixture.identity(processSession: UUID())
        try fixture.observe(identity: restarted)
        let newBasis = Staging.TrialBasis.testing(session: UUID(), uid: fixture.owner, install: restarted.installed.stamp,
                                                 publication: restarted.publication)
        XCTAssertFalse(Staging().takeTrial(pending.token, ticket: pending.ticket, current: newBasis))
        XCTAssertFalse(staging.takeTrial(pending.token, ticket: pending.ticket, current: newBasis))
        let freshStaging = Staging()
        let staged = try XCTUnwrap(freshStaging.stageTrial(fixture.checked, replacing: newBasis,
                                                         epoch: freshStaging.epoch(for: fixture.owner)))
        XCTAssertTrue(freshStaging.takeTrial(staged.token, ticket: staged.ticket, current: newBasis))
        XCTAssertFalse(freshStaging.takeTrial(staged.token, ticket: staged.ticket, current: newBasis))
        let entry = try XCTUnwrap(freshStaging.beginTrialSwap(staged.ticket, current: newBasis))
        XCTAssertFalse(entry.persist)

        let ledger = TrialLedger()
        let stale = try await reserve(proposal, tag: tag, on: restarted, fixture: fixture, ledger: ledger, in: &trial)
        XCTAssertNil(stale)
        let (fresh, freshTag) = try await propose(in: &trial)
        let reserved = try await reserve(fresh, tag: freshTag, on: restarted, fixture: fixture, ledger: ledger, in: &trial)
        let ticket = try XCTUnwrap(reserved, "A fresh failure for the new process must still be able to reserve")
        trial.interruptInstall(ticket)
        XCTAssertEqual(fixture.publicationAttempts, 0)
    }

    func testRestartReadsOnlyTheSelectedPublication() async throws {
        for promoteBeforeRestart in [false, true] {
            let fixture = try await confirmedFixture()
            let baseline = try XCTUnwrap(fixture.engine.current)
            let previous = try seal(in: fixture)
            var trial = fixture.healthTrial()
            _ = try await install(fixture, in: &trial)
            let candidate = try XCTUnwrap(fixture.engine.current)
            var history = MullvadRecovery.FailureHistory()
            let stage = try await healthyStage(in: &trial, history: &history)

            if promoteBeforeRestart { XCTAssertEqual(trial.promote(stage), .promoted) }

            // Reopen the encrypted selection from disk. A new tunnel process
            // has a new install identity even if its start counter begins at one.
            let (bytes, record) = try selected(in: fixture)
            XCTAssertEqual(record.id.generation, baseline.publication.generation + (promoteBeforeRestart ? 1 : 0))
            XCTAssertEqual(bytes == previous, !promoteBeforeRestart)
            XCTAssertEqual(record.configRevision, (promoteBeforeRestart ? candidate : baseline).installed.revision)
            XCTAssertFalse(SealedPolicy.accepts(bytes, appStarted: false))
            let stamp = InstallStamp(processSession: UUID(), starts: 1)
            let installed = try XCTUnwrap(InstalledSetup(reply: InstalledSetupWire.reply(
                stamp: stamp, revision: record.configRevision)))
            let restarted = EngineIdentity(publication: record.id, installed: installed, path: candidate.path)
            fixture.engine.current = restarted

            XCTAssertEqual(trial.promote(stage), .trialEnded)
            let oldAuthority = await fixture.read()
            XCTAssertNil(oldAuthority, "The old observation cannot authorize a different process")
            let expired = try await fixture.waitForTrialExpiry()
            XCTAssertEqual(try fixture.endTrialInProvider(.watchdog(expired)), .entered(false))
            XCTAssertEqual(fixture.engine.current, restarted)
            XCTAssertEqual(fixture.publicationAttempts, promoteBeforeRestart ? 1 : 0)
            XCTAssertTrue(try seal(in: fixture) == bytes)
        }
    }

    private func confirmedFixture() async throws -> Fixture {
        let fixture = try await Fixture.make()
        addTeardownBlock { try await fixture.cleanUp() }
        guard await fixture.authority.commit(fixture.receipt) else { throw Fail("Baseline receipt was refused") }
        let observation = try XCTUnwrap(fixture.engine.observed)
        guard fixture.vault.write("config", observation.seal) else { throw Fail("Could not save predecessor") }
        return fixture
    }

    private func propose(in trial: inout DisguiseTrial) async throws -> (DisguiseTrial.Proposal, String) {
        let started = await trial.beginConfirmedCheck()
        let check = try XCTUnwrap(started, "Expected a confirmed check for the committed shared group")
        let answer = await check.probeForTesting { false }
        let failed = try XCTUnwrap(answer, "Expected a fresh answer for the shared tag")
        let resolved = await trial.resolveConfirmed(check, result: failed)
        let proposal = try XCTUnwrap(resolved, "Expected a proposal for a current failed check")
        XCTAssertEqual(proposal.routes, Fixture.routes)
        return (proposal, check.tag)
    }

    private func reserve(_ proposal: DisguiseTrial.Proposal, tag: String, on baseline: EngineIdentity,
                         fixture: Fixture, ledger: TrialLedger, in trial: inout DisguiseTrial)
        async throws -> DisguiseTrial.InstallTicket? {
        guard case .wg(let relay, let peer, _, _)? = fixture.input.links["primary"], let hop = peer.ss else {
            throw Fail("Missing the pinned disguised fixture peer")
        }
        let port = hop.port + 1
        let row = Mullvad.Relay(hostname: relay.host, location: "fixture-region", ip: relay.ip,
                              publicKey: relay.publicKey, ssExtra: [hop.server])
        let catalogue = Mullvad.RelayList(locations: ["fixture-region": .init(country: "Test", city: "Fixture")],
                                           wireguard: .init(relays: [row], ssRanges: [[port, port]]))
        let expected = Mullvad.SsIngress(ip: hop.server, port: port)
        XCTAssertEqual(Mullvad.ssRetryCandidates(for: relay, in: catalogue), [expected])
        ledger.observe(path: baseline.path, activePeers: [peer])
        let start = ContinuousClock.now - .seconds(60)
        var health = HealthSchedule(now: start)
        var dead: Set<String> = []
        for index in 0..<4 {
            dead = health.finish([tag: false], regular: false, now: start + .seconds(20 * index),
                                 draw: 48, networkUp: true)
        }
        XCTAssertEqual(dead, [tag])
        return await trial.beginInstall(proposal, using: ledger, baseline: fixture.input, catalogue: catalogue,
                                        before: baseline.installed.stamp, deadTags: dead)
    }

    private func install(_ fixture: Fixture, in trial: inout DisguiseTrial) async throws -> MullvadRecovery.FailureHistory.Key {
        let baseline = try XCTUnwrap(fixture.engine.current)
        let (proposal, tag) = try await propose(in: &trial)
        let reserved = try await reserve(proposal, tag: tag, on: baseline, fixture: fixture, ledger: TrialLedger(), in: &trial)
        let ticket = try XCTUnwrap(reserved, "Expected a reservation for the observed peer's unused alternate port")
        let before = baseline.installed.stamp
        let next = InstallStamp(processSession: before.processSession, starts: before.starts + 1)
        let (run, key) = try fixture.installHealthTrial(ticket, stamp: next)
        XCTAssertEqual(trial.didInstall(ticket, run: run, matchingRoutes: Fixture.routes), .installed)
        XCTAssertEqual(trial.didInstall(ticket, run: run, matchingRoutes: Fixture.routes), .ignored)
        return key
    }

    private func healthyStage(in trial: inout DisguiseTrial, history: inout MullvadRecovery.FailureHistory)
        async throws -> DisguiseTrial.PromotionStage {
        let check = try DisguiseTrialTests.trialCheck(&trial)
        let answer = await check.probeForTesting { true }
        guard case .staged(let stage) = trial.resolveTrial(check, result: try XCTUnwrap(answer), history: &history) else {
            throw Fail("Fresh health for the installed shared group must stage promotion")
        }
        return stage
    }

    private func seal(in fixture: Fixture) throws -> Data {
        try XCTUnwrap(try fixture.vault.open("config"), "Expected the selected config in the fixture vault")
    }

    private func selected(in fixture: Fixture) throws -> (Data, SealedPolicy.PublicationRecord) {
        let bytes = try seal(in: fixture)
        guard case .published(let record) = SealedPolicy.decodeWithPublication(bytes)?.publication else {
            throw Fail("Expected a valid selected publication")
        }
        return (bytes, record)
    }
}
